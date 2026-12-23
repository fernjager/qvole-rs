//! In-crate unit tests: these need access to private fields of `State` or
//! crate-private helpers, so they live inside the crate (Go equivalents are
//! package tests in `spake2/spake2_test.go` and `internal/util/code_test.go`).

use crate::code::{generate_code, is_generated_code, nameplate, nameplate_for_key, rand_int};
use crate::spake2::bytes48;
use crate::spake2::{
    MOD_P, ORDER_N, POINT_LEN, PasswordKey, WIDE_LEN, affine_coords, compute_confirm,
    compute_weierstrass_y, derive_session_key, generator_points, new_state, new_state_with_scalars,
    password_to_scalar, point_from_xy, verify_confirm, zero_bytes,
};
use crate::words::code_words;
use p384::elliptic_curve::ff::Field;
use p384::{AffinePoint, ProjectivePoint, Scalar, U384};

/// Port of `TestSPAKE2_Destroy_ZerosFields`.
#[test]
fn test_spake2_destroy_zeros_fields() {
    let mut s = new_state("test-password").unwrap();
    s.destroy();
    assert!(s.pw_scalar.is_zero_vartime(), "pwScalar not zeroed");
    assert!(s.scalar_m.is_zero_vartime(), "scalarM not zeroed");
    assert!(s.scalar_n.is_zero_vartime(), "scalarN not zeroed");
    assert!(
        s.blinded_m.0.is_zero_vartime() && s.blinded_m.1.is_zero_vartime(),
        "blindedXM/YM not zeroed"
    );
    assert!(
        s.blinded_n.0.is_zero_vartime() && s.blinded_n.1.is_zero_vartime(),
        "blindedXN/YN not zeroed"
    );
}

/// Port of `TestSPAKE2_IndependentScalars`.
#[test]
fn test_spake2_independent_scalars() {
    for i in 0..100 {
        let s = new_state("test-password").unwrap();
        assert_ne!(
            s.scalar_m, s.scalar_n,
            "iteration {i}: scalarM == scalarN (scalars not independent)"
        );
    }
}

/// Port of `TestSPAKE2_NoOfflineOracle` (the key regression test for the
/// independent-ephemeral-scalar fix).
#[test]
fn test_spake2_no_offline_oracle() {
    let correct_password = "correct-horse-battery-staple";
    let wrong_candidates = [
        "wrong-password-1",
        "wrong-password-2",
        "password",
        "12345678",
        "",
        "correct-horse-battery-stapl",
        "Correct-Horse-Battery-Staple",
        "correct-horse-battery-staple!",
    ];

    let state = new_state(correct_password).unwrap();

    let (mx, my) = affine_coords(&generator_points().0);
    let (nx, ny) = affine_coords(&generator_points().1);

    let bm = point_from_xy(&state.blinded_m.0, &state.blinded_m.1);
    let bn = point_from_xy(&state.blinded_n.0, &state.blinded_n.1);

    // captured delta = blindedM - blindedN
    let delta = (ProjectivePoint::from(bm) - ProjectivePoint::from(bn)).to_affine();

    // Public constant T = M - N (computed once, like an attacker would).
    let neg_ny = -ny;
    let t = (ProjectivePoint::from(point_from_xy(&mx, &my))
        - ProjectivePoint::from(point_from_xy(&nx, &neg_ny)))
    .to_affine();

    fn mult(p: &AffinePoint, s: &Scalar) -> AffinePoint {
        (ProjectivePoint::from(*p) * *s).to_affine()
    }

    for candidate in wrong_candidates {
        let pw_scalar = password_to_scalar(candidate);
        let cand = mult(&t, &pw_scalar);
        assert_ne!(
            cand, delta,
            "offline oracle matched for wrong candidate {candidate:?}: scalar reuse regression?"
        );
    }

    // With independent scalars, blindedM - blindedN = (rM - rN)*G + pw*(M-N),
    // so even the correct password does NOT match delta.
    let correct_scalar = password_to_scalar(correct_password);
    let correct = mult(&t, &correct_scalar);
    assert_ne!(
        correct, delta,
        "correct password matched delta; single-scalar regression?"
    );
}

/// Port of `TestSPAKE2_NewState_EmptyPassword` (the on-curve parts need the
/// private blinded coordinates).
#[test]
fn test_spake2_new_state_empty_password() {
    let s = new_state("").unwrap();
    let bm = s.blinded_bytes_m();
    assert_eq!(bm.len(), POINT_LEN);
    assert_eq!(bm[0], 0x04);
    assert_on_curve(&s.blinded_m.0, &s.blinded_m.1);
    let bn = s.blinded_bytes_n();
    assert_eq!(bn.len(), POINT_LEN);
    assert_eq!(bn[0], 0x04);
    assert_on_curve(&s.blinded_n.0, &s.blinded_n.1);
}

fn assert_on_curve(x: &crate::spake2::FieldElement, y: &crate::spake2::FieldElement) {
    // Panics if the point is not on the curve (from_sec1_point validates).
    let _ = point_from_xy(x, y);
}

/// Port of `TestSPAKE2_WeierstrassY_RhsZero`.
#[test]
fn test_spake2_compute_weierstrass_y_rhs_zero() {
    use crate::spake2::FieldElement;
    // x=0 and x=1: the rhs may or may not be a square; Go only logs.
    let _ = compute_weierstrass_y(&FieldElement::from(0u64));
    let _ = compute_weierstrass_y(&FieldElement::from(1u64));

    // Known valid seed point: ComputeWeierstrassY reproduces HashToCurve's y.
    let (mx, my) = affine_coords(&generator_points().0);
    let y2 = compute_weierstrass_y(&mx).expect("M x has a square root");
    assert_eq!(
        y2, my,
        "ComputeWeierstrassY did not match HashToCurve y for M"
    );
}

/// Port of `TestSPAKE2_WeierstrassY_NilReturn`.
#[test]
fn test_spake2_compute_weierstrass_y_nil_return() {
    use crate::spake2::FieldElement;
    // About half of x values have no quadratic residue. Find one.
    for x_val in 2u64..10_000 {
        if compute_weierstrass_y(&FieldElement::from(x_val)).is_none() {
            return;
        }
    }
    panic!("could not find x that produces nil y; test may be flaky");
}

/// Port of `TestSPAKE2_HashToCurve_RetryOnZeroX`.
#[test]
fn test_spake2_hash_to_curve_retry_on_zero_x() {
    use p384::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
    use rand::TryRng;

    let mut seed = [0u8; 32];
    for _ in 0..100 {
        rand::rngs::SysRng
            .try_fill_bytes(&mut seed)
            .expect("operating system RNG failed");
        let pt = crate::hash_to_curve(&seed);
        let (x, _y) = affine_coords(&pt);
        assert!(
            !x.is_zero_vartime(),
            "HashToCurve returned x=0 for seed {}; loop may have terminated early",
            hex::encode(seed)
        );
        let enc = pt.to_sec1_point(false);
        assert!(
            p384::AffinePoint::from_sec1_point(&enc)
                .into_option()
                .is_some(),
            "HashToCurve returned point not on curve for seed {}",
            hex::encode(seed)
        );
    }
}

/// Port of `TestSPAKE2_ZeroBytes` (+ `_Empty`).
#[test]
fn test_spake2_zero_bytes() {
    let mut b = [0x01, 0x02, 0x03, 0x04];
    zero_bytes(&mut b);
    assert_eq!(b, [0u8; 4]);
    zero_bytes(&mut []);
}

// ---------------------------------------------------------------------------
// internal/util/code_test.go ports
// ---------------------------------------------------------------------------

/// Port of `TestRandInt_ValidRange`.
#[test]
fn test_rand_int_valid_range() {
    for max in 1..=256usize {
        let v = rand_int(max).unwrap_or_else(|e| panic!("randInt({max}): {e}"));
        assert!(v < max, "randInt({max}) = {v}, want [0, {max})");
    }
}

/// Port of `TestRandInt_MaxBoundary`.
#[test]
fn test_rand_int_max_boundary() {
    let v = rand_int(65536).unwrap();
    assert!(v < 65536);
}

/// Port of `TestRandInt_AlwaysZero`.
#[test]
fn test_rand_int_always_zero() {
    assert_eq!(rand_int(1).unwrap(), 0);
}

/// Port of `TestRandInt_Uniformity`.
#[test]
fn test_rand_int_uniformity() {
    const N: usize = 10_000;
    const BUCKETS: usize = 10;
    let mut counts = [0usize; BUCKETS];
    for _ in 0..N {
        counts[rand_int(BUCKETS).unwrap()] += 1;
    }
    let expected = N / BUCKETS;
    for (i, &c) in counts.iter().enumerate() {
        assert!(
            c >= expected / 2 && c <= expected * 2,
            "bucket {i} got {c} samples (expected ~{expected})"
        );
    }
}

/// Port of `TestRandInt_OutOfRange`.
#[test]
fn test_rand_int_out_of_range() {
    // Go's int allows negatives; Rust's usize cannot. The Go test's negative
    // cases map to the same "out of range" contract via the public API's
    // range check.
    assert!(rand_int(0).is_err());
    assert!(rand_int(65537).is_err());
    assert!(rand_int(100_000).is_err());
}

/// Port of `TestNameplate_ExtractsPrefix`.
#[test]
fn test_nameplate_extracts_prefix() {
    assert_eq!(nameplate("9908-ability-subway-unicorn"), "9908");
}

/// Port of `TestNameplate_LeadingZeros`.
#[test]
fn test_nameplate_leading_zeros() {
    assert_eq!(nameplate("0000-ability-subway-unicorn"), "0000");
}

/// Port of `TestNameplate_FiveDigitPrefix`.
#[test]
fn test_nameplate_five_digit_prefix() {
    let np = nameplate("12345-test");
    assert_ne!(np, "12345");
    assert_eq!(np.len(), 8);
}

/// Port of `TestNameplate_NoDash`.
#[test]
fn test_nameplate_no_dash() {
    if std::env::var("QVOLE_KDF_ITERATIONS").is_ok() {
        return;
    }
    assert_eq!(nameplate("hello"), "8aed2ca6");
}

/// Port of `TestNameplate_Empty`.
#[test]
fn test_nameplate_empty() {
    if std::env::var("QVOLE_KDF_ITERATIONS").is_ok() {
        return;
    }
    assert_eq!(nameplate(""), "fd2b8d8a");
}

/// Port of `TestNameplate_GeneratedCodeRe`.
#[test]
fn test_nameplate_generated_code_re() {
    for c in ["0000-", "9999-", "1234-abc"] {
        assert!(is_generated_code(c), "expected regex to match {c:?}");
    }
    for c in ["123-", "12345-", "abcd-", "1234", "", "0000"] {
        assert!(!is_generated_code(c), "expected regex to not match {c:?}");
    }
}

/// Port of `TestGenerateCode_Format` (internal/util variant).
#[test]
fn test_generate_code_format_util() {
    for _ in 0..100 {
        let code = generate_code().unwrap();
        let first = code.split_once('-').unwrap().0;
        assert_eq!(first.len(), 4, "expected 4-digit number in {code}");
    }
}

/// Port of `TestGenerateCode_WordsInList` (internal/util variant).
#[test]
fn test_generate_code_words_in_list() {
    let words = code_words();
    for _ in 0..100 {
        let code = generate_code().unwrap();
        let np = nameplate(&code);
        let mut rest = &code[np.len() + 1..];
        while !rest.is_empty() {
            let mut found = false;
            for w in words {
                if rest.starts_with(w.as_str())
                    && (rest.len() == w.len() || rest.as_bytes()[w.len()] == b'-')
                {
                    rest = &rest[w.len()..];
                    if !rest.is_empty() {
                        rest = &rest[1..]; // skip hyphen
                    }
                    found = true;
                    break;
                }
            }
            assert!(
                found,
                "could not parse words in {code:?} (remaining: {rest:?})"
            );
        }
    }
}

/// Port of `TestGenerateCode_DeterministicNot` (internal/util variant).
#[test]
fn test_generate_code_deterministic_not() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1000 {
        let code = generate_code().unwrap();
        assert!(
            seen.insert(code.clone()),
            "duplicate code generated: {code}"
        );
    }
}

/// Top-level `TestGenerateCode_Format` (package qvole variant).
#[test]
fn test_generate_code_format_top() {
    let code = generate_code().unwrap();
    assert!(!code.is_empty());
    let parts: Vec<&str> = code.split('-').collect();
    assert_eq!(
        parts.len(),
        4,
        "expected 4 parts, got {}: {code:?}",
        parts.len()
    );
    assert_eq!(parts[0].len(), 4);
    assert!(
        parts[0].chars().all(|c| c.is_ascii_digit()),
        "first part should be all digits, got {:?}",
        parts[0]
    );
}

/// Top-level `TestNameplate_Generated`.
#[test]
fn test_nameplate_generated() {
    let code = generate_code().unwrap();
    let np = nameplate(&code);
    assert_eq!(
        np.len(),
        4,
        "nameplate for generated code should be 4 chars, got {np:?}"
    );
    assert_eq!(&code[..4], np);
}

/// Top-level `TestNameplate_Arbitrary`.
#[test]
fn test_nameplate_arbitrary() {
    let np = nameplate("my-secret-code");
    assert_eq!(np.len(), 8);
    assert!(np.chars().all(|c| c.is_ascii_hexdigit()));
}

/// Top-level `TestNameplate_Deterministic`.
#[test]
fn test_nameplate_deterministic() {
    let a = nameplate("my-secret-code");
    let b = nameplate("my-secret-code");
    assert_eq!(a, b);
    assert_eq!(a.len(), 8);
}

/// Top-level `TestNameplate_DifferentCodes`.
#[test]
fn test_nameplate_different_codes() {
    assert_ne!(nameplate("code-a"), nameplate("code-b"));
}

/// Check that `MOD_P` / `ORDER_N` match the `p384` crate's own arithmetic.
/// The `p384` 0.14 tree does not export the raw modulus constant, so
/// instead verify that reduction by our constants agrees with p384's native
/// modular addition on values chosen to force the wrap: (p-2) + 3 == 1 (mod p)
/// and (N-2) + 3 == 1 (mod N).
#[test]
fn test_curve_constants_match_p384() {
    let two = U384::from(2u32);
    let three = U384::from(3u32);

    // Field prime: p384's own field addition must equal reduction by MOD_P.
    let pm2 = MOD_P.wrapping_sub(&two);
    let a = bytes48::to_fe(&pm2.to_be_bytes());
    let b = bytes48::to_fe(&three.to_be_bytes());
    let c = a + b;
    let sum = pm2.wrapping_add(&three); // p + 1, no 384-bit overflow
    let expected = if sum >= MOD_P {
        sum.wrapping_sub(&MOD_P)
    } else {
        sum
    };
    assert_eq!(
        c,
        bytes48::to_fe(&expected.to_be_bytes()),
        "MOD_P does not match p384's field prime"
    );

    // Group order: p384's own scalar addition must equal reduction by ORDER_N.
    let nm2 = ORDER_N.wrapping_sub(&two);
    let a = bytes48::to_scalar(&nm2.to_be_bytes());
    let b = bytes48::to_scalar(&three.to_be_bytes());
    let c = a + b;
    let sum = nm2.wrapping_add(&three); // N + 1, no 384-bit overflow
    let expected = if sum >= ORDER_N {
        sum.wrapping_sub(&ORDER_N)
    } else {
        sum
    };
    assert_eq!(
        c,
        bytes48::to_scalar(&expected.to_be_bytes()),
        "ORDER_N does not match p384's group order"
    );
}

const FP_A: [u8; 32] = [0x11; 32];
const FP_B: [u8; 32] = [0x22; 32];
const FP_E: [u8; 32] = [0x33; 32];

/// Both certificate fingerprints and the sender/receiver direction must be
/// bound into the confirmation. A relay substituting the peer's fingerprint
/// in the SPAKE2 payload must cause verification to fail.
#[test]
fn test_spake2_confirm_binds_both_fingerprints() {
    let key = [0x55u8; 32];
    let nonce = *b"0123456789abcdef";
    let confirm = compute_confirm(&key, b"a", b"b", &nonce, &FP_A, &FP_B).unwrap();
    assert!(verify_confirm(
        &key, b"a", b"b", &nonce, &FP_B, &FP_A, &confirm
    ));
    assert!(!verify_confirm(
        &key, b"a", b"b", &nonce, &FP_B, &FP_E, &confirm
    ));
    let substituted = compute_confirm(&key, b"a", b"b", &nonce, &FP_A, &FP_E).unwrap();
    assert!(!verify_confirm(
        &key,
        b"a",
        b"b",
        &nonce,
        &FP_B,
        &FP_A,
        &substituted
    ));
}

#[test]
fn test_spake2_confirm_rejects_reflection() {
    let key = [0x55u8; 32];
    let nonce = *b"0123456789abcdef";
    assert!(compute_confirm(&key, b"a", b"b", &nonce, &FP_A, &FP_A).is_err());
    assert!(!verify_confirm(
        &key, b"a", b"b", &nonce, &FP_A, &FP_A, &[0u8; 32]
    ));
}

#[test]
fn test_spake2_session_key_binds_fingerprints() {
    let shared = [0x66u8; 32];
    let (ck1, _) = derive_session_key(&shared, b"a", b"b", &FP_A, &FP_B).unwrap();
    let (ck2, _) = derive_session_key(&shared, b"a", b"b", &FP_B, &FP_A).unwrap();
    let (ck3, _) = derive_session_key(&shared, b"a", b"b", &FP_A, &FP_E).unwrap();
    assert_eq!(ck1, ck2, "fingerprint order must not change the key");
    assert_ne!(ck1, ck3, "peer fingerprint must be bound into the key");
}

/// Protocol 0.3 (P-384) golden vectors, generated by and pinned in the Go
/// reference (`TestSPAKE2_GoldenVectors`). Any change to hash-to-curve (for
/// example a different square root), the password KDF, wide scalar
/// reduction, point encoding or shared-secret encoding breaks wire
/// compatibility with Go and must fail here.
#[test]
fn test_spake2_golden_vectors_match_go_reference() {
    let (m, n) = generator_points();
    let (mx, my) = affine_coords(&m);
    let (nx, ny) = affine_coords(&n);
    let fe = |f| hex::encode(bytes48::fe_to_bytes(f));
    assert_eq!(
        fe(&mx),
        "a570d2b54840700e2cad33874f03d18dd2a7427030ac04528bb11edd1b6cda874d6f96a384417c7fecf97f676e1fe335"
    );
    assert_eq!(
        fe(&my),
        "62cb2ad6abdc57f8dea37d4871e3bc42c4d7b80d00375577902189d253a7c88d27f910a2d1689fa05b7459a41ed9ea57"
    );
    assert_eq!(
        fe(&nx),
        "92b978277e9d6e9aee25f875c924ae3c0182e907a1c6c85de5ee68ed533adbf8ce46b4e6368436332f8f287f642c8df8"
    );
    assert_eq!(
        fe(&ny),
        "ea7c19cbba01627225abea932cbe5ee8e57ddefbd18d00bae34d3bbf48d398c390436d2228eb6a5891b446eb651a27ef"
    );

    // The vectors assume the default 600000 KDF iterations (as in Go).
    if std::env::var("QVOLE_KDF_ITERATIONS").is_ok() {
        return;
    }
    let code = "7311-golden-vector-test";
    let pw = password_to_scalar(code);
    assert_eq!(
        hex::encode(bytes48::scalar_to_bytes(&pw)),
        "c3f600ad4346bb465a36b01a6e0defecf31aad2317038e95a062ff79875e9181e932145829169d444f6e414b65733f39"
    );

    let seq =
        |start: u8| -> [u8; WIDE_LEN] { std::array::from_fn(|i| start.wrapping_add(i as u8)) };
    let a = new_state_with_scalars(code, &seq(0x01), &seq(0x41)).unwrap();
    let b = new_state_with_scalars(code, &seq(0x81), &seq(0xc1)).unwrap();
    assert_eq!(
        hex::encode(a.blinded_bytes_m()),
        "04d15862ef24692b51a80b9c5acb5ecec00fa07537d0018b206e5781731583143a75477fae07addef374dc43cb9e77af53f95fb1de973181be9441e6ff821946af2f0ba42b229e8553d43e781fb0808313dfe80cf1587e60c6a35ae87181a4f253"
    );
    assert_eq!(
        hex::encode(a.blinded_bytes_n()),
        "0424a7ad8ab18df4366d744a5ff2b6c90a6f43b8010e62457f97ad1a4b71d58f42cd20104e5ebc4ba27adc852147854d00147b5cdda17f85e930c25eb77b5945b2d9fe353080c260798b98fba615797e6bef4f2c6ad369035ea34ee641644e5999"
    );
    assert_eq!(
        hex::encode(b.blinded_bytes_m()),
        "043b2945506410ecef2de3bfac9f62060fcdfc539beb2a76b166fefd911c558ba0412a34c0b49137423eaddf432a108f7202040031f5c0212fb79553f58f0e2e1bf45a407f7e74470d661fdd3e7499e75932a9506ca162c0e08947ad643c4c6f38"
    );
    assert_eq!(
        hex::encode(b.blinded_bytes_n()),
        "0456fbf67448e97dd7f1d4887f6f37bdbc74d5921b615a75866068a02dbf7043959b9ca11f2301f9b31b23d8ce78c51e4958248d3416c667dace5f2228a301de22756bef383b7c93f6844402a29d4a60ae2eeb7af6ee5138782290d58a273c7ece"
    );
    let sa = a.compute_shared(&b.blinded_bytes_m(), true).unwrap();
    let sb = b.compute_shared(&a.blinded_bytes_n(), false).unwrap();
    assert_eq!(
        hex::encode(sa),
        "576582112a530ff9aae390da990039b0450d330b03dc3d20de7261c485b48e1f9f7f14625933c16931ac8a8ad2f96635"
    );
    assert_eq!(sa, sb, "shared secrets differ between roles");
}

/// The explicit square-root exponent must be exactly `(p + 1) / 4`.
#[test]
fn test_sqrt_exponent_matches_modulus() {
    use p384::elliptic_curve::bigint::U384 as U;
    let expected = MOD_P.wrapping_add(&U::ONE).shr_vartime(2);
    assert_eq!(crate::spake2::sqrt_exp(), expected);
}

/// Protocol 0.4 room identifiers, pinned to the same values in the Go
/// reference (`TestRoomID_GoldenVectors`).
#[test]
fn test_room_id_golden_vectors_match_go_reference() {
    // The vectors assume the default 600000 KDF iterations (as in Go).
    if std::env::var("QVOLE_KDF_ITERATIONS").is_ok() {
        return;
    }
    for (pw, want) in [
        ("", "fd2b8d8a"),
        ("hello", "8aed2ca6"),
        ("my-secret-code", "763b9328"),
        ("0123456789abcdef0123456789abcdef", "e09b7901"),
    ] {
        assert_eq!(PasswordKey::new(pw).room_id(), want, "room id of {pw:?}");
    }
}

/// Port of `TestPasswordKey_MatchesDirectDerivation`.
#[test]
fn test_password_key_matches_direct_derivation() {
    let pw = "password-key-test";
    let key = PasswordKey::new(pw);
    let state = key.new_state().unwrap();
    assert_eq!(state.pw_scalar, password_to_scalar(pw));
    assert_eq!(nameplate_for_key(pw, &key), nameplate(pw));
    assert_eq!(nameplate_for_key("1234-a-b-c", &key), "1234");
}

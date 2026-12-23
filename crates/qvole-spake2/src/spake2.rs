//! SPAKE2 key agreement.
//!
//! Port of `spake2/spake2.go` from the Go reference
//! (commit `8f8ee569bbfc8ab4575ebd7094cf02fe492412e0`).
//!
//! Since protocol 0.3: SPAKE2 over NIST P-384 (moved from P-256 after the December
//! 2026 warnings about 256-bit elliptic curves).
//!
//! Go uses `crypto/elliptic` (big.Int, not fully constant-time scalar
//! multiplication); this port uses `p384` with the `arithmetic` feature,
//! which is designed for constant-time secret-dependent operations.
//!
//! Hash-to-curve takes the square root as `rhs^((p+1)/4) mod p` explicitly
//! (public data, vartime is fine), exactly like Go's
//! `big.Int.Exp(rhs, (p+1)/4, p)`, so both implementations pick the same root
//! and derive byte-identical generators.

use std::sync::OnceLock;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p384::{
    AffinePoint, NistP384, ProjectivePoint, Scalar, Sec1Point, U384,
    elliptic_curve::{
        FieldBytes,
        bigint::{NonZero, U512},
        ff::{Field, PrimeField},
        group::Group,
        hazmat::FieldArithmetic,
        sec1::{FromSec1Point, ToSec1Point},
    },
};

/// Byte length of a P-384 field element or scalar.
pub const SCALAR_LEN: usize = 48;
/// Byte length of an uncompressed SEC1 P-384 point.
pub const POINT_LEN: usize = 1 + 2 * SCALAR_LEN;
/// Random or KDF bytes reduced modulo `N`: 16 bytes beyond [`SCALAR_LEN`]
/// keep the modular bias below 2^-128 (Go: `wideLen`).
pub const WIDE_LEN: usize = 64;

/// 48-byte big-endian representation shared by P-384 field elements and
/// scalars. `hybrid_array::Array` (via the `elliptic_curve` alias) is the
/// byte container used by the RustCrypto 0.14 generation.
type Bytes48 = FieldBytes<NistP384>;

/// P-384 base field element. The concrete type lives in a private module in
/// `p384` 0.14, so name it through the public `FieldArithmetic` trait.
pub(crate) type FieldElement = <NistP384 as FieldArithmetic>::FieldElement;

/// Centralized byte conversions for P-384 field and scalar types.
pub(crate) mod bytes48 {
    use super::*;

    /// Field element from a 48-byte big-endian value (panics if >= p).
    pub(crate) fn to_fe(b: &[u8]) -> FieldElement {
        FieldElement::from_repr_vartime(Bytes48::try_from(b).expect("48-byte value"))
            .expect("field element in range")
    }

    /// Scalar from a 48-byte big-endian value (panics if >= N).
    pub(crate) fn to_scalar(b: &[u8]) -> Scalar {
        Scalar::from_repr_vartime(Bytes48::try_from(b).expect("48-byte value"))
            .expect("scalar in range")
    }

    /// 48-byte big-endian bytes of a field element.
    pub(crate) fn fe_to_bytes(f: &FieldElement) -> [u8; SCALAR_LEN] {
        f.to_repr().into()
    }

    /// 48-byte big-endian bytes of a scalar.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn scalar_to_bytes(s: &Scalar) -> [u8; SCALAR_LEN] {
        s.to_repr().into()
    }
}
use primeorder::PrimeCurveParams;
use rand::TryRng;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroize;

use crate::Error;

/// P-384 prime `p` (Go: `curve.Params().P`).
pub(crate) const MOD_P: U384 = U384::from_be_hex(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
);

/// P-384 group order `N` (Go: `curve.Params().N`).
pub(crate) const ORDER_N: U384 = U384::from_be_hex(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
);

/// `(p + 1) / 4`: the square-root exponent for `p ≡ 3 (mod 4)`, matching
/// Go's `ComputeWeierstrassY`.
const SQRT_EXP: U384 = U384::from_be_hex(
    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffbfffffffc00000000000000040000000",
);

/// P-384 Weierstrass `B` coefficient, taken from `p384`'s own curve params
/// (so it cannot drift from the crate's validated constant).
const COEFF_B: FieldElement = <NistP384 as PrimeCurveParams>::EQUATION_B;

/// Test access to [`SQRT_EXP`].
#[cfg(test)]
pub(crate) fn sqrt_exp() -> U384 {
    SQRT_EXP
}

/// Hash-to-curve seed for the client-side generator `M`.
const M_SEED: &[u8] = b"qvole-spake2-M-v2";
/// Hash-to-curve seed for the server-side generator `N`.
const N_SEED: &[u8] = b"qvole-spake2-N-v2";

/// Default PBKDF2-SHA512 iterations (Go: `kdfIterations`).
const DEFAULT_KDF_ITERATIONS: u32 = 600_000;
/// Minimum accepted iterations (Go: `minKdfIterations`).
const MIN_KDF_ITERATIONS: u32 = 100_000;

/// HKDF info string for session key derivation.
const SESSION_INFO: &[u8] = b"qvole-spake2-session";
/// Domain separation prefix for the password-to-scalar KDF input.
const PW_PREFIX: &[u8] = b"qvole-spake2-pw:";
/// Salt for the password-to-scalar KDF (protocol 0.3).
const PW_SALT: &[u8] = b"qvole-spake2-p384-pw:";
/// Domain separation suffix for the confirm HMAC.
const CONFIRM_INFO: &[u8] = b"qvole-spake2-confirm";
/// Domain separation label binding both certificate fingerprints into HKDF.
const FINGERPRINT_INFO: &[u8] = b"qvole-spake2-fingerprints";
/// Direction labels for the confirm HMAC.
const CONFIRM_SENDER_INFO: &[u8] = b"qvole-spake2-confirm-sender";
const CONFIRM_RECEIVER_INFO: &[u8] = b"qvole-spake2-confirm-receiver";

/// PBKDF2 iteration count.
///
/// Go reads `QVOLE_KDF_ITERATIONS` once in `init()`; this mirrors that with a
/// once-lock. Invalid values and values below `MIN_KDF_ITERATIONS` fall back
/// to the default silently, exactly like Go. (Values above `u32::MAX` are
/// impossible in Go's 64-bit `Atoi` world in practice; the cast saturates.)
fn kdf_iterations() -> u32 {
    static ITERATIONS: OnceLock<u32> = OnceLock::new();
    *ITERATIONS.get_or_init(|| {
        if let Ok(v) = std::env::var("QVOLE_KDF_ITERATIONS")
            && let Ok(n) = v.parse::<i64>()
            && n >= MIN_KDF_ITERATIONS as i64
        {
            return n as u32;
        }
        DEFAULT_KDF_ITERATIONS
    })
}

/// Maps a byte seed to a point on P-384 using hash-and-increment.
///
/// Port of `HashToCurve`: `SHA384(SHA384(seed) || BE64(counter))` candidate,
/// `x = candidate mod p`, retry on `x == 0` or no square root.
pub fn hash_to_curve(seed: &[u8]) -> AffinePoint {
    let h = Sha384::digest(seed);
    let mut counter: u64 = 0;
    loop {
        let mut hasher = Sha384::new();
        hasher.update(h);
        hasher.update(counter.to_be_bytes());
        let candidate = hasher.finalize();

        let x = reduce_mod_p(&candidate);
        if x.is_zero_vartime() {
            counter += 1;
            continue;
        }

        if let Some(y) = compute_weierstrass_y(&x) {
            return point_from_xy(&x, &y);
        }
        counter += 1;
    }
}

/// Computes the y-coordinate for P-384 given x, using
/// `y = sqrt(x^3 - 3x + B)`. Returns `None` if the point is not on the curve.
///
/// Port of `ComputeWeierstrassY`. The square root is `rhs^((p+1)/4) mod p`,
/// computed explicitly (same exponent, same root, as Go). Only used on public
/// data (generator derivation), so the vartime exponentiation is fine.
pub fn compute_weierstrass_y(x: &FieldElement) -> Option<FieldElement> {
    let x3 = x * x * x;
    let three_x = FieldElement::from(3u64) * x;
    let rhs = x3 - three_x + COEFF_B;

    if rhs.is_zero_vartime() {
        return Some(FieldElement::ZERO);
    }

    let y = rhs.pow_vartime(&SQRT_EXP);
    // Go: explicit `y2.Cmp(rhs) == 0` check.
    if y.square() == rhs { Some(y) } else { None }
}

/// The M generator: `HashToCurve("qvole-spake2-M-v2")` (Go package `init`).
fn m_generator() -> &'static AffinePoint {
    static M: OnceLock<AffinePoint> = OnceLock::new();
    M.get_or_init(|| hash_to_curve(M_SEED))
}

/// The N generator: `HashToCurve("qvole-spake2-N-v2")` (Go package `init`).
fn n_generator() -> &'static AffinePoint {
    static N: OnceLock<AffinePoint> = OnceLock::new();
    N.get_or_init(|| hash_to_curve(N_SEED))
}

/// HKDF label separating the relay room identifier from the SPAKE2 password
/// scalar, which come from the same PBKDF2 output (Go: `nameplateInfo`).
const NAMEPLATE_INFO: &[u8] = b"qvole-nameplate-v2";

/// Byte length of a room identifier derived from a code (Go: `roomIDLen`).
const ROOM_ID_LEN: usize = 4;

/// The values derived from one PBKDF2 run over a password: the SPAKE2 password
/// scalar and the relay room identifier. Deriving both from the stretched
/// output means the public room identifier cannot be used to test password
/// guesses more cheaply than the KDF allows, and a connection still pays for
/// the KDF only once. Zeroed on drop.
///
/// Port of `PasswordKey`.
pub struct PasswordKey {
    scalar: Scalar,
    room_id: [u8; ROOM_ID_LEN],
}

impl PasswordKey {
    /// Stretches `password` with PBKDF2-HMAC-SHA512 (one 64-byte block) using
    /// domain separation and tunable iterations.
    ///
    /// The scalar is the output reduced mod N (negligible bias) and is never
    /// zero: if the initial derivation maps to zero, it retries with a counter
    /// appended to the input (deterministic, both peers iterate identically).
    /// The room identifier always comes from the first derivation.
    ///
    /// Port of `NewPasswordKey`.
    pub fn new(password: &str) -> Self {
        let mut pw_bytes = PW_PREFIX.to_vec();
        pw_bytes.extend_from_slice(password.as_bytes());
        let mut room_id = [0u8; ROOM_ID_LEN];
        let mut counter: u64 = 0;
        loop {
            let mut input = pw_bytes.clone();
            if counter > 0 {
                input.extend_from_slice(&counter.to_be_bytes());
            }
            let mut h = [0u8; WIDE_LEN];
            pbkdf2::pbkdf2_hmac::<Sha512>(&input, PW_SALT, kdf_iterations(), &mut h);
            input.zeroize();
            if counter == 0 {
                Hkdf::<Sha256>::new(None, &h)
                    .expand(NAMEPLATE_INFO, &mut room_id)
                    .expect("four bytes is a valid HKDF output length");
            }
            let scalar = reduce_wide_mod_n(&h);
            h.zeroize();
            if !scalar.is_zero_vartime() {
                pw_bytes.zeroize();
                return Self { scalar, room_id };
            }
            counter += 1;
        }
    }

    /// The relay room identifier: 8 lowercase hex characters (Go: `RoomID`).
    pub fn room_id(&self) -> String {
        self.room_id.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Like [`new_state`], but reuses this key instead of running the KDF
    /// again. Port of `(*PasswordKey).NewState`.
    pub fn new_state(&self) -> Result<State, Error> {
        let mut priv_m = [0u8; WIDE_LEN];
        rand::rngs::SysRng
            .try_fill_bytes(&mut priv_m)
            .expect("operating system RNG failed");
        let mut priv_n = [0u8; WIDE_LEN];
        rand::rngs::SysRng
            .try_fill_bytes(&mut priv_n)
            .expect("operating system RNG failed");

        let scalar_m = reduce_wide_mod_n(&priv_m);
        let scalar_n = reduce_wide_mod_n(&priv_n);

        let state = state_from_scalars(&self.scalar, &scalar_m, &scalar_n);
        priv_m.zeroize();
        priv_n.zeroize();
        Ok(state)
    }
}

impl Drop for PasswordKey {
    fn drop(&mut self) {
        self.scalar.zeroize();
    }
}

/// Maps a password to a scalar in [1, N-1]. See [`PasswordKey::new`] for the
/// derivation.
///
/// Port of `PasswordToScalar`.
pub fn password_to_scalar(password: &str) -> Scalar {
    PasswordKey::new(password).scalar
}

/// `g * scalar` for an affine generator point. Port of `generatorScalar`.
///
/// Go serializes the scalar to fixed-length 48 bytes first because
/// `crypto/elliptic`'s scalar multiplication is not constant-time; `p384`
/// multiplies constant-time directly from the scalar type, so the round trip
/// is omitted.
fn generator_scalar(g: &AffinePoint, scalar: &Scalar) -> AffinePoint {
    (ProjectivePoint::from(*g) * *scalar).to_affine()
}

/// Ephemeral key material for one side of a SPAKE2 PAKE exchange.
///
/// Port of `State`. Two independent ephemeral scalars (`scalar_m`, `scalar_n`)
/// are used so that subtracting the two blinded points does NOT cancel the
/// ephemeral contribution. If a single scalar were reused for both blinded
/// points, an observer could compute `blindedM - blindedN = pw*(M-N)` and
/// verify candidate passwords offline, defeating the core PAKE property.
#[derive(Debug)]
pub struct State {
    pub(crate) pw_scalar: Scalar,
    pub(crate) scalar_m: Scalar,
    pub(crate) scalar_n: Scalar,
    pub(crate) blinded_m: (FieldElement, FieldElement),
    pub(crate) blinded_n: (FieldElement, FieldElement),
}

/// Creates a new SPAKE2 state, generating two independent ephemeral scalars
/// and computing M-based and N-based blinded points (`rM*G + w*M` and
/// `rN*G + w*N`). The caller determines the protocol role after seeing the
/// peer's points and uses the appropriate point via [`State::compute_shared`].
///
/// Port of `NewState`.
pub fn new_state(password: &str) -> Result<State, Error> {
    PasswordKey::new(password).new_state()
}

/// Core state construction from reduced ephemeral scalars.
fn state_from_scalars(pw_scalar: &Scalar, scalar_m: &Scalar, scalar_n: &Scalar) -> State {
    let pub_m = generator_scalar(base_generator(), scalar_m);
    let pub_n = generator_scalar(base_generator(), scalar_n);

    let bm = generator_scalar(m_generator(), pw_scalar);
    let (blinded_mx, blinded_my) = add_affine(&pub_m, &bm);

    let bn = generator_scalar(n_generator(), pw_scalar);
    let (blinded_nx, blinded_ny) = add_affine(&pub_n, &bn);

    State {
        pw_scalar: *pw_scalar,
        scalar_m: *scalar_m,
        scalar_n: *scalar_n,
        blinded_m: (blinded_mx, blinded_my),
        blinded_n: (blinded_nx, blinded_ny),
    }
}

/// State constructor with fixed (raw, un-reduced) ephemeral scalars, for
/// golden-vector tests. Not part of the production API (Go:
/// `newStateFromScalars`, after the same wide reduction).
#[cfg(any(test, feature = "test-util"))]
pub fn new_state_with_scalars(
    password: &str,
    r_m: &[u8; WIDE_LEN],
    r_n: &[u8; WIDE_LEN],
) -> Result<State, Error> {
    let scalar_m = reduce_wide_mod_n(r_m);
    let scalar_n = reduce_wide_mod_n(r_n);
    Ok(state_from_scalars(
        &password_to_scalar(password),
        &scalar_m,
        &scalar_n,
    ))
}

/// P-384 base point `G` (Go: `curve.ScalarBaseMult` over the standard
/// generator).
fn base_generator() -> &'static AffinePoint {
    &AffinePoint::GENERATOR
}

/// Adds two affine points. Port of `curve.Add`.
fn add_affine(a: &AffinePoint, b: &AffinePoint) -> (FieldElement, FieldElement) {
    let sum = ProjectivePoint::from(*a) + ProjectivePoint::from(*b);
    let (x, y) = affine_xy(&sum.to_affine());
    (x, y)
}

/// Extracts the coordinates of an affine point via its SEC1 encoding
/// (avoids private fields of `p384::AffinePoint`).
fn affine_xy(p: &AffinePoint) -> (FieldElement, FieldElement) {
    let enc = p.to_sec1_point(false);
    let bytes = enc.as_bytes();
    let x = bytes48::to_fe(&bytes[1..1 + SCALAR_LEN]);
    let y = bytes48::to_fe(&bytes[1 + SCALAR_LEN..POINT_LEN]);
    (x, y)
}

impl State {
    /// Marshalled M-based blinded public point (97-byte uncompressed SEC1).
    /// Port of `BlindedBytesM`.
    pub fn blinded_bytes_m(&self) -> Vec<u8> {
        marshal_point(&self.blinded_m)
    }

    /// Marshalled N-based blinded public point (97-byte uncompressed SEC1).
    /// Port of `BlindedBytesN`.
    pub fn blinded_bytes_n(&self) -> Vec<u8> {
        marshal_point(&self.blinded_n)
    }

    /// Attempts to zero sensitive fields (Go `Destroy`).
    pub fn destroy(&mut self) {
        self.pw_scalar.zeroize();
        self.scalar_m.zeroize();
        self.scalar_n.zeroize();
        let (zx, zy) = (FieldElement::ZERO, FieldElement::ZERO);
        self.blinded_m = (zx, zy);
        self.blinded_n = (zx, zy);
    }

    /// Completes the SPAKE2 exchange using the correct generator.
    /// `peer_used_m` indicates whether the peer blinded with generator `M`
    /// (true) or `N` (false). Returns a 48-byte shared secret from the
    /// x-coordinate.
    ///
    /// Port of `ComputeShared`.
    pub fn compute_shared(
        &self,
        peer_blinded_bytes: &[u8],
        peer_used_m: bool,
    ) -> Result<[u8; SCALAR_LEN], Error> {
        let peer = parse_peer_point(peer_blinded_bytes)?;

        let generator = if peer_used_m {
            m_generator()
        } else {
            n_generator()
        };
        let pw_point = generator_scalar(generator, &self.pw_scalar);
        let (pwx, pwy) = affine_xy(&pw_point);

        // Go: `pwyNeg = p - pwy` (field negation; identical when pwy == 0).
        let pwy_neg = -pwy;
        let unblinded =
            ProjectivePoint::from(peer) + ProjectivePoint::from(point_from_xy(&pwx, &pwy_neg));

        if unblinded.is_identity().into() {
            return Err(Error::UnblindedIdentity);
        }

        // If the peer blinded with M, I am the server using my N path
        // (scalar_n). If the peer blinded with N, I am the client using my M
        // path (scalar_m).
        let my_scalar = if !peer_used_m {
            self.scalar_m
        } else {
            self.scalar_n
        };
        let shared = (unblinded * my_scalar).to_affine();

        let enc = shared.to_sec1_point(false);
        let bytes = enc.as_bytes();
        let shared_x = bytes48::to_fe(&bytes[1..1 + SCALAR_LEN]);
        if shared_x.is_zero_vartime() {
            return Err(Error::SharedXZero);
        }
        Ok(bytes48::fe_to_bytes(&shared_x))
    }
}

/// Parses and validates a peer's 97-byte uncompressed point.
///
/// `from_sec1_point` rejects malformed encodings and points not on the
/// curve (it verifies the curve equation), matching Go's separate
/// `elliptic.Unmarshal` + `IsOnCurve` checks.
fn parse_peer_point(bytes: &[u8]) -> Result<AffinePoint, Error> {
    let enc = Sec1Point::from_bytes(bytes).map_err(|_| Error::InvalidPeerPoint)?;
    AffinePoint::from_sec1_point(&enc)
        .into_option()
        .ok_or(Error::PeerPointOffCurve)
}

/// 97-byte uncompressed SEC1 marshalling (Go: `elliptic.Marshal`).
fn marshal_point((x, y): &(FieldElement, FieldElement)) -> Vec<u8> {
    let mut out = [0u8; POINT_LEN];
    out[0] = 0x04;
    out[1..1 + SCALAR_LEN].copy_from_slice(&bytes48::fe_to_bytes(x));
    out[1 + SCALAR_LEN..].copy_from_slice(&bytes48::fe_to_bytes(y));
    out.to_vec()
}

/// Builds an [`AffinePoint`] from raw field coordinates. The point is
/// re-validated against the curve equation by `from_sec1_point`.
pub(crate) fn point_from_xy(x: &FieldElement, y: &FieldElement) -> AffinePoint {
    let mut bytes = [0u8; POINT_LEN];
    bytes[0] = 0x04;
    bytes[1..1 + SCALAR_LEN].copy_from_slice(&bytes48::fe_to_bytes(x));
    bytes[1 + SCALAR_LEN..].copy_from_slice(&bytes48::fe_to_bytes(y));
    let enc = Sec1Point::from_bytes(bytes).expect("valid uncompressed encoding");
    AffinePoint::from_sec1_point(&enc)
        .into_option()
        .expect("point is on curve by construction")
}

/// Reduces a 48-byte big-endian integer modulo the P-384 prime `p`.
/// One subtraction suffices because `2^384 < 2p`. Public data only.
fn reduce_mod_p(bytes: &[u8]) -> FieldElement {
    assert_eq!(bytes.len(), SCALAR_LEN, "reduce_mod_p requires 48 bytes");
    let v = U384::from_be_slice(bytes);
    let r = if v >= MOD_P {
        v.wrapping_sub(&MOD_P)
    } else {
        v
    };
    bytes48::to_fe(&r.to_be_bytes())
}

/// Reduces a 64-byte big-endian integer modulo the P-384 order `N`
/// (Go: `new(big.Int).SetBytes(b).Mod(N)`). `Uint::rem` is constant-time in
/// the dividend, which may be secret (password scalar, ephemeral scalars).
pub(crate) fn reduce_wide_mod_n(bytes: &[u8; WIDE_LEN]) -> Scalar {
    let v = U512::from_be_slice(bytes);
    let r: U384 = v.rem(&NonZero::new(ORDER_N).expect("order is non-zero"));
    bytes48::to_scalar(&r.to_be_bytes())
}

/// The lexicographically-ordered concatenation of two public points.
/// Operates on public data; variable-time comparison is safe. Returns a fresh
/// allocation so callers' slices are not mutated.
///
/// Port of `SessionAAD`.
pub fn session_aad(my_point: &[u8], peer_point: &[u8]) -> Vec<u8> {
    let (a, b) = if my_point > peer_point {
        (peer_point, my_point)
    } else {
        (my_point, peer_point)
    };
    let mut out = Vec::with_capacity(a.len() + b.len());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

/// AAD for session-key derivation: ordered points plus the N generator.
/// Port of `aadWithGenerators`.
fn aad_with_generators(my_point: &[u8], peer_point: &[u8]) -> Vec<u8> {
    let mut aad = session_aad(my_point, peer_point);
    aad.extend_from_slice(&marshal_point(&affine_xy(n_generator())));
    aad
}

/// Derives a 32-byte confirm HMAC key and a 32-byte AES-256-GCM encryption
/// key from the (48-byte) SPAKE2 shared secret using HKDF-SHA256.
///
/// Port of `DeriveSessionKey`.
pub fn derive_session_key(
    shared_secret: &[u8],
    my_point: &[u8],
    peer_point: &[u8],
    my_fingerprint: &[u8],
    peer_fingerprint: &[u8],
) -> Result<([u8; 32], [u8; 32]), Error> {
    if my_fingerprint.len() != 32 || peer_fingerprint.len() != 32 {
        return Err(Error::BadFingerprint);
    }
    if constant_time_eq(my_fingerprint, peer_fingerprint) {
        return Err(Error::ReflectedFingerprint);
    }
    let mut aad = aad_with_generators(my_point, peer_point);
    // Sorted so both peers derive the same salt.
    let (fp_a, fp_b) = if my_fingerprint > peer_fingerprint {
        (peer_fingerprint, my_fingerprint)
    } else {
        (my_fingerprint, peer_fingerprint)
    };
    aad.extend_from_slice(FINGERPRINT_INFO);
    aad.extend_from_slice(fp_a);
    aad.extend_from_slice(fp_b);
    let salt = Sha256::digest(&aad);
    let hk = Hkdf::<Sha256>::new(Some(salt.as_ref()), shared_secret);
    let mut key = [0u8; 64]; // 32 for confirm HMAC, 32 for AES-256-GCM
    hk.expand(SESSION_INFO, &mut key)
        .map_err(|e| Error::Hkdf(e.to_string()))?;
    Ok((key[..32].try_into().unwrap(), key[32..].try_into().unwrap()))
}

fn new_gcm(key: &[u8]) -> Result<Aes256Gcm, Error> {
    Aes256Gcm::new_from_slice(key).map_err(|e| Error::Gcm(format!("new cipher: {e}")))
}

/// Encrypts data with AES-256-GCM using `key` and `aad` for authentication.
/// Output is `nonce (12) || ciphertext || tag (16)`.
///
/// Port of `EncryptMetadata` (Go `gcm.Seal` appends to the nonce buffer).
pub fn encrypt_metadata(key: &[u8], aad: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    let gcm = new_gcm(key)?;
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::SysRng
        .try_fill_bytes(&mut nonce_bytes)
        .expect("operating system RNG failed");
    let nonce = Nonce::from(nonce_bytes);
    let ct = gcm
        .encrypt(&nonce, Payload { msg: data, aad })
        .map_err(|e| Error::Gcm(format!("cipher: {e}")))?;
    let mut out = nonce_bytes.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts data with AES-256-GCM. Input is `nonce (12) || ciphertext || tag`.
///
/// Port of `DecryptMetadata`.
pub fn decrypt_metadata(key: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    let gcm = new_gcm(key)?;
    const NS: usize = 12;
    if ciphertext.len() < NS {
        return Err(Error::CiphertextTooShort);
    }
    let nonce_bytes: [u8; 12] = ciphertext[..NS].try_into().expect("12-byte nonce");
    let nonce = Nonce::from(nonce_bytes);
    gcm.decrypt(
        &nonce,
        Payload {
            msg: &ciphertext[NS..],
            aad,
        },
    )
    .map_err(|_| Error::GcmAuth)
}

/// Computes an HMAC-SHA-256 over the ordered public points, the N generator,
/// the peer's certificate fingerprint, a nonce, and a domain separation
/// string. Returns an error if the nonce is empty.
///
/// Port of `ComputeConfirm`.
pub fn compute_confirm(
    session_key: &[u8],
    my_point: &[u8],
    peer_point: &[u8],
    nonce: &[u8],
    sender_fingerprint: &[u8],
    receiver_fingerprint: &[u8],
) -> Result<[u8; 32], Error> {
    if nonce.is_empty() {
        return Err(Error::EmptyNonce);
    }
    if sender_fingerprint.len() != 32 || receiver_fingerprint.len() != 32 {
        return Err(Error::BadFingerprint);
    }
    if constant_time_eq(sender_fingerprint, receiver_fingerprint) {
        return Err(Error::ReflectedFingerprint);
    }
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(session_key)
        .map_err(|e| Error::Hmac(e.to_string()))?;
    let (a, b) = if my_point > peer_point {
        (peer_point, my_point) // public data; variable-time is safe
    } else {
        (my_point, peer_point)
    };
    mac.update(a);
    mac.update(b);
    let g = n_generator();
    let (gx, gy) = affine_xy(g);
    mac.update(&marshal_point(&(gx, gy))[..]);
    mac.update(CONFIRM_SENDER_INFO);
    mac.update(sender_fingerprint);
    mac.update(CONFIRM_RECEIVER_INFO);
    mac.update(receiver_fingerprint);
    mac.update(nonce);
    mac.update(CONFIRM_INFO);
    Ok(mac.finalize().into_bytes().into())
}

/// Checks that `peer_confirm` matches the expected HMAC computed with
/// [`compute_confirm`], using constant-time comparison.
/// `my_fingerprint` is the local certificate fingerprint (the one the peer
/// used when computing their confirm).
///
/// Port of `VerifyConfirm`.
pub fn verify_confirm(
    session_key: &[u8],
    my_point: &[u8],
    peer_point: &[u8],
    nonce: &[u8],
    my_fingerprint: &[u8],
    peer_fingerprint: &[u8],
    peer_confirm: &[u8],
) -> bool {
    let expected = match compute_confirm(
        session_key,
        my_point,
        peer_point,
        nonce,
        peer_fingerprint,
        my_fingerprint,
    ) {
        Ok(c) => c,
        Err(_) => return false,
    };
    constant_time_eq(&expected, peer_confirm)
}

/// Constant-time byte-slice comparison (Go: `subtle.ConstantTimeCompare`).
///
/// Deliberately local rather than a dependency: the comparison is over
/// 32-byte HMAC outputs, and the loop folds differences into a mask.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Zeroes every byte in `b` (Go `ZeroBytes`).
pub fn zero_bytes(b: &mut [u8]) {
    b.zeroize();
}

/// Test-only access to the M/N generator points (Go exports `Mx, My, Nx, Ny`
/// within the package).
#[cfg(any(test, feature = "test-util"))]
pub fn generator_points() -> (AffinePoint, AffinePoint) {
    (*m_generator(), *n_generator())
}

/// Affine coordinates of a point (test-only helper mirroring Go's exported
/// `Mx, My, Nx, Ny` big.Ints).
#[cfg(any(test, feature = "test-util"))]
pub fn affine_coords(p: &AffinePoint) -> (FieldElement, FieldElement) {
    affine_xy(p)
}

//! Shared-connection-code generation and nameplates.
//!
//! Port of `internal/util/code.go`.

use rand::TryRng;

use crate::{Error, PasswordKey, words};

/// Matches auto-generated codes of the form `"1234-word-word-word"`
/// (Go: `GeneratedCodeRe = ^\d{4}-`; Go `\d` is `[0-9]`).
pub fn is_generated_code(code: &str) -> bool {
    let b = code.as_bytes();
    b.len() >= 5 && b[..4].iter().all(|c| c.is_ascii_digit()) && b[4] == b'-'
}

/// Creates a new random connection code in the format
/// `"0000-word-word-word"`.
///
/// Port of `GenerateCode`.
pub fn generate_code() -> Result<String, Error> {
    let words = words::code_words();
    let maxes = [10_000, words.len(), words.len(), words.len()];
    let mut vals = [0usize; 4];
    for (i, &m) in maxes.iter().enumerate() {
        vals[i] = rand_int(m).map_err(|e| Error::GenerateCode(e.to_string()))?;
    }
    Ok(format!(
        "{:04}-{}-{}-{}",
        vals[0], words[vals[1]], words[vals[2]], words[vals[3]]
    ))
}

/// Returns a uniform random int in `[0, max)` using rejection sampling to
/// eliminate modulo bias. `max` must be in `(0, 65536]`.
///
/// Port of `randInt`.
pub(crate) fn rand_int(max: usize) -> Result<usize, Error> {
    if max == 0 || max > 65536 {
        return Err(Error::RandIntRange(max));
    }
    // Largest multiple of max that fits in uint16
    let limit = (65536 / max) * max;
    let mut rng = rand::rngs::SysRng;
    let mut b = [0u8; 2];
    loop {
        rng.try_fill_bytes(&mut b)
            .expect("operating system RNG failed");
        let v = u16::from_be_bytes(b) as usize;
        if v < limit {
            return Ok(v % max);
        }
    }
}

/// Derives a relay room identifier from a code: the numeric prefix for
/// auto-generated codes, otherwise 8 hex characters derived from the PBKDF2
/// output. The latter runs the full KDF; callers that also need the SPAKE2
/// state should use [`nameplate_for_key`] to run it only once.
///
/// Port of `Nameplate`.
pub fn nameplate(code: &str) -> String {
    if is_generated_code(code) {
        return code[..4].to_owned();
    }
    PasswordKey::new(code).room_id()
}

/// [`nameplate`] for a code whose key is already derived.
///
/// Port of `NameplateForKey`.
pub fn nameplate_for_key(code: &str, key: &PasswordKey) -> String {
    if is_generated_code(code) {
        return code[..4].to_owned();
    }
    key.room_id()
}

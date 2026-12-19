//! RFC 6238 time-based one-time codes (SHA-1, 30 seconds, six digits), as Proton uses them.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::error::ProtonError;

/// The code for `secret` (base32, spaces and padding allowed) at Unix time `now`.
pub fn code(secret: &str, now: u64) -> Result<String, ProtonError> {
    let cleaned: String = secret
        .chars()
        .filter(|character| !character.is_whitespace() && *character != '=')
        .map(|character| character.to_ascii_uppercase())
        .collect();
    let key = data_encoding::BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| ProtonError::TotpSecret)?;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).map_err(|_| ProtonError::TotpSecret)?;
    mac.update(&(now / 30).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let value = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    Ok(format!("{:06}", value % 1_000_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B, SHA-1 secret "12345678901234567890", last six digits.
    const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn matches_the_rfc_vectors() {
        assert_eq!(code(SECRET, 59).expect("code"), "287082");
        assert_eq!(code(SECRET, 1_111_111_109).expect("code"), "081804");
        assert_eq!(code(SECRET, 2_000_000_000).expect("code"), "279037");
    }

    #[test]
    fn accepts_spaced_lowercase_secrets() {
        let spaced = "gezd gnbv gy3t qojq gezd gnbv gy3t qojq";
        assert_eq!(code(spaced, 59).expect("code"), "287082");
        assert!(code("not base32!", 59).is_err());
    }
}

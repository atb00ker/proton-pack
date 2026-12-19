//! Proton certifies Ed25519 public keys and derives the WireGuard (X25519) key from them. A
//! client here only has its WireGuard key, so the matching Ed25519 point is computed from it:
//! the birational map turns the Montgomery `u` into the Edwards `y`, and the map back gives the
//! same `u` whatever the sign bit, so Proton derives the client's own WireGuard key.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use curve25519_dalek::montgomery::MontgomeryPoint;

/// DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The PEM-encoded Ed25519 public key for a base64 WireGuard public key, or `None` when the key
/// is malformed or not a point Proton can use.
pub fn ed25519_pem(wireguard_key: &str) -> Option<String> {
    let bytes: [u8; 32] = STANDARD.decode(wireguard_key).ok()?.try_into().ok()?;
    let edwards = MontgomeryPoint(bytes).to_edwards(0)?;
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(edwards.compress().as_bytes());
    Some(format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(der)
    ))
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::edwards::CompressedEdwardsY;

    use super::*;

    #[test]
    fn round_trips_to_the_same_wireguard_key() {
        // The X25519 base point times a fixed scalar stands in for a router's key.
        let scalar = curve25519_dalek::Scalar::from_bytes_mod_order([7; 32]);
        let montgomery = curve25519_dalek::constants::X25519_BASEPOINT * scalar;
        let wireguard = STANDARD.encode(montgomery.to_bytes());

        let pem = ed25519_pem(&wireguard).expect("convertible");
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let der = STANDARD.decode(body).expect("base64");
        assert_eq!(der[..12], ED25519_SPKI_PREFIX);
        let edwards = CompressedEdwardsY::from_slice(&der[12..])
            .expect("32 bytes")
            .decompress()
            .expect("on the curve");
        assert_eq!(edwards.to_montgomery(), montgomery);
    }

    #[test]
    fn rejects_malformed_keys() {
        assert!(ed25519_pem("not base64").is_none());
        assert!(ed25519_pem(&STANDARD.encode([1u8; 16])).is_none());
    }
}

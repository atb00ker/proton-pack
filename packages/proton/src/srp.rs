//! Proton's SRP-6a variant for password sign-in.
//!
//! Ported from ProtonMail/go-srp (MIT, Copyright (c) 2019 Proton Technologies AG; see
//! `THIRD-PARTY.md`). Numbers travel as 256-byte little-endian arrays. Only password versions 3
//! and 4 (bcrypt over the salt) are supported; Proton accounts created or changed since 2018 use 4.

use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use num_bigint::BigUint;
use num_traits::{One, Zero};
use pgp::composed::{CleartextSignedMessage, Deserializable, SignedPublicKey};
use sha2::{Digest, Sha512};

use crate::error::ProtonError;

/// Modulus size in bits and bytes.
const BITS: u64 = 2048;
const BYTES: usize = 256;

/// The key Proton signs SRP moduli with (from go-srp).
const MODULUS_KEY: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----\r\n\r\nxjMEXAHLgxYJKwYBBAHaRw8BAQdAFurWXXwjTemqjD7CXjXVyKf0of7n9Ctm\r\nL8v9enkzggHNEnByb3RvbkBzcnAubW9kdWx1c8J3BBAWCgApBQJcAcuDBgsJ\r\nBwgDAgkQNQWFxOlRjyYEFQgKAgMWAgECGQECGwMCHgEAAPGRAP9sauJsW12U\r\nMnTQUZpsbJb53d0Wv55mZIIiJL2XulpWPQD/V6NglBd96lZKBmInSXX/kXat\r\nSv+y0io+LR8i2+jV+AbOOARcAcuDEgorBgEEAZdVAQUBAQdAeJHUz1c9+KfE\r\nkSIgcBRE3WuXC4oj5a2/U3oASExGDW4DAQgHwmEEGBYIABMFAlwBy4MJEDUF\r\nhcTpUY8mAhsMAAD/XQD8DxNI6E78meodQI+wLsrKLeHn32iLvUqJbVDhfWSU\r\nWO4BAMcm1u02t4VKw++ttECPt+HUgPUq5pqQWe5Q2cW4TMsE\r\n=Y4Mw\r\n-----END PGP PUBLIC KEY BLOCK-----";

static MODULUS_SIGNER: LazyLock<Option<SignedPublicKey>> = LazyLock::new(|| {
    SignedPublicKey::from_string(MODULUS_KEY)
        .ok()
        .map(|(key, _)| key)
});

/// What `/auth` needs, and the proof the server must answer with.
#[derive(Debug)]
pub struct Proofs {
    pub client_ephemeral: Vec<u8>,
    pub client_proof: Vec<u8>,
    pub expected_server_proof: Vec<u8>,
}

/// The values `/auth/info` returns.
pub struct Challenge<'a> {
    pub version: u8,
    pub salt: &'a str,
    pub signed_modulus: &'a str,
    pub server_ephemeral: &'a str,
}

/// Computes the client proofs for `password` against a challenge from `/auth/info`.
pub fn prove(challenge: &Challenge<'_>, password: &[u8]) -> Result<Proofs, ProtonError> {
    let modulus = read_modulus(challenge.signed_modulus)?;
    let hashed = hash_password(challenge.version, password, challenge.salt, &modulus)?;
    let server_ephemeral = decode(challenge.server_ephemeral)?;
    let n = to_int(&modulus);
    let limit = &n - BigUint::one();
    let lower = BigUint::from(BITS * 2);
    loop {
        let mut bytes = [0u8; BYTES];
        getrandom::fill(&mut bytes).map_err(|_| ProtonError::Srp("random source failed"))?;
        let secret = to_int(&bytes);
        if secret > lower && secret < limit {
            return proofs(&modulus, &server_ephemeral, &hashed, &secret);
        }
    }
}

/// Verifies Proton's signature over the modulus and returns its bytes.
fn read_modulus(signed: &str) -> Result<Vec<u8>, ProtonError> {
    let signer = MODULUS_SIGNER
        .as_ref()
        .ok_or(ProtonError::Srp("modulus key unreadable"))?;
    let (message, _) = CleartextSignedMessage::from_string(signed)
        .map_err(|_| ProtonError::Srp("modulus message unreadable"))?;
    message
        .verify(signer)
        .map_err(|_| ProtonError::Srp("modulus signature invalid"))?;
    decode(message.signed_text().trim())
}

fn hash_password(
    version: u8,
    password: &[u8],
    salt: &str,
    modulus: &[u8],
) -> Result<Vec<u8>, ProtonError> {
    if !matches!(version, 3 | 4) {
        return Err(ProtonError::Srp("unsupported password version"));
    }
    let mut salt = decode(salt)?;
    salt.extend_from_slice(b"proton");
    let salt: [u8; 16] = salt
        .try_into()
        .map_err(|_| ProtonError::Srp("unexpected salt length"))?;
    let crypted = bcrypt::hash_with_salt(password, 10, salt)
        .map_err(|_| ProtonError::Srp("bcrypt failed"))?
        .format_for_version(bcrypt::Version::TwoY);
    let mut input = crypted.into_bytes();
    input.extend_from_slice(modulus);
    Ok(expand_hash(&input))
}

fn proofs(
    modulus: &[u8],
    server_ephemeral: &[u8],
    hashed_password: &[u8],
    secret: &BigUint,
) -> Result<Proofs, ProtonError> {
    let n = to_int(modulus);
    let b = to_int(server_ephemeral);
    let generator = BigUint::from(2u8);
    check_params(&n, &b, &generator)?;

    let n_minus_one = &n - BigUint::one();
    let multiplier = to_int(&expand_hash(&[to_bytes(&generator), to_bytes(&n)].concat())) % &n;
    if multiplier <= BigUint::one() || multiplier >= n_minus_one {
        return Err(ProtonError::Srp("multiplier out of bounds"));
    }

    let client_ephemeral = to_bytes(&generator.modpow(secret, &n));
    let scramble = to_int(&expand_hash(
        &[client_ephemeral.as_slice(), server_ephemeral].concat(),
    ));
    if scramble.is_zero() {
        return Err(ProtonError::Srp("scramble parameter is zero"));
    }

    let x = to_int(hashed_password);
    let subtrahend = (&multiplier * generator.modpow(&x, &n)) % &n;
    let base = (&b + &n - subtrahend) % &n;
    let exponent = (&scramble * &x + secret) % &n_minus_one;
    let shared = to_bytes(&base.modpow(&exponent, &n));

    let client_proof =
        expand_hash(&[client_ephemeral.as_slice(), server_ephemeral, &shared].concat());
    let expected_server_proof =
        expand_hash(&[client_ephemeral.as_slice(), &client_proof, &shared].concat());
    Ok(Proofs {
        client_ephemeral,
        client_proof,
        expected_server_proof,
    })
}

fn check_params(n: &BigUint, ephemeral: &BigUint, generator: &BigUint) -> Result<(), ProtonError> {
    if n.bits() != BITS {
        return Err(ProtonError::Srp("modulus has the wrong size"));
    }
    if (n % 8u8) != BigUint::from(3u8) {
        return Err(ProtonError::Srp("modulus is not 3 mod 8"));
    }
    let n_minus_one = n - BigUint::one();
    if ephemeral <= &BigUint::one() || ephemeral >= &n_minus_one {
        return Err(ProtonError::Srp("server ephemeral out of bounds"));
    }
    let half = n >> 1;
    if !probably_prime(&half) {
        return Err(ProtonError::Srp("modulus is not a safe prime"));
    }
    if generator.modpow(&half, n) != n_minus_one {
        return Err(ProtonError::Srp("modulus is not prime"));
    }
    Ok(())
}

/// Miller-Rabin with the first twelve primes as bases.
fn probably_prime(candidate: &BigUint) -> bool {
    let one = BigUint::one();
    let two = BigUint::from(2u8);
    if candidate < &two || (candidate % &two).is_zero() {
        return candidate == &two;
    }
    let minus_one = candidate - &one;
    let rounds = minus_one.trailing_zeros().unwrap_or(0);
    let odd = &minus_one >> rounds;
    'bases: for base in [2u8, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let base = BigUint::from(base);
        if &base >= candidate {
            continue;
        }
        let mut value = base.modpow(&odd, candidate);
        if value == one || value == minus_one {
            continue;
        }
        for _ in 1..rounds {
            value = value.modpow(&two, candidate);
            if value == minus_one {
                continue 'bases;
            }
        }
        return false;
    }
    true
}

fn expand_hash(data: &[u8]) -> Vec<u8> {
    (0u8..4)
        .flat_map(|index| {
            let mut hasher = Sha512::new();
            hasher.update(data);
            hasher.update([index]);
            hasher.finalize().to_vec()
        })
        .collect()
}

fn decode(value: &str) -> Result<Vec<u8>, ProtonError> {
    STANDARD
        .decode(value)
        .map_err(|_| ProtonError::Srp("invalid base64"))
}

fn to_int(bytes: &[u8]) -> BigUint {
    BigUint::from_bytes_le(bytes)
}

fn to_bytes(value: &BigUint) -> Vec<u8> {
    let mut bytes = value.to_bytes_le();
    bytes.resize(BYTES, 0);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors from go-srp's tests; the proofs were computed with go-srp for a client secret of
    // 256 bytes of 0x42.
    const SIGNED_MODULUS: &str = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nW2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==\n-----BEGIN PGP SIGNATURE-----\nVersion: ProtonMail\nComment: https://protonmail.com\n\nwl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa\nGO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N\nkvNM7qIK\n=q6vu\n-----END PGP SIGNATURE-----";
    const SERVER_EPHEMERAL: &str = "l13IQSVFBEV0ZZREuRQ4ZgP6OpGiIfIjbSDYQG3Yp39FkT2B/k3n1ZhwqrAdy+qvPPFq/le0b7UDtayoX4aOTJihoRvifas8Hr3icd9nAHqd0TUBbkZkT6Iy6UpzmirCXQtEhvGQIdOLuwvy+vZWh24G2ahBM75dAqwkP961EJMh67/I5PA5hJdQZjdPT5luCyVa7BS1d9ZdmuR0/VCjUOdJbYjgtIH7BQoZs+KacjhUN8gybu+fsycvTK3eC+9mCN2Y6GdsuCMuR3pFB0RF9eKae7cA6RbJfF1bjm0nNfWLXzgKguKBOeF3GEAsnCgK68q82/pq9etiUDizUlUBcA==";
    const HASHED: &str = "507c325cbef5f184d85a24d887cfcb3cb4816bb0e07b32f94095d9120cc479ea260f431feb666eeaa364423d33fec0f17f77c81939f453c824e2358204b327998e633f0bd35fadd2caf996a45e8b88c856bf3e9b51987ee73fe1190888fd87511380d6fb63d70269c64096753204e8b839cb2dabc6baf4ab0b4ab3cc8dfb40d503c80b455b0ad7c1b36a8695946b53d00c9fa01e94239c25daedd565a63e5341b0ef3c467d26b03b737ed3a2920d7abac1994fe385c3d4169f041f0b1272e471c430572246013f5808553b494933cb5d628996b76a3731ee257c4eae978e8838ee20316158adaffe05dbc9fc29e77a61f3454f7777913d05a90a43b78aa29652";
    const EPHEMERAL: &str = "K3tYJ+02aLujt2tkq1dNZ/5TJadBqnji71lGfBGnPHWWvi7jBKwFYyGSyvAuZ+TjI5lFaWHLsxkV3lBPlAijKayz8WA4vWwXZOLx0Y3xup0Hz6Jv7sJVNotgOSLNxAalpoSEfPEyIZoWZ8JwX8PjNZ5kP1gLmIibc3BZ7rq2wWEM+iGpbq5ugoZJf+arN+gdwi05B636nJVLHWRwtn6bnavVTLarOKbDqBs7EFF6OYGB2BBNNh+2DQmu7vxVs+lVqRd/b83+wp7E6fuiNUvDfKEcH6dIRQzER8kreM2mjqryIG2p0J9i45S5AUbIbIEobGcBbtf4qJNefsbdU+HxJA==";
    const CLIENT_PROOF: &str = "cgjjefW4R9TkxuGsWSkyAmHdSrFbu68/Zgn6WfHKhZBK6E8JewdLpwTL7jO4CnzhvDyz+j9IZlwkboKkCPdARo/18H3CbUNmD0tdCxYuu9gCR2Bxy29SM/yqNDem9pTnNCQr1mPJOaIFIrSJrw3d0vk9+GNWGlnAU9Kn7nwB4Z2d8D6o4oEKF5Lhxb1xLWgfrGSa81hFK+uEUAmJdVeQ/WxcS4LqGmMez+GK0vHhBoeKEBGFIJTYtx0IJ28tnVuBvPw5A7WCMmMW0WMx5NrB+Kmvna0GU8IgIXukaSnovCOKFuvGSJ3jVwhBkAVO0n5Lxr/FgbGDHYwF6leX8rRsdg==";
    const SERVER_PROOF: &str = "C2eZIapNutVVWqLUsMxDij/ToCSdnG0JJCiyX9DU6rDXDgUJPU1YlktgESy4UIe1gmUl3Uztrf1C4C3G9dK4iDqK4PZ84q2OabcqMlpJ2UjrrIijDOvpGe/ClvLdhlobLFvbLv/EpGkPK4SivqdVYTngJUNSjFgxnmc1NmsxYF8UR17QylrYqV0ne2rbSZvi3Z0x0lwAM0Iw+OsaWVDEWbbYp/OTKtQLbUEOSbyduNLO0C24m/leBQ6pMV91V6b6DuOGZAp5MfSK7BycIghpthDc5dgfpqyX66yKIufS3kVpg/mOsmU2gbPvdtPoO+By0suY7BBX12pqr5O+mlYJwA==";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn hashes_the_password_like_go_srp() {
        let modulus = read_modulus(SIGNED_MODULUS).expect("signed modulus");
        let hashed = hash_password(4, b"abc123", "yKlc5/CvObfoiw==", &modulus).expect("hash");
        assert_eq!(hex(&hashed), HASHED);
    }

    #[test]
    fn computes_go_srp_proofs() {
        let modulus = read_modulus(SIGNED_MODULUS).expect("signed modulus");
        let hashed = hash_password(4, b"abc123", "yKlc5/CvObfoiw==", &modulus).expect("hash");
        let server_ephemeral = decode(SERVER_EPHEMERAL).expect("ephemeral");
        let secret = to_int(&[0x42; BYTES]);
        let proofs = proofs(&modulus, &server_ephemeral, &hashed, &secret).expect("proofs");
        assert_eq!(STANDARD.encode(&proofs.client_ephemeral), EPHEMERAL);
        assert_eq!(STANDARD.encode(&proofs.client_proof), CLIENT_PROOF);
        assert_eq!(STANDARD.encode(&proofs.expected_server_proof), SERVER_PROOF);
    }

    #[test]
    fn rejects_a_tampered_modulus() {
        let tampered = SIGNED_MODULUS.replacen("W2z5", "W2z6", 1);
        assert!(read_modulus(&tampered).is_err());
    }

    #[test]
    fn rejects_old_password_versions() {
        let challenge = Challenge {
            version: 2,
            salt: "yKlc5/CvObfoiw==",
            signed_modulus: SIGNED_MODULUS,
            server_ephemeral: SERVER_EPHEMERAL,
        };
        assert!(prove(&challenge, b"abc123").is_err());
    }

    #[test]
    fn proves_with_a_random_secret() {
        let challenge = Challenge {
            version: 4,
            salt: "yKlc5/CvObfoiw==",
            signed_modulus: SIGNED_MODULUS,
            server_ephemeral: SERVER_EPHEMERAL,
        };
        let proofs = prove(&challenge, b"abc123").expect("proofs");
        assert_eq!(proofs.client_proof.len(), BYTES);
        assert_ne!(STANDARD.encode(&proofs.client_ephemeral), EPHEMERAL);
    }

    #[test]
    fn tests_primality() {
        assert!(probably_prime(&BigUint::from(7_919u32)));
        assert!(!probably_prime(&BigUint::from(7_917u32)));
    }
}

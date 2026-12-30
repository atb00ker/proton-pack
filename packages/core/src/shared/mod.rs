//! Cross-cutting domain types: errors and the deployment environment.

pub mod errors;
pub mod types;

/// Current Unix time in seconds. Callers choose a fallback for an invalid clock.
pub fn unix_time() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
}

/// Compare equal-length authentication digests without an early exit on mismatch.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

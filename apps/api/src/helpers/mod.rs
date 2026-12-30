pub mod auth;
pub mod bootstrap;
pub mod clients;
pub mod login;
pub mod probe;
pub mod serve;
pub mod signing;
pub mod tasks;
pub mod tunnel;

#[cfg(test)]
pub(crate) mod testing;

/// Displays an operational error together with the underlying causes that explain it.
pub fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut reason = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        use std::fmt::Write as _;
        let _ = write!(reason, ": {cause}");
        source = cause.source();
    }
    reason
}

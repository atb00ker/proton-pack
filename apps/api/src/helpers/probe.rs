//! `server health`: the container's health check, for images without a shell or HTTP client.
//! Asks the running server's `/health/ready` on the loopback address and succeeds on `200`.

use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TIMEOUT: Duration = Duration::from_secs(3);

pub async fn run() -> ExitCode {
    let port = std::env::var("PORT")
        .ok()
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(3000);
    let tunnel = match std::env::var("PROTONPACK_TUNNEL").as_deref().map(str::trim) {
        Ok("true") => "on",
        Ok("false") | Err(&std::env::VarError::NotPresent) => "off",
        _ => {
            _ = writeln!(
                std::io::stderr().lock(),
                "api.config.env.invalid PROTONPACK_TUNNEL"
            );
            return ExitCode::FAILURE;
        }
    };
    _ = writeln!(std::io::stdout().lock(), "Tunnel configured: {tunnel}");
    match tokio::time::timeout(TIMEOUT, ready(port)).await {
        Ok(Ok(true)) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

async fn ready(port: u16) -> std::io::Result<bool> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream
        .write_all(b"GET /health/ready HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut head = [0u8; 12];
    stream.read_exact(&mut head).await?;
    Ok(status_ok(&head))
}

fn status_ok(head: &[u8]) -> bool {
    head.starts_with(b"HTTP/1.") && head.get(8..12) == Some(b" 200")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_status_line() {
        assert!(status_ok(b"HTTP/1.1 200"));
        assert!(status_ok(b"HTTP/1.0 200"));
        assert!(!status_ok(b"HTTP/1.1 503"));
        assert!(!status_ok(b"SSH-2.0-Open"));
    }
}

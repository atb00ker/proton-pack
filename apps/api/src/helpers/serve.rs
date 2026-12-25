//! The HTTP server: the axum app on hyper's HTTP/1 connections, with the limits `axum::serve`
//! leaves out. Without a timer, hyper never closes a client that sends its request headers slowly
//! or not at all, and nothing caps the number of open connections.
//!
//! The deadline for a whole request (handler and body) is the `deadline` middleware.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, header};
use axum::response::Response;
use hyper::body::Incoming;
use hyper::server::conn::http1::Builder;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tower::ServiceExt;

/// Connection limits of [`serve`].
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Time a client has to send a request's headers, on a new connection and between requests
    /// on a kept-alive one.
    pub header_read: Duration,
    /// Open connections at once. Accepting waits while the server is full.
    pub connections: usize,
    /// Time open requests have to finish once the server is asked to stop.
    pub shutdown: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            header_read: Duration::from_secs(10),
            connections: 256,
            // Below the 10 seconds `docker stop` waits before it kills the process.
            shutdown: Duration::from_secs(8),
        }
    }
}

const BUSY_HEADER_READ: Duration = Duration::from_secs(2);

/// Serves `app` on `listener` until `shutdown` resolves, then gives open requests
/// [`Limits::shutdown`] to finish and drops the rest, so a stuck request or a slow client cannot
/// keep the process alive.
///
/// Each request carries its peer as `ConnectInfo<SocketAddr>`.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(limits.connections));
    let spare = limits.connections / 4;
    let graceful = GracefulShutdown::new();
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        let slot = tokio::select! {
            slot = Arc::clone(&slots).acquire_owned() => slot.map_err(io::Error::other)?,
            () = &mut shutdown => break,
        };
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    // Usually out of file descriptors: wait instead of spinning on the error.
                    tracing::warn!(error = %error, "api.server.accept.failed");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let mut builder = Builder::new();
        let header_read = if slots.available_permits() <= spare {
            limits.header_read.min(BUSY_HEADER_READ)
        } else {
            limits.header_read
        };
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(header_read);
        let slots = Arc::clone(&slots);
        let service = app
            .clone()
            .map_request(move |request: Request<Incoming>| {
                let mut request = request.map(Body::new);
                request
                    .extensions_mut()
                    .insert(ConnectInfo::<SocketAddr>(peer));
                request
            })
            .map_response(move |mut response: Response| {
                if slots.available_permits() <= spare {
                    response
                        .headers_mut()
                        .insert(header::CONNECTION, HeaderValue::from_static("close"));
                }
                response
            });
        let service = TowerToHyperService::new(service);
        let connection = graceful.watch(builder.serve_connection(TokioIo::new(stream), service));
        // The set keeps finished tasks until they are joined.
        while connections.try_join_next().is_some() {}
        connections.spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(error = %error, "api.server.connection.closed");
            }
            drop(slot);
        });
    }

    drop(listener);
    drain(graceful, connections, limits.shutdown).await;
    Ok(())
}

/// Waits up to `limit` for open requests, then closes their connections.
async fn drain(graceful: GracefulShutdown, mut connections: JoinSet<()>, limit: Duration) {
    if tokio::time::timeout(limit, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("api.server.shutdown.requests-dropped");
        connections.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;

    use super::*;
    use crate::helpers::auth::new_token;
    use crate::helpers::probe::{HealthListener, ready};
    use crate::helpers::testing::tunnel_app;

    async fn start(limits: Limits) -> (SocketAddr, oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let app = Router::new().route(
            "/",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }),
        );
        let (stop, stopped) = oneshot::channel();
        tokio::spawn(serve(listener, app, limits, async {
            let _ = stopped.await;
        }));
        (address, stop)
    }

    async fn get_root(address: SocketAddr) -> String {
        let mut stream = TcpStream::connect(address).await.expect("connect");
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).await.expect("read");
        response
    }

    #[tokio::test]
    async fn answers_requests_with_their_peer_known() {
        let (address, _stop) = start(Limits::default()).await;
        let response = get_root(address).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("127.0.0.1"), "{response}");
    }

    #[tokio::test]
    async fn closes_a_connection_whose_headers_never_finish() {
        let limits = Limits {
            header_read: Duration::from_millis(200),
            ..Limits::default()
        };
        let (address, _stop) = start(limits).await;
        let mut slow = TcpStream::connect(address).await.expect("connect");
        slow.write_all(b"GET / HTTP/1.1\r\nHost: te")
            .await
            .expect("write");

        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), slow.read_to_end(&mut rest)).await;
        assert!(read.is_ok(), "the server kept the slow connection open");
        assert!(get_root(address).await.starts_with("HTTP/1.1 200"));
    }

    #[tokio::test]
    async fn stops_while_a_request_never_finishes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (entered, running) = oneshot::channel();
        let entered = Arc::new(std::sync::Mutex::new(Some(entered)));
        let app = Router::new().route(
            "/",
            get(move || async move {
                if let Some(entered) = entered.lock().expect("lock").take() {
                    let _ = entered.send(());
                }
                std::future::pending::<()>().await;
            }),
        );
        let (stop, stopped) = oneshot::channel::<()>();
        let limits = Limits {
            shutdown: Duration::from_millis(200),
            ..Limits::default()
        };
        let server = tokio::spawn(serve(listener, app, limits, async {
            let _ = stopped.await;
        }));

        let request = tokio::spawn(get_root(address));
        running.await.expect("the request reached its handler");
        stop.send(()).expect("server is running");

        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server kept waiting for the request")
            .expect("task")
            .expect("served");
        assert_eq!(request.await.expect("task"), "");
    }

    #[tokio::test]
    async fn waits_for_a_free_slot_when_full() {
        let limits = Limits {
            connections: 1,
            ..Limits::default()
        };
        let (address, _stop) = start(limits).await;
        let held = TcpStream::connect(address).await.expect("connect");
        // Give the server time to accept the held connection and take the only slot.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let waiting = tokio::spawn(get_root(address));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !waiting.is_finished(),
            "a second connection was served while full"
        );

        drop(held);
        let response = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("served once the slot is free")
            .expect("task");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    #[tokio::test]
    async fn rejects_an_unauthenticated_request_before_asking_for_its_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (app, _) = tunnel_app(true);
        let server = tokio::spawn(serve(
            listener,
            app,
            Limits::default(),
            std::future::pending(),
        ));
        for (method, path) in [("POST", "/v1/clients"), ("PUT", "/v1/tunnel")] {
            let mut socket = TcpStream::connect(address).await.expect("connect");
            let request = format!(
                "{method} {path} HTTP/1.1\r\nHost: local\r\nContent-Type: application/json\r\nContent-Length: 8192\r\nExpect: 100-continue\r\n\r\n"
            );
            socket.write_all(request.as_bytes()).await.expect("headers");
            let mut status = [0; 12];
            tokio::time::timeout(Duration::from_secs(1), socket.read_exact(&mut status))
                .await
                .expect("answer without reading the body")
                .expect("status");
            assert_eq!(&status, b"HTTP/1.1 401");
        }
        server.abort();
    }

    #[tokio::test]
    async fn private_health_answers_while_the_public_listener_has_no_free_slot() {
        let dir = std::env::temp_dir().join(format!("proton-pack-{}", new_token().expect("name")));
        let health = HealthListener::bind(&dir).expect("bind health socket");
        assert!(
            HealthListener::bind(&dir).is_err(),
            "did not replace a live socket"
        );
        let health = tokio::spawn(health.serve(None));

        let limits = Limits {
            connections: 1,
            ..Limits::default()
        };
        let (address, _stop) = start(limits).await;
        let _held = TcpStream::connect(address).await.expect("take public slot");
        let public = tokio::spawn(get_root(address));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!public.is_finished());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), ready(&dir))
                .await
                .expect("private listener responded")
                .expect("private response")
        );
        public.abort();
        health.abort();
        assert!(health.await.expect_err("aborted").is_cancelled());
        std::fs::remove_file(dir.join(".health.lock")).expect("remove fixture lock");
        std::fs::remove_dir(dir).expect("remove fixture directory");
    }
}

//! Proton HTTPS and bootstrap DNS on explicitly marked sockets.

use std::collections::BTreeSet;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use hickory_resolver::Resolver;
use hickory_resolver::config::{LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd;
use hickory_resolver::net::runtime::{RuntimeProvider, TokioRuntimeProvider};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Request, Response};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;
use socket2::SockRef;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tower::Service;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ADDRESSES: usize = 32;
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const DOCKER_RESOLVER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 11);

type Authorization = dyn Fn(&[Ipv4Addr]) -> io::Result<()> + Send + Sync;
type NetworkFuture<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;

/// An HTTPS transport for the broker's own traffic when the tunnel guards network egress.
pub struct MarkedTransport {
    client: Client<HttpsConnector<HttpConnector<MarkedResolver>>, Full<Bytes>>,
    resolver: MarkedResolver,
}

impl MarkedTransport {
    /// Marks both DNS and HTTPS sockets. The resolver is a direct IPv4 nameserver on port 53.
    /// Before dialing, `authorize` must allow the supplied IPv4 addresses through the firewall.
    pub fn new(
        mark: u32,
        dns: Ipv4Addr,
        authorize: impl Fn(&[Ipv4Addr]) -> io::Result<()> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        if mark == 0 || dns.is_unspecified() || dns.is_multicast() || dns.is_broadcast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proton.transport.config.invalid",
            ));
        }
        if dns == DOCKER_RESOLVER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proton.transport.dns.embedded",
            ));
        }

        let config =
            ResolverConfig::from_name_servers(vec![NameServerConfig::udp_and_tcp(dns.into())]);
        let runtime = MarkedDnsRuntime {
            inner: TokioRuntimeProvider::default(),
            mark,
        };
        let mut builder = Resolver::builder_with_config(config, runtime);
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4Only;
        builder.options_mut().use_hosts_file = ResolveHosts::Never;
        builder.options_mut().timeout = DNS_TIMEOUT;
        let resolver = MarkedResolver {
            dns: builder.build().map_err(io::Error::other)?,
            authorize: Arc::new(authorize),
        };

        let mut connector = HttpConnector::new_with_resolver(resolver.clone());
        connector.enforce_http(false);
        connector.set_mark(Some(mark));
        let tls = HttpsConnectorBuilder::new()
            .with_provider_and_platform_verifier(rustls::crypto::aws_lc_rs::default_provider())?
            .https_only()
            .enable_http1()
            .wrap_connector(connector);
        let client = Client::builder(TokioExecutor::new())
            // Dial afresh so that the firewall authorization is renewed with the DNS result.
            .pool_max_idle_per_host(0)
            .build(tls);
        Ok(Self { client, resolver })
    }

    /// Sends one HTTPS request on port 443 and returns the status, headers, and bounded body.
    /// The deadline covers DNS, firewall authorization, TLS, and the complete HTTP exchange.
    pub async fn send(&self, request: Request<Vec<u8>>) -> io::Result<Response<Bytes>> {
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let uri = request.uri();
            let authority = uri.authority().filter(|authority| {
                !authority.as_str().contains('@')
                    && matches!(
                        authority.as_str().strip_prefix(authority.host()),
                        Some("" | ":443")
                    )
            });
            let host = authority.map_or("", |authority| authority.host());
            if uri.scheme_str() != Some("https") || host.is_empty() || host.contains(':') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "proton.transport.target.invalid",
                ));
            }
            // Hyper bypasses its DNS resolver for an IP-literal URI.
            if let Ok(address) = host.parse::<Ipv4Addr>() {
                self.resolver.authorize(vec![address]).await?;
            }
            let response = self
                .client
                .request(request.map(|body| Full::new(Bytes::from(body))))
                .await
                .map_err(io::Error::other)?;
            let (parts, body) = response.into_parts();
            let body = Limited::new(body, MAX_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(io::Error::other)?
                .to_bytes();
            Ok(Response::from_parts(parts, body))
        })
        .await
        .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))?
    }
}

#[derive(Clone)]
struct MarkedResolver {
    dns: Resolver<MarkedDnsRuntime>,
    authorize: Arc<Authorization>,
}

impl MarkedResolver {
    async fn authorize(&self, addresses: Vec<Ipv4Addr>) -> io::Result<Vec<Ipv4Addr>> {
        let authorize = self.authorize.clone();
        tokio::task::spawn_blocking(move || {
            authorize(&addresses)?;
            Ok(addresses)
        })
        .await
        .map_err(io::Error::other)?
    }
}

impl Service<Name> for MarkedResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = io::Error;
    type Future = NetworkFuture<Self::Response>;

    fn poll_ready(&mut self, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let resolver = self.clone();
        Box::pin(async move {
            let host = format!("{}.", name.as_str().trim_end_matches('.'));
            let lookup = resolver
                .dns
                .lookup_ip(host)
                .await
                .map_err(io::Error::other)?;
            let mut seen = BTreeSet::new();
            let addresses: Vec<_> = lookup
                .iter()
                .filter_map(|address| match address {
                    IpAddr::V4(address) if seen.insert(address) => Some(address),
                    _ => None,
                })
                .take(MAX_ADDRESSES)
                .collect();
            if addresses.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "proton.transport.dns.no-address",
                ));
            }
            Ok(resolver
                .authorize(addresses)
                .await?
                .into_iter()
                .map(|address| SocketAddr::new(address.into(), 0))
                .collect::<Vec<_>>()
                .into_iter())
        })
    }
}

#[derive(Clone)]
struct MarkedDnsRuntime {
    inner: TokioRuntimeProvider,
    mark: u32,
}

impl RuntimeProvider for MarkedDnsRuntime {
    type Handle = <TokioRuntimeProvider as RuntimeProvider>::Handle;
    type Timer = <TokioRuntimeProvider as RuntimeProvider>::Timer;
    type Udp = UdpSocket;
    type Tcp = AsyncIoTokioAsStd<TcpStream>;

    fn create_handle(&self) -> Self::Handle {
        self.inner.create_handle()
    }

    fn connect_tcp(
        &self,
        server: SocketAddr,
        bind: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> NetworkFuture<Self::Tcp> {
        let mark = self.mark;
        Box::pin(async move {
            let socket = TcpSocket::new_v4()?;
            SockRef::from(&socket).set_mark(mark)?;
            if let Some(bind) = bind {
                socket.bind(bind)?;
            }
            socket.set_nodelay(true)?;
            let stream =
                tokio::time::timeout(timeout.unwrap_or(DNS_TIMEOUT), socket.connect(server))
                    .await
                    .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))??;
            Ok(AsyncIoTokioAsStd(stream))
        })
    }

    fn bind_udp(&self, local: SocketAddr, _server: SocketAddr) -> NetworkFuture<Self::Udp> {
        let mark = self.mark;
        Box::pin(async move {
            let socket = std::net::UdpSocket::bind(local)?;
            SockRef::from(&socket).set_mark(mark)?;
            socket.set_nonblocking(true)?;
            UdpSocket::from_std(socket)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    use hickory_resolver::proto::op::Message;
    use hickory_resolver::proto::rr::rdata::A;
    use hickory_resolver::proto::rr::{RData, Record};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn refuses_docker_dns_and_unmarked_sockets() {
        let dns = Ipv4Addr::LOCALHOST;
        assert!(MarkedTransport::new(0, dns, |_| Ok(())).is_err());
        assert!(MarkedTransport::new(100, DOCKER_RESOLVER, |_| Ok(())).is_err());
    }

    #[tokio::test]
    async fn rejects_non_https_nonstandard_ports_and_ipv6() {
        let transport = MarkedTransport::new(100, Ipv4Addr::LOCALHOST, |_| {
            panic!("must refuse the request before authorizing a destination")
        })
        .expect("transport");
        for uri in [
            "http://192.0.2.1/",
            "https://192.0.2.1:8080/",
            "https://[::1]/",
            "/relative",
        ] {
            let request = Request::get(uri).body(Vec::new()).expect("request");
            let error = transport.send(request).await.expect_err("invalid target");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{uri}");
        }
    }

    #[tokio::test]
    async fn authorizes_literal_addresses_before_dialing() {
        let destination = Ipv4Addr::new(192, 0, 2, 1);
        let transport = MarkedTransport::new(100, Ipv4Addr::LOCALHOST, move |addresses| {
            assert_eq!(addresses, &[destination]);
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        })
        .expect("transport");
        let request = Request::get("https://192.0.2.1/")
            .body(Vec::new())
            .expect("request");
        let error = transport.send(request).await.expect_err("denied");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    #[ignore = "requires permission to set socket marks in a disposable network namespace"]
    async fn marks_udp_and_tcp_dns_sockets() {
        let runtime = MarkedDnsRuntime {
            inner: TokioRuntimeProvider::default(),
            mark: 100,
        };
        let local = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let listener = tokio::net::TcpListener::bind(local).await.expect("listen");
        let remote = listener.local_addr().expect("address");
        let udp = runtime.bind_udp(local, remote).await.expect("UDP socket");
        let tcp = runtime
            .connect_tcp(remote, None, None)
            .await
            .expect("TCP socket");
        assert_eq!(SockRef::from(&udp).mark().expect("UDP mark"), 100);
        assert_eq!(SockRef::from(&tcp.0).mark().expect("TCP mark"), 100);
    }

    #[tokio::test]
    #[ignore = "requires socket-mark permission and a free DNS port in a disposable namespace"]
    async fn authorizes_dns_results_after_tcp_fallback() {
        let dns = Ipv4Addr::LOCALHOST;
        let address = SocketAddr::new(dns.into(), 53);
        let udp = UdpSocket::bind(address).await.expect("DNS over UDP");
        let tcp = tokio::net::TcpListener::bind(address)
            .await
            .expect("DNS over TCP");
        let destination = Ipv4Addr::new(192, 0, 2, 1);
        let dns_task = tokio::spawn(async move {
            let mut query = [0; 1024];
            let (len, client) = udp.recv_from(&mut query).await.expect("UDP query");
            let mut reply = dns_response(&query[..len]);
            reply.metadata.truncation = true;
            let reply = reply.to_vec().expect("encode UDP reply");
            udp.send_to(&reply, client).await.expect("UDP reply");

            let (mut stream, _) = tcp.accept().await.expect("TCP client");
            let len = stream.read_u16().await.expect("TCP query size");
            let mut query = vec![0; usize::from(len)];
            stream.read_exact(&mut query).await.expect("TCP query");
            let mut reply = dns_response(&query);
            let name = reply.queries[0].name().clone();
            reply.add_answer(Record::from_rdata(name, 60, RData::A(A(destination))));
            let reply = reply.to_vec().expect("encode TCP reply");
            stream
                .write_u16(u16::try_from(reply.len()).expect("reply size"))
                .await
                .expect("TCP reply size");
            stream.write_all(&reply).await.expect("TCP reply");
        });

        let checked = Arc::new(AtomicBool::new(false));
        let transport = MarkedTransport::new(100, dns, {
            let checked = checked.clone();
            move |addresses| {
                assert_eq!(addresses, &[destination]);
                checked.store(true, Ordering::SeqCst);
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
        })
        .expect("transport");
        let request = Request::get("https://vpn.example.test/")
            .body(Vec::new())
            .expect("request");
        assert!(transport.send(request).await.is_err());
        assert!(checked.load(Ordering::SeqCst));
        dns_task.await.expect("served UDP and TCP DNS");
    }

    fn dns_response(payload: &[u8]) -> Message {
        let query = Message::from_vec(payload).expect("decode DNS query");
        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.metadata.recursion_available = true;
        reply.queries = query.queries;
        reply
    }
}

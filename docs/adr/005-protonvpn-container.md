# ADR-005: One `protonvpn` Container Brokers Peers and Runs the Tunnel

## Status

Accepted (owner, 2026-12-19, [#8](https://github.com/atb00ker/proton-pack/issues/8))

## Context

The WireGuard tunnel itself is cheap (kernel WireGuard on the router or the Docker host). Choosing servers and creating or renewing certificates needs Proton's authenticated API: SRP login, a second factor, refresh tokens. Logging in on the router costs about 25 MB (Python, bcrypt, cryptography in prior art), which breaks the "very small router" goal. Proton's official Linux CLI does not support headless setups.

A dashboard WireGuard key works on every Proton server, so switching country only means swapping the peer's endpoint and public key. Third-party reports say one key carries one live tunnel at a time.

## Decision

One `protonvpn` container on an always-on x86-64 host:

1. **Holds the Proton session.** First login is interactive (password and the current TOTP code); the session is kept with refresh tokens in a file on a volume (mode `0600`). A TOTP secret for unattended re-login is optional and off by default.
2. **Serves the router API** on the LAN: register a client public key, get a peer for a country or the fastest server, list countries, status. It registers a persistent certificate for each client's public key and renews it before expiry. Client private keys never leave the client. Each client authenticates with its own token.
3. **Runs its own tunnel** for containers that join its network namespace (`network_mode: "service:protonvpn"`). The host's own traffic and routing are never touched.

Both parts are optional, each switched by an environment variable: router API only, tunnel only, or both. The Proton session runs whenever either is on. Both off is a startup error with a clear message.

The OpenWrt package keeps only `kmod-wireguard`, `wireguard-tools` and a shell script using tools in base OpenWrt (`uclient-fetch`, `jsonfilter`, `uci`). It holds its own key and an API token, asks for a peer by country or fastest, and can rotate every N hours or when the handshake goes stale. The tunnel serves one chosen network through its own routing table, with a blackhole route as the kill switch. The container is not in the router's traffic path: if it is down, the current tunnel keeps working until its certificate expires (up to a year).

The Proton protocol is implemented from its public description in Rust; the reference clients are GPL-3.0 and this project is MIT ([#3](https://github.com/atb00ker/proton-pack/issues/3)).

## Consequences

### Positive

- The router footprint is WireGuard plus a few KB of script; no Proton credentials on the router.
- One Proton login serves every device, each with its own key.
- Country changes, rotation and renewal are automatic.

### Negative

- The Proton API used for login, the server list and certificates is unofficial and can change or block unrecognized clients without notice. Logins from datacenter or VPN addresses often get a CAPTCHA.
- An always-on x86-64 host is required for country changes and renewals.
- Supplying a TOTP secret is technically possible but not a Proton-supported workflow.

### Neutral

- Implementation choices left open: how the container identifies itself to Proton's API, whether the tunnel part is written here or wraps gluetun, and the final environment variable names.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Router logs in to Proton itself | About 25 MB and Python on the router |
| Static dashboard configs only | Every country change and the yearly renewal are manual |
| x86-64 host as the VPN gateway for the LAN | Simplest router, but the host becomes a hard dependency for all internet traffic; may return later as an optional mode |
| Separate broker and tunnel containers | Two copies of the Proton session; the owner chose one container |

## References

- Research: [#4](https://github.com/atb00ker/proton-pack/issues/4) (container authentication), [#6](https://github.com/atb00ker/proton-pack/issues/6) (OpenWrt), [#8](https://github.com/atb00ker/proton-pack/issues/8) (decision)
- Build: [#9](https://github.com/atb00ker/proton-pack/issues/9) (router API), [#5](https://github.com/atb00ker/proton-pack/issues/5) (tunnel), [#7](https://github.com/atb00ker/proton-pack/issues/7) (OpenWrt package)

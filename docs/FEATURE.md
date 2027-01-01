# Features

## Scope and Shared Rules

Proton Pack runs one broker container on a Linux host. An operator manages a Proton account and issues separate credentials to OpenWrt routers or Linux desktops. A joined container shares the broker's optional tunnel namespace. Each client holds its own WireGuard private key. The broker stores private session and configuration state in files, and its own tunnel and signing keys are separate. ZTNET, Headquarter and Palladium are optional. The broker does not route the host itself by default. The optional desktop client changes its own host's routing only when enabled. No rich management UI or router per-device routing is in scope.

## Feature Index

| ID | Outcome | Status |
| --- | --- | --- |
| [F-001](#f-001-run-router-api-container-tunnel-or-both) | Run router API, container tunnel or both | Supported |
| [F-002](#f-002-sign-in-renew-and-end-the-proton-session) | Sign in, renew and end the Proton session | Supported |
| [F-003](#f-003-select-proton-servers-and-refresh-certificates) | Select Proton servers and refresh certificates | Supported |
| [F-004](#f-004-preserve-private-state-through-backup-and-restore) | Preserve private state through backup and restore | Supported |
| [F-005](#f-005-issue-and-remove-device-registrations) | Issue and remove device registrations | Supported |
| [F-006](#f-006-return-authorized-signed-peer-configurations) | Return authorized signed peer configurations | Supported |
| [F-007](#f-007-end-already-issued-proton-access-upon-removal) | End already issued Proton access upon removal | Required |
| [F-008](#f-008-route-joined-workloads-with-explicit-scoped-exceptions) | Route joined workloads with explicit scoped exceptions | Supported |
| [F-009](#f-009-keep-protected-workloads-offline-until-the-tunnel-works) | Keep protected workloads offline until the tunnel works | Supported |
| [F-010](#f-010-inspect-tunnel-state-and-change-country) | Inspect tunnel state and change country | Supported |
| [F-011](#f-011-recover-when-a-dead-server-coincides-with-renewal-failure) | Recover when a dead server coincides with renewal failure | Supported |
| [F-012](#f-012-verify-every-restart-and-renewal-boundary-in-the-live-deployment) | Verify every restart and renewal boundary in the live deployment | Required |
| [F-013](#f-013-install-and-connect-one-selected-network) | Install and connect one selected network | Supported |
| [F-014](#f-014-protect-selected-openwrt-traffic-across-link-changes) | Protect selected OpenWrt traffic across link changes | Supported |
| [F-015](#f-015-check-status-replace-a-failed-server-and-rotate-on-schedule) | Check status, replace a failed server and rotate on schedule | Supported |
| [F-016](#f-016-update-or-remove-a-router-client-without-losing-intended-state) | Update or remove a router client without losing intended state | Supported |
| [F-017](#f-017-verify-desktop-enrollment-without-changing-routing) | Verify desktop enrollment without changing routing | Supported |
| [F-018](#f-018-enable-guarded-host-routing-and-recover) | Enable guarded host routing and recover | Supported |
| [F-019](#f-019-expose-authorized-linux-local-control) | Expose authorized Linux local control | Supported |

## Start and Manage the Broker

### F-001 Run router API, container tunnel or both

**Supported**. `PROTONPACK_SERVER` defaults true, and `PROTONPACK_TUNNEL` defaults false. The service accepts API only, tunnel only or both, and refuses startup when both are false. The startup message identifies modes and invalid settings. Require an administrator token from a file of at least 32 characters. The normal bind defaults to 127.0.0.1:3000, while the container defaults to 0.0.0.0:3000 and operators publish only on the intended private interface. Environment selects address/port, state directory and optional Proton API identity. Invalid booleans, conflicting tunnel options and unsupported environment names are refused. Root, health, readiness and API docs paths are public, without registration or control access. The broker targets Proton’s current unofficial API and may need an operator change of client version or user-agent when Proton retires an identifier. Stage/production Proton API URLs must use HTTPS except literal loopback. A tunnel-only server does not mount router routes, and the tunnel routes are absent in API-only mode.

### F-002 Sign in, renew and end the Proton session

**Supported**. Operator runs the broker login interactively with account, password and current authenticator code if required. Bad credentials, unsupported settings and provider denial give errors without echoing secrets. The broker saves Proton access/refresh tokens in private state and picks up a new sign-in without restart. New sign-in replaces the stored session and attempts to end the old one; an unconfirmed revocation is reported separately. Sign-out keeps sufficient state for retry if Proton does not confirm. Optional username, password file and TOTP secret file must be configured together for unattended sign-in. If they are absent and the session expires, show expired and require interactive login. Verify a successful new session remains usable when old-session cleanup fails.

### F-003 Select Proton servers and refresh certificates

**Supported**. Choose the fastest eligible available server without a country or restrict to a two-letter country code. Reject unknown countries or absence of a suitable server, and exclude Tor candidates. For retries avoid recently failed servers where an eligible alternative exists, and retain fallback when those are the only candidates. Refresh server catalog and certificates every 15 minutes by default, with certificate renewal considered within 30 days. Keep the last valid catalog through transient invalid/failed provider results. A new Proton session invalidates certificate reuse tied to its predecessor. A request for an unavailable country returns an explanation without silently choosing a different country.

### F-004 Preserve private state through backup and restore

**Supported**. Stop the broker before taking a consistent private copy of its state volume, including session, client registrations, container WireGuard identity and broker signing key. Backups carry usable account/token material and must preserve restricted access and ownership. An incomplete restore with registered clients but no matching broker identity is refused. Before returning a restored broker to service, remove registrations that should stay deleted and sign in again. The saved signing key allows existing clients to keep verifying peers after a correct restore; a different key requires deploying a new trusted pin.

## Register Devices and Exchange Peers

### F-005 Issue and remove device registrations

**Supported**. Administrator registers a unique client name and its public WireGuard key. POST `/v1/clients` creates the registration, shows the generated token once and stores its hash. Unknown or incorrect administrator credentials return 401; invalid name/key, malformed JSON and duplicate client names are refused. DELETE `/v1/clients/{name}` ends local access immediately and returns 204 with `Proton-Certificate-Status: may-remain-valid`. The already issued Proton credential can remain valid until expiry; current issuance requests one year. Try the old client token after deletion and verify it cannot fetch peers from the broker.

### F-006 Return authorized signed peer configurations

**Supported**. Each client can use its token to read `GET /v1/countries`, `/v1/status` and `/v1/peer` for its registration. The peer query uses optional country and server-to-avoid and a fresh 32-character hexadecimal nonce. The response supplies signedPayload and signature. Verify the exact signedPayload bytes, containing the challenge, client identity and public key, selection and certificate expiry in Unix seconds, as well as server endpoint, public key, tunnel address and DNS. Administrator API accepts its bearer token; current OpenWrt sends its client token as Basic password, briefly visible in the request process list available to router command users, who are root. Verify signature using the broker key obtained from the trusted host, match challenge, expected key/country and validity before changing routes. Reject malformed, expired, different-key or tampered responses. A client credential cannot perform administrative operations. A missing or invalid token earns no configuration.

### F-007 End already issued Proton access upon removal

**Required** if supported by Proton's contract. Operator removal should terminate both broker access and the removed client's active Proton credential. If Proton revocation is unavailable, retain the implemented explicit warning of F-005 and determine whether shorter validity or a separate provider action is appropriate before claiming immediate revocation.

## Container Tunnel

### F-008 Route joined workloads with explicit scoped exceptions

**Supported**. Enable WireGuard in the broker namespace so only the broker and workloads sharing that namespace use the tunnel. Public IPv4 for joined apps uses Proton when ready. Public IPv6 is denied. Ordinary workload DNS uses Proton's tunnel resolver at 10.2.0.1; direct outbound port 53 and Docker's embedded resolver are blocked. Only the broker's control path uses its marked resolver, 9.9.9.9 by default, before or during coverage. Default local exceptions are private IPv4 prefixes, and broader nonlocal exceptions require explicit opt-in. A default-route exception is always refused. Verify a separate unjoined container and the Linux host retain their normal egress.

### F-009 Keep protected workloads offline until the tunnel works

**Supported** for the documented deployment. The broker installs its guard before startup; allow no unprotected internet before first handshake or while the tunnel is down. Joined workloads use Compose's healthy dependency rather than independent engine restart, drop raw network capability, and share only the protected namespace. Reboot without a signed-in session and verify the broker is live but workloads are not ready. During a failed tunnel a running workload cannot use direct internet. Optional Tailscale exit policy only permits the explicitly enabled sidecar's intended forwarded IPv4 traffic through Proton.

### F-010 Inspect tunnel state and change country

**Supported**. Public `GET /health` means the process is live. `GET /health/ready` and `server health` assess readiness or report tunnel mode is disabled. Administrator `GET /v1/tunnel` returns configured country, chosen server and endpoint, connecting/up/down state, handshake and connection times, byte counts and latest error. `PUT /v1/tunnel` selects a two-letter country or null for any location until restart. A failed change leaves the previous country in place. Switching server does not claim connected until a fresh handshake. A client token cannot inspect the administrator's tunnel controls.

### F-011 Recover when a dead server coincides with renewal failure

**Supported** for cached peers, fallback and retry paths verified in source and fixtures. When a connection fails, retry with backoff, honor Proton retry timing and try another eligible server when possible. A recent valid certificate can permit recovery from a temporary provider outage. If all appropriate certificates or credentials are invalid, protect traffic and report the failure. Verify bad configuration or lack of server opportunity leaves direct public traffic blocked.

### F-012 Verify every restart and renewal boundary in the live deployment

**Required**. Verify the documented fail-closed policy through Docker engine restart, no-session boot and attempted joined startup, and verify the broker can leave a dead server during the certificate-renewal window or following session expiry when sufficient valid credentials remain. Downtime without a viable Proton credential should remain explicit and traffic protected. Keep F-009 and F-011 as the implemented baseline.

## OpenWrt Router

### F-013 Install and connect one selected network

**Supported** through the OpenWrt package or documented manual installation. Provision one private WireGuard identity, token, broker URL and pinned broker public key; configure enabled, source (default `lan`), optional country and rotation. Store relevant UCI files mode 0600. `proton-pack country CH` or `country any` saves its selection only after a verified peer is available. An existing working connection continues using the old peer if the request fails. The lightweight package needs WireGuard and normal routing/firewall utilities, not the Proton password.

### F-014 Protect selected OpenWrt traffic across link changes

**Supported**. Apply per-source-network routing and an early forwarding guard. Other networks and the router retain normal WAN. Known private local destinations and Tailscale remain reachable through eligible routes, and the protected network uses the tunnel for public IPv4. Internet stays blocked when the tunnel loses its peer; public IPv6 is denied. Default DNS redirection uses Proton DNS and suppresses local name resolution on the affected network. `dns 0` uses the router resolver and its normal uplink for queries. A trusted broker on the protected network receives only the scoped exception needed for control DNS/HTTPS. Disable Firewall4 hardware and software flow offloading. Assign a stable source device at first boot; the watcher retries when netifd is late and can reuse the last known device on later boots. Explicit local prefixes must correspond to an eligible local interface, and additional local interfaces can be specified independently. WAN port forwarding to the selected source no longer works because replies use the tunnel. Stopping the service leaves protection in place; explicitly disable and apply to restore normal WAN. With the tunnel off, compare guest internet failure with another network's continuing WAN access.

### F-015 Check status, replace a failed server and rotate on schedule

**Supported**. The watcher checks once per minute, treats handshakes absent for three minutes as failed, uses 30 seconds of grace for a newly selected server, and asks for another eligible peer in the same country. With `rotate_hours` set, rotate on the requested interval and avoid the current server where possible. Uptime drives these decisions so a wall-clock correction will not cause rotation. While broker is down keep the current working peer; new selection and renewal wait. Status reports up only with a fresh handshake and verified routes, forwarding and IPv6 protections. Distinguish exit 2 unauthorized, 3 no country/server, 4 unable to obtain peer, 5 broker unreachable, and 6 not routed. Test a configured but unprotected route and require a not-routed result.

### F-016 Update or remove a router client without losing intended state

**Supported**. Update preserves source, enabled state, client token and broker pin, then reapplies and reconfirms protection. Back up both network and client configuration privately because they contain secrets. For removal, explicitly disable and apply before removing the package to restore normal routing; optional cleanup removes the default interface and firewall zone. Test an update retaining the chosen country and identity, and a removal returning the source to its previous WAN behavior.

## Linux Desktop Client

### F-017 Verify desktop enrollment without changing routing

**Supported**. Use `proton-pack-desktop key <private-key-file>` for the client public key and register through F-005. Configure HTTPS broker URL, client name, broker pin and private token/key file paths with mode 0600 or stricter. Optional `brokerAddress` chooses a specific connection address while retaining HTTPS host checks. Use `countries <config>` and `check <config> [country]` to read eligible choices and a verified peer with expiry. A bad host, file mode, signature or country does not change host routes.

### F-018 Enable guarded host routing and recover

**Supported** on eligible Linux hosts with WireGuard, nftables, iproute2 and resolved. An administrator installs the root-controlled configuration and boot guard. On NetworkManager and systemd-networkd hosts a failed boot guard prevents the network manager from starting; an enabled guard protects host-forwarded egress as well as local traffic. For inaccessible startup, the administrator can run the installed service in the foreground with its controls and use off to restore routing and repair the state; turn off before updating or removing the service, and keep the existing settings and enrollment for reinstall. authorized group users request on/off/status/countries or a country selection. Persist enabled intent and selected country. Distinguish intent (`enabled`) from effective safety (`routed`, which requires fresh handshake, unexpired certificate and verified routing protection). When enabled, public IPv4 remains blocked if the tunnel is unavailable and public IPv6/direct DNS are denied; permitted private and Tailscale routes remain accessible. Valid saved peers can be recovered while the broker is unreachable. Treat damaged state as enabled for safety; expose `off` to clear the peer and restore normal routing. A failed country selection leaves prior state, including when routing is off.

### F-019 Expose authorized Linux local control

**Supported**. The Unix socket at `/run/proton-pack/control.sock` accepts one UTF-8 newline-delimited JSON operation: on, off, status, countries or country (two letters or null). Return one JSON reply with `ok` and `result` or `error`, protocol version 1, and for status the intended selection, actual server/country, Unix-seconds certificate expiry, routed state and latest failure. Only local users granted control can open the socket. A third-party GUI may call the same interface without Proton account material.

## Open Questions

- F-007. Determine provider support for real upstream certificate revocation and any change to the requested one-year credential lifetime.
- F-009 and F-012. Verify the live Docker restart and renewal issues end to end with maintained deployment variants. Representative paid-account and physical-router results are unverified in this review.
- F-013 to F-016. Measure flash, RAM, power and routing performance on a representative small router; no fixed hardware threshold is recorded.
- F-017 to F-019. Decide cross-product Proton discovery, automated registration and renewal outside the homelab, and whether Android can share an existing VPN service. No Android enrollment or desktop management UI is promised here.

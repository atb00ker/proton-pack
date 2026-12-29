# Requirements

## The Product

Proton Pack is a small personal project that brings ProtonVPN connectivity to places where its normal client is unavailable or inconvenient. Preserve the Linux container experience and add a minimal OpenWrt package for very small routers. The router package only needs to connect and carry traffic; it is separate from the ZTNET proposal to use ProtonVPN as a possible exit.

The container and router scope was adopted in [#8](https://github.com/atb00ker/proton-pack/issues/8). The Linux desktop client was added in [#81](https://github.com/atb00ker/proton-pack/issues/81).

- **The `protonvpn` container** on an always-on x86-64 host. It holds the Proton session, hands WireGuard peers to routers (the router API) and runs its own tunnel for containers that join its network. The router API and the tunnel are each switched on or off by an environment variable; the Proton session runs whenever either is on, and both off is a startup error with a clear message.
- **The Docker client**, the tunnel part of that container.
- **The OpenWrt package**, a client of the router API.
- **The Linux desktop client**, an optional client of the same broker API.

## Operator Experience

- Supply supported credentials and preferences when starting the container. If ProtonVPN officially supports the intended unattended second-factor workflow, it should work with the owner's account. If it does not, identify that limitation before promising hands-off sign-in. Do not expose account material in ordinary output or in the image.
- If no country is specified, use the fastest suitable available server. If one is specified, use that preference and communicate if a connection to it cannot be made. Allow changing the country after startup without redoing the setup from scratch.
- Make connection state intelligible: the operator should be able to distinguish a running container from a connected VPN, and to tell whether a requested country change happened or failed without exposing credentials. Leave the choice of commands and image packaging open.

### Additional Project Details

- Package the client in a Docker container usable on Linux hosts. Allow configuration through environment variables for username, password and, if supported by the official login flow, a TOTP secret used for the owner's own account. First verify supported automation/2FA and ensure credentials are not logged or baked into images.
- Accept an optional country; otherwise pick the fastest available server. Provide a command to change country/connection after startup. This belongs in a personal repository. ProtonVPN authentication and connection mechanisms need research before committing to the design.
- The Docker client carries traffic for its own network namespace. The Linux desktop service controls the host routing when explicitly enabled.

## Minimal OpenWrt Router Package

- Install and run on a very small OpenWrt router, with flash, RAM, CPU and dependency footprint kept as low as practical. Measure and document resource use on representative constrained hardware or a clearly identified equivalent; no specific hardware budget has been fixed.
- Configure a supported ProtonVPN connection for a specified country or any available location. When the requested connection cannot be made, make failure clear rather than silently claiming success. Confirm that intended router traffic actually passes through the VPN.
- Research the provider-supported authentication, protocol and server selection options available to OpenWrt before implementation; document account or compatibility limitations and keep secrets out of images, logs and ordinary output. Do not assume the container login method or two-factor flow works on the router.
- Keep router functionality to connection and traffic forwarding. Keep the OpenWrt package independent of optional clients and keep the original Docker scope.
- The tunnel serves one chosen network of the router. Nothing of that network leaves through the WAN while the tunnel is down.
- The router never holds Proton account credentials. It keeps only its own WireGuard private key and a token for the router API, and gets a peer for a country or the fastest server from the container.
- The router can optionally rotate to a new server every N hours.
- The current tunnel keeps working while the container is down; only country changes, failover and certificate renewal wait for it.

## Linux Desktop

- Enroll each Linux host with its own WireGuard key and broker token. Use HTTPS with a trusted
  certificate and verify the broker's separate signing key. Keep Proton account credentials
  and certificate renewal on the broker.
- Route public IPv4 over the WireGuard tunnel and prevent ordinary public traffic from escaping
  if the tunnel or broker fails. Keep directly attached private networks and Tailscale peers
  reachable while the tunnel is enabled. The client must work independently of Tailscale.
- Let users turn Proton on or off, select a country and understand the connection state using
  the command line or the permissioned local socket. Keep other Proton Pack installs independent.

## What to Validate

Start on a supported Linux host without a country preference, confirm connection, request a country change, then verify that the connection status reflects the outcome. Try an unsupported configuration or bad credentials and confirm the result is understandable and does not leak secrets. On a representative small OpenWrt router, configure both a chosen country and any available location, verify actual traffic crosses the tunnel, check a failed connection is visible, and record the installed footprint and runtime resource use.

## Licensing

MIT licensing is permitted for this personal project. Check existing licenses and third-party obligations before applying it; do not assume it is already in place.

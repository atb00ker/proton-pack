# Idea

[requirements.md](product/requirements.md) holds the detailed requirements and [ARCHITECTURE.md](ARCHITECTURE.md) how they are built.

## The Idea

Proton Pack is a small personal project that makes an ordinary ProtonVPN connection available in environments where the official experience is unavailable or awkward. It preserves the personal Linux Docker use case and adds an exceptionally small, lightweight OpenWrt router package that connects and moves traffic through ProtonVPN, using a chosen country or any available location. Router scope stays on connectivity and does not grow into a feature-rich VPN manager.

## Who Uses It

| Role | May |
| --- | --- |
| Operator | Supply account credentials, sign in, choose countries, and register and remove routers |
| Router | Get a server for its country with its own token and carry one network through it |
| Joined container | Send its traffic through the container's tunnel |

## What It Does

1. An operator must be able to start one container and sign in with their own ProtonVPN account, including its second factor.
2. An operator must be able to register each router with its own name and token, and remove it again.
3. A router must be able to connect through ProtonVPN in a chosen country or any available location.
4. A container that joins the tunnel's network must send its traffic through ProtonVPN.
5. An operator must be able to change the country after startup without redoing the setup.
6. An operator must be able to tell a running container from a connected VPN, and whether a country change happened or failed.
7. A router must be able to move to another server every N hours when the operator asks for it.

## Rules

- Proton Pack runs on its own. It needs no ZTNET, Headquarter or Palladium, and each of those runs on its own too.
- ZTNET offers an optional Proton agent. Using ProtonVPN as a ZTNET exit is separate work from the router package.
- Without a chosen country the fastest suitable server is used. A choice that cannot be met is reported as a failure.
- The router API and the tunnel are each switched on or off. Both off is a startup error with a clear message.
- Only the container and containers joined to its network use the VPN. The host's traffic and routing stay unchanged.
- The router never holds Proton account credentials. It keeps its own WireGuard private key and a token.
- The router tunnel serves one chosen network, and nothing of that network leaves through the WAN while the tunnel is down.
- A router keeps its current tunnel while the container is down. Country changes, failover and certificate renewal wait.
- Account material never appears in ordinary output, logs or images.
- Unattended second-factor sign-in is promised only if ProtonVPN supports it.

## Platforms and Constraints

- A Linux Docker container on an always-on x86-64 host, and OpenWrt routers.
- The router package keeps flash, RAM, CPU and dependencies as low as practical, with resource use measured and documented. No hardware budget is fixed.
- Settings come from environment variables and mounted secret files.
- The licence is MIT, with third-party obligations kept.

## Not Doing

- A rich management interface or extra VPN features.
- Routing the host's own traffic through the container.
- New client platforms as a condition for the Docker container and router package.

## Later

- A client for a Linux desktop that takes its server from the container, as routers do, and works without ZTNET or Tailscale. It is a proposal ([#81](https://github.com/atb00ker/proton-pack/issues/81)) that waits for the open questions below.
- Other environments where the official client is unsupported.
- The x86-64 host as a VPN gateway for the LAN, as an optional mode ([ADR-005](adr/005-protonvpn-container.md)).

## Assumptions

- The optional Proton agent in ZTNET is how ZTNET would use Proton Pack. What it needs from Proton Pack is not settled.
- "Exceptionally small" means the router carries WireGuard and a shell script, with no Proton sign-in of its own.

## Open Questions

These belong to [#81](https://github.com/atb00ker/proton-pack/issues/81) and block it.

- Does the desktop use the container in the lab, or run the whole of Proton Pack itself?
- Does a phone count as a client like a router, with a token made by hand, or does it need an easier way to connect?
- May the lab be the only place that renews a connection? A device away from home then needs the private network for that.
- How does ZTNET learn that the service is enabled, and which countries it offers?

## Words

| Word | Meaning |
| --- | --- |
| Container | The one `protonvpn` container, also called the broker |
| Router API | The part of the container that hands servers to routers |
| Tunnel | A WireGuard connection to a Proton server |
| Peer | The server details a client needs to connect |
| Client | A registered router or device with its own token |

## What to Validate

1. Start on a Linux host without a country, confirm the connection, request a country change and see the status reflect the result.
2. Give bad credentials or an unsupported setting and get an understandable failure that leaks no secret.
3. On a small OpenWrt router, use a chosen country and then any location, show that traffic crosses the tunnel, see a failed connection, and record footprint and resource use.

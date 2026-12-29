# Requirements Coverage

Maps each item in [requirements.md](./requirements.md) to an issue, behavior that already exists, or an explicit scope decision. Update this table when an issue closes or a requirement changes.

| Requirement | Covered by | State |
| --- | --- | --- |
| One `protonvpn` container with the router API and the tunnel, each toggled by an environment variable | [#9](https://github.com/atb00ker/proton-pack/issues/9) (router API), [#5](https://github.com/atb00ker/proton-pack/issues/5) (tunnel) | Built, both parts |
| Credentials and preferences supplied at start; unattended 2FA limits identified | [#4](https://github.com/atb00ker/proton-pack/issues/4) research (findings posted), [#9](https://github.com/atb00ker/proton-pack/issues/9) (interactive first login, optional TOTP secret) | Built: interactive `server login`, optional TOTP secret file |
| No account material in output or the image | [#9](https://github.com/atb00ker/proton-pack/issues/9), [#5](https://github.com/atb00ker/proton-pack/issues/5) | Built: secrets read from files, tokens hashed, state files `0600`, no keys in logs or responses |
| Fastest server without a country; chosen country with a clear failure | [#9](https://github.com/atb00ker/proton-pack/issues/9) (`/v1/peer`), [#5](https://github.com/atb00ker/proton-pack/issues/5) | Built (router API and tunnel) |
| Change country after startup without redoing setup | [#5](https://github.com/atb00ker/proton-pack/issues/5) (container), [#7](https://github.com/atb00ker/proton-pack/issues/7) (router) | Built (`PUT /v1/tunnel`, `proton-pack country`) |
| Connection state: container running vs VPN connected vs country change outcome | [#5](https://github.com/atb00ker/proton-pack/issues/5) | Built: `/health/ready`, `GET /v1/tunnel` (`connecting`, `up`, `down`, last error) |
| Only the container and containers joining its network use the VPN; host unchanged | [#5](https://github.com/atb00ker/proton-pack/issues/5) | Built; needs a live run on a WireGuard host |
| Minimal OpenWrt package, footprint measured on a representative router | [#6](https://github.com/atb00ker/proton-pack/issues/6) research (findings posted), [#7](https://github.com/atb00ker/proton-pack/issues/7) | Built; footprint measured on a router still to do |
| Router: chosen country or any location, visible failure, traffic proven through the tunnel | [#7](https://github.com/atb00ker/proton-pack/issues/7) | Built (`proton-pack country`, exit codes, `status`); traffic through the tunnel not yet proven on a router |
| Router never holds Proton credentials; own key plus API token only | [#7](https://github.com/atb00ker/proton-pack/issues/7), [#9](https://github.com/atb00ker/proton-pack/issues/9) | Built: router holds its key and a client token only |
| Optional router rotation every N hours | [#7](https://github.com/atb00ker/proton-pack/issues/7), [#9](https://github.com/atb00ker/proton-pack/issues/9) (avoid the server just left) | Built (`rotate_hours`, avoids the current server) |
| Current tunnel keeps working while the container is down | [#7](https://github.com/atb00ker/proton-pack/issues/7) | Built: the configured server stays while the broker is unreachable |
| Architecture decision recorded as an ADR | [ADR-005](../adr/005-protonvpn-container.md) | Done |
| MIT license after checking third-party obligations | [#3](https://github.com/atb00ker/proton-pack/issues/3) | Done |
| Linux desktop enrollment and guarded host routing | [#81](https://github.com/atb00ker/proton-pack/issues/81) | [CLI and local control](../../apps/desktop/README.md) |
| Rich management UI, extra VPN features, other client platforms | none | Out of scope |
| ProtonVPN as a ZTNET exit | ZTNET | Out of scope here |

---
name: proton-pack-review
description: Review changes to Proton Pack's tunnel, router, status, recovery, or access controls.
---

# Proton Pack Review

Read the affected runtime and its deployment guide. Verify the expected behavior in an isolated environment and record any deployment scenario that still needs a test.

- Which egress paths remain when a program chooses a network interface, sets a socket mark, or uses its own DNS server?
- Which traffic can leave during startup, before the first handshake, during reconnection, or after the service stops?
- Which routes and addresses can the WAN supply, and which routing and firewall rules still apply when they change?
- What does the API or router report when a handshake exists but the source network's traffic does not use the tunnel?
- Can the broker sign in, refresh its session, and select a new peer when the tunnel itself is down?
- After local removal, which credentials or certificates remain valid at Proton, and for how long?
- What lets the router authenticate the broker's peer response and reject an answer for a different request?

Use disposable state and test credentials. Submit suspected vulnerabilities through the private route in the [security policy](../../../SECURITY.md).

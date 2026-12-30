# Data on the Server

What the Proton Pack container stores, field by field, and who can read it. This page follows the code as of December 2026.

There is no database and there are no user accounts. The state is up to four persistent data files in `STATE_DIR` that only the container's user can open (`0600`, folder `0700`). Nothing is encrypted end to end.

## Fields

| File | Field | Protection | Why it is there |
| --- | --- | --- | --- |
| `session.json` | Id of the Proton session, access token, refresh token | Readable | The container asks Proton for servers and certificates without a person |
| `clients.json` | Name of the client | Readable | Tells routers and devices apart |
| `clients.json` | Public WireGuard key, end of its certificate | Readable | Renews the certificate. The private key never leaves the client |
| `clients.json` | `certificateSession` | Hashed (SHA-256) | Binds the cached certificate to the Proton session that issued it |
| `clients.json` | Token | Hashed (SHA-256) | Checks who asks |
| `tunnel.json` | Private and public key of the container's own tunnel, end of the certificate, and `certificateSession` | Keys and expiry are readable. The issuing session ID is hashed | Connects again after a restart |
| `peer-signing.key` | Private signing seed and key identifier | Readable | Signs peer configurations that devices verify against their pinned public key |

`tunnel.json` exists only with `PROTONPACK_TUNNEL`. Broker mode stores `peer-signing.key`.
The state directory also has runtime sockets, lock files and temporary files used for atomic saves.

Back up the complete volume. If registrations exist and the signing key is missing, the broker
refuses to start. Restore `peer-signing.key` from the same backup as `clients.json`. If the key is
lost permanently, enroll the devices against a fresh broker identity. If the key is exposed, treat
signed peer configurations as untrusted until the devices pin a new trusted identity.

The operator can also mount files with the administrator token, the Proton password and the TOTP secret. The container reads them and does not copy them into its state. See [environment variables](./env.md#proton-sign-in) before using the last two.

## What Is Never Stored

- The password and code of `server login`.
- Which sites or addresses the devices visit. The container has no traffic log.
- Which server a client was given. It is in the log only.

## What Others See

| Who | What |
| --- | --- |
| Proton | The account, the address of the container, the public keys, and the name of each client as the name of its device |
| The container's log | Method, path, status and duration of requests, the client connection’s IP address for refused HTTP requests, names of clients that were added, removed or connected, and the server they were given |

## Where End-to-End Encryption Does Not Apply

| Case | Why |
| --- | --- |
| The Proton session | The container uses it when nobody is there, so it needs the tokens in a form that it can use |
| The tunnel's key | The same reason |
| Traffic through the tunnel | WireGuard encrypts it up to Proton's server. From there on it is protected only as far as the site or app does it |

Whoever has the state volume can act as the Proton session and sign configurations in the broker’s name. Encrypt the disk, and protect a backup like a password ([deployment](./deployment-container.md)).

## Differences From the Design

None found.

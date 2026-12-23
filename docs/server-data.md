# Data on the Server

What the Proton Pack container stores, field by field, and who can read it. This page follows the code as of December 2026.

There is no database and there are no user accounts. The state is up to three files in `STATE_DIR` that only the container's user can open (`0600`, folder `0700`). Nothing is encrypted end to end.

## Fields

| File | Field | Protection | Why it is there |
| --- | --- | --- | --- |
| `session.json` | Id of the Proton session, access token, refresh token | Readable | The container asks Proton for servers and certificates without a person |
| `clients.json` | Name of the client | Readable | Tells routers and devices apart |
| `clients.json` | Public WireGuard key, end of its certificate | Readable | Renews the certificate. The private key never leaves the client |
| `clients.json` | Token | Hashed (SHA-256) | Checks who asks |
| `tunnel.json` | Private and public key of the container's own tunnel, end of the certificate | Readable | Connects again after a restart |

`tunnel.json` exists only with `PROTONPACK_TUNNEL`.

The operator can also mount files with the administrator token, the Proton password and the TOTP secret. The container reads them and does not copy them into its state. See [environment variables](./env.md#proton-sign-in) before using the last two.

## What Is Never Stored

- The password and code of `server login`.
- Which sites or addresses the devices visit. The container has no traffic log.
- Which server a client was given. It is in the log only.

## What Others See

| Who | What |
| --- | --- |
| Proton | The account, the address of the container, the public keys, and the name of each client as the name of its device |
| The container's log | Method, path, status and duration of requests, names of clients that were added, removed or connected, and the server they were given |

## Where End-to-End Encryption Does Not Apply

| Case | Why |
| --- | --- |
| The Proton session | The container uses it when nobody is there, so it needs the tokens in a form that it can use |
| The tunnel's key | The same reason |
| Traffic through the tunnel | WireGuard encrypts it up to Proton's server. From there on it is protected only as far as the site or app does it |

Whoever has the state volume can act as the Proton session. Encrypt the disk, and protect a backup like a password ([deployment](./deployment-container.md)).

## Differences From the Design

None found.

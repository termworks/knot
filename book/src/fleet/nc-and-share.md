# Raw Netcat (`knot nc`) & Zero-Roster Sharing (`knot share`)

`knot` extends its pure-pipe architecture beyond mesh peers with two tailcat-inspired primitives built on the same **hybrid post-quantum QUIC** stack (`X-Wing` + `ML-DSA-65` + `AES-256-GCM`):

- **`knot nc`** — raw `stdin`/`stdout` byte streams to a mesh peer's TCP port, Unix socket, or exposed service, or completely **rosterless 1-to-1** between two unrelated machines (`knot nc -l` ↔ `knot nc 'knot-share://...'`).
- **`knot share`** — **zero-roster single-target capability sharing** for one local TCP port, one local Unix domain socket, or one shell (`--sh`), without enrolling the guest into `roster.lock` or exposing any other mesh peer.

---

## Raw Netcat Mode (`knot nc`)

`knot nc` keeps `stdout` 100% pure binary data—no banners, status text, or escape codes ever touch `stdout`—and supports clean TCP/QUIC **half-close** (sending FIN on `stdin` EOF while continuing to drain remote output to `stdout`).

### Mesh Peer Netcat

Connect `stdin`/`stdout` directly to any peer's TCP port, Unix domain socket, or exposed service through the live daemon's NAT-punched QUIC session:

```sh
# TCP port (shorthand defaults to 127.0.0.1:<port>)
knot nc nova 5432

# Explicit host:port on the remote peer
knot nc nova 10.0.0.5:80

# Remote Unix domain socket (hexe, Docker, Postgres, custom IPC)
knot nc nova unix:/run/user/1000/hexe/daemon.sock
knot nc nova /var/run/docker.sock

# Remote named service from knot.expose[...]
knot nc nova expose:api

# Use as an SSH ProxyCommand
ssh -o ProxyCommand="knot nc %h 22" nova
```

### Ad-Hoc Rosterless Netcat (`knot nc -l`)

Pipe arbitrary binary streams between two machines that do **not** share a mesh or roster. Both sides generate ephemeral in-memory PQ keys and write zero files to disk:

```sh
# Machine A (sender): token/QR prints strictly to stderr so stdout/stdin stay pure
tar czf - ./project | knot nc -l --qr --copy

# Machine B (receiver): connects with the one-shot PQ URI and exits on EOF
knot nc 'knot-share://...' | tar xzf -
```

Options for `knot nc -l`:

| Flag | Description |
| --- | --- |
| `-l` | Listen for a single authenticated PQ guest (`once = true`) |
| `--bind ADDR` | Local UDP bind address (default `0.0.0.0:0`) |
| `--addr HOST:PORT` | Override advertised reachable address in the URI |
| `--for DUR` | Token lifetime before auto-expiry (default `15m`) |
| `-c, --copy` | Copy the `knot-share://...` URI to the clipboard |
| `--qr` | Print a scannable Unicode QR code to `stderr` |
| `--raw` | Print only the raw URI to `stderr` (for scripts) |

---

## Zero-Roster Single-Target Sharing (`knot share`)

Unlike `knot join --ephemeral` (which still joins the mesh roster), `knot share` creates a **strictly isolated capability token** (`knot-share://...`) bound to **one single target**:

- **Zero roster exposure** — the host never sends `roster.lock`, never adds the guest to `roster.lock`, and never reveals other mesh nodes.
- **Server-enforced target** — the target port, Unix socket path, or shell directory is locked server-side; the guest cannot request any other port, socket, or service.
- **Full hybrid PQ** — `X-Wing` (`MlKem768X25519`) + `ML-DSA-65 + Ed25519` pinned via SHA3-256 `pq_pin` + `HMAC-SHA3-256` capability proof.
- **Auto-expiring & optional `--once`** — shares default to `--for 1h`, automatically drop active guest sessions on expiry, and support `--once` to burn the token after the first connection.

### Sharing a Target (Host)

```sh
# Share ONLY local port 3000 for 2 hours with a QR code
knot share 3000 --for 2h --qr

# Share a specific local host:port and copy the URI to clipboard
knot share 127.0.0.1:5432 --for 30m --copy

# Share a single Unix domain socket (never exposes the socket path in the token)
knot share unix:/run/user/1000/hexe/daemon.sock --for 30m
knot share /tmp/app.sock --for 30m

# Share a one-shot interactive shell locked to /srv/demo
knot share --sh --cd /srv/demo --once --for 15m
```

### Connecting to a Share (Guest)

Guests can use `knot share` (or its alias `knot connect`) — or omit the URI to auto-read a `knot-share://...` token from the clipboard:

```sh
# TCP share: binds 127.0.0.1:<port_hint> (or specify custom local port/socket)
knot share 'knot-share://...'
knot share 'knot-share://...' 8080
knot share 'knot-share://...' unix:/tmp/remote-svc.sock

# Unix socket share: binds /tmp/knot-share-<id>.sock by default (cleaned up on Ctrl+C)
knot share 'knot-share://...'

# Connect raw stdin/stdout directly to any tcp/unix/nc share
knot nc 'knot-share://...'
knot share 'knot-share://...' --stdio

# Shell share (--sh): opens an interactive PTY or runs a single command
knot share 'knot-share://...'
knot share 'knot-share://...' -- uname -a
```

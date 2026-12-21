# Raw Netcat (`knot p nc`) & Zero-Roster Sharing (`knot p share`)

`knot` extends its pure-pipe architecture beyond mesh peers with two tailcat-inspired primitives under `knot p` built on the same **hybrid post-quantum QUIC** stack (`X-Wing` + `ML-DSA-65` + `AES-256-GCM`):

- **`knot p nc`** — raw `stdin`/`stdout` byte streams to a mesh peer's TCP port, Unix socket, or exposed service, or completely **rosterless 1-to-1** between two unrelated machines (`knot p nc -l` ↔ `knot p nc 'knot-share://...'`).
- **`knot p share`** — **zero-roster single-target capability sharing** (`serve` / `connect`) for one local TCP port, one local Unix domain socket, or one shell (`--sh`), without enrolling the guest into `roster.lock` or exposing any other mesh peer.

---

## Raw Netcat Mode (`knot p nc`)

`knot p nc` keeps `stdout` 100% pure binary data—no banners, status text, or escape codes ever touch `stdout`—and supports clean TCP/QUIC **half-close** (sending FIN on `stdin` EOF while continuing to drain remote output to `stdout`).

### Mesh Peer Netcat

Connect `stdin`/`stdout` directly to any peer's TCP port, Unix domain socket, or exposed service through the live daemon's NAT-punched QUIC session:

```sh
# TCP port (shorthand defaults to 127.0.0.1:<port>)
knot p nc nova 5432

# Explicit host:port on the remote peer
knot p nc nova 10.0.0.5:80

# Remote Unix domain socket (hexe, Postgres, custom IPC)
knot p nc nova unix:/run/user/1000/hexe/daemon.sock
knot p nc nova /run/user/1000/app/rpc.sock

# Remote named service from knot.expose[...]
knot p nc nova expose:api

# Use as an SSH ProxyCommand
ssh -o ProxyCommand="knot p nc %h 22" nova
```

### Ad-Hoc Rosterless Netcat (`knot p nc -l`)

Pipe arbitrary binary streams between two machines that do **not** share a mesh or roster. Both sides generate ephemeral in-memory PQ keys and write zero files to disk:

```sh
# Machine A (sender): token/QR prints strictly to stderr so stdout/stdin stay pure
tar czf - ./project | knot p nc -l --qr --copy

# Machine B (receiver): connects with the one-shot PQ URI and exits on EOF
knot p nc 'knot-share://...' | tar xzf -
```

Options for `knot p nc -l`:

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

## Zero-Roster Single-Target Sharing (`knot p share`)

Unlike `knot m join --ephemeral` (which still joins the mesh roster), `knot p share` creates a **strictly isolated capability token** (`knot-share://...`) bound to **one single target**:

- **Zero roster exposure** — the host never sends `roster.lock`, never adds the guest to `roster.lock`, and never reveals other mesh nodes.
- **Server-enforced target** — the target port, Unix socket path, or shell directory is locked server-side; the guest cannot request any other port, socket, or service.
- **Full hybrid PQ** — `X-Wing` (`MlKem768X25519`) + `ML-DSA-65 + Ed25519` pinned via SHA3-256 `pq_pin` + `HMAC-SHA3-256` capability proof.
- **Auto-expiring & optional `--once`** — shares default to `--for 1h`, automatically drop active guest sessions on expiry, and support `--once` to burn the token after the first connection.

### Sharing a Target (Host — `knot p share serve`)

```sh
# Share ONLY local port 3000 for 2 hours with a QR code
knot p share serve 3000 --for 2h --qr

# Share a specific local host:port and copy the URI to clipboard
knot p share serve 127.0.0.1:5432 --for 30m --copy

# Share a single Unix domain socket (never exposes the socket path in the token)
knot p share serve unix:/run/user/1000/hexe/daemon.sock --for 30m
knot p share serve /tmp/app.sock --for 30m

# Share a one-shot interactive shell locked to /srv/demo
knot p share serve --sh --cd /srv/demo --once --for 15m
```

### Connecting to a Share (Guest — `knot p share connect`)

Pass the URI via `KNOT_SHARE_URI`, stdin (`-`), clipboard (when omitted), or directly as an argument:

```sh
# Pass via env var or stdin (keeps secret URI out of process argv)
KNOT_SHARE_URI='knot-share://...' knot p share connect
printf '%s\n' 'knot-share://...' | knot p share connect -

# TCP share: binds 127.0.0.1:<port_hint> (or specify custom local port/socket)
knot p share connect 'knot-share://...'
knot p share connect 'knot-share://...' 8080
knot p share connect 'knot-share://...' unix:/tmp/remote-svc.sock

# Unix socket share: binds $XDG_RUNTIME_DIR/knot/share-<id>.sock by default (cleaned up on Ctrl+C)
knot p share connect 'knot-share://...'

# Connect raw stdin/stdout directly to any tcp/unix/nc share
knot p nc 'knot-share://...'
knot p share connect 'knot-share://...' --stdio

# Shell share (--sh): opens an interactive PTY or runs a single command
knot p share connect 'knot-share://...'
knot p share connect 'knot-share://...' -- uname -a
```

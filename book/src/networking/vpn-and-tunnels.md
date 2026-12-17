# Split-Tunnel L3 VPN, Tunnels & SOCKS5 Proxy

`knot` provides three complementary networking modes over the same post-quantum QUIC connections: an optional **split-tunnel L3 TUN interface (`knot0`)**, **userspace L4 port forwarding (`knot tunnel`)**, and a **userspace SOCKS5 proxy (`knot proxy`)**.

## Split-Tunnel L3 VPN (`knot0`)

When enabled (`--tun` or `--system`), `knot` creates a named Linux TUN interface `knot0` (via `libvine`) and encapsulates IP packets inside QUIC **DATAGRAMs (`0x01`)**—avoiding TCP-over-TCP meltdown.

### Pure Split-Tunnel by Default

- **Default CIDR:** `100.100.0.0/16` (configurable via `--cidr`, `knot.vpn.cidr`, or NixOS `services.knot.vpn.cidr`).
- **Only mesh traffic enters `knot0`**: normal internet and LAN routes are untouched unless you explicitly opt into an exit node (`knot exit <peer>`).
- **Zero DNS touching by default**: `knot` never modifies `/etc/resolv.conf` or `systemd-resolved` unless you explicitly pass `--dns` (or set `knot.vpn.dns.enable = true`).

### Starting with `knot0`

```sh
# Option 1: Unprivileged userspace daemon after granting CAP_NET_ADMIN once
sudo setcap cap_net_admin+ep ~/.local/bin/knot
knot daemon --userspace --tun

# Option 2: Custom overlay CIDR
knot daemon --userspace --tun --cidr 10.42.0.0/16

# Option 3: System daemon
sudo knot daemon --system --cidr 100.100.0.0/16
```

Toggle the L3 overlay at runtime without restarting the daemon:

```sh
knot up
knot down
```

### Opt-In MagicDNS (`--dns`)

MagicDNS is **disabled by default**. When explicitly opted in, `knot` binds a localhost-only RFC 1035 UDP responder (`127.0.0.1:5354` by default) answering `<peer>.knot` and `<tag>.knot` A records from the live roster (and immediately returning `NXDOMAIN` for revoked or expired peers):

```sh
knot daemon --userspace --tun --dns --dns-port 5354
```

### Exit Nodes & Subnet Routing

Peers can advertise LAN subnets (`knot.vpn.subnets = { "192.168.10.0/24" }`) or exit-node capability (`knot.vpn.exit_node = true`) inside their signed roster attestations. Route table lookups use longest-prefix matching (`/32` overlay IP > advertised subnet > `0.0.0.0/0` exit node):

```sh
# Route default internet traffic through a peer advertising exit_node
knot exit core

# Restore split-tunnel direct internet routing
knot exit off
```

## L4 TCP & Unix Domain Socket Forwarding (`knot tunnel`)

Forward TCP ports and **Unix domain sockets (`unix:/path.sock`)** over QUIC Stream `0x40` completely in userspace (no `CAP_NET_ADMIN` or `knot0` required). Connections reuse the daemon's live NAT-punched QUIC session automatically, and local `.sock` files created by `knot tun up` are unlinked cleanly on Ctrl+C:

```sh
# Single-port shorthand: 127.0.0.1:5432 -> nova:127.0.0.1:5432
knot tun up nova 5432

# Local-to-remote shorthand: 127.0.0.1:8080 -> nova:127.0.0.1:3000
knot tun up nova 8080:3000

# Full explicit target: local_port:remote_host:remote_port
knot tun up nova 5432:10.0.0.12:5432

# Unix-to-Unix socket tunnel (e.g. hexe, oslo, Postgres, Wayland/IPC)
knot tun up nova unix:/tmp/nova-hexe.sock:unix:/run/user/1000/hexe/daemon.sock

# Local TCP port -> remote Unix domain socket
knot tun up nova 2375:unix:/var/run/docker.sock

# Local Unix domain socket -> remote TCP port
knot tun up nova unix:/tmp/nova-pg.sock:5432

# Forward to a named `knot.expose[...]` service
knot tun up nova 8080:expose:api

# Named tunnels configured in ~/.config/knot/init.lua
knot tunnel list
knot tunnel up postgres
```

### Exposing Services (`knot expose`)

Generate a ready-to-paste Lua snippet to advertise a local TCP port or Unix domain socket with tag-based access control:

```sh
knot expose 8080 --as api --allow dev
knot expose unix:/run/user/1000/hexe/daemon.sock --as hexe --allow dev
```

In `~/.config/knot/init.lua`:

```lua
knot.expose["api"]  = { port = 8080, allow = { "dev" } }
knot.expose["hexe"] = { socket = "/run/user/1000/hexe/daemon.sock", allow = { "dev" } }
```

## Userspace SOCKS5 Proxy (`knot proxy`)

Open a local SOCKS5 proxy tunneled over QUIC Stream `0x40` via any authorized peer (ideal for browsing internal web UIs or routing specific apps without an L3 VPN):

```sh
# Shorthand: listens on 127.0.0.1:1080 via nova
knot proxy nova

# Custom port shorthand: listens on 127.0.0.1:9050 via nova
knot proxy nova 9050

# Explicit flag form
knot proxy --via nova --socks5 127.0.0.1:1080

# Use with curl or any SOCKS5-aware app
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

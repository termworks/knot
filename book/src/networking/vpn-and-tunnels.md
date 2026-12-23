# Split-Tunnel L3 VPN, Tunnels & SOCKS5 Proxy

Under `knot w` (**wire**), `knot` provides three complementary networking modes over the same post-quantum QUIC connections: an optional **split-tunnel L3 TUN interface (`knot0`)**, **userspace L4 TCP & Unix domain socket forwarding (`knot w tun`)**, and a **userspace SOCKS5 proxy (`knot w proxy`)**.

## Split-Tunnel L3 VPN (`knot w vpn`)

When enabled (`--tun` or `--system`), `knot` creates a named Linux TUN interface `knot0` (via `libvine`) and encapsulates IP packets inside QUIC **DATAGRAMs (`0x01`)**—avoiding TCP-over-TCP meltdown.

### Pure Split-Tunnel by Default

- **Default CIDR:** `100.100.0.0/16` (configurable via `--cidr`, `knot.vpn.cidr`, or NixOS `services.knot.vpn.cidr`).
- **Only mesh traffic enters `knot0`**: normal internet and LAN routes are untouched unless you explicitly opt into an exit node (`knot w vpn exit <peer>`).
- **Zero DNS touching by default**: `knot` never modifies `/etc/resolv.conf` or `systemd-resolved` unless you explicitly pass `--dns` (or set `knot.vpn.dns.enable = true`).
- **Least privilege & multi-mesh route isolation**: `CAP_NET_ADMIN` is dropped unconditionally right after TUN setup (even on failure). In multi-mesh mode, `RouteTable` installs `personal` → `owned` → `joined` meshes in priority order, skips any mesh whose `host_cap` does not allow `"vpn"`, never auto-installs advertised `subnets` from joined non-owned meshes, enforces deterministic `deriveOverlayIpv4(did)` on joined `/32` routes, rejects overlapping cross-mesh subnets and `local_ipv4` collisions, blocks ephemeral `IntroToken` sessions unconditionally, and tags each route with its owning `mesh_id`. Inbound IPv4 datagrams enforce mesh-scoped longest-prefix-match RPF against the authenticated peer's route, `IHL == 5` (no IP options), valid `total_len`, `TTL > 0`, and bounce-loop dropping.

### Starting with `knot0`

```sh
# Option 1: Unprivileged userspace daemon after granting CAP_NET_ADMIN once
sudo setcap cap_net_admin+ep ~/.local/bin/knot
knot n run --userspace --tun

# Option 2: Custom overlay CIDR
knot n run --userspace --tun --cidr 10.42.0.0/16

# Option 3: System daemon
sudo knot n run --system --cidr 100.100.0.0/16
```

Toggle the L3 overlay at runtime without restarting the daemon:

```sh
knot w vpn up
knot w vpn down
```

### Opt-In MagicDNS (`--dns`)

MagicDNS is **disabled by default**. When explicitly opted in, `knot` binds a localhost-only RFC 1035 UDP responder (`127.0.0.1:5354` by default) answering A records from live meshes whose `host_cap` permits `"vpn"`:

- **Qualified**: `<peer>.<mesh>.knot` resolves strictly inside `<mesh>` (never falls through across meshes).
- **Unqualified**: `<peer>.knot` and `<tag>.knot` resolve `personal` → `default` → other `owned` meshes first, then unambiguous `joined` meshes (ambiguous collisions across multiple joined meshes return `NXDOMAIN`).
- **Hardened answers**: every candidate IP is validated against the configured overlay CIDR (`isValidOverlayPeerIp`, rejecting loopback/metadata/public IPs), and out-of-bailiwick queries return `REFUSED` (`RCODE=5`, `AA=0`).

```sh
knot n run --userspace --tun --dns --dns-port 5354
```

### Exit Nodes & Subnet Routing

```sh
# Route default internet traffic through a peer advertising exit_node
knot w vpn exit core

# Restore split-tunnel direct internet routing
knot w vpn exit off
```

## L4 TCP & Unix Domain Socket Forwarding (`knot w tun`)

Forward TCP ports and **Unix domain sockets (`unix:/path.sock`)** over QUIC Stream `0x40` completely in userspace. Connections reuse the daemon's live NAT-punched QUIC session automatically, and local `.sock` files created by `knot w tun up` are unlinked cleanly on `SIGINT`/`SIGTERM`:

```sh
# Single-port shorthand: 127.0.0.1:5432 -> nova:127.0.0.1:5432
knot w tun up nova 5432

# Local-to-remote shorthand: 127.0.0.1:8080 -> nova:127.0.0.1:3000
knot w tun up nova 8080:3000

# Full explicit target: local_port:remote_host:remote_port
knot w tun up nova 5432:10.0.0.12:5432

# Unix-to-Unix socket tunnel (e.g. hexe, oslo, Postgres, Wayland/IPC)
knot w tun up nova unix:/tmp/nova-hexe.sock:unix:/run/user/1000/hexe/daemon.sock

# Local TCP port -> remote Unix domain socket
knot w tun up nova 8090:unix:/run/user/1000/app/api.sock

# Local Unix domain socket -> remote TCP port
knot w tun up nova unix:/tmp/nova-pg.sock:5432

# Forward to a named `knot.expose[...]` service
knot w tun up nova 8080:expose:api

# Reverse-forward (--reverse / -R): bind on nova and tunnel back to your local machine
knot w tun up --reverse nova 8080:3000
knot w tun up --reverse nova unix:/tmp/remote.sock:3000

# Session-bound local & reverse forwards tied to an interactive shell
knot nova --forward 5432 --expose 8080:3000

# Named tunnels configured in ~/.config/knot/init.lua
knot w tun ls
knot w tun up postgres
```

### Exposing Services (`knot w tun expose`)

Generate a ready-to-paste Lua snippet to advertise a local TCP port or Unix domain socket with tag-based access control:

```sh
knot w tun expose 8080 --as api --allow dev
knot w tun expose unix:/run/user/1000/hexe/daemon.sock --as hexe --allow dev
```

In `~/.config/knot/init.lua`:

```lua
knot.expose["api"]  = { port = 8080, allow = { "dev" } }
knot.expose["hexe"] = { socket = "/run/user/1000/hexe/daemon.sock", allow = { "dev" } }
```

> **SSRF & Socket Protections:** Remote TCP forwarding blocks unspecified (`0/8`), multicast/broadcast (`>=224`), and cloud metadata IPs (`169.254.0.0/16`, `100.100.100.200`). Remote Unix socket forwarding canonicalizes paths via deepest existing ancestor and blocks symlinks, `..` traversal, `knot.sock`, runtime dirs, `docker.sock`, `/run/containerd/`, `/run/systemd/`, `/run/dbus/`, `/run/user/*/bus|keyring|podman`, `/proc/`, `$SSH_AUTH_SOCK`, and abstract Unix sockets.

## Userspace SOCKS5 Proxy (`knot w proxy`)

Open a local SOCKS5 proxy tunneled over QUIC Stream `0x40` via any authorized peer:

```sh
# Shorthand: listens on 127.0.0.1:1080 via nova
knot w proxy nova

# Custom port shorthand: listens on 127.0.0.1:9050 via nova
knot w proxy nova 9050

# Explicit flag form
knot w proxy --via nova --socks5 127.0.0.1:1080

# Use with curl or any SOCKS5-aware app
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

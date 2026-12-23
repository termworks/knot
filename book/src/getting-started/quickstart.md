# Quick Start

Get a post-quantum mesh running across two (or more) machines in under two minutes.

## 1. Start the Daemon

### Option A: Two Machines on the Same LAN (or One with a Public IP)

On **Machine A** (`host-a`):

```sh
knot n run --userspace
```

### Option B: Machines Behind Separate NATs (Recommended)

On a small VPS with a public IP (`gate`, UDP port `7443` open):

```sh
knot n run --userspace --relay --listen 0.0.0.0:7443
```

Relay nodes assist with STUN discovery, ICE hole-punching, and blind E2E fallback bridging — they never allow interactive shell access (`RelayNoShellAccess`) and cannot decrypt peer-to-peer traffic.

## 2. Pair a Peer

On the inviter (`gate` or `host-a`):

```sh
# Mint a signed knot-invite/4 PQ one-time invite and copy it straight to clipboard
knot m invite --name laptop --group dev --relay gate:7443 --copy
```

`knot m invite` automatically detects your daemon's public STUN/relay address when `--addr` is omitted and embeds your mesh ID. Add `--qr` to render a terminal QR code, or `--for 3d` to make the peer's trust expire automatically after 3 days.

On **Machine B** (`laptop`):

```sh
# Start the local daemon
knot n run --userspace

# Join using the invite URI (prompts interactively for your local inbound host_cap,
# or pass --as/--allow/--yes for non-interactive sovereign consent)
knot m join 'knot://...' --as home --allow shell,exec,cp --yes
```

By default, policies are **one-way** (`role:admin -> *`): the inviter can connect to `laptop`, while `laptop` cannot connect back into the inviter unless explicitly allowed:

```sh
# Temporarily or permanently allow laptop back into your machine
knot m allow laptop host-a --cap shell,exec,cp --for 2h
```

## 3. Verify the Mesh

```sh
# Inspect owned & joined meshes and local host_cap ceilings
knot m net ls

# Inspect live PQ paths, meshes, bridged peers & latency
knot m ls

# Wide view with endpoints, tags, uptime & PQ pins
knot m ls -W

# NAT-aware PQ QUIC reachability probe across all peers
knot m ping
```

## 4. Use It Every Day

```sh
# Drop directly into a roaming interactive PQ shell on nova
knot nova
knot nova --resume                # reattach to detached PTY with lossless replay

# Run a command on nova (strict `--` separator)
knot nova -- uname -sm

# Parallel command across all peers
knot -1 -- uname -sm

# Parallel hardware/OS inventory across all peers
knot m facts

# Copy a file or directory with progress bar
knot p cp -r ./dist nova:/srv/dist

# Forward a remote port or Unix socket (or --reverse to expose a local port on nova)
knot w tun up nova 5432
knot w tun up --reverse nova 8080:3000
knot w tun up nova unix:/tmp/hexe.sock:unix:/run/user/1000/hexe/daemon.sock

# Open the interactive live TUI dashboard
knot m top
```

## 5. Multi-Mesh & Invisible Proxy Chaining (Optional)

Every machine keeps its own personal mesh (`self`) even after joining other meshes. If `tron` joins `core`'s mesh and invites `bob` into `tron`'s own mesh, `tron` can bridge `bob` to `core` without sharing rosters:

```sh
# On tron: expose bob (from `self`) to core (in mesh `core`)
knot m bridge add b1 --from core:core --to self:bob --allow shell,exec,cp

# On core: connect to bob transparently (or use explicit `tron/bob`)
knot bob -- uname -sm
```

See [Multi-Mesh Ownership & Invisible Proxy Chaining](../networking/multi-mesh-and-bridges.md) for `--mode e2e` blind hops, multi-hop chains, and sovereign `knot m cap`.

## 6. Temporary / Borrowed Machine (Zero Trace)

On your mesh:

```sh
knot m invite --name borrowed-pc --for 48h --copy
```

On the borrowed machine (no daemon setup needed, writes zero files to disk):

```sh
knot m join 'knot://...' --ephemeral
```

When you press `Ctrl+C` or 48 hours elapse, the session closes cleanly, removes its runtime socket, and every node in the mesh automatically rejects future connections.

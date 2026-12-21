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
# Mint a signed PQ one-time invite and copy it straight to clipboard
knot m invite --name laptop --tags dev --allow '*' --copy
```

`knot m invite` automatically detects your daemon's public STUN/relay address when `--addr` is omitted. Add `--qr` to render a terminal QR code, or `--for 3d` to make the peer's trust expire automatically after 3 days.

On **Machine B** (`laptop`):

```sh
# Start the local daemon
knot n run --userspace

# Join using the invite URI (reads from clipboard or stdin if omitted)
knot m join 'knot://...'
```

## 3. Verify the Mesh

```sh
# Inspect live PQ paths & latency
knot m ls

# Wide view with endpoints, tags, uptime & PQ pins
knot m ls -W

# NAT-aware PQ QUIC reachability probe across all peers
knot m ping
```

## 4. Use It Every Day

```sh
# Drop directly into an interactive shell on nova
knot nova

# Run a command on nova (strict `--` separator)
knot nova -- uname -sm

# Parallel command across all peers
knot -1 -- uname -sm

# Parallel hardware/OS inventory across all peers
knot m facts

# Copy a file or directory with progress bar
knot p cp -r ./dist nova:/srv/dist

# Forward a remote port or Unix socket
knot w tun up nova 5432
knot w tun up nova unix:/tmp/hexe.sock:unix:/run/user/1000/hexe/daemon.sock

# Open the interactive live TUI dashboard
knot m top
```

## 5. Temporary / Borrowed Machine (Zero Trace)

On your mesh:

```sh
knot m invite --name borrowed-pc --for 48h --copy
```

On the borrowed machine (no daemon setup needed, writes zero files to disk):

```sh
knot m join 'knot://...' --ephemeral
```

When you press `Ctrl+C` or 48 hours elapse, the session closes cleanly, removes its runtime socket, and every node in the mesh automatically rejects future connections.

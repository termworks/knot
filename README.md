# knot

A single-binary, **post-quantum pure-QUIC** zero-trust mesh, native shell-over-QUIC runner, split-tunnel L3 VPN, and pure byte-pipe broker written in **Zig** with embedded **Lua 5.4**.

---

## Highlights

- **Hybrid Post-Quantum Everywhere** — X-Wing (`MlKem768X25519`) key exchange, `ML-DSA-65 + Ed25519` dual signatures, `AES-256-GCM` QUIC data plane, `SHA3-256` / `HKDF-SHA3-256`, and MTU-safe 1150B UDP handshake chunking.
- **Multi-Mesh Ownership & Invisible Proxy Chaining** — Every PC owns its own personal mesh (`self`) while joining any number of independent isolated meshes (`knot m net`), sets sovereign per-mesh inbound ceilings (`knot m join --allow`, `knot m cap`), and can opt-in to invisible bastion or blind E2E proxy chains (`knot m bridge add`, `StreamKind.bridge = 0x60`) so `knot bob` or `knot tron/bob` traverses multi-hop meshes transparently without roster leakage.
- **Zero-Trust Mesh, Signed Policies & Ephemeral Access** — Decentralized gossiped `tw-roster/3` per mesh (`meshes/<mesh_id>/roster.lock`) with admin-signed NetBird-style directional policies & groups (`knot m allow`, `knot m policy`, `knot m group`), strict one-way default (`admin -> *`), optional encrypted `node.key` (`knot n key encrypt`), instant mesh-wide revocation, auto-expiring peer leases (`--for 3d`), and zero-trace RAM-only `knot m join --ephemeral`.
- **NAT Traversal, Blind Relays & Zero-Port Joins** — Unified UDP port `7443`, `libdice` STUN/ICE hole-punching, blind relay-assisted NAT-to-NAT initial join (`knot m invite --relay`), multi-relay failover, automatic `relay → direct` upgrades, and sleep/roam recovery.
- **Compact 4-Letter CLI + Direct Peers** — Only 4 single-letter pillars (`n` node, `m` mesh, `w` wire, `p` pipe) so no machine name ever collides (`knot nova`, `knot nova -- uname -sm`, `knot -1 -- uname -sm`).
- **Split-Tunnel L3 VPN, Unix Sockets & Pure Pipes** — Optional `knot0` TUN (`100.100.0.0/16`, opt-in `--dns`), TCP & `unix:/path.sock` tunnels (`knot w tun`), SOCKS5 (`knot w proxy`), Landlock QUIC byte pipes (`knot p open`), `knot p cp`, raw `knot p nc`, and zero-roster `knot p share`.
- **Live TUI & Completions** — Interactive `knot m top` dashboard with RTT sparklines, `knot n logs -f` stream, fuzzy peer matching, and dynamic `oslo`/`bash`/`zsh`/`fish` completions.

## knot vs SSH

| Feature | `knot` (QUIC v2) | `ssh` (TCP) |
| --- | --- | --- |
| **Transport & Multiplexing** | Pure QUIC v2 over UDP — independent streams with **zero head-of-line blocking** | Single TCP stream — one lost packet stalls all multiplexed shells, copies & tunnels |
| **Congestion & MTU** | Built-in **BBRv2**, smooth packet pacing & live **DPLPMTUD** MTU probing | Kernel TCP (typically CUBIC/Reno), bursty under loss |
| **Stream Prioritization** | **RFC 9218** urgency scheduling — interactive keystrokes preempt bulk `cp` & tunnels | None — bulk transfers compete FIFO with interactive typing |
| **Roaming & Reconnect** | **0-RTT** ticket resumption, CID migration, `NETLINK_ROUTE` instant Wi-Fi/5G switch & sleep/wake recovery | TCP session drops on IP change, NAT rebind, or laptop sleep |
| **Resumable PTY** | Built-in `--resume` with **1 MiB byte-exact replay ring** (no `tmux` required) | None (requires `tmux` / `screen` on the remote host) |
| **High-Latency Typing** | Termios-gated speculative local echo (`--predict`, never echoes passwords, `OSC 44200` overlay) | Remote echo only (or separate `mosh`, which breaks scrollback & OSCs) |
| **Runaway Output (`Ctrl-C`)** | High-priority signal path + server-side **output flood-shedding** | Must drain queued TCP buffers before prompt recovers |
| **Terminal Extensions** | Native custom OSC passthrough (`OSC 44401` cross-host drag-and-drop, `OSC 44503` link telemetry) | Basic ANSI/VT passthrough |
| **File Transfers** | **4x parallel striped** transfers (`>= 4 MiB`), parallel `-r`, incremental `-u`, `--resume` & JSON progress | Single-stream `scp` / `sftp` (requires external `rsync` for resume/delta) |
| **Pipes & Ad-Hoc Sharing** | Landlock-confined `knot p open`, raw `knot p nc`, zero-roster `--for` ephemeral `knot p share` | Manual shell quoting over `ssh host cmd` |
| **NAT Traversal & Relays** | Automatic STUN/ICE hole-punching, blind relays (`--relay`), **live `relay → direct` upgrade** & multipath failover | Requires open port 22, `ProxyJump` bastion, or external VPN |
| **Stealth & Attack Surface** | Shared-key **UDP cloak** + silent-drop (**0 bytes** replied to scanners/unauth peers) | Public TCP/22 banner visible to every scanner without external firewalling |
| **Cryptography** | **Hybrid Post-Quantum by default** — X-Wing (`ML-KEM-768+X25519`) + `ML-DSA-65+Ed25519` + AES-256-GCM + SHA3-256 | Classical auth (`Ed25519`/`RSA`); PQ key exchange opt-in on recent OpenSSH |
| **Trust & Access Control** | Signed `tw-roster/3` gossip, one-time invites, scoped ACLs (`shell`/`exec`/`cp`/`proxy`), `--for` leases, instant mesh revocation, RAM-only `--ephemeral` & sovereign per-mesh `host_cap` | Static `authorized_keys` per machine; manual revocation |
| **Multi-Mesh & Chaining** | Independent meshes (`knot m net`) + transparent bastion / blind E2E chains (`knot m bridge`, `knot tron/bob`) | Manual `ProxyJump` / `~/.ssh/config` plumbing |
| **Tunnels, UDP & VPN** | TCP & Unix forwards (`-R` reverse), unreliable **QUIC `DATAGRAM` UDP proxy**, SOCKS5, optional split-tunnel `knot0` L3 VPN & MagicDNS | TCP/Unix forwards & SOCKS5 (no native UDP proxy or L3 VPN) |
| **Fleet, TUI & Hooks** | Parallel fleet exec (`knot -1`), `knot m facts`, live `knot m top` TUI, embedded **Lua 5.4** config & event hooks | Single-host CLI (needs Ansible / `pssh` / external scripts) |
| **Ubiquity & Ecosystem** | Requires `knot` on both ends (single ~3.9 MB static musl binary) | Pre-installed everywhere; native `git` / `rsync` / IDE Remote support |

## Quick Start

```sh
# Start local daemon (no root required)
knot n run --userspace

# Mint a NAT-friendly PQ invite & copy to clipboard (or add --qr)
knot m invite --name laptop --group servers --relay gate:7443 --for 3d --copy

# Temporarily allow an invitee back into your machine (or manage group policies)
knot m allow laptop my-pc --cap shell,cp --for 2h
knot m policy ls

# Join another mesh with a sovereign local inbound cap (or zero-trace RAM-only)
knot m join 'knot://...' --as core --allow cp --yes
knot m cap core shell,exec,cp              # widen or tighten inbound cap anytime
knot m net ls                              # inspect owned & joined meshes

# Opt-in invisible proxy chaining across meshes (bastion hop or blind --mode e2e)
knot m bridge add b1 --from core:core --to self:bob --allow shell,exec,cp
knot bob -- uname -sm                      # transparent hop via tron -> bob!
knot tron/bob                              # explicit hop path (or srv1@core to disambiguate)

# Everyday usage
knot nova                                 # interactive PQ QUIC shell
knot nova -- uname -sm                    # run a command on nova
knot -1 -- uname -sm                      # parallel run across all peers
knot m facts                              # parallel fleet inventory table
knot p cp -r ./dist nova:/srv/dist        # recursive copy with progress bar
knot w tun up nova 5432                   # forward 127.0.0.1:5432 -> nova:5432
knot w tun up nova 2375:unix:/var/run/docker.sock
knot p nc nova unix:/run/user/1000/hexe/daemon.sock
knot p share serve 3000 --for 2h --qr     # zero-roster single-target PQ share
knot m top                                # live interactive TUI dashboard
```

## Build & Install

```sh
oslo make build                        # static musl binary -> zig-out/bin/knot
oslo make test                         # ReleaseSafe unit + live QUIC tests
nix build github:termworks/knot        # reproducible offline Nix package
```

## Documentation

The full guide and reference live in [`book/src/`](book/src/SUMMARY.md) (preview with `mdbook serve book --open`):

| Section | Covers |
| --- | --- |
| [Getting Started](book/src/getting-started/installation.md) | Static releases, Nix flake, Quick Start & 4-letter CLI ergonomics |
| [Security & Post-Quantum](book/src/security/post-quantum.md) | X-Wing + ML-DSA-65 stack, `IntroToken` v2, `tw-roster/3` signed policies, encrypted `node.key`, `--for` leases & `--ephemeral` |
| [Multi-Mesh & Bridges](book/src/networking/multi-mesh-and-bridges.md) | Independent meshes (`knot m net`), sovereign `host_cap` (`knot m cap`), bastion `0x60` & blind `--mode e2e` chaining (`knot m bridge`) |
| [Networking & VPN](book/src/networking/nat-and-relay.md) | STUN/ICE, blind relay rendezvous (`0xD2`), multi-relay failover, split-tunnel `knot0`, opt-in `--dns`, tunnels (`-R`) & SOCKS5 |
| [Fleet & Pure Pipes](book/src/fleet/shell-run-cp.md) | Direct `<peer>`, roaming PTY & OSC passthrough (`NO_OSC44XXX`), `-- <cmd>`, `p cp`, `p open` (`KNOT_PIPE_FD=3`), `p nc` & `p share` |
| [Live TUI & Logs](book/src/observability/top-and-events.md) | Interactive `knot m top` sparklines/hotkeys & `knot n logs -f` |
| [Config, RPC & NixOS](book/src/config/lua-config.md) | `init.lua`, hooks, `knot.sock` Lua RPC, dynamic completions & `nixos-module.nix` |
| [CLI Reference](book/src/reference/cli.md) | Complete 4-letter pillar & direct peer reference |

## License

MIT — see [LICENSE](LICENSE).

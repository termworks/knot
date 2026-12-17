# knot

A single-binary, **post-quantum pure-QUIC** zero-trust mesh, SSH-over-QUIC fleet runner, split-tunnel L3 VPN, and universal pipe broker written in **Zig** with embedded **Lua 5.4**.

---

## Highlights

- **Hybrid Post-Quantum Everywhere** — X-Wing (`MlKem768X25519`) key exchange, `ML-DSA-65 + Ed25519` dual signatures, `AES-256-GCM` QUIC data plane, `SHA3-256` / `HKDF-SHA3-256`, and MTU-safe 1150B UDP handshake chunking.
- **Zero-Trust Mesh & Ephemeral Access** — Decentralized gossiped `tw-roster/2`, instant mesh-wide revocation, auto-expiring peer leases (`--for 3d`), compact PQ `--qr`/`--copy` invites, and zero-trace RAM-only `knot join --ephemeral`.
- **NAT Traversal & Blind Relays** — Unified UDP port `7443`, `libdice` STUN/ICE hole-punching, blind E2E relay fallback with automatic `relay → direct` upgrades, and sleep/roam recovery.
- **SSH-over-QUIC, Fleet & Universal Pipes** — Direct peer shorthand (`knot nova`), parallel `knot run --all`, formatted `knot facts --all`, `knot cp` (`-r`, progress bar, `-` stdio), and Landlock-sandboxed QUIC tool pipes (`KNOT_PIPE_FD=3`).
- **Split-Tunnel L3 VPN, Unix Sockets & L4 Proxies** — Optional `knot0` TUN (`100.100.0.0/16`, configurable `--cidr`, zero DNS touching unless `--dns` is opted in), TCP & `unix:/path.sock` tunnels (`knot tun up`), raw `knot nc`, zero-roster `knot share`, and userspace SOCKS5 (`knot proxy nova`).
- **Everyday CLI & Live TUI** — Interactive `knot top` dashboard with RTT sparklines, `knot events -f` log stream, fuzzy peer matching, and dynamic `oslo`/`bash`/`zsh`/`fish` completions.

## Quick Start

```sh
# Start local daemon (no root required)
knot daemon --userspace

# Mint a 3-day PQ invite & copy to clipboard (or add --qr)
knot invite --name laptop --for 3d --copy

# Join on another machine (permanent or zero-trace RAM-only)
knot join 'knot://...' --ephemeral

# Everyday usage
knot nova                              # interactive PQ QUIC shell
knot facts --all                       # parallel fleet inventory table
knot cp -r ./dist nova:/srv/dist       # recursive copy with progress bar
knot tun up nova 5432                  # forward 127.0.0.1:5432 -> nova:5432
knot tun up nova 2375:unix:/var/run/docker.sock
knot nc nova unix:/run/user/1000/hexe/daemon.sock
knot share 3000 --for 2h --qr          # zero-roster single-target PQ share
knot top                               # live interactive TUI dashboard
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
| [Getting Started](book/src/getting-started/installation.md) | Static releases, Nix flake, Quick Start & everyday CLI shortcuts |
| [Security & Post-Quantum](book/src/security/post-quantum.md) | X-Wing + ML-DSA-65 stack, `tw-roster/2`, ACLs, `--for` leases & `--ephemeral` |
| [Networking & VPN](book/src/networking/nat-and-relay.md) | STUN/ICE, blind relays, split-tunnel `knot0`, opt-in `--dns`, tunnels & SOCKS5 |
| [Fleet & Universal Pipes](book/src/fleet/ssh-run-cp.md) | SSH-over-QUIC, parallel `run`, `facts`, `cp`, `KNOT_PIPE_FD=3` & Landlock |
| [Live TUI & Events](book/src/observability/top-and-events.md) | Interactive `knot top` sparklines/hotkeys & `knot events -f` |
| [Config, RPC & NixOS](book/src/config/lua-config.md) | `init.lua`, hooks, `knot.sock` Lua RPC, dynamic completions & `nixos-module.nix` |
| [CLI Reference](book/src/reference/cli.md) | Every command, alias, flag & environment variable |

## License

MIT — see [LICENSE](LICENSE).

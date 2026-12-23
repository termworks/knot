# knot

**knot** is a single-binary, pure-QUIC, post-quantum zero-trust mesh, native shell-over-QUIC fleet runner, split-tunnel L3 VPN, and universal tool pipe broker written in Zig.

One static musl binary, one unified UDP port (`7443`), zero control plane servers, zero mandatory root privileges, and zero DNS hijacking.

## Core Pillars

| Pillar | What `knot` gives you |
|---|---|
| **Hybrid Post-Quantum Mesh** | X-Wing (`MlKem768X25519`) key exchange, `ML-DSA-65 + Ed25519` mutual authentication, `AES-256-GCM` QUIC transport, `SHA3-256` / `HKDF-SHA3-256`, and MTU-safe 1150B UDP handshake chunking. |
| **Multi-Mesh & Invisible Proxy Chaining** | Every node owns its own personal mesh (`self`) and can join additional independent meshes (`knot m net`) with sovereign per-mesh `host_cap` ceilings (`knot m cap`) and opt-in bastion (`0x60`) or blind E2E (`--mode e2e`) proxy chains (`knot m bridge`) with zero cross-mesh roster leakage. |
| **Zero-Trust Decentralized Roster** | Append-only `tw-roster/3` dual-signed peer attestations and directional group policies isolated per `mesh_id` and gossiped peer-to-peer over QUIC Stream 0. No central coordination server, strict one-way default (`admin -> *`), instant mesh-wide revocation, and signed auto-expiring peer leases (`--for 3d`). |
| **Zero-Trace Guest Access** | `knot m join --ephemeral` runs entirely in RAM with a throwaway identity, writes zero files to disk, auto-disconnects when its lease expires, and deletes its runtime socket on exit. |
| **NAT Traversal & Blind Relays** | Automatic `libdice` STUN/ICE hole-punching, blind E2E-encrypted QUIC relay fallback with automatic `relay → direct` upgrade, sleep/wake & Wi-Fi roam recovery, and `libflux` HTTP/3 fallback. |
| **Shell-over-QUIC & Fleet Ops** | Direct peer shorthand (`knot nova`), remote exec (`knot nova -- <cmd>`), parallel fleet exec (`knot -- <cmd>`), formatted `knot m facts`, and `knot p cp` with `-r` recursion, progress bars, and `-` stdio streaming. |
| **Split-Tunnel L3 VPN & L4 Proxies** | Optional `knot0` TUN interface (`100.100.0.0/16` by default, configurable `--cidr`), strictly opt-in `--dns` MagicDNS (never touches system DNS by default), L4 TCP/Unix forwards (`knot w tun up nova 5432`), and SOCKS5 (`knot w proxy nova`). |
| **Universal QUIC Pipes** | Authenticated, Landlock-sandboxed full-duplex QUIC streams (`0x20`) via `knot p open`, raw streams (`knot p nc`), zero-roster shares (`knot p share`), and `KNOT_PIPE_FD=3` / `stdio` for sibling tools. |
| **Everyday CLI & Live TUI** | 4 single-letter pillars (`n`, `m`, `w`, `p`), interactive `knot m top` dashboard with RTT sparklines, `knot n logs -f` event streaming, `--qr` / `--copy` invites, fuzzy peer matching, and dynamic `oslo`/`bash`/`zsh`/`fish` completions. |

## Architecture at a Glance

```text
                ┌────────────────────────────────────────────────────┐
                │                 knot daemon (UDP 7443)             │
                ├────────────────────────────────────────────────────┤
  CLI / Lua IPC │  knot.sock  ──►  EventLog · RPC · Stream Bridge    │
  (4B-len JSON) │                                                    │
                ├──────────────┬──────────────┬───────────┬──────────┤
  Multiplexed   │ Stream 0x00  │ Stream 0x10  │ Stream    │ Datagram │
  PQ QUIC       │ Roster/Ads   │ Shell/PTY/cp │ 0x20 Pipe │ 0x01 VPN │
  (AES-256-GCM) │ (per mesh)   │              │ 0x40 TCP  │ (knot0)  │
                │              │              │ 0x50 Rel. │          │
                │              │              │ 0x60 Brg. │          │
                ├──────────────┴──────────────┴───────────┴──────────┤
  Handshake     │  X-Wing (ML-KEM-768+X25519) + ML-DSA-65+Ed25519    │
  + NAT Layer   │  1150B UDP Chunking · libdice STUN/ICE · Blind Rel │
                └────────────────────────────────────────────────────┘
```

## Design Principles

1. **Zero external control plane**: Your own peers and optional self-hosted `--relay` node form the entire network.
2. **Post-quantum everywhere**: Every handshake, invite pin, roster attestation, and QUIC data packet is protected against both classical and quantum adversaries.
3. **Pure pipes, no app logic in the transport**: `knot` provides authenticated, sandboxed QUIC byte pipes (`KNOT_PIPE_FD=3`); sibling tools own their own sync or RPC protocols.
4. **Never surprise the OS**: Runs unprivileged in `--userspace` mode by default, split-tunnels only `100.100.0.0/16` when `--tun` is enabled, and never modifies system DNS unless `--dns` is explicitly opted in.

# Internet-Facing & Relay Hardening (`gate`)

When running `knot` on a publicly reachable server (such as a `--relay` gate listening on UDP `7443`), `knot` enforces defense-in-depth at the network, cryptographic, roster, stream, and OS layers.

## 1. UDP Ingress, Anti-Amplification & Anti-Replay

Every packet entering UDP `7443` passes through strict pre-authentication gates before any expensive post-quantum cryptography executes:

- **Global + per-IP token-bucket rate limiting**: global rate limiters (`40/s` handshakes, `256/s` fragments, `60/s` STUN) paired with 256-entry per-IP LRU buckets throttle floods even across rotating botnet IPs. Loopback (`127.0.0.1`) buckets key by `(ip, port)` so one relayed peer cannot starve another.
- **Source-bound handshake chunk reassembly**: `HandshakeReassembler` keys fragment slots by `(src_ip, src_port, msg_id)` with a per-IP cap (`2` slots), global cap (`64` slots), monotonic expiry, and lowest-progress eviction so incomplete floods cannot evict nearly-complete legitimate handshakes.
- **1-RTT packet & frame guard (`feedPacketSafe`)**: enforces a 64-bit sliding anti-replay window per QUIC session, validates decrypted QUIC frames before feeding `libfast` (rejecting `ACK.largest_acknowledged > u32::MAX`, capping per-connection streams at `128` and out-of-order chunks at `256`, and rejecting duplicate chunk offsets or receive-window overflows), restricts `peer_address` migration to strictly newer authenticated packet numbers, disconnects sessions before 32-bit packet-number exhaustion (`2^30`), and gates stream reads on non-blocking send windows (`streamWritableBytes`) so a stalled peer can never block the event loop.
- **Signed handshake timestamps & post-auth replay cache**: `ClientHello` includes a signed 8-byte `client_ts` enforced within `±60s` using overflow-safe subtraction before ML-DSA-65 verification. The 1024-entry, 180-second SHA3-256 `ReplayCache` is populated only **after** signature and trust/invite verification, defeating both replay and unauthenticated cache-flush attacks.
- **Zero-amplification silent drops**: unauthenticated, untrusted, malformed, stale, undersized-fragment, or unknown-`invite_id` `ClientHello` packets are dropped before ML-DSA-65 verification, X-Wing encapsulation, or ML-DSA-65 signing — emitting **0 bytes** back to spoofed source IPs.
- **Client `dialExpected()` & `ShareClient` trust pinning**: outbound peer dials bind `expected_did`, verify `ServerHello` against the trusted roster and fail-closed ML-DSA-65 pins (`matchesPqPub` returns `false` if unpinned), and silently ignore rogue/spoofed `ServerHello` packets.
- **ICE/STUN hardening**: unauthenticated RFC 5389 STUN Binding Responses are restricted to `.relay` nodes; discovery responses must come from the probed endpoint; ICE connectivity checks and responses require valid `MESSAGE-INTEGRITY` HMACs and source-address verification, drop unsolicited `ice_answer` signals without a matching recent `ice_offer`, strip ICE `pwd` from relay `lookup` responses, cap per-punch candidates (`16`) and checks (`32`), and reject unspecified, link-local/metadata (`169.254/16`), multicast, and remote loopback addresses.

## 2. Blind Relay Isolation (`role = "relay"`)

Running `knot n run --relay` (or `services.knot.role = "relay"` on NixOS) hardens the node into a strict blind relay:

- **No shell, exec, cp, pipe, or bridge**: inbound `0x10` (shell/exec/cp), `0x20` (pipe), and `0x60` (bridge hop) streams are rejected immediately.
- **Bridge hop hardening (`0x60`)**: non-relay nodes enforce `MAX_BRIDGE_HOPS = 4`, `visited` DID loop immunity, `MAX_BRIDGE_STREAMS = 64` (`8` per peer), first-frame inner capability pinning (a `cp`-only bridge inspects the first `0x10` frame byte and kills `req_pty`/`req_exec` escalation; `0x20` inspects `"tool"`), non-blocking `streamWritableBytes` splicing, 10s handshake / 300s idle timeouts, instant stream teardown on `knot m bridge rm` / expiry / revocation, and dual-signed 60s `IntroToken` verification for `--mode e2e` blind hops with zero roster leakage.
- **No L3 TUN / MagicDNS / Exit Node**: `--relay` forces `vpn.enable = false`, `vpn.dns_enable = false`, `vpn.exit_node = false`, and drops all `0x01` VPN datagrams.
- **No arbitrary L4 TCP/Unix proxy**: even when `knot.expose` services are configured, a relay refuses `kind == "tcp"` and `kind == "unix"` proxy headers — only named `expose` entries matching `allow_tags` are permitted.
- **Circuit & signaling caps**: bounded total streams (`128`), per-peer streams (`16`), per-target bridges (`8`), 120s idle timeout, 64 KiB per-tick drain budget, bounded `pending_signals` (per-target `16`, per-sender `16`, 30s TTL), 300s `records` TTL, per-sender `ice_offer` cooldown, loopback tunnel source-port validation, and automatic purge of revoked peers.
- **Bounded roster authority**: relays added by an admin have zero roster write authority; a relay that bootstrapped a mesh can only enroll/revoke `.peer` roles and can never grant or revoke `.admin`. Non-admin peer self-updates are sequence-isolated (`seq <= 2^52`), compacted in-place, and cannot block revocations or poison `next_seq`; `mergeJsonScoped` applies revocations before delegations.

## 3. Fail-Closed ACLs, Proxy, Pipes & VPN

- **Fail-closed directional policies, host caps & per-peer stream caps**: every stream and VPN datagram handler evaluates `tw-roster/3` signed directional policies (strict one-way `admin -> *` default, admin-only policy writes, automatic reaping of detached PTYs when `"shell"` is revoked/expired) intersected with tighten-only local `knot.acl` caps, rejects typos in `knot.acl` `match` keys, `node.role`, or legacy `"ssh"`/`"sftp"` capability names, fails closed on empty `match = {}` unless `match = { any = true }`, and enforces per-peer caps (`8` shell, `8` pipe, `16` proxy), 10s header/request timeouts, and 300s idle timeouts.
- **Self-takeover, symlink & SSRF prevention**: `isForbiddenUnixTarget` canonicalizes paths via deepest-existing-ancestor resolution (`canonicalizePathWithAncestor`) and rejects symlinks, `..` traversal, `knot.sock`, runtime directories, `/var/run/docker.sock`, `/run/containerd/`, `/run/systemd/`, `/run/dbus/`, `/run/user/*/bus|keyring|podman`, `/proc/`, `$SSH_AUTH_SOCK`, Linux abstract Unix sockets (`\0`), and cloud metadata (`169.254.0.0/16`, `100.100.100.200`). Outbound TCP/Unix proxy connects use non-blocking sockets with a 500ms connect timeout and bounded non-blocking writes.
- **Hardened exec/PTY & file copy (`knot p cp`)**: remote exec/PTY uses `O_CLOEXEC` `/dev/ptmx` (`TIOCGPTN`), `setpgid`/`setsid`, FD sweeping, capability dropping, secret env stripping, and checked `chdir`. `isForbiddenCpPath` resolves deepest existing ancestors to block `..` traversal through nonexistent parents into `knot`'s state/config/data/runtime directories (`node.key`, `invites.json`, `roster.lock`, `init.lua`, `plugin/`), symlinks, and `/proc`/`/sys`/`/dev`; mode bits are masked to `& 0o777` (no SUID/SGID), uploads are capped at 4 GiB, downloads use `O_NOFOLLOW` regular-file reads (`S_ISREG`), and `cp -r` validates relative paths without symlinks.
- **Direct kernel Landlock, clean env & Lua isolation**: remote `args` are rejected unless `allow_args = true` is explicitly set in `init.lua`. Sandboxed pipe children apply direct Linux Landlock ABI v1–v6 syscalls (filesystem + `TRUNCATE`/`IOCTL_DEV`, TCP bind/connect denial on ABI >= 4, signal & abstract-socket scoping on ABI >= 6, and individual `/dev/null`/`/dev/urandom`/`/dev/zero` file rules without exposing `/dev/pts`), clear inherited env (`clearenv`), sweep FDs via `close_range`, set `PR_SET_PDEATHSIG(SIGKILL)`, `RLIMIT_CORE=0`, `RLIMIT_FSIZE=64MiB`, drop all capabilities, and abort (`exit 126`) if Landlock setup fails. Lua config files verify ownership/non-group-writable permissions, remove `_G.debug` and `package.loadlib`, and enforce a `100,000`-instruction hook limit.
- **VPN strict LPM RPF, IPv4 validation & MagicDNS**: inbound IPv4 datagrams require `IHL == 5` (no IP options), valid `total_len`, `TTL > 0`, strict longest-prefix-match RPF against the authenticated peer's route, bounce-loop dropping, and explicit `exit_node` or `vpn.subnets` authorization for forwarding; peer `/32` routes must fall inside the local overlay CIDR without duplicates, and advertised subnets overlapping reserved/CGNAT/overlay ranges are rejected. `CAP_NET_ADMIN` is dropped unconditionally after TUN setup (even on failure). MagicDNS returns `REFUSED` (`RCODE=5`, `AA=0`) for out-of-bailiwick queries.
- **Local IPC privilege separation & secret hygiene**: `knot.sock` binds under a strict `umask` (`0600` in `--userspace`, `0660` in `--system` for `knot` group access), enforces `SO_PEERCRED` unconditionally, restricts mutating `admin.*` and `vpn.*` RPCs to the daemon UID or `root`, restricts `stream.open` to `.shell`/`.pipe`/`.proxy`, sets 2s socket timeouts, creates `node.key` / `invites.json` / `roster.lock` / `init.lua` atomically at `0600` (refusing symlinks, with optional `knot-key/2` Argon2id + AES-256-GCM encryption at rest via `knot n key encrypt`), zeroes secret key material (`NodeIdentity.seed`, KEM secrets, URIs), and supports `KNOT_INVITE_URI` / `KNOT_SHARE_URI` / `--key-fd N` or `-` stdin to avoid leaking tokens in `argv`.

## 4. Recommended NixOS `gate` Configuration

```nix
services.knot = {
  enable = true;
  package = inputs.knot.packages.${pkgs.system}.default;
  nodeName = "gate";
  role = "relay";
  port = 7443;
  openFirewall = true;
  # vpn.enable automatically defaults to false for role = "relay"
};
```

`services.knot` validates `vpn.cidr`, `vpn.interface`, and `vpn.dns.domain` via NixOS assertions, runs under a dedicated unprivileged `knot:knot` system user with `UMask=0077`, `StateDirectoryMode=0700`, `RuntimeDirectoryMode=0750` (allowing `knot` group status/stream CLI access while restricting `admin.*` and `vpn.*` RPCs to the daemon UID or `root`), empty `CapabilityBoundingSet=` on relays (and unconditional capability drop after TUN setup on VPN peers), `IPAddressDeny=link-local multicast` on relays, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateDevices=true` (when VPN is disabled), `MemoryDenyWriteExecute=true`, `RestrictAddressFamilies`, `SystemCallFilter`, and `MemoryMax=256M`.

## 5. Auditing a Live Node

Run `knot n doctor` (or `knot n doctor --system`) to verify key/socket/config ownership and permissions (audited before Lua config loads), Landlock availability, `auto_trust` status, ACL rules, `allow_args` / `landlock = false` tools, wildcard exposes, exit-node status, unpinned/expired peers, and active invites:

```sh
knot n doctor --system
```

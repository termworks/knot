# Internet-Facing & Relay Hardening (`gate`)

When running `knot` on a publicly reachable server (such as a `--relay` gate listening on UDP `7443`), `knot` enforces defense-in-depth at the network, cryptographic, roster, stream, and OS layers.

## 1. UDP Ingress, Anti-Amplification & Anti-Replay

Every packet entering UDP `7443` passes through strict pre-authentication gates before any expensive post-quantum cryptography executes:

- **Global + per-IP token-bucket rate limiting**: global rate limiters (`40/s` handshakes, `256/s` fragments, `60/s` STUN) paired with 256-entry per-IP LRU buckets throttle floods even across rotating botnet IPs. Loopback (`127.0.0.1`) buckets key by `(ip, port)` so one relayed peer cannot starve another.
- **Source-bound handshake chunk reassembly**: `HandshakeReassembler` keys fragment slots by `(src_ip, src_port, msg_id)` with a per-IP cap (`2` slots), global cap (`64` slots), monotonic expiry, and lowest-progress eviction so incomplete floods cannot evict nearly-complete legitimate handshakes.
- **Signed handshake timestamps & post-auth replay cache**: `ClientHello` includes a signed 8-byte `client_ts` enforced within `±60s` before ML-DSA-65 verification. The 1024-entry, 180-second SHA3-256 `ReplayCache` is populated only **after** signature and trust/invite verification, defeating both replay and unauthenticated cache-flush attacks.
- **Zero-amplification silent drops**: unauthenticated, untrusted, malformed, stale, or unknown-`invite_id` `ClientHello` packets are dropped before ML-DSA-65 verification, X-Wing encapsulation, or ML-DSA-65 signing — emitting **0 bytes** back to spoofed source IPs.
- **Client `dial()` & `ShareClient` trust pinning**: outbound dials verify `ServerHello` against the trusted roster and fail-closed ML-DSA-65 pins (`matchesPqPub` returns `false` if unpinned) and silently ignore rogue/spoofed `ServerHello` packets so off-path attackers cannot abort dialing.
- **ICE/STUN hardening**: unauthenticated RFC 5389 STUN Binding Responses are restricted to `.relay` nodes; discovery responses must come from the probed endpoint; ICE connectivity checks require valid `MESSAGE-INTEGRITY` HMACs, cap per-punch candidates (`16`) and checks (`32`), and reject unspecified, link-local/metadata (`169.254/16`), multicast, and remote loopback addresses.

## 2. Blind Relay Isolation (`role = "relay"`)

Running `knot n run --relay` (or `services.knot.role = "relay"` on NixOS) hardens the node into a strict blind relay:

- **No shell, exec, cp, or pipe**: inbound `0x10` (SSH/exec/cp) and `0x20` (pipe) streams are rejected immediately.
- **No L3 TUN / MagicDNS / Exit Node**: `--relay` forces `vpn.enable = false`, `vpn.dns_enable = false`, `vpn.exit_node = false`, and drops all `0x01` VPN datagrams.
- **No arbitrary L4 TCP/Unix proxy**: even when `knot.expose` services are configured, a relay refuses `kind == "tcp"` and `kind == "unix"` proxy headers — only named `expose` entries matching `allow_tags` are permitted.
- **Circuit & signaling caps**: bounded total streams (`128`), per-peer streams (`16`), per-target bridges (`8`), 120s idle timeout, 64 KiB per-tick drain budget, bounded `pending_signals` (per-target `16`, per-sender `16`, 30s TTL), 300s `records` TTL, per-sender `ice_offer` cooldown, loopback tunnel source-port validation, and automatic purge of revoked peers.
- **Bounded roster authority**: relays added by an admin have zero roster write authority; a relay that bootstrapped a mesh can only enroll/revoke `.peer` roles and can never grant or revoke `.admin`. Non-admin peer self-updates are sequence-isolated (`seq <= 2^52`), compacted in-place, and cannot block revocations or poison `next_seq`; `mergeJsonScoped` applies revocations before delegations.

## 3. Fail-Closed ACLs, Proxy, Pipes & VPN

- **Fail-closed authorization & per-peer stream caps**: every stream and VPN datagram handler requires an active, trusted roster entry (`findPeerByDid(...) orelse return error.AccessDenied`), with per-peer caps (`8` SSH, `8` pipe, `16` proxy), 10s header/request timeouts, and 300s idle timeouts.
- **Self-takeover, symlink & SSRF prevention**: `isForbiddenUnixTarget` rejects symlinks and canonicalizes paths via `realpath`, blocking `knot.sock`, runtime directories, `/var/run/docker.sock`, `/run/dbus/`, `/proc/`, `$SSH_AUTH_SOCK`, Linux abstract Unix sockets (`\0`), and cloud metadata (`169.254.0.0/16`). Outbound TCP/Unix proxy connects use non-blocking sockets with a 500ms connect timeout and bounded non-blocking writes.
- **File copy (`knot p cp`)**: `isForbiddenSftpPath` blocks reads/writes to `knot`'s state/config/runtime directories (`node.key`, `invites.json`, `roster.lock`, `init.lua`, `plugin/`), symlinks, and `/proc`/`/sys`/`/dev`; mode bits are masked to `& 0o777` (no SUID/SGID), uploads are capped at 32 MiB, downloads require regular files (`S_ISREG`), and `cp -r` passes remote directories via `req.cd` with strict relative-path validation.
- **Universal pipes, clean env & fail-closed Landlock**: remote `args` are rejected unless `allow_args = true` is explicitly set in `init.lua`. Sandboxed pipe children clear inherited environment variables (`clearenv`) down to a safe allowlist, sweep open FDs via `close_range`, drop ambient capabilities (`PR_CAP_AMBIENT_CLEAR_ALL`), and abort (`exit 126`) if Landlock setup fails. Lua lifecycle hooks enforce a `100,000`-instruction limit.
- **VPN strict LPM RPF & MagicDNS**: inbound IPv4 datagrams are verified by strict longest-prefix-match against the authenticated peer's route (exit nodes cannot spoof another peer's `/32`), drop spoofed local IPs and unauthorized forwarding, and reject any advertised peer subnet overlapping `0/8`, `127/8`, `169.254/16`, `100.64/10`, `224/4`, `240/4`, or the local overlay CIDR. MagicDNS returns `REFUSED` (`RCODE=5`, `AA=0`) for out-of-bailiwick queries.
- **Local IPC & secret hygiene**: `knot.sock` binds under a strict `umask` (`0600` in `--userspace`, `0660` in `--system` for `knot` group access via `admin.invite` RPC), enforces `SO_PEERCRED` unconditionally, sets 2s socket timeouts, creates `node.key` / `invites.json` / `roster.lock` / `init.lua` atomically at `0600`, zeroes secret key material (`NodeIdentity.seed`, KEM secrets, URIs), and supports `KNOT_INVITE_URI` / `KNOT_SHARE_URI` or `-` stdin to avoid leaking tokens in `argv`.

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

`services.knot` runs under a dedicated unprivileged `knot:knot` system user with `UMask=0077`, `StateDirectoryMode=0700`, `RuntimeDirectoryMode=0750` (allowing `knot` group CLI/RPC access without `sudo`), empty `CapabilityBoundingSet=` on relays (and immediate ambient cap drop after TUN setup on VPN peers), `IPAddressDeny=link-local` on relays, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateDevices=true` (when VPN is disabled), `MemoryDenyWriteExecute=true`, `RestrictAddressFamilies`, `SystemCallFilter`, and `MemoryMax=256M`.

## 5. Auditing a Live Node

Run `knot n doctor` (or `knot n doctor --system`) to verify key/socket/config ownership and permissions, Landlock availability, `auto_trust` status, ACL rules, `allow_args` / `landlock = false` tools, wildcard exposes, exit-node status, unpinned/expired peers, and active invites:

```sh
knot n doctor --system
```

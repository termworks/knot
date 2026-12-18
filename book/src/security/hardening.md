# Internet-Facing & Relay Hardening (`gate`)

When running `knot` on a publicly reachable server (such as a `--relay` gate listening on UDP `7443`), `knot` enforces defense-in-depth at the network, cryptographic, roster, stream, and OS layers.

## 1. UDP Ingress, Anti-Amplification & Anti-Replay

Every packet entering UDP `7443` passes through strict pre-authentication gates before any expensive post-quantum cryptography executes:

- **Per-IP token-bucket rate limiting**: separate bounded buckets (256-entry LRU, zero heap allocation) throttle handshakes, invite redemptions, rejection replies, and STUN responses per source IP.
- **Source-bound handshake chunk reassembly**: `HandshakeReassembler` keys fragment slots by `(src_ip, src_port, msg_id)` with a per-IP cap (`2` slots) and global cap (`64` slots), eliminating cross-IP reflection and handshake starvation.
- **Zero-amplification silent drops**: unauthenticated, untrusted, malformed, or invalid-invite `ClientHello` packets are dropped before ML-DSA-65 verification, X-Wing encapsulation, or ML-DSA-65 signing — emitting **0 bytes** back to spoofed source IPs.
- **Replay cache**: a 256-entry 60-second SHA3-256 replay window drops replayed `ClientHello` packets before signature verification or session replacement.
- **Client `dial()` trust pinning**: outbound dials verify `ServerHello` against the trusted roster and fail-closed ML-DSA-65 pins (`matchesPqPub` returns `false` if unpinned).
- **ICE/STUN hardening**: ICE connectivity checks require valid `MESSAGE-INTEGRITY` HMACs, cap per-punch candidates (`16`) and checks (`32`), and reject unspecified, link-local/metadata (`169.254/16`), multicast, and remote loopback candidates.

## 2. Blind Relay Isolation (`role = "relay"`)

Running `knot n run --relay` (or `services.knot.role = "relay"` on NixOS) hardens the node into a strict blind relay:

- **No shell, exec, cp, or pipe**: inbound `0x10` (SSH/exec/cp) and `0x20` (pipe) streams are rejected immediately.
- **No L3 TUN / MagicDNS / Exit Node**: `--relay` forces `vpn.enable = false`, `vpn.dns_enable = false`, `vpn.exit_node = false`, and drops all `0x01` VPN datagrams.
- **No arbitrary L4 TCP/Unix proxy**: even when `knot.expose` services are configured, a relay refuses `kind == "tcp"` and `kind == "unix"` proxy headers — only named `expose` entries matching `allow_tags` are permitted.
- **Circuit & signaling caps**: bounded total streams (`128`), per-peer streams (`16`), 120s idle timeout, 64 KiB per-tick drain budget, bounded `pending_signals` (30s TTL) and `records`, no self-bridging, and automatic purge of revoked peers.
- **Bounded roster authority**: relays added by an admin have zero roster write authority; a relay that bootstrapped a mesh can only enroll/revoke `.peer` roles and can never grant or revoke `.admin`.

## 3. Fail-Closed ACLs, Proxy, Pipes & VPN

- **Fail-closed authorization**: every stream and VPN datagram handler requires an active, trusted roster entry (`findPeerByDid(...) orelse return error.AccessDenied`).
- **Self-takeover & SSRF prevention**: `knot.sock`, runtime directories, Linux abstract Unix sockets (`\0`), and cloud metadata (`169.254.0.0/16`) are blocked from remote L4 forwarding; outbound TCP/Unix proxy connects use non-blocking sockets with a 1.5s timeout.
- **File copy (`knot p cp`)**: mode bits are masked to `& 0o777` (no SUID/SGID), uploads are capped at 128 MiB, downloads require regular files (`S_ISREG`), and `cp -r` passes remote directories via `req.cd` with strict relative-path validation.
- **Universal pipes & fail-closed Landlock**: remote `args` are rejected unless `allow_args = true` is explicitly set in `init.lua`; when `sandbox.landlock = true`, failure to probe Landlock ABI, set `PR_SET_NO_NEW_PRIVS`, or apply rules aborts child execution (`exit 126`) rather than falling back unsandboxed.
- **VPN cryptokey anti-spoofing**: inbound IPv4 datagrams are verified against the authenticated peer's overlay IP or authorized subnet routes; catch-all (`< /8`), loopback, link-local, multicast, and overlay-hijacking peer `subnets` are rejected.
- **Local IPC & secret hygiene**: `knot.sock` binds under `umask(0077)` with strict `0600` mode, enforces `SO_PEERCRED` unconditionally (including under UID 0), sets 2s socket timeouts against slowloris, creates `node.key` / `invites.json` / `roster.lock` atomically with `O_CREAT|O_EXCL|O_NOFOLLOW` at `0600`, and calls `std.crypto.secureZero` on secret key material.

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

`services.knot` runs under a dedicated unprivileged `knot:knot` system user with `UMask=0077`, `RuntimeDirectoryMode=0700`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateDevices=true` (when VPN is disabled), `MemoryDenyWriteExecute=true`, `RestrictAddressFamilies`, `SystemCallFilter`, and `MemoryMax=256M`.

## 5. Auditing a Live Node

Run `knot n doctor` (or `knot n doctor --system`) to verify key/socket permissions (`0600`/`0700`), Landlock availability, `auto_trust` status, ACL rules, unpinned/expired peers, and active invites:

```sh
knot n doctor --system
```

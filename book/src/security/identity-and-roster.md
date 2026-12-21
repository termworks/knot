# Identity, Signed Roster & Zero-Trust ACLs

`knot` replaces central coordination servers and certificate authorities with deterministic cryptographic node identities and a gossiped, append-only signed roster.

## Deterministic Hybrid Node Identity

Each permanent node stores a single 32-byte random seed in `~/.local/state/knot/node.key` (mode `0600`, or `/var/lib/knot/node.key` in `--system` mode). From that single seed, `knot` deterministically derives:

1. **Ed25519 keypair** (`did:key:z6Mk...` via `libself`).
2. **ML-DSA-65 keypair**: `mldsa_seed = SHA3-256("knot-mldsa65-seed/1\n" || seed)`.
3. **SHA3-256 PQ Identity Pin (`pq_pin`)**: `SHA3-256("knot-pq-id/1\n" || ed25519_pub || mldsa65_pub)` (43-char base64url string shown in `knot n status` and `knot m ls -W`).
4. **Deterministic Overlay IPs**:
   - IPv4 derived from the node public key inside the configured overlay CIDR (default `100.100.0.0/16`).
   - IPv6 ULA (`fd7a:115c:a1e0:<node_id>::1`).

Inspect your identity at any time:

```sh
knot n status
knot n status --json
```

## Signed Roster (`tw-roster/2`)

Every peer relationship is recorded as a cryptographically signed attestation in `~/.local/state/knot/roster.lock`:

- Each attestation carries `seq`, `ts`, `action` (`trust`, `update`, or `revoke`), `issuer_did`, `issuer_pq_pub`, `subject_did`, `subject_pq_pub`, `name`, `role` (`peer`, `relay`, `admin`), `tags`, `allow`, `overlay_ipv4`, `overlay_ipv6`, `endpoints`, `subnets`, `exit_node`, and optional `expires_at`.
- Every attestation is dual-signed with **both Ed25519 and ML-DSA-65**.
- When peers connect, they exchange their full `tw-roster/2` snapshots over encrypted QUIC **Stream 0**.
- Merging verifies every dual signature and checks that `issuer_pq_pub` matches the issuer's already-pinned `ML-DSA-65` public key in the roster.

## Instant Mesh-Wide Revocation

Revocation is a cryptographically signed `revoke` attestation that **always wins** over any past or future `trust`/`update` attestation for that DID:

```sh
# Interactive safety prompt on TTY (revocation is permanent)
knot m revoke old-laptop

# Skip confirmation prompt in scripts
knot m revoke old-laptop --yes
```

When revoked on any online node:

1. A dual-signed `revoke` attestation is written to `roster.lock`.
2. The updated roster is immediately broadcast to all other connected peers over Stream 0.
3. Every node that receives the revocation immediately sends a QUIC `CONNECTION_CLOSE` to the revoked peer, drops its session, removes its VPN routes, stops relay punching, and returns `NXDOMAIN` in MagicDNS.

## Zero-Trust Capability ACLs

Capabilities are enforced at two layers (fail-closed — unknown or untrusted DIDs are always denied):

1. **Signed per-peer `allow` grants** embedded in the invite & roster attestation (e.g. `knot m invite --allow ssh,exec,pipe:mytool`). When a peer carries an explicit `allow` list, it is enforced even for `role = "admin"` peers.
2. **Local Lua ACL rules** in `~/.config/knot/init.lua` (once any `knot.acl[...]` rule is defined, non-admin peers are default-deny unless matched):

```lua
local knot = require("knot")

knot.acl["dev-nodes"] = {
  match = { tag = "dev" },
  allow = { "ssh", "exec", "sftp", "pipe:desk", "pipe:oslo", "proxy", "vpn" },
}

knot.acl["backup-only"] = {
  match = { tag = "backup" },
  allow = { "pipe:besa" },
}

-- To match every trusted peer explicitly, use `any = true` (empty `match = {}` fails closed)
knot.acl["ping-only"] = {
  match = { any = true },
  allow = { "expose:health" },
}
```

> **Fail-Closed Validation:** Unknown keys inside `match` (only `tag`, `did`, `role`, `any` are accepted) or unknown `role` values cause `knot n config check` and daemon startup to fail closed instead of silently widening access.

### Capability Strings

| Capability | Permits |
|---|---|
| `*` | All capabilities |
| `ssh` | Interactive PTY shell (`knot <peer>` and `knot <peer> --tty -- <cmd>`) |
| `exec` | Non-interactive remote command execution (`knot <peer> -- <cmd>`, `knot -- <cmd>`, `knot m facts`) |
| `sftp` | File transfer (`knot p cp`) |
| `pipe:<tool>` | Opening a QUIC pipe stream for `<tool>` (e.g. `pipe:desk`, `pipe:hexe`) |
| `pipe:*` | Any registered tool pipe |
| `proxy` | L4 TCP/Unix forwards (`knot w tun`), raw netcat (`knot p nc`), and SOCKS5 (`knot w proxy`) |
| `expose:<name>` | Reaching a specific `knot.expose["<name>"]` service without granting broad `proxy` |
| `vpn` | L3 `knot0` TUN datagrams |

### Inspecting & Testing ACLs

```sh
# List all ACL rules loaded from init.lua
knot m acl ls

# Evaluate ALLOW / DENY for a specific peer and capability
knot m acl check nova ssh
knot m acl check nova pipe:mytool
```

> **Relay Hardening:** Nodes running with `role = "relay"` automatically reject all `ssh`, `exec`, `sftp`, `pipe`, `vpn`, and raw `tcp`/`unix` proxy streams regardless of peer capabilities — only named `knot.expose[...]` services matching `allow` tags are permitted. Admin-enrolled relays also have zero roster write authority; bootstrap-hub relays can only enroll/revoke `.peer` roles and never `.admin`.

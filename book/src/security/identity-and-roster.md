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

Inspect your identity and key encryption status at any time:

```sh
knot n status
knot n status --json
knot n key status
```

## Optional Encrypted `node.key` at Rest (`knot-key/2`)

By default `node.key` is stored as a `0600` base64 seed for zero-friction unattended startup. To protect the key at rest with **Argon2id** (`m=65536, t=3, p=1`) + **AES-256-GCM** (same DID and ML-DSA-65 public key):

```sh
knot n key encrypt      # encrypt node.key in place with a passphrase
knot n key passwd       # rotate passphrase
knot n key decrypt      # convert back to 0600 plaintext
```

Unlock an encrypted key on daemon startup via `--key-fd N`, `KNOT_KEY_PASS`, or an interactive hidden TTY prompt:

```sh
knot n run --key-fd 3 3<pass.txt
```

## Multi-Mesh Ownership & Sovereign `host_cap` (`meshes.json`)

Every `knot` node automatically owns its own personal mesh (`self`, where it is `.admin`) while being able to join any number of additional independent meshes over the same `node.key`, daemon, and UDP port `7443`:

```text
~/.local/state/knot/
  node.key                        # single Ed25519 + ML-DSA-65 identity
  meshes.json                     # mesh aliases, default mesh, local host_cap ceilings
  meshes/
    <mesh-id>/
      roster.lock                 # isolated tw-roster/3 for this mesh only
      invites.json                # pending knot-invite/4 tokens for this mesh
      bridges.json                # optional local bridge rules targeting this mesh
```

- **Strict isolation**: Stream 0 `"roster"` frames carry `mesh_id` and are only sent to active members of that mesh. Peers in mesh A never learn DIDs, names, IPs, or policies of mesh B.
- **Sovereign join consent (`knot-invite/4`)**: Invite tokens sign `mesh_id` and `mesh_name`. Joining sets a strictly local `host_cap` ceiling (`knot m join --as ALIAS --allow CSV|none|*`, or interactive TTY consent), adjustable anytime with `knot m cap <mesh> <CSV|none|*>`. Remote admins can never override a node's local `host_cap`.
- **Multi-mesh management**: `knot m net ls`, `knot m net new <name>`, `knot m net rename <old> <new>`, `knot m net default <mesh>`, `knot m net leave <mesh>`, plus `--net <mesh>` on `ls`, `invite`, `revoke`, `allow`, `deny`, `policy`, `group`, and `acl`.

## Opt-In Invisible Proxy Chaining (`StreamKind.bridge = 0x60`)

A multi-homed node (e.g. `tron` belonging to `core`'s mesh and owning its own `self` mesh with `bob`) can explicitly bridge specific peers across meshes without leaking rosters:

```sh
# Bastion stream hop (default, supports multi-hop chains up to 4 hops)
knot m bridge add b1 --from core:core --to self:bob --allow shell,exec,cp

# Blind E2E chained hop (tron sees only encrypted QUIC ciphertext via dual-signed IntroToken)
knot m bridge add b2 --from core:core --to self:bob --allow exec,cp --mode e2e

# Revoke immediately (cuts off active bridged streams on the next tick)
knot m bridge rm b1
```

Upstream peers (`core`) receive selective Stream 0 `"bridge_ads"` containing only the explicitly bridged alias and allowed capabilities — and can connect transparently with `knot bob`, `knot bob -- <cmd>`, `knot p cp`, `knot w tun`, or explicit paths like `knot tron/bob` and `knot srv1@core`. See the dedicated [Multi-Mesh Ownership & Invisible Proxy Chaining](../networking/multi-mesh-and-bridges.md) guide for full architecture, `IntroToken` v2 blind E2E flow, and target resolution priority.

## Signed Roster & Directional Policies (`tw-roster/3`)

Every peer relationship and directional access policy is recorded as a cryptographically signed attestation in `~/.local/state/knot/meshes/<mesh_id>/roster.lock`:

- Peer attestations (`trust`, `update`, `revoke`) carry `seq`, `ts`, `issuer_did`, `issuer_pq_pub`, `subject_did`, `subject_pq_pub`, `name`, `role` (`peer`, `relay`, `admin`), `tags` (groups), `allow`, `overlay_ipv4`, `overlay_ipv6`, `endpoints`, `subnets`, `exit_node`, and optional `expires_at`.
- Policy attestations (`policy_set`, `policy_del`) carry `policy_id`, `src` selector, `dst` selector, `both` direction flag, `allow` capabilities, and optional `expires_at`. Only `admin` nodes can issue or delete policies; forged policies from `peer` or `relay` nodes are rejected on merge.
- Every attestation is dual-signed with **both Ed25519 and ML-DSA-65**.
- When peers connect, they exchange their full `tw-roster/3` snapshots over encrypted QUIC **Stream 0** and resolve concurrent policy edits deterministically by `(ts, seq, issuer_did)` with tombstones.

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

## Zero-Trust Directional Policies & Local Host Caps

Inbound access is evaluated strictly fail-closed on the destination host across four layers:

1. **Signed per-peer `allow` cap** (if set on the peer's invite/attestation, e.g. `knot m invite --allow shell,exec,pipe:mytool`).
2. **Signed P2P directional policies (`tw-roster/3`)**: default strict one-way (`admin-all`: `role:admin -> *` allowing `*`). An `admin` inviter can `knot <invitee>`, while an invited `peer` **cannot** `knot <inviter>` or reach other peers unless explicitly granted by an admin:

```sh
# One-command temporary or permanent directional grants
knot m allow laptop my-pc --cap shell,cp --for 2h
knot m allow laptop my-pc --cap shell,cp
knot m deny laptop my-pc

# Group membership & NetBird-style directional group policies
knot m group srv1 set servers,prod
knot m policy add servers-net --from group:servers --to group:servers --both --allow vpn,proxy
knot m policy ls
knot m policy rm servers-net
```

3. **Sovereign per-mesh `host_cap`** (`knot m cap <mesh> <CSV|none|*>`): stored locally in `meshes.json`, strictly tighten-only, and never writable by remote mesh admins.
4. **Local Lua host cap (`knot.acl[...]`)** in `~/.config/knot/init.lua`: acts strictly as a **tighten-only** host cap (it can restrict who enters this machine further, but can never widen access denied by signed policies or `host_cap`):

```lua
local knot = require("knot")

knot.acl["dev-nodes"] = {
  match = { tag = "dev" },
  allow = { "shell", "exec", "cp", "pipe:desk", "pipe:oslo", "proxy", "vpn" },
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

> **Fail-Closed Validation:** Unknown keys inside `match` (only `tag`, `did`, `role`, `any` are accepted), unknown `role` values, or legacy `"ssh"`/`"sftp"` capability strings fail config loading and CLI commands immediately.

### Capability Strings

| Capability | Permits |
|---|---|
| `*` | All capabilities |
| `shell` | Interactive PTY shell (`knot <peer>` and `knot <peer> --tty -- <cmd>`) |
| `exec` | Non-interactive remote command execution (`knot <peer> -- <cmd>`, `knot -- <cmd>`, `knot m facts`) |
| `cp` | File transfer (`knot p cp`) |
| `pipe:<tool>` | Opening a QUIC pipe stream for `<tool>` (e.g. `pipe:desk`, `pipe:hexe`) |
| `pipe:*` | Any registered tool pipe |
| `proxy` | L4 TCP/Unix forwards (`knot w tun`), raw netcat (`knot p nc`), and SOCKS5 (`knot w proxy`) |
| `expose:<name>` | Reaching a specific `knot.expose["<name>"]` service without granting broad `proxy` |
| `vpn` | L3 `knot0` TUN datagrams |

### Inspecting & Testing Policies & ACLs

```sh
# List signed policies and local host ACL rules
knot m policy ls
knot m acl ls

# Simulate directional access (with matching policy ID or denial reason)
knot m acl check laptop my-pc shell
knot m acl check nova pipe:mytool
```

> **Relay Hardening:** Nodes running with `role = "relay"` automatically reject all `shell`, `exec`, `cp`, `pipe`, `vpn`, and raw `tcp`/`unix` proxy streams regardless of peer capabilities — only named `knot.expose[...]` services matching `allow` tags are permitted. Relays have zero policy write authority; admin-enrolled relays have zero roster write authority, and bootstrap-hub relays can only enroll/revoke `.peer` roles and never `.admin`.

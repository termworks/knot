# Multi-Mesh Ownership & Invisible Proxy Chaining

Every `knot` node owns its own personal mesh (`self`) while being able to join any number of additional independent meshes over the **same** `node.key`, daemon, and UDP port `7443`. Meshes are strictly isolated by default, and multi-homed nodes can opt into **invisible proxy chaining** (`knot m bridge`) so upstream peers reach downstream machines transparently without leaking rosters.

## How Multi-Mesh Isolation Works

```text
  core's mesh (mesh_id = A)          tron's personal mesh (mesh_id = B)
  ┌────────────────────────┐         ┌──────────────────────────────────┐
  │  core (admin)          │         │  tron (admin)                    │
  │  tron (peer) ──────────┼─────────┼─► tron owns mesh B independently │
  │    host_cap: ["cp"]    │         │  bob  (peer)                     │
  └────────────────────────┘         └──────────────────────────────────┘
```

- **Personal mesh (`self`)**: created automatically on first run, seeded with a self-signed founder attestation (`role = admin`), and owned exclusively by this machine (`host_cap = ["*"]`).
- **Joined meshes**: when `tron` runs `knot m join 'knot://...'`, `knot` creates a separate isolated directory under `~/.local/state/knot/meshes/<mesh_id>/` with its own `roster.lock`, `invites.json`, and `bridges.json`.
- **Zero cross-mesh leakage**: Stream 0 `"roster"` frames carry an explicit 16-hex `mesh_id` and are only sent to active members of that mesh. `core` never learns `bob`'s DID, name, IP, or policies; `bob` never learns about `core`.

```text
~/.local/state/knot/
  node.key                    # single Ed25519 + ML-DSA-65 identity
  meshes.json                 # aliases, default_mesh, local host_cap ceilings
  meshes/
    <mesh-id>/
      roster.lock             # isolated tw-roster/3 for this mesh only
      invites.json            # pending knot-invite/4 tokens for this mesh
      bridges.json            # local bridge rules targeting this mesh
```

## Managing Meshes (`knot m net`)

```sh
# List all owned & joined meshes with peer counts, bridges, and local host_cap
knot m net ls

# Create an additional owned mesh (e.g. a dedicated homelab or client network)
knot m net new lab

# Rename a local mesh alias (purely local; never changes the cryptographic mesh_id)
knot m net rename lab homelab

# Change which mesh `knot m invite`, `policy`, `allow`, and `group` target by default
knot m net default homelab

# Target any mesh explicitly with --net
knot m ls --net core
knot m invite --net homelab --name pi --relay gate:7443 --copy

# Leave a joined mesh (purges its local roster & bridges, disconnects orphaned sessions)
knot m net leave work --yes
```

> **Note:** Your personal mesh (`self`) cannot be left. All mesh directories are validated against strict 16-hex `mesh_id` values and owned-directory checks.

## Sovereign Join Consent & `host_cap` (`knot m cap`)

Joining someone else's mesh never grants them unrestricted access to your machine unless you allow it. Every mesh entry in `meshes.json` carries a strictly local **`host_cap`** ceiling that remote mesh admins can never view or modify:

```sh
# Join interactively (prints inviter DID, mesh name/ID, and asks for your inbound cap)
knot m join 'knot://...'

# Non-interactive sovereign join: accept `core`'s mesh with file-copy only
knot m join 'knot://...' --as core --allow cp --yes

# Outbound-only join: you can reach allowed peers in `work`, nobody in `work` can enter your PC
knot m join 'knot://...' --as work --allow none --yes

# Widen or tighten your local ceiling at any time (takes effect immediately on active streams)
knot m cap core shell,exec,cp
knot m cap core cp
knot m cap core none
knot m cap core '*'
```

Tightening `host_cap` (or running `knot m net leave`) immediately terminates active shell/exec/cp, pipe, proxy, reverse-forward, and VPN streams that are no longer permitted, and syncs `knot0` routes on the spot.

## Opt-In Invisible Proxy Chaining (`knot m bridge`)

If `tron` belongs to `core`'s mesh and also owns its own `self` mesh containing `bob`, `tron` can explicitly bridge `bob` to `core` using `StreamKind.bridge = 0x60`:

### Mode 1: Bastion Stream Hop (`--mode hop`, Default)

`tron` acts as a capability-enforcing application bastion between `core` and `bob`. Supports multi-hop chains up to **4 hops** (`core -> tron -> bob -> pi`) with hard `visited` DID loop immunity.

```sh
# On tron: expose `bob` (from `self`) to `core` (in mesh `core`) for shell, exec, and cp
knot m bridge add b1 \
  --from core:core \
  --to self:bob \
  --allow shell,exec,cp

# Optional: expose an entire group, rename the advertised alias, or set auto-expiry
knot m bridge add b-lab \
  --from core:group:ops \
  --to lab:group:servers \
  --allow exec,cp \
  --for 8h
```

- `tron` sends selective Stream 0 `"bridge_ads"` to authorized upstream peers containing **only** the bridged alias, hop count, mode, expiry, and allowed capabilities — never `bob`'s DID, IP, or mesh roster.
- On every bridged stream, `tron` enforces **first-frame inner capability pinning**: a `cp`-only bridge inspects the first `0x10` frame byte and kills any `req_pty` (`0x02`) or `req_exec` (`0x01`) attempt; `0x20` pipes inspect the requested `"tool"` name; `0x40` proxies inspect `"kind"` / `"service"`.

### Mode 2: Blind End-to-End Chained Hop (`--mode e2e`)

When `tron` should **not** be able to see plaintext terminal/file traffic between `core` and `bob` — and `bob` should enforce its own `knot.acl` and PTY isolation against `core`'s real DID — use `--mode e2e`:

```sh
# On tron: bridge bob to core in blind E2E mode
knot m bridge add b-e2e \
  --from core:core \
  --to self:bob \
  --allow exec,cp \
  --mode e2e
```

How blind E2E chaining works:

```text
  core                         tron (blind splice)                 bob
   │ 1. 0x60 op:"e2e_intro" ───────►│                               │
   │                                │ 2. Mint dual-signed           │
   │                                │    IntroToken v2 (60s TTL,    │
   │                                │    random nonce id + mesh_id) │
   │                                │ 3. Open 0x50 blind tunnel ───►│
   │ 4. Return IntroToken v2 ◄──────┤    (incoming_bridge e2e_intro)│
   │                                │                               │
   │ 5. Full PQ X-Wing + ML-DSA-65 HandshakeMode.intro (end-to-end) │
   │ ◄══════════════════ AES-256-GCM QUIC ═════════════════════════►│
```

- `IntroToken` v2 is dual-signed (`Ed25519 + ML-DSA-65`) by `tron`, binds a single-use random 16-byte `id`, `mesh_id`, `src_did`/`src_pq_pub`, `dst_did`, `expires_at` (60s TTL), and length-prefixed `allow` capabilities.
- `bob` accepts `HandshakeMode.intro` **only** over an active `e2e_intro` loopback tunnel bound to `(src_did, voucher_did)` (dropping direct public UDP attempts in O(1)), rejects locally revoked peers, enforces single-use replay protection, caps `core`'s access by the intersection of `IntroToken.allow`, `tron`'s own effective permissions in `mesh_id` (including `bob`'s local `host_cap`), and `bob`'s `knot.acl`, disables QUIC address migration on intro sessions, and never enrolls `core` into `bob`'s `roster.lock`.
- `op: "hop"` downgrade requests against an `--mode e2e` bridge rule are rejected (`BridgeModeMismatch`).

### Connecting Across Bridges & Disambiguating Peers

Once bridged, `core` uses the exact same commands it uses for direct peers:

```sh
# Transparent resolution (works across direct, hop, and e2e targets)
knot bob
knot bob -- uname -sm
knot p cp ./release.tar.gz bob:/tmp/release.tar.gz
knot w tun up bob 5432

# Explicit hop path (bypasses ads or forces a specific bastion hop)
knot tron/bob -- uname -sm

# Qualified mesh or hop syntax when two meshes share a peer name
knot srv1@core -- hostname
knot bob@tron -- hostname

# Inspect or revoke bridges (active bridged streams cut off on the next tick)
knot m bridge ls
knot m bridge rm b1
```

### Target Resolution Priority

When you pass `<target>` to `knot`, `MeshStore.resolvePeerTarget` resolves it deterministically:

1. **Explicit chain** (`<hop>/<rest>`): e.g. `tron/bob` routes via direct peer `tron` to `bob`.
2. **Qualified** (`<peer>@<mesh>` or `<alias>@<hop>`): resolves strictly within that mesh (or via that hop's verified roster name); revoked/expired direct peers do not fall through to bridged ads.
3. **Personal mesh (`self`)**: exact peer name or DID in your personal mesh always wins.
4. **All meshes (exact)**: unambiguous exact peer name or DID across all meshes (returns `AmbiguousPeer` if two different DIDs share the name).
5. **Direct fuzzy prefix**: unambiguous prefix match across direct peers runs **before** bridged ads so a remote bridged alias can never shadow a local direct peer.
6. **Bridged alias**: unambiguous exact match across active advertised bridged peers.

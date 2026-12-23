# Expiring Trust Leases & Ephemeral Mode

Need to connect a borrowed laptop, CI runner, or temporary workstation to your mesh for a couple of days without leaving keys behind or remembering to revoke it later? Combine **Expiring Peer Trust Leases** (`--for`) with **Zero-Trace Ephemeral Mode** (`--ephemeral`).

## Compact PQ Invites (`knot m invite`)

`knot m invite` mints a signed, one-time **`knot-invite/4`** post-quantum `knot://...` token (~680 characters) bound to a specific 16-hex `mesh_id`:

```sh
knot m invite --net self --name guest-laptop --for 3d --group guest --allow shell --relay gate:7443 --copy --qr
```

| Flag | Purpose |
|---|---|
| `--net MESH` | Target owned mesh to invite into (default: active default mesh) |
| `--name NAME` | Suggested peer name in the roster |
| `--for DUR` / `--expires DUR` / `--lease DUR` | Auto-expiring peer trust lease (`s`, `m`, `h`, `d`, `w` — e.g. `30m`, `12h`, `3d`, `2w`). Default: permanent. |
| `--ttl DUR` | How long the invite token itself stays redeemable (default `15m`) |
| `--role ROLE` | `peer`, `relay`, or `admin` (default `peer`) |
| `--group CSV` / `--tags CSV` | Comma-separated groups/tags assigned in the peer's signed attestation |
| `--allow CSV` | Explicit capability allowlist (e.g. `shell,cp,pipe:desk` or `*`) |
| `--addr HOST:PORT` | Reachable UDP address of this node (**auto-detected** from the running daemon's STUN `srflx` or listen address) |
| `--relay HOST:PORT` | Fallback relay address for blind NAT-to-NAT initial join when direct UDP is unreachable (auto-populated from connected `.relay` peers or `knot.relays`) |
| `-c, --copy` | Copy the raw `knot://` URI to clipboard (`wl-copy`, `xclip`, `xsel`, or `pbcopy`) |
| `--qr` | Render a scannable ISO/IEC 18004 Unicode half-block QR code right in the terminal |
| `--raw` | Print only the raw URI (automatic when stdout is piped) |
| `--json` | Emit JSON (`{"id":..., "mesh_id":..., "mesh_name":..., "uri":..., "peer_ttl":...}`) |

### Why Invites Stay Compact Yet 100% Post-Quantum

Instead of embedding a 5.2 KB raw ML-DSA-65 key + signature directly in the URL, `knot-invite/4` tokens carry:

1. A 256-bit random `secret` authenticated with **HMAC-SHA3-256** and signed with the inviter's Ed25519 identity.
2. `pq_pin`: the 32-byte **SHA3-256** commitment to the inviter's exact `(Ed25519 || ML-DSA-65)` public key.
3. Strict 16-hex `mesh_id` and `mesh_name` so the joiner isolates the joined roster in `meshes/<mesh_id>/` and sets its own sovereign local `host_cap` (`--as ALIAS --allow CSV|none|* --yes`, or interactive TTY consent).

During `knot m join`, the joiner verifies the inviter's full `ML-DSA-65 + Ed25519` public key and signature in `ServerHello` against `pq_pin`—giving full post-quantum authentication in a single copy-pasteable line. Failed joins roll back cleanly without leaving orphan mesh entries on disk.

## How Expiring Trust Leases Work

When a peer joins with an invite carrying `--for 3d`:

1. The inviter signs a `tw-roster/3` trust attestation with `expires_at = now + peer_ttl_sec` (protected by both Ed25519 and ML-DSA-65 signatures—tampering invalidates the attestation).
2. The attestation gossips to every node in the mesh.
3. **Every node enforces expiry independently**, even if the inviter is offline when the clock expires:
   - `knot m ls` and `knot m top` show a yellow live countdown (`◐ 2d 14h`).
   - The moment `now >= expires_at`, active QUIC sessions receive `CONNECTION_CLOSE` and disconnect immediately.
   - Reconnect attempts are rejected (`PeerRevoked`).
   - VPN routes are pruned, relay auto-punching stops, and MagicDNS returns `NXDOMAIN`.
   - `knot m ls` hides the expired peer automatically; `knot m ls --all` displays `✗ expired`.
4. Unlike permanent revocation, an expired peer can be **renewed** at any time by minting a fresh invite.

## Zero-Trace Ephemeral Mode (`--ephemeral`)

On a temporary or borrowed machine, join in one command without installing a service or writing a single file to `~/.local/state/knot`:

```sh
# Reads the invite URI directly from KNOT_INVITE_URI, stdin, or clipboard when omitted
knot m join --ephemeral

# Pass via env var or stdin (keeps secret URI out of process argv / shell history)
KNOT_INVITE_URI='knot://...' knot m join --ephemeral
printf '%s\n' 'knot://...' | knot m join - --ephemeral

# Or pass the URI explicitly (optionally enabling L3 TUN too)
knot m join 'knot://...' --ephemeral --tun

# Equivalent daemon invocation (`--join -` reads stdin, `--join env` reads KNOT_INVITE_URI)
knot n run --ephemeral --join env
```

What `--ephemeral` guarantees:

- Generates a throwaway in-memory hybrid `Ed25519 + ML-DSA-65` keypair (`node.key` is never read or created).
- Keeps `roster` and `invites` strictly in RAM (`~/.local/state/knot` is never touched or even created).
- Opens a temporary Unix socket in `$XDG_RUNTIME_DIR/knot/knot.sock` (tmpfs) so `knot m ls`, `knot <peer>`, `knot p cp`, `knot w tun`, and `knot m top` work normally from other terminals while the session is alive.
- Displays an `[ephemeral]` badge in `knot n status` and `knot m top`.
- **Auto-exits cleanly** when its own signed lease expires or when you press `Ctrl+C`, deleting `knot.sock` and leaving zero trace on disk.

# Cross-Process Lua Live RPC

Any local sibling tool (`oslo`, `hexe`, `term`, `magi`, `desk`, or your own Lua scripts) can talk directly to a running `knot n run` daemon over its Unix domain socket without shelling out.

## Socket Wire Protocol

- **Socket path**: `$KNOT_SOCKET` → `$XDG_RUNTIME_DIR/knot/knot.sock` (userspace, `0600`) or `/run/knot/knot.sock` (`--system`, `0660` for `knot` group access).
- **Framing**: 4-byte big-endian unsigned length prefix followed by UTF-8 JSON (`{"call":"<verb>","arg":...}`).
- **Reply**: 4-byte big-endian length prefix followed by JSON (`{"ok":true,"n":1,"result":[...]}` or `{"ok":false,"error":"..."}`).
- **Authentication & privilege separation**: kernel `SO_PEERCRED` verification on every accepted local Unix connection. In `--system` mode, `knot` group members can query status/peers/meshes/bridges, ping known peers, and open `0x10`/`0x20`/`0x40` streams (with `cap` validated against `kind`, and raw `host:port` dialing disabled for non-admins), while mutating `mesh.*`, `bridge.*`, `admin.*` (including `admin.invite`, `admin.revoke`, `admin.join`, `admin.dial`, `admin.punch`, `admin.policy.*`, `admin.group.set`), and `vpn.*` (`vpn.up`, `vpn.down`, `vpn.exit`) RPCs are restricted to the daemon UID or `root`. `stream.open` rejects `0x00` (ctrl), `0x50` (relay), and raw `0x60` (bridge).
- **CLI RPC helper**: scripts can also invoke `knot _rpc [--socket PATH] --stdin` (or `-`) to pass request JSON over stdin without exposing payloads in `argv`.

## Exporting the Built-in Lua Client Stub

`knot` embeds a zero-dependency Lua client stub (`knot.lua`):

```sh
knot n config lua-api > ~/.config/oslo/lua/knot.lua
```

Usage from another Lua host:

```lua
local knot_mod = require("knot")
local k = knot_mod.connect()

local st = k.status()
print(st.name, st.crypto, st.overlay_ipv4)

for _, peer in ipairs(k.peers()) do
  print(peer.name, peer.path, peer.rtt_ms, peer.pq_pin)
end
```

## Complete RPC Verb Catalogue

| Verb | Argument | Returns |
|---|---|---|
| `verbs` | — | List of supported daemon RPC verb names |
| `client` | — | Raw `knot.lua` client stub source |
| `session` | — | `{ id, name, role, did, socket }` |
| `id` | — | `{ name, role, did, node_id, overlay_ipv4, overlay_ipv6 }` |
| `status` | — | `{ name, role, did, pq_pin, crypto, overlay_ipv4, listen, socket, userspace, ephemeral, connected_peers, roster_peers, srflx, nat_type, vpn_active, dns_enabled }` |
| `peers` | `string` or `{ mesh }` (optional) | Array of direct and bridged peer objects (`name`, `did`, `mesh_id`, `mesh_alias`, `bridged`, `via`, `hops`, `mode`, `pq_pin`, `role`, `status`, `expires_at`, `expired`, `overlay_ipv4`, `overlay_ipv6`, `endpoint`, `tags`, `allow`, `subnets`, `is_self`, `connected`, `connected_at_ms`, `path`, `rtt_ms`) |
| `peer` | `string` (`name`, `peer@mesh`, `hop/peer`, DID) | Single resolved direct or bridged peer object (or `null`) |
| `events` | `integer` (`since_id`, optional) | Array of recent daemon events (`{ id, ts, kind, peer, msg }`) |
| `ping` | `string` (peer name/DID) | Ensures live session, sends Stream 0 ping, returns `{ peer, path, rtt_ms, endpoint }` |
| `routes` | — | Advertised subnet routes across all meshes (`[{ cidr, via, mesh }]`) |
| `tunnels` | — | Configured Lua tunnels (`[{ name, peer, kind, spec }]`) |
| `tools` | — | Registered QUIC pipe tools (`[{ name, transport, landlock }]`) |
| `mesh.list` | — | Lists owned & joined meshes (`[{ id, alias, owned, default, peers, bridges, host_cap }]`) |
| `mesh.create` | `string` or `{ name }` | Creates a new owned mesh (daemon UID / `root` only) |
| `mesh.rename` | `{ mesh, alias }` | Renames a mesh's local alias (daemon UID / `root` only) |
| `mesh.default` | `string` or `{ mesh }` | Sets the default mesh (daemon UID / `root` only) |
| `mesh.leave` | `string` or `{ mesh }` | Leaves a joined mesh and drops orphaned sessions (daemon UID / `root` only) |
| `mesh.cap.set` | `{ mesh, caps }` | Sets local sovereign `host_cap` for a mesh (daemon UID / `root` only) |
| `bridge.list` | — | Lists local bridge rules across all meshes |
| `bridge.add` | `{ id, upstream_mesh, upstream_src, target_mesh, target, allow, mode, alias, expires_at }` | Adds an opt-in bridge rule and broadcasts Stream 0 `bridge_ads` (daemon UID / `root` only) |
| `bridge.rm` | `string` or `{ id }` | Removes a bridge rule and immediately terminates spliced streams (daemon UID / `root` only) |
| `stream.open` | `{ peer, kind, cap }` | Promotes the Unix connection into a raw bidirectional bridge onto a direct (`0x10`/`0x20`/`0x40`), bastion-hopped (`0x60`), or blind E2E (`--mode e2e`) QUIC stream |
| `fleet.exec` | `{ peer, cmd, cd, timeout_ms }` | Executes a command via shell-over-QUIC (direct or transparently bridged) and returns `{ exit_code, stdout, stderr, endpoint, path }` |
| `admin.invite` | `{ mesh, name, role, tags, allow, ttl_sec, peer_ttl_sec, addr, relay }` | Mints and persists a signed `knot-invite/4` PQ invite URI for `mesh` via the daemon (daemon UID / `root` only) |
| `admin.policy.list` | `string` or `{ mesh }` (optional) | Lists signed `tw-roster/3` directional policies for a mesh |
| `admin.policy.set` | `{ mesh, id, src, dst, both, allow, expires_at }` | Issues dual-signed `policy_set` attestation and gossips (admin + daemon UID / `root` only) |
| `admin.policy.del` | `string` or `{ mesh, id }` | Issues dual-signed `policy_del` tombstone and gossips (admin + daemon UID / `root` only) |
| `admin.group.set` | `{ mesh, peer, groups }` | Updates peer groups via signed admin attestation and gossips (admin + daemon UID / `root` only) |
| `admin.punch` | `string` (peer) | Triggers ICE hole-punching and waits for session (daemon UID / `root` only) |
| `admin.join` | `string` or `{ uri, alias, host_cap }` | Redeems `knot-invite/4` PQ invite into its own isolated mesh with sovereign `host_cap` (daemon UID / `root` only) |
| `admin.dial` | `string` (`host:port`) | Dials a known peer directly (daemon UID / `root` only) |
| `admin.revoke` | `string` or `{ mesh, peer }` | Issues dual-signed revocation, gossips, and disconnects peer if untrusted everywhere (daemon UID / `root` only) |
| `vpn.up` / `vpn.down` | — | Enables or pauses the `knot0` TUN dataplane (daemon UID / `root` only) |
| `vpn.exit` | `string` (`peer` or `"off"`) | Sets or clears exit-node default routing (daemon UID / `root` only) |

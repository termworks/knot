# Cross-Process Lua Live RPC

Any local sibling tool (`oslo`, `hexe`, `term`, `magi`, `desk`, or your own Lua scripts) can talk directly to a running `knot n run` daemon over its Unix domain socket without shelling out.

## Socket Wire Protocol

- **Socket path**: `$KNOT_SOCKET` → `$XDG_RUNTIME_DIR/knot/knot.sock` (userspace, `0600`) or `/run/knot/knot.sock` (`--system`, `0660` for `knot` group access).
- **Framing**: 4-byte big-endian unsigned length prefix followed by UTF-8 JSON (`{"call":"<verb>","arg":...}`).
- **Reply**: 4-byte big-endian length prefix followed by JSON (`{"ok":true,"n":1,"result":[...]}` or `{"ok":false,"error":"..."}`).
- **Authentication & privilege separation**: kernel `SO_PEERCRED` verification on every accepted local Unix connection. In `--system` mode, `knot` group members can query status/peers, ping, and open `0x10`/`0x20`/`0x40` streams, while mutating `admin.*` (`admin.invite`, `admin.revoke`, `admin.join`, `admin.dial`) and `vpn.*` (`vpn.up`, `vpn.down`, `vpn.exit`) RPCs are restricted to the daemon UID or `root`. `stream.open` rejects `0x00` (ctrl) and `0x50` (relay).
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
| `peers` | — | Array of peer objects (`name`, `did`, `pq_pin`, `role`, `status`, `expires_at`, `expired`, `overlay_ipv4`, `overlay_ipv6`, `endpoint`, `tags`, `allow`, `subnets`, `is_self`, `connected`, `connected_at_ms`, `path`, `rtt_ms`) |
| `peer` | `string` (name/prefix/DID) | Single peer object (or `null`) |
| `events` | `integer` (`since_id`, optional) | Array of recent daemon events (`{ id, ts, kind, peer, msg }`) |
| `ping` | `string` (peer name/DID) | Ensures live session, sends Stream 0 ping, returns `{ peer, path, rtt_ms, endpoint }` |
| `routes` | — | Advertised subnet routes (`[{ cidr, via }]`) |
| `tunnels` | — | Configured Lua tunnels (`[{ name, peer, kind, spec }]`) |
| `tools` | — | Registered QUIC pipe tools (`[{ name, transport, landlock }]`) |
| `stream.open` | `{ peer, kind }` | Promotes the Unix connection into a raw bidirectional bridge directly onto a new QUIC stream (`0x10` ssh, `0x20` pipe, `0x40` proxy) |
| `fleet.exec` | `{ peer, cmd, cd, timeout_ms }` | Executes a command via SSH-over-QUIC and returns `{ exit_code, stdout, stderr, endpoint, path }` |
| `admin.invite` | `{ name, role, tags, allow, ttl_sec, peer_ttl_sec, addr }` | Mints and persists a signed PQ invite URI via the daemon (daemon UID / `root` only) |
| `admin.punch` | `string` (peer) | Triggers ICE hole-punching and waits for session |
| `admin.join` | `string` (`knot://...`) | Redeems PQ invite and joins mesh via daemon (daemon UID / `root` only) |
| `admin.dial` | `string` (`host:port`) | Dials a known peer directly (daemon UID / `root` only) |
| `admin.revoke` | `string` (peer/DID) | Issues dual-signed revocation, gossips, and disconnects peer (daemon UID / `root` only) |
| `vpn.up` / `vpn.down` | — | Enables or pauses the `knot0` TUN dataplane (daemon UID / `root` only) |
| `vpn.exit` | `string` (`peer` or `"off"`) | Sets or clears exit-node default routing (daemon UID / `root` only) |

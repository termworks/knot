# Lua Configuration & Lifecycle Hooks

`knot` uses an embedded **Lua 5.4** registration-style configuration API (`~/.config/knot/init.lua` in userspace mode, `/etc/knot/init.lua` in `--system` mode). Settings are assigned on the `knot` table and plugins/hooks are registered imperatively—nothing needs to be returned.

## Managing Configuration

```sh
# Scaffold a starter ~/.config/knot/init.lua
knot config init

# Validate Lua syntax, ACL rules, tools, and tunnels
knot config check

# Show effective resolved configuration
knot config show

# Print active config file path
knot config path
```

## Full Example `init.lua`

```lua
local knot = require("knot")

-- Node identity & mesh role ("peer", "relay", or "admin")
knot.node.name = "tron"
knot.node.role = "peer"
knot.node.tags = { "dev", "workstation" }

-- Unified QUIC UDP bind address & self-hosted relays
knot.listen = "0.0.0.0:7443"
knot.relays = { "179.67.215.154:7443" }
knot.fallback.http3 = true

-- Optional split-tunnel L3 TUN overlay (MagicDNS strictly opt-in)
knot.vpn.enable = true
knot.vpn.interface = "knot0"
knot.vpn.cidr = "100.100.0.0/16"
knot.vpn.dns = { enable = false, domain = "knot", port = 5354 }
knot.vpn.exit_node = false
knot.vpn.subnets = { "192.168.1.0/24" }

-- Zero-trust capability ACLs
knot.acl("dev-mesh", {
  match = { tag = "dev" },
  allow = { "ssh", "cp", "vpn", "tunnel", "pipe:*" },
})

-- Named L4 TCP/UDP port forwards (`knot tunnel up postgres`)
knot.tunnel.postgres = {
  peer = "nova",
  kind = "local",
  spec = "5432:127.0.0.1:5432",
}

-- Exposed local services
knot.expose.api = {
  port = 8080,
  allow = { "dev" },
}

-- Register or customize a Landlock-sandboxed QUIC pipe tool
knot.tool.desk = {
  transport = "fd",
  enabled = true,
  local_cmd = { "desk", "sync" },
  remote_cmd = { "desk", "sync" },
  scopes = { "projects", "tasks", "plans", "docs" },
  sandbox = {
    landlock = true,
    read = { "/usr", "/nix/store", "/etc", "~/.config/desk" },
    read_write = { "~/.local/share/desk", "~/.agents" },
  },
}
```

## Lifecycle Hooks

Register Lua callbacks that fire live inside `knot daemon` whenever peers connect, disconnect, or enroll via an invite:

```lua
local knot = require("knot")

knot.on("peer_up", function(ev)
  -- ev.name, ev.did, ev.path ("direct" | "relay")
  print("peer online:", ev.name, ev.path)
end)

knot.on("peer_down", function(ev)
  -- ev.name, ev.did, ev.path
  print("peer offline:", ev.name)
end)

knot.on("peer_join", function(ev)
  -- ev.name, ev.did
  print("new peer enrolled:", ev.name)
end)
```

## Plugin & Module Discovery

`knot` automatically loads additional Lua fragments alongside `init.lua`:

- `~/.config/knot/lua/*.lua` — added to `package.path` so you can `require("my_helpers")`.
- `~/.config/knot/plugin/*.lua` — auto-discovered and executed in lexical order after `init.lua`, ideal for drop-in tool definitions or ACL packs.

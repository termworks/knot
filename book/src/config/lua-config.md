# Lua Configuration & Lifecycle Hooks

`knot` uses an embedded **Lua 5.4** registration-style configuration API (`~/.config/knot/init.lua` in userspace mode, `/etc/knot/init.lua` in `--system` mode). Settings are assigned on the `knot` table and plugins/hooks are registered imperatively—nothing needs to be returned.

## Managing Configuration

```sh
# Scaffold a starter ~/.config/knot/init.lua
knot n config init

# Validate Lua syntax, ACL rules, tools, and tunnels
knot n config check

# Show effective resolved configuration
knot n config show

# Print active config file path
knot n config path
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

-- Local host ACL cap (tighten-only; signed tw-roster/3 policies enforce mesh-wide rules)
knot.acl["dev-mesh"] = {
  match = { tag = "dev" },
  allow = { "shell", "exec", "cp", "vpn", "proxy", "pipe:*" },
}

-- Named L4 TCP/Unix forwards (`knot w tun up postgres`)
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

-- Roaming shell settings & per-host presets (defaults overridden by CLI flags)
knot.shell.detach_ttl = "30m"
knot.host.nova = {
  cd = "/srv/app",
  shell = "oslo",
  env = { EDITOR = "hx" },
  resume = true,
  forward = { "5432" },
  expose = { "3000" },
}

-- Register a Landlock-sandboxed QUIC pipe tool
knot.tool.mytool = {
  transport = "fd",
  enabled = true,
  allow_args = false,
  local_cmd = { "mytool", "pipe" },
  remote_cmd = { "mytool", "pipe" },
  sandbox = {
    landlock = true,
    read = { "/usr", "/nix/store", "/etc", "~/.config/mytool" },
    read_write = { "~/.local/share/mytool" },
  },
}
```

## Lifecycle Hooks

Register Lua callbacks that fire live inside `knot n run` whenever peers connect, disconnect, or enroll via an invite:

```lua
local knot = require("knot")

knot.on.peer_up(function(ev)
  -- ev.name, ev.did, ev.path ("direct" | "relay")
  print("peer online:", ev.name, ev.path)
end)

knot.on.peer_down(function(ev)
  -- ev.name, ev.did, ev.path
  print("peer offline:", ev.name)
end)

knot.on.peer_join(function(ev)
  -- ev.name, ev.did
  print("new peer enrolled:", ev.name)
end)
```

## Runtime Safety & Validation

- **Strict validation**: unknown `knot.node.role` values or unknown keys inside `knot.acl[...].match` (accepted keys: `tag`, `did`, `role`, `any`) fail config loading instead of silently weakening policy. Empty `match = {}` fails closed; use `match = { any = true }` to match all trusted peers.
- **File permissions**: `init.lua` and `plugin/*.lua` must be owned by the current user or `root` and must not be group- or world-writable (`mode & 0o022 == 0`); symlinks are rejected unless resolving into `/nix/store/` or `/etc/static/`.
- **Hook sandboxing**: `_G.debug` and `package.loadlib` are removed before loading user config, and every lifecycle hook is bounded by a `100,000`-instruction limit.

## Plugin & Module Discovery

`knot` automatically loads additional Lua fragments alongside `init.lua`:

- `~/.config/knot/lua/*.lua` — added to `package.path` so you can `require("my_helpers")`.
- `~/.config/knot/plugin/*.lua` — auto-discovered and executed in lexical order after `init.lua`, ideal for drop-in tool definitions or ACL packs.

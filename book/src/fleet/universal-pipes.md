# Universal QUIC Pipes & Landlock Sandboxing

`knot` stays strictly a **pure pipe broker**: it authenticates peers, enforces capability ACLs (`pipe:<tool>`), sandboxes remote tool processes with Linux Landlock, and hands both sides a raw full-duplex encrypted QUIC stream (`0x20`). Sibling tools own their own wire protocols.

## How a QUIC Pipe Works

```text
Local tool (client)                                   Remote tool (server)
───────────────────                                   ────────────────────
knot pipe nova desk                                   knot daemon on nova
  1. Open QUIC Stream 0x20 to nova                      2. Verify ACL `pipe:desk`
  3. Send JSON header (tool, scopes,                    3. Apply Linux Landlock sandbox
     direction, dry_run, args)                             (read + read_write allowlist)
  4. Receive {"ok":true}                                4. Spawn remote_cmd (`desk sync`)
  5. Spawn local_cmd (`desk sync`)                         with KNOT_PIPE_FD=3 (or stdio)
     with KNOT_PIPE_FD=3 (or stdio)                        and KNOT_* identity env vars
  6. Full-duplex raw byte splice ◄════ AES-256-GCM ════► 6. Full-duplex raw byte splice
```

## Transport Modes: `fd` vs `stdio`

Each tool in `knot.tool.<name>` chooses one of two transports:

- **`transport = "fd"` (default, recommended)**: `knot` creates a `socketpair(AF_UNIX, SOCK_STREAM)` and inherits fd **3** (`KNOT_PIPE_FD=3`) into the child process. Your tool keeps its normal terminal `stdin`/`stdout`/`stderr` completely free for interactive prompts, colored progress, and logging while exchanging binary/JSON protocol frames over fd 3.
- **`transport = "stdio"`**: `knot` bridges the child's `stdin` and `stdout` directly to the QUIC stream. You can also force raw terminal stdio bridging on any call with `knot pipe <peer> <tool> --stdio`.

## Environment Contract (`KNOT_*`)

Both the local (`KNOT_SIDE=client`) and remote (`KNOT_SIDE=server`) tool processes receive verified metadata via environment variables:

| Variable | Value |
|---|---|
| `KNOT_PROTO` | `knot-pipe/1` |
| `KNOT_PIPE_FD` | `3` (when `transport = "fd"`) |
| `KNOT_TOOL` | Registered tool name (e.g. `desk`, `oslo`, `hexe`, `besa`) |
| `KNOT_SIDE` | `client` (initiator) or `server` (remote responder) |
| `KNOT_SELF_DID` / `KNOT_SELF_NAME` / `KNOT_SELF_ROLE` | Local node identity |
| `KNOT_PEER_DID` / `KNOT_PEER_NAME` / `KNOT_PEER_TAGS` | Authenticated remote peer identity & tags |
| `KNOT_SCOPES` | Comma-separated `--scopes` / `--only` filter |
| `KNOT_DIRECTION` | `both`, `pull`, or `push` |
| `KNOT_DRY_RUN` | `1` if `--dry-run` was set, otherwise `0` |

A sibling tool only needs to check `if (getenv("KNOT_PIPE_FD"))` at startup to seamlessly switch into peer-to-peer mode over `knot`—no separate sync server or subcommand required.

## Built-in Tools & Linux Landlock Sandboxing

`knot` ships with pre-registered tool definitions (all customizable in `~/.config/knot/init.lua`):

| Tool | Transport | Default Command | Landlock `read_write` Paths |
|---|---|---|---|
| `desk` | `fd` | `desk sync` | `~/.local/share/desk`, `~/.claude`, `~/.agents`, `~/.codex`, `~/.config/magi` |
| `hexe` | `fd` | `hexe` | `/tmp`, `/run/user` |
| `besa` | `fd` | `besa sync` | `~/.local/share/besa`, `~/.local/state/besa` |
| `oslo` | `fd` | `oslo sync` | `~/.local/share/oslo`, `~/.local/state/oslo`, `~/.local/sbin` |

Inspect registered tools and sandbox policies:

```sh
knot tools
```

Before executing `remote_cmd` on the server side, `knot` applies a **Linux Landlock LSM** ruleset (`libvoid` / kernel syscalls) restricting filesystem access strictly to the tool's declared `sandbox.read` and `sandbox.read_write` paths—so even a compromised remote tool cannot read outside its allowlisted directories.

## Running Pipes & `knot sync`

```sh
# Open a specific tool pipe with one peer
knot pipe nova desk
knot pipe nova desk --scopes projects,tasks --dry-run

# Bridge raw stdio to a remote tool
echo '{"op":"ping"}' | knot pipe nova hexe --stdio

# Run all enabled sync tools across online peers
knot sync
knot sync desk nova
knot sync oslo --only macros --pull
```

## Registering Your Own Tool in `init.lua`

```lua
local knot = require("knot")

knot.tool.mytool = {
  transport = "fd",
  enabled = true,
  local_cmd = { "mytool", "sync" },
  remote_cmd = { "mytool", "sync" },
  scopes = { "notes", "bookmarks" },
  sandbox = {
    landlock = true,
    read = { "/usr", "/nix/store", "/etc", "~/.config/mytool" },
    read_write = { "~/.local/share/mytool" },
  },
}
```

# Universal QUIC Pipes & Landlock Sandboxing

`knot` is strictly a **pure byte-pipe broker**: it authenticates peers, enforces capability ACLs (`pipe:<tool>`), sandboxes remote tool processes with Linux Landlock, and hands both sides a raw full-duplex encrypted QUIC stream (`0x20`). `knot` has **no** built-in sync logic, sync flags, or hardcoded tool list—sibling tools decide their own wire protocols.

## How a QUIC Pipe Works

```text
Local tool (client)                                   Remote tool (server)
───────────────────                                   ────────────────────
knot p open nova mytool                               knot daemon on nova
  1. Open QUIC Stream 0x20 to nova                      2. Verify ACL `pipe:mytool`
  3. Send JSON header (tool, args)                      3. Apply Linux Landlock sandbox
  4. Receive {"ok":true}                                   (read + read_write allowlist)
  5. Spawn local_cmd with KNOT_PIPE_FD=3                4. Spawn remote_cmd with
     (or bridge raw stdin/stdout)                          KNOT_PIPE_FD=3 (or stdio)
                                                           and KNOT_* identity env vars
  6. Full-duplex raw byte splice ◄════ AES-256-GCM ════► 6. Full-duplex raw byte splice
```

## Transport Modes: `fd` vs `stdio`

Each tool in `knot.tool.<name>` chooses one of two transports:

- **`transport = "fd"` (default, recommended)**: `knot` creates a `socketpair(AF_UNIX, SOCK_STREAM)` and inherits fd **3** (`KNOT_PIPE_FD=3`) into the child process. Your tool keeps its normal terminal `stdin`/`stdout`/`stderr` free while exchanging raw protocol bytes over fd 3.
- **`transport = "stdio"`**: `knot` bridges the child's `stdin` and `stdout` directly to the QUIC stream. You can also force raw terminal stdio bridging on any call with `knot p open <peer> <tool> --stdio`.

## Environment Contract (`KNOT_*`)

Both the local (`KNOT_SIDE=client`) and remote (`KNOT_SIDE=server`) tool processes receive verified transport and identity metadata:

| Variable | Value |
|---|---|
| `KNOT_PROTO` | `knot-pipe/1` |
| `KNOT_PIPE_FD` | `3` (when `transport = "fd"`) |
| `KNOT_TOOL` | Registered tool name |
| `KNOT_SIDE` | `client` (initiator) or `server` (remote responder) |
| `KNOT_SELF_DID` / `KNOT_SELF_NAME` / `KNOT_SELF_ROLE` | Local node identity |
| `KNOT_PEER_DID` / `KNOT_PEER_NAME` / `KNOT_PEER_TAGS` | Authenticated remote peer identity & tags |

A sibling tool only needs to check `if (getenv("KNOT_PIPE_FD"))` at startup (or call `knot.sock` RPC directly via `knot n config lua-api`) to talk peer-to-peer over `knot`.

## Registering Tools & Landlock Sandboxing

`knot.tool` starts empty by default. Register any tool you want in `~/.config/knot/init.lua`:

```lua
local knot = require("knot")

knot.tool.mytool = {
  transport = "fd",
  enabled = true,
  allow_args = true,   -- false by default; must be true to accept remote `-- ARGS...`
  local_cmd = { "mytool" },
  remote_cmd = { "mytool" },
  sandbox = {
    landlock = true,
    read = { "/usr", "/nix/store", "/etc", "~/.config/mytool" },
    read_write = { "~/.local/share/mytool" },
  },
}
```

Inspect registered tools and sandbox policies:

```sh
knot p ls
```

Open a pipe:

```sh
# Open a registered tool pipe (passes any trailing args after `--`)
knot p open nova mytool -- --flag value

# Bridge raw terminal stdin/stdout directly to the remote tool
echo '{"op":"ping"}' | knot p open nova mytool --stdio
```

Before executing `remote_cmd` on the server side, `knot` isolates the child process with:

- **Direct Linux Landlock LSM syscalls (ABI v1–v6)**: restricts filesystem access strictly to declared `sandbox.read` / `sandbox.read_write` paths plus individual `/dev/null`, `/dev/urandom`, `/dev/zero` rules (no `/dev/pts`), handles `TRUNCATE` & `IOCTL_DEV`, denies TCP bind/connect on ABI >= 4, scopes signals & abstract Unix sockets on ABI >= 6, and aborts (`exit 126`) fail-closed if ruleset enforcement fails.
- **Process & environment isolation**: `clearenv` to a minimal allowlist, `close_range` FD sweep, `setpgid`, `PR_SET_PDEATHSIG(SIGKILL)`, `RLIMIT_CORE = 0`, `RLIMIT_FSIZE = 64 MiB`, unconditional `dropAllCaps`, and `PR_SET_NO_NEW_PRIVS`.
- **Argument gating**: remote arguments passed after `--` are rejected (`ArgsNotAllowed`) unless `allow_args = true` is explicitly configured on the tool.

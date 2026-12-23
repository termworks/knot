# Complete CLI & Environment Reference

Global options: `-h` / `--help`, `-V` / `--version`, `--no-color`, `--system`, `--config <FILE>`.

`knot` uses **4 unique single-letter top-level groups** (`n`, `m`, `w`, `p`) so any multi-letter machine name (`node`, `mesh`, `nova`, etc.) connects directly without ever colliding with a command.

## Direct Peer & Fleet Execution

| Command | Usage & Key Flags |
|---|---|
| `knot <peer>` | `knot <peer> [--cd DIR] [--shell SH] [--env K=V] [--resume [ID]] [--new] [--no-resume] [--grace DUR] [--forward SPEC] [--expose SPEC]` — Roaming PQ PTY shell with full OSC & pixel passthrough (`<peer>` may be a direct name, `peer@mesh`, `alias@hop`, bridged alias, or explicit `hop/target`) |
| `knot <peer> -- <cmd...>` | `knot <peer> [--cd DIR] [--shell SH] [--env K=V] [--tty\|--no-tty] [--forward SPEC] [--expose SPEC] -- <cmd...>` — Live-streaming remote command with binary stdin & signal forwarding |
| `knot -- <cmd...>` | `knot [-1\|--compact] [--serial] [--tag TAG] [--cd DIR] [--timeout MS] -- <cmd...>` — Execute in parallel across all trusted peers (or `--tag TAG`) |

## `n` — Node (Local Daemon, Status, Health, Logs & Config)

| Command | Usage & Key Flags |
|---|---|
| `knot n run` | `knot n run [--userspace\|--system] [--ephemeral] [--join URI\|-\|env] [--key-fd N] [--tun] [--cidr CIDR] [--dns] [--dns-port PORT] [--relay] [--listen ADDR]` |
| `knot n status` | `knot n status [--json] [--system]` — Local `did:key`, `pq_pin`, overlay IPs, PQ suite & live daemon status (works online & offline) |
| `knot n key` | `knot n key <status \| encrypt \| decrypt \| passwd> [--key-fd N] [--json] [--system]` — Optional Argon2id + AES-256-GCM encryption for `node.key` |
| `knot n doctor` | `knot n doctor [--system]` — Full local health check (identity, PQ suite, roster, config, daemon, TUN) |
| `knot n logs` | `knot n logs [-f\|--follow] [-n N] [--json]` — View or stream daemon activity ring buffer |
| `knot n config` | `knot n config <show \| check \| init [--force] \| path \| completions <oslo\|bash\|zsh\|fish> \| lua-api>` |

## `m` — Mesh (Peers, TUI, Pairing, Probes, Facts & ACLs)

| Command | Usage & Key Flags |
|---|---|
| `knot m ls` | `knot m ls [peer] [--net MESH] [-W\|--wide] [--all] [--json]` — Live table (including `MESH` & bridged `via`), wide table, or single-peer detail card |
| `knot m top` | `knot m top [--all] [--system]` — Interactive live mesh TUI dashboard with RTT sparklines |
| `knot m invite` | `knot m invite [--net MESH] [--name N] [--for DUR] [--role R] [--group CSV] [--allow CSV] [--relay HOST:PORT] [--ttl 15m] [--addr HOST:PORT] [-c\|--copy] [--qr] [--raw] [--json]` |
| `knot m join` | `knot m join [knot://...\|-] [--as ALIAS] [--allow CSV\|none\|*] [--yes] [--ephemeral] [--tun] [--cidr CIDR] [--dns] [--timeout MS]` |
| `knot m revoke` | `knot m revoke <peer\|did> [--net MESH] [-y\|--yes]` — Dual-signed permanent revocation & immediate disconnect |
| `knot m allow` | `knot m allow <src> <dst> [--net MESH] [--cap CSV] [--both] [--for DUR]` — Temporary or permanent directional access grant |
| `knot m deny` | `knot m deny <src> <dst> [--net MESH]` — Immediately revoke a directional allow grant |
| `knot m policy` | `knot m policy <ls \| add <id> --from SEL --to SEL --allow CSV [--both] [--for DUR] \| rm <id>> [--net MESH]` — Signed P2P directional group policies |
| `knot m group` | `knot m group <ls \| <peer> set\|add\|rm <CSV>> [--net MESH]` — Manage peer group membership |
| `knot m net` | `knot m net <ls \| new <name> \| rename <old> <new> \| default <mesh> \| leave <mesh> [--yes]>` — Manage owned & joined meshes |
| `knot m cap` | `knot m cap <mesh> <CSV \| none \| *>` — Set sovereign local inbound capability ceiling for a joined mesh |
| `knot m bridge` | `knot m bridge <ls \| add <id> --from MESH[:SEL] --to MESH[:SEL] --allow CSV [--mode hop\|e2e] [--as ALIAS] [--for DUR] \| rm <id>>` — Opt-in invisible proxy chaining |
| `knot m ping` | `knot m ping [peer] [-c N] [--timeout MS]` — Probe all peers (no arg) or continuous NAT-aware PQ QUIC ping `<peer>` |
| `knot m facts` | `knot m facts [peer...] [--tag TAG]` — Parallel hardware/OS/RAM/uptime inventory (no arg = all peers) |
| `knot m acl` | `knot m acl [ls \| check <src> [dst] <capability>] [--net MESH]` — Inspect local host caps or simulate effective directional access |

## `w` — Wire (Split-Tunnel VPN, TCP/Unix Tunnels & SOCKS5)

| Command | Usage & Key Flags |
|---|---|
| `knot w vpn` | `knot w vpn <up \| down \| exit <peer \| off>> [--system]` — Control `knot0` L3 overlay & exit-node routing |
| `knot w tun` | `knot w tun <ls \| up [--reverse\|-R] <name \| peer spec> \| expose <port\|unix:/path> --as NAME [--allow TAG]>` |
| `knot w proxy` | `knot w proxy <peer> [port\|addr]` · `knot w proxy --via <peer> [--socks5 127.0.0.1:1080]` |

## `p` — Pipe (Pure Byte Pipes, File Copy, Raw Netcat & Zero-Roster Share)

| Command | Usage & Key Flags |
|---|---|
| `knot p open` | `knot p open <peer> <tool> [--stdio] [--timeout MS] [-- ARGS...]` — Landlock-sandboxed QUIC byte pipe |
| `knot p ls` | `knot p ls` — List registered QUIC pipe tools, transports, and Landlock policies |
| `knot p cp` | `knot p cp [-r] [-u\|--update] <local\|-> <peer:remote>` · `knot p cp [-r] [-u\|--update] <peer:remote> <local\|->` (streaming up to 4 GiB) |
| `knot p nc` | `knot p nc <peer> <port\|host:port\|unix:/path\|expose:name>` · `knot p nc -l [--bind ADDR] [--addr HOST:PORT] [--for 15m] [--qr] [-c]` · `knot p nc <knot-share://...>` |
| `knot p share` | `knot p share serve <port\|host:port\|unix:/path\|--sh> [--for 1h] [--once] [--cd DIR] [--qr] [-c]` · `knot p share connect [uri\|-] [bind] [--stdio]` (reads `KNOT_SHARE_URI`, stdin, or clipboard if omitted) |

## Internal Helpers

| Command | Usage |
|---|---|
| `knot _rpc` | `knot _rpc [--socket PATH] [--stdin \| <json>]` — Send a framed JSON RPC request to the local daemon |
| `knot _complete` | `knot _complete <groups\|subcommands\|peers\|peers-colon\|tools\|tunnels>` — Dynamic shell completion backend |

## Environment Variables

| Variable | Effect |
|---|---|
| `KNOT_INVITE_URI` | Supply a signed `knot://...` invite URI without passing it in `argv` (`knot m join`, `knot n run --join env`) |
| `KNOT_KEY_PASS` | Supply passphrase for an encrypted `knot-key/2` `node.key` (prefer `--key-fd N` for production daemons) |
| `KNOT_SHARE_URI` | Supply a signed `knot-share://...` capability URI without passing it in `argv` (`knot p share connect`) |
| `KNOT_NODE_NAME` | Override default node name (defaults to short hostname) |
| `KNOT_CONFIG` | Override path to `init.lua` |
| `KNOT_CONFIG_DIR` | Override config directory (default `~/.config/knot` or `/etc/knot`) |
| `KNOT_STATE_DIR` | Override persistent state directory (`node.key`, `meshes.json`, `meshes/<mesh_id>/{roster.lock,invites.json,bridges.json}`) |
| `KNOT_DATA_DIR` | Override data directory |
| `KNOT_RUNTIME_DIR` | Override runtime directory containing `knot.sock` |
| `KNOT_SOCKET` | Override exact Unix socket path |
| `NO_OSC44XXX` | Disable all `OSC 44xxx` terminal protocol emissions (set to `1` / `true`) |
| `NO_COLOR` / `FORCE_COLOR` | Disable or force ANSI color output |

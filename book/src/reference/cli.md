# Complete CLI & Environment Reference

Global options supported before or alongside commands: `-h` / `--help`, `-V` / `--version`, `--no-color`, `--system`, `--config <FILE>`.

## Node & Daemon

| Command | Aliases | Usage & Key Flags |
|---|---|---|
| `knot status` | `st` | `knot st [--json] [--system]` — Live daemon state, PQ suite, PQ pin, NAT type, peer count |
| `knot daemon` | `d`, `serve` | `knot daemon [--userspace\|--system] [--ephemeral] [--join URI] [--tun] [--cidr CIDR] [--dns] [--dns-port PORT] [--relay] [--listen ADDR]` |
| `knot top` | `watch` | `knot top [--all] [--system]` — Interactive live mesh TUI dashboard with RTT sparklines |
| `knot events` | `logs` | `knot events [-f\|--follow] [-n N] [--json]` — View or stream daemon activity ring buffer |
| `knot id` | `whoami` | `knot id [--json] [--system]` — Local `did:key`, SHA3-256 `pq_pin`, PQ suite, overlay IPv4/IPv6 |
| `knot doctor` | `diag` | `knot doctor [--system]` — Full local health check (identity, PQ suite, roster, config, daemon, TUN) |

## Mesh & Zero-Trust

| Command | Aliases | Usage & Key Flags |
|---|---|---|
| `knot invite` | `inv` | `knot invite [--name N] [--for DUR] [--role R] [--tags CSV] [--allow CSV] [--ttl 15m] [--addr HOST:PORT] [-c\|--copy] [--qr] [--raw] [--json]` |
| `knot join` | `enroll` | `knot join [knot://...] [--ephemeral] [--tun] [--cidr CIDR] [--dns] [--timeout MS]` (reads stdin/clipboard if URI omitted) |
| `knot peers` | `ls`, `peer` | `knot ls [peer] [-W\|--wide] [-w\|--watch] [--all] [--json]` — Live table, wide table, TUI, or single-peer detail card |
| `knot ping` | — | `knot ping <peer> [-c N]` — Continuous NAT-aware PQ QUIC latency probe with min/avg/max summary |
| `knot check` | — | `knot check [peer] [-c N] [--timeout MS]` — Fleet-wide reachability & RTT probe |
| `knot acl` | `acls` | `knot acl list` · `knot acl check <peer> <capability>` |
| `knot revoke` | `kick`, `rm` | `knot revoke <peer\|did> [-y\|--yes]` — Dual-signed permanent revocation & immediate disconnect |

## Fleet & Shell (SSH-over-QUIC)

| Command | Aliases | Usage & Key Flags |
|---|---|---|
| `knot <peer>` | `ssh`, `sh` | `knot nova [cmd...]` · `knot ssh <peer> [--cd DIR] [--tty] [--timeout MS] [-- CMD...]` |
| `knot run` | `exec` | `knot run <peer\|--all\|--tag TAG> [-1\|--compact] [--serial] [--cd DIR] [--timeout MS] -- <cmd...>` |
| `knot cp` | `copy` | `knot cp [-r] <local\|-> <peer:remote>` · `knot cp [-r] <peer:remote> <local\|->` |
| `knot facts` | `info` | `knot facts [peer...\|--all\|--tag TAG]` — Parallel hardware/OS/RAM/uptime inventory table |

## VPN, Tunnels & Proxy

| Command | Aliases | Usage & Key Flags |
|---|---|---|
| `knot up` / `knot down` | — | `knot up [--system]` · `knot down [--system]` — Toggle `knot0` L3 overlay |
| `knot exit` | `exit-node` | `knot exit <peer \| off>` — Route default traffic via an exit node or restore split-tunnel |
| `knot tunnel` | `tun` | `knot tun list` · `knot tun up <name>` · `knot tun up <peer> <port\|local:remote\|unix:/a:unix:/b\|port:unix:/b>` |
| `knot expose` | `ex` | `knot expose <port\|unix:/path.sock> --as <name> [--allow TAG]` — Print Lua expose snippet |
| `knot proxy` | `socks` | `knot proxy <peer> [port\|addr]` · `knot proxy --via <peer> [--socks5 127.0.0.1:1080]` |

## Pipes, Sharing, Config & Completions

| Command | Aliases | Usage & Key Flags |
|---|---|---|
| `knot nc` | `netcat` | `knot nc <peer> <port\|host:port\|unix:/path\|expose:name>` · `knot nc -l [--bind ADDR] [--addr HOST:PORT] [--for 15m] [--qr] [-c]` · `knot nc <knot-share://...>` |
| `knot share` | `connect` | `knot share <port\|host:port\|unix:/path\|--sh> [--for 1h] [--once] [--cd DIR] [--qr] [-c]` · `knot share <knot-share://...> [local_bind] [--stdio]` |
| `knot pipe` | — | `knot pipe <peer> <tool> [--stdio] [--scopes CSV] [--direction both\|pull\|push] [--dry-run] [-- ARGS...]` |
| `knot sync` | — | `knot sync [TOOL...] [PEER] [--only SCOPE] [--pull\|--push] [--dry-run]` |
| `knot tools` | — | `knot tools` — List registered QUIC pipe tools, transports, and Landlock policies |
| `knot config` | `cfg` | `knot config [show \| check \| init [--force] \| path]` |
| `knot lua-api` | — | `knot lua-api` — Print the embedded `knot.lua` cross-process RPC client stub |
| `knot completions` | `comp` | `knot completions <oslo \| bash \| zsh \| fish>` |

## Environment Variables

| Variable | Effect |
|---|---|
| `KNOT_NODE_NAME` | Override default node name (defaults to short hostname) |
| `KNOT_CONFIG` | Override path to `init.lua` |
| `KNOT_CONFIG_DIR` | Override config directory (default `~/.config/knot` or `/etc/knot`) |
| `KNOT_STATE_DIR` | Override persistent state directory (`node.key`, `roster.lock`, `invites.json`) |
| `KNOT_DATA_DIR` | Override data directory |
| `KNOT_RUNTIME_DIR` | Override runtime directory containing `knot.sock` |
| `KNOT_SOCKET` | Override exact Unix socket path |
| `NO_COLOR` / `FORCE_COLOR` | Disable or force ANSI color output |

# Everyday CLI Ergonomics

`knot` uses **4 unique single-letter top-level groups** (`n`, `m`, `w`, `p`) so the entire command surface is compact and no multi-letter machine name (`node`, `mesh`, `nova`, `pipe`, etc.) ever collides with a command.

## Direct Peer & Fleet Syntax

- **`knot <peer>`** (with optional `--cd DIR`) → interactive PTY shell on `<peer>`.
- **`knot <peer> -- <cmd...>`** → run `<cmd...>` on `<peer>` (all flags after `--` pass through untouched).
- **`knot -- <cmd...>`** (or `knot -1 -- <cmd...>`, `knot --tag gpu -- <cmd...>`) → omit `<peer>` to run in parallel across **all** trusted peers.

```sh
# Interactive PTY shell on nova (or a machine literally named `node`)
knot nova
knot node

# Run a command on nova (`--` required so flags never clash)
knot nova -- df -h
knot nova --cd /srv -- ls -la

# Run across all peers in parallel
knot -1 -- uname -sm
```

## Fuzzy Prefix Matching & Typo Suggestions

Peer lookups resolve in order:

1. Exact peer name or exact DID.
2. **Unique case-insensitive name prefix** — e.g. `knot nov` resolves `nova` automatically if no other peer starts with `nov`.
3. DID prefix match.

Mistyped peer names and subcommands get edit-distance suggestions, and old flat commands print a migration hint (`moved to 'knot m invite'`).

## Peer Views: Standard, Wide & Detail Card

- **`knot m ls`**: compact live table (`NODE`, `ROLE`, `STATE`, `OVERLAY`, `PATH`, `RTT`). Hides revoked and expired peers by default; pass `--all` to show them.
- **`knot m ls -W`** (`--wide`): expands the table with `ENDPOINT`, `TAGS`, `UPTIME`, and short `PQ PIN`.
- **`knot m ls <peer>`**: prints a single-peer detail card with full DID, full SHA3-256 PQ pin, overlay IPv4/IPv6, live path & RTT, session uptime, tags, allowed capabilities, and advertised subnets.
- **`knot m top`**: launches the interactive live TUI dashboard with rolling RTT sparklines.

## Node Identity, Status & Diagnostics

```sh
# Local did:key, SHA3-256 PQ pin, PQ suite, overlay IPs & live daemon status (works online & offline)
knot n status
knot n status --json

# Check local node health: identity, PQ suite, roster counts, Lua config, daemon socket, /dev/net/tun
knot n doctor

# Stream live daemon events
knot n logs -f
```

## Color Control

Color output respects TTY detection, `NO_COLOR`, `FORCE_COLOR`, `TERM=dumb`, and `--no-color`. Non-TTY output (e.g. piping `knot m invite`) automatically switches to raw machine-friendly formatting.

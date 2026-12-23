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

## Multi-Mesh Disambiguation, Fuzzy Prefix Matching & Suggestions

Peer lookups resolve deterministically in order:

1. **Explicit hop chain** — `tron/bob` routes via direct peer `tron` to bridged target `bob`.
2. **Qualified syntax** — `srv1@core` (mesh alias/ID) or `bob@tron` (bridging hop's verified roster name).
3. **Personal mesh (`self`)** — exact peer name or DID in your personal mesh.
4. **All meshes (exact)** — unambiguous exact peer name or DID across all joined meshes.
5. **Unique case-insensitive direct prefix** — e.g. `knot nov` resolves `nova` automatically if unambiguous (evaluated **before** bridged aliases so bridged ads can never shadow local direct peers).
6. **Unique advertised bridged alias** — e.g. `knot bob` reaches a bridged peer transparently.

Mistyped peer names and subcommands get edit-distance suggestions, and old flat commands print a migration hint (`moved to 'knot m invite'`).

## Peer Views: Standard, Wide & Detail Card

- **`knot m ls`**: compact live table (`NODE`, `MESH`, `ROLE`, `STATE`, `OVERLAY`, `PATH`, `RTT`) including bridged peers (`via <hop>`). Filter by mesh with `--net <mesh>`; pass `--all` to show revoked and expired peers.
- **`knot m ls -W`** (`--wide`): expands the table with `ENDPOINT`, `TAGS`, `UPTIME`, and short `PQ PIN`.
- **`knot m ls <peer>`**: prints a single-peer detail card with full DID, full SHA3-256 PQ pin, owning mesh, overlay IPv4/IPv6, live path & RTT, session uptime, tags, allowed capabilities, and advertised subnets.
- **`knot m net ls`** / **`knot m bridge ls`**: inspect owned/joined meshes, local `host_cap` ceilings, and active opt-in bridge rules.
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

# Everyday CLI Ergonomics

`knot` is designed to stay out of your way when you type it dozens of times a day.

## Direct Peer Shorthand

Any first argument that is not a built-in command or alias is checked against your active roster. If it matches a peer, `knot` treats it as `knot ssh <peer> [cmd...]`:

```sh
# Interactive PTY shell on nova
knot nova

# Run a command on nova
knot nova df -h

# Pass flags through to ssh
knot nova --cd /srv -- ls -la
```

## Fuzzy Prefix Matching & Typo Suggestions

Peer lookups across `knot <peer>`, `knot ssh`, `knot ping`, `knot peer`, and `knot run` resolve in order:

1. Exact peer name or exact DID.
2. **Unique case-insensitive name prefix** — e.g. `knot nov` resolves `nova` automatically if no other peer starts with `nov`.
3. DID prefix match.

If you mistype a command or peer name, `knot` runs Levenshtein edit-distance matching against both your roster and built-in commands:

```text
$ knot nvoa
✗ unknown command or peer: nvoa
  › did you mean peer `knot nova`?
```

## Peer Views: Standard, Wide & Detail Card

- **`knot ls`** (alias for `knot peers`): compact live table (`NODE`, `ROLE`, `STATE`, `OVERLAY`, `PATH`, `RTT`). Hides revoked and expired peers by default; pass `--all` to show them.
- **`knot ls -W`** (`--wide`): expands the table with `ENDPOINT`, `TAGS`, `UPTIME`, and short `PQ PIN`:

```text
  NODE  ROLE     STATE      OVERLAY          PATH      RTT  ENDPOINT              TAGS  UPTIME  PQ PIN
  ----  -------  ---------  ---------------  --------  ---  --------------------  ----  ------  ------------
  gate  [relay]  ● trusted  100.100.145.19   ● direct  6ms  179.67.215.154:7443   —     2h 14m  9LHp1vb9K4tL
  nova  [peer]   ● trusted  100.100.104.149  ● direct  7ms  82.170.120.92:7443    dev   1h 40m  1S0num3MN7WE
```

- **`knot peer <name>`** (or `knot peers <name>`): prints a single-peer detail card with full DID, full SHA3-256 PQ pin, overlay IPv4/IPv6, live path & RTT, session uptime, tags, allowed capabilities, and advertised subnets.
- **`knot ls -w`** (`--watch`): launches the interactive [`knot top`](../observability/top-and-events.md) live dashboard.

## Diagnostics & Identity Cards

```sh
# Show local did:key, SHA3-256 PQ pin, active PQ suite, overlay IPs & state dir
knot id
knot id --json

# Check local node health: identity, PQ suite, roster counts, Lua config, daemon socket, /dev/net/tun
knot doctor

# Live daemon status (shows [ephemeral] badge in RAM-only mode)
knot st
knot st --json
```

## Actionable Error Messages & Color Control

Common transport and permission failures print plain explanations and the exact recovery command (such as `sudo setcap cap_net_admin+ep ~/.local/bin/knot` on `PermissionDenied`, or `knot invite --for 3d` on `PeerRevoked`).

Color output respects TTY detection, `NO_COLOR`, `FORCE_COLOR`, `TERM=dumb`, and the global `--no-color` flag. Non-TTY output (e.g. piping `knot invite`) automatically switches to raw machine-friendly formatting.

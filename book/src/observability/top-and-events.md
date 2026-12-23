# Live TUI (`knot m top`) & Event Log (`knot n logs`)

Monitor your mesh, watch `relay → direct` NAT upgrades happen in real time, track ticking lease countdowns, and jump straight into remote shells without leaving the dashboard.

## Interactive Dashboard (`knot m top`)

```sh
knot m top
```

`knot m top` opens a zero-dependency alt-screen TUI refreshing every second over the daemon's Unix socket:

### Features & Hotkeys

- **Rolling RTT Sparklines**: tracks the last 10 latency samples per peer rendered as color-coded Unicode blocks (`▁▂▃▄▅▆▇█`).
- **Live Lease Countdowns**: expiring peers tick down live (`◐ 2d 14h`, `◐ 42m`, `◐ 9s`).

| Key | Action |
|---|---|
| `j` / `↓`, `k` / `↑` | Move peer selection cursor |
| `Enter` or `s` | Temporarily leave alt-screen, drop into an interactive PQ shell on the selected peer, and return to `knot m top` on exit |
| `p` | Trigger a live NAT-aware PQ QUIC `ping` / ICE punch on the highlighted peer |
| `a` | Toggle showing expired & revoked peers |
| `r` | Force an immediate refresh |
| `q` or `Ctrl+C` | Restore terminal and exit cleanly |

## Live Daemon Event Stream (`knot n logs`)

The daemon maintains an in-memory ring buffer of the last **200 structured mesh events** (daemon startup, peer connects with path, disconnects with reason—`disconnected`, `lease expired`, `revoked`—new PQ invite enrollments, revocations, directional policy/group updates, mesh create/leave, sovereign `host_cap` updates, and bridge add/remove).

```sh
# Show recent events (default last 50)
knot n logs
knot n logs -n 20

# Follow live events continuously until Ctrl+C
knot n logs -f
knot n logs --follow

# Machine-readable JSON output
knot n logs --json
```

# Live TUI (`knot top`) & Event Log (`knot events`)

Monitor your mesh, watch `relay → direct` NAT upgrades happen in real time, track ticking lease countdowns, and jump straight into remote shells without leaving the dashboard.

## Interactive Dashboard (`knot top` / `knot ls -w`)

```sh
knot top
# or
knot watch
knot ls -w
```

`knot top` opens a zero-dependency alt-screen TUI refreshing every second over the daemon's Unix socket:

```text
◆ knot top [hybrid PQ]  X-Wing + ML-DSA-65 + AES-256-GCM
────────────────────────────────────────────────────────────────────────────────────────
  tron (peer)  ·  overlay 100.100.175.71  ·  vpn knot0  ·  nat cone-nat (137.224.252.107:7443)

  NODE     ROLE     STATE      OVERLAY          PATH      RTT  TREND       UPTIME
  ───────  ───────  ─────────  ───────────────  ────────  ───  ──────────  ──────
  ▸ nova   [peer]   ● trusted  100.100.104.149  ● direct  6ms  ▃▄▃▃▄▃▃▄▃▃  1h 12m
    lama   [peer]   ● trusted  100.100.6.205    ● direct  0ms  ▁▁▁▁▁▁▁▁▁▁  1h 15m
    guest  [peer]   ◐ 2d 14h   100.100.215.140  ◐ relay  24ms  ▆▅▆▇▆▅▆▅▆▅  4m 18s
    gate   [relay]  ● trusted  100.100.145.19   ● direct  6ms  ▃▃▃▄▃▃▃▃▃▃  1h 15m

────────────────────────────────────────────────────────────────────────────────────────
  j/k select  ·  Enter/s ssh  ·  p ping/punch  ·  a show all  ·  r refresh  ·  q quit
```

### Features & Hotkeys

- **Rolling RTT Sparklines**: tracks the last 10 latency samples per peer rendered as color-coded Unicode blocks (`▁▂▃▄▅▆▇█`).
- **Live Lease Countdowns**: expiring peers tick down live (`◐ 2d 14h`, `◐ 42m`, `◐ 9s`).

| Key | Action |
|---|---|
| `j` / `↓`, `k` / `↑` | Move peer selection cursor |
| `Enter` or `s` | Temporarily leave alt-screen, drop into `knot ssh <selected>`, and return to `knot top` on exit |
| `p` | Trigger a live NAT-aware PQ QUIC `ping` / ICE punch on the highlighted peer |
| `a` | Toggle showing expired & revoked peers |
| `r` | Force an immediate refresh |
| `q` or `Ctrl+C` | Restore terminal and exit cleanly |

## Live Daemon Event Stream (`knot events` / `knot logs`)

The daemon maintains an in-memory ring buffer of the last **200 structured mesh events** (daemon startup, peer connects with path, disconnects with reason—`disconnected`, `lease expired`, `revoked`—new PQ invite enrollments, and revocations).

Inspect or stream events from any terminal without switching to the daemon's log window:

```sh
# Show recent events (default last 50)
knot events
knot logs -n 20

# Follow live events continuously until Ctrl+C
knot events -f
knot logs --follow

# Machine-readable JSON output
knot events --json
```

Example output showing an automatic `relay → direct` upgrade on `nova`:

```text
◆ knot events [log]  live daemon activity
────────────────────────────────────────────────────────────────────
  16:33:09  ◈ start   tron          PQ daemon ready
  16:33:09  ● up      gate          direct
  16:33:09  ● up      lama          direct
  16:33:13  ● up      nova          relay
  16:33:39  ✗ down    nova          disconnected
  16:33:39  ● up      nova          direct
```

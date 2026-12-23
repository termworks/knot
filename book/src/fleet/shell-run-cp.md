# Direct Peer Shell, Parallel Fleet Exec & File Copy

`knot` embeds a full native shell-over-QUIC engine (`liblink`, QUIC Stream `0x10`) authenticated by your hybrid post-quantum `ML-DSA-65 + Ed25519` mesh identity—no OpenSSH daemon, no `authorized_keys` distribution, and no port 22 exposed.

Because top-level commands are **strictly 4 single letters** (`n`, `m`, `w`, `p`), any peer name (even a machine named `node`, `mesh`, or `nova`) connects directly with zero command collision.

## Interactive Shell & Single-Peer Command (`knot <peer>`)

- **Without `--`**: drops directly into a **roaming, resumable interactive PTY shell** with full modern terminal & OSC passthrough.
- **With `-- <cmd...>`**: live-streams stdout/stderr, binary stdin, and `SIGINT`/`SIGTERM` signals over QUIC with no buffering or 30s timeout.

```sh
# Roaming interactive PTY shell on nova
knot nova

# Reattach to your most recent detached session on nova (or a specific 32-hex ID)
knot nova --resume
knot nova --resume=<session-id>

# Start a fresh session, disable resume, or customize the detach survival window
knot nova --new
knot nova --no-resume
knot nova --grace 2h

# Start in a specific remote directory, custom shell, and forwarded env vars
knot nova --cd /srv/app --shell oslo --env EDITOR=hx --env MY_FLAG=1

# Session-bound local forwards (--forward) and reverse exposes (--expose)
knot nova --forward 5432 --expose 3000

# Live-streaming remote command with binary stdin and Ctrl+C signal forwarding
tar cf - ./src | knot nova -- tar xf - -C /srv/src
knot nova -- tail -f /var/log/app.log

# Force PTY allocation (or disable PTY explicitly)
knot nova --tty -- htop
knot nova --no-tty -- uname -a
```

### Full Modern Terminal & Custom OSC Passthrough

`knot` puts the local TTY into full POSIX `cfmakeraw` mode (`OPOST=0`, `IEXTEN=0`, `ISTRIP=0`, `CS8`) and streams bytes untouched over QUIC, so every modern terminal sequence passes through cleanly in both directions:

- **Bidirectional custom OSCs & cross-host Drag-and-Drop**: OSC 52 clipboard, OSC 8 hyperlinks, OSC 7/133 shell integration, OSC 66 text sizing, OSC 9/99/777 notifications, Kitty graphics APC, Sixel DCS, and all `./term` custom protocols (`osc_menu`, `osc_toasts`, `osc_popover`, `osc_pills`, `osc_uikit`, `OSC 44700`). When running inside an OSC44xxx-capable terminal, `knot` announces remote session metadata (`peer`, `did`, `home`) so dragging files between local and remote panes transparently invokes `knot p cp`; set `NO_OSC44XXX=1` to suppress all OSC44xxx emission even in supporting terminals.
- **Pixel-accurate `TIOCGWINSZ` / `SIGWINCH`**: sends full `(rows, cols, xpixel, ypixel)` on open and on every resize so Kitty graphics, Sixel, and image previewers render at exact pixel dimensions.
- **Automatic safe terminal environment forwarding**: propagates `COLORTERM`, `TERM_PROGRAM`, `TERM_PROGRAM_VERSION`, `LANG`, `LC_CTYPE`, `LC_ALL`, `NO_COLOR`, and `FORCE_COLOR`, plus any `--env KEY=VAL` or `knot.host.<peer>.env` entries (server enforces a strict blocklist rejecting `LD_*`, `PATH`, `IFS`, `BASH_ENV`, `KNOT_*`, etc.).
- **Safe `TERM` fallback**: if the local `TERM` terminfo entry does not exist on the remote host, `knot` automatically falls back to `xterm-256color` while keeping `COLORTERM` and `TERM_PROGRAM` intact.

### Mosh-Grade Roaming & Lossless Resume

Unlike Mosh's VT100 screen-scraper (which breaks scrollback and strips custom OSCs), `knot` tracks exact monotonic byte offsets `(out_seq, rx_seq)` backed by a per-session 256 KiB circular replay buffer:

- Interactive PTY shells never hit an idle timeout.
- Client and server exchange 2-second keepalives (`0x17`). If your laptop sleeps, changes Wi-Fi, or switches between direct P2P and a `gate` relay, `knot` buffers typed keystrokes locally, reconnects automatically with backoff (`250ms..2s`), replays every missed byte from `last_rx_seq`, and restores your terminal seamlessly (press `Ctrl+C` twice within 1.5s while disconnected to abort cleanly).
- Detached PTYs survive for `30m` by default (configurable via `knot.shell.detach_ttl` or `--grace DUR`), are strictly bound to the authenticated peer's `did:key` (cross-peer attach is impossible), and are immediately killed and reaped on peer revocation, lease expiry, or signed policy revocation/expiry.

## Parallel Fleet Execution (`knot -- <cmd...>`)

Omit `<peer>` to execute concurrently across **all** active trusted peers (or filter with `--tag <tag>`). Multiple peers run in parallel worker threads so one slow or offline host never stalls the rest of the fleet:

```sh
# Parallel execution across every active trusted peer
knot -- uptime

# Compact 1-line-per-peer output (-1 / --compact)
knot -1 -- uname -sm

# Filter by signed roster group/tag
knot --tag servers -- nvidia-smi

# Run sequentially instead of in parallel
knot --serial -- df -h /
```

Example `--compact` output (remote output in `-1` and `knot m facts` is terminal-escape sanitized):

```text
  ✓ nova         Linux x86_64
  ✓ lama         Linux aarch64
```

## Fleet Inventory (`knot m facts`)

`knot m facts` gathers architecture, kernel version, CPU cores, memory usage, `/proc/uptime`, and live QUIC path concurrently across peers (no peer arg = all peers):

```sh
knot m facts
knot m facts --tag prod
knot m facts nova lama
```

Example output:

```text
◆ knot m facts [2 peers]  remote host inventory

  NODE  ARCH     KERNEL  CPU  RAM          UPTIME  PATH
  ----  -------  ------  ---  -----------  ------  --------
  nova  x86_64   7.3.0   8    1.5Gi/15Gi   1d 17h  ● direct
  lama  aarch64  7.0.14  20   3.1Gi/121Gi  31d 7h  ● direct
```

## Fast File Copy (`knot p cp`)

Transfer single files, entire directories (`-r`), or raw stdin/stdout streams (`-`) over multiplexed post-quantum QUIC streams (`0x10`, governed by the `cp` capability):

```sh
# Push a single file (preserves POSIX file permissions + live progress bar on TTY)
knot p cp ./app.bin nova:/tmp/app.bin

# Pull a remote file
knot p cp nova:/var/log/app.log ./app.log

# Recursively push or pull a directory (with [i/N] file counter; -u skips unchanged files)
knot p cp -r ./dist nova:/srv/dist
knot p cp -r --update ./dist nova:/srv/dist
knot p cp -r nova:/srv/backups ./backups

# Stream stdin directly to a remote file
pg_dump mydb | gzip | knot p cp - nova:/tmp/mydb.sql.gz

# Stream a remote file directly to stdout (no progress noise on stdout)
knot p cp nova:/etc/os-release - | grep PRETTY_NAME
```

Transfers stream directly between disk and QUIC in 64 KiB chunks (~128 KiB constant RAM on both sides) supporting files up to 4 GiB. Transfers larger than 64 KB display a live ANSI block progress bar with throughput and ETA on stderr when stderr is a TTY.

> **File Transfer Guardrails:** `knot p cp` works across direct and bridged peers (`knot p cp ./file bob:/tmp/file` or `knot p cp ./file tron/bob:/tmp/file`), enforces a 4 GiB upper cap, writes to an `O_CREAT|O_EXCL|O_NOFOLLOW` temp file with atomic `rename()` on completion, masks file modes to `& 0o777` (no SUID/SGID), uses `O_NOFOLLOW` regular-file reads on downloads, rejects symlinks and `..` traversal in `-r` pulls, and blocks reads/writes targeting `knot`'s own state/config/data/runtime directories (`node.key`, `meshes.json`, `invites.json`, `roster.lock`, `init.lua`, custom CLI `--config` files, `plugin/`, `knot.sock`) as well as `/proc`, `/sys`, and `/dev`.

# Direct Peer SSH, Parallel Fleet Exec & File Copy

`knot` embeds a full native SSH-over-QUIC engine (`liblink`, QUIC Stream `0x10`) authenticated by your hybrid post-quantum `ML-DSA-65 + Ed25519` mesh identity—no OpenSSH daemon, no `authorized_keys` distribution, and no port 22 exposed.

Because top-level commands are **strictly 4 single letters** (`n`, `m`, `w`, `p`), any peer name (even a machine named `node`, `mesh`, or `nova`) connects directly with zero command collision.

## Interactive Shell & Single-Peer Command (`knot <peer>`)

- **Without `--`**: drops directly into an interactive PTY shell.
- **With `-- <cmd...>`**: runs `<cmd...>` on `<peer>` with all flags after `--` passed through untouched.

```sh
# Interactive PTY shell on nova
knot nova

# Start in a specific remote directory
knot nova --cd /srv/app

# Run a single command non-interactively (`--` separates peer flags from remote command)
knot nova -- uname -a
knot nova --cd /var/log -- tail -n 50 syslog

# Force PTY allocation when running a TUI command remotely
knot nova --tty -- htop
```

Features:

- Reuses the daemon's live NAT-punched (or relayed) QUIC connection over `knot.sock`—zero handshake latency on active peers.
- Full raw-mode TTY passthrough with live **`SIGWINCH` terminal resize forwarding** (resizing your window or Hexe float immediately resizes remote vim/tmux/htop).
- Preserves remote exit status codes cleanly.

## Parallel Fleet Execution (`knot -- <cmd...>`)

Omit `<peer>` to execute concurrently across **all** active trusted peers (or filter with `--tag <tag>`). Multiple peers run in parallel worker threads so one slow or offline host never stalls the rest of the fleet:

```sh
# Parallel execution across every active trusted peer
knot -- uptime

# Compact 1-line-per-peer output (-1 / --compact)
knot -1 -- uname -sm

# Filter by signed roster tag
knot --tag gpu -- nvidia-smi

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

Transfer single files, entire directories (`-r`), or raw stdin/stdout streams (`-`) over multiplexed post-quantum QUIC streams (`0x10`):

```sh
# Push a single file (preserves POSIX file permissions + live progress bar on TTY)
knot p cp ./app.bin nova:/tmp/app.bin

# Pull a remote file
knot p cp nova:/var/log/app.log ./app.log

# Recursively push or pull a directory (with [i/N] file counter)
knot p cp -r ./dist nova:/srv/dist
knot p cp -r nova:/srv/backups ./backups

# Stream stdin directly to a remote file
pg_dump mydb | gzip | knot p cp - nova:/tmp/mydb.sql.gz

# Stream a remote file directly to stdout (no progress noise on stdout)
knot p cp nova:/etc/os-release - | grep PRETTY_NAME
```

Transfers larger than 64 KB automatically display a single-line ANSI block progress bar on stderr when stderr is a TTY, and clear the line cleanly upon completion.

> **File Transfer Guardrails:** `knot p cp` caps single-file transfers at 32 MiB, masks file modes to `& 0o777` (no SUID/SGID), uses `O_NOFOLLOW` regular-file reads on downloads, rejects symlinks and `..` traversal in `-r` pulls, and blocks reads/writes targeting `knot`'s own state/config/data/runtime directories (`node.key`, `invites.json`, `roster.lock`, `init.lua`, `plugin/`, `knot.sock`) as well as `/proc`, `/sys`, and `/dev`.

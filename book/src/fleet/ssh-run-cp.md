# SSH-over-QUIC, Parallel Fleet Run & File Copy

`knot` embeds a full native SSH-over-QUIC engine (`liblink`, QUIC Stream `0x10`) authenticated by your hybrid post-quantum `ML-DSA-65 + Ed25519` mesh identity—no OpenSSH daemon, no `authorized_keys` distribution, and no port 22 exposed.

## Interactive Shell (`knot ssh` / `knot <peer>`)

```sh
# Direct peer shorthand (fastest)
knot nova

# Explicit command / alias
knot ssh nova
knot sh nova

# Start in a specific remote directory
knot ssh nova --cd /srv/app

# Run a single command non-interactively
knot nova uname -a
knot sh nova --cd /var/log -- tail -n 50 syslog

# Force PTY allocation when running a TUI command remotely
knot ssh nova --tty -- htop
```

Features:

- Reuses the daemon's live NAT-punched (or relayed) QUIC connection over `knot.sock`—zero handshake latency on active peers.
- Full raw-mode TTY passthrough with live **`SIGWINCH` terminal resize forwarding** (resizing your window or Hexe float immediately resizes remote vim/tmux/htop).
- Preserves remote exit status codes cleanly.

## Parallel Fleet Execution (`knot run`)

Run commands concurrently across your mesh (`--all` or `--tag <tag>`). Multiple peers execute in parallel worker threads so one slow or offline host never stalls the rest of the fleet:

```sh
# Parallel execution across every active trusted peer
knot run --all -- uptime

# Compact 1-line-per-peer output (-1 / --compact)
knot run --all -1 -- uname -sm

# Filter by signed roster tag
knot run --tag gpu -- nvidia-smi

# Run sequentially instead of in parallel
knot run --all --serial -- df -h /
```

Example `--compact` output:

```text
  ✓ nova         Linux x86_64
  ✓ lama         Linux aarch64
```

## Fleet Inventory (`knot facts`)

`knot facts` gathers architecture, kernel version, CPU cores, memory usage, `/proc/uptime`, and live QUIC path concurrently across peers and renders an aligned table:

```sh
knot facts --all
knot facts --tag prod
knot facts nova lama
```

Example output:

```text
◆ knot facts [2 peers]  remote host inventory

  NODE  ARCH     KERNEL  CPU  RAM          UPTIME  PATH
  ----  -------  ------  ---  -----------  ------  --------
  nova  x86_64   7.3.0   8    1.5Gi/15Gi   1d 17h  ● direct
  lama  aarch64  7.0.14  20   3.1Gi/121Gi  31d 7h  ● direct
```

## Fast File Copy (`knot cp`)

Transfer single files, entire directories (`-r`), or raw stdin/stdout streams (`-`) over multiplexed post-quantum QUIC streams (`0x10`):

```sh
# Push a single file (preserves POSIX file permissions + live progress bar on TTY)
knot cp ./app.bin nova:/tmp/app.bin

# Pull a remote file
knot cp nova:/var/log/app.log ./app.log

# Recursively push or pull a directory (with [i/N] file counter)
knot cp -r ./dist nova:/srv/dist
knot cp -r nova:/srv/backups ./backups

# Stream stdin directly to a remote file
pg_dump mydb | gzip | knot cp - nova:/tmp/mydb.sql.gz

# Stream a remote file directly to stdout (no progress noise on stdout)
knot cp nova:/etc/os-release - | grep PRETTY_NAME
```

Transfers larger than 64 KB automatically display a single-line ANSI block progress bar on stderr (`push [██████████░░░░░░]  64% · 8.1 MB/12.4 MB · 42.3 MB/s`) when stderr is a TTY, and clear the line cleanly upon completion.

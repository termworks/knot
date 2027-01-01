# Changelog

## [0.8.5] - 2027-01-01

### <!-- 1 -->🐛 Bug Fixes

- Harden pty, predict, and cp handling

## [0.8.4] - 2026-12-31

## [0.8.4] - 2026-12-31

### <!-- 1 -->🐛 Bug Fixes

- Emit valid OSC 44503 reconnect pill

## [0.8.3] - 2026-12-30

## [0.8.3] - 2026-12-30

### <!-- 1 -->🐛 Bug Fixes

- Harden pty, pipes, epoll, quic, and cp

## [0.8.2] - 2026-12-30

## [0.8.2] - 2026-12-30

### <!-- 1 -->🐛 Bug Fixes

- Retry EAGAIN on stdout and preserve osc

### <!-- 3 -->📚 Documentation

- Add knot vs ssh comparison table

## [0.8.1] - 2026-12-29

## [0.8.1] - 2026-12-29

### <!-- 1 -->🐛 Bug Fixes

- Reap streams, signals, and cp resume

## [0.8.0] - 2026-12-29

## [0.8.0] - 2026-12-29

### <!-- 0 -->⛰️  Features

- Full QUIC v2 engine and terminal sync

## [0.7.11] - 2026-12-29

## [0.7.11] - 2026-12-29

### <!-- 1 -->🐛 Bug Fixes

- Update knot-dependencies hash

## [0.7.10] - 2026-12-28

## [0.7.10] - 2026-12-28

### <!-- 1 -->🐛 Bug Fixes

- Recover packet loss and report pull size

## [0.7.9] - 2026-12-28

## [0.7.9] - 2026-12-28

### <!-- 0 -->⛰️  Features

- Remove auto personal self mesh

## [0.7.8] - 2026-12-28

## [0.7.8] - 2026-12-28

### <!-- 1 -->🐛 Bug Fixes

- Forward TERM_EXT_OSC and pass OSC 44xxx

## [0.7.7] - 2026-12-28

## [0.7.7] - 2026-12-28

### <!-- 1 -->🐛 Bug Fixes

- Use passwd login shell and full PATH

## [0.7.6] - 2026-12-28

## [0.7.6] - 2026-12-28

### <!-- 1 -->🐛 Bug Fixes

- Cache ServerHello on join retransmit

## [0.7.5] - 2026-12-28

## [0.7.5] - 2026-12-28

### <!-- 1 -->🐛 Bug Fixes

- Seed relay founder role and bootstrap

## [0.7.4] - 2026-12-27

## [0.7.4] - 2026-12-27

### <!-- 0 -->⛰️  Features

- Add knot m relay and state relay store

## [0.7.3] - 2026-12-26

## [0.7.3] - 2026-12-26

### <!-- 0 -->⛰️  Features

- Add UDP cloak and stealth mode

## [0.7.2] - 2026-12-24

## [0.7.2] - 2026-12-24

### <!-- 1 -->🐛 Bug Fixes

- Multi-round hardening across knot

## [0.7.1] - 2026-12-23

## [0.7.1] - 2026-12-23

### <!-- 1 -->🐛 Bug Fixes

- Two-round hardening across knot

### <!-- 3 -->📚 Documentation

- Overhaul docs for v0.7.0 & hardening

## [0.7.0] - 2026-12-23

## [0.7.0] - 2026-12-23

### <!-- 0 -->⛰️  Features

- Multi-mesh, bridges, e2e & hardening

### <!-- 3 -->📚 Documentation

- Update docs for multi-mesh & bridges

## [0.6.4] - 2026-12-22

## [0.6.4] - 2026-12-22

### <!-- 0 -->⛰️  Features

- Add NO_OSC44XXX env var

## [0.6.3] - 2026-12-22

## [0.6.3] - 2026-12-22

### <!-- 0 -->⛰️  Features

- Remote session OSC and hardened cp
- Roaming PTY, OSC passthrough, rev-fwd

### <!-- 1 -->🐛 Bug Fixes

- Harden PTY, reverse-fwd, cp & lua

### <!-- 3 -->📚 Documentation

- Sync docs with v0.6.2 and hardening

## [0.6.2] - 2026-12-20

## [0.6.2] - 2026-12-20

### <!-- 7 -->⚙️ Miscellaneous Tasks

- Commit flake.lock
- Add cast release config

## [0.6.1] - 2026-12-20

## [0.6.1] - 2026-12-20

### <!-- 1 -->🐛 Bug Fixes

- Round-3 adversarial hardening
- Harden relay, mesh, IPC, and NixOS

### Security

- Round-2 adversarial hardening

## [0.6.0] - 2026-12-18

## [0.6.0] - 2026-12-18

### <!-- 2 -->🚜 Refactor

- 4-letter hierarchy and drop sync

## [0.5.1] - 2026-12-17

## [0.5.1] - 2026-12-17

### <!-- 0 -->⛰️  Features

- Add unix tunnels, knot nc, and share

### <!-- 3 -->📚 Documentation

- Add concise overview and book links
- Add full mdbook documentation

## [0.5.0] - 2026-12-17

## [0.5.0] - 2026-12-17

### <!-- 0 -->⛰️  Features

- Add TUI, shortcuts, QR, and polish

## [0.4.0] - 2026-12-17

## [0.4.0] - 2026-12-17

### <!-- 0 -->⛰️  Features

- Switch to hybrid post-quantum

## [0.3.0] - 2026-12-17

## [0.3.0] - 2026-12-17

### <!-- 0 -->⛰️  Features

- Add peer leases and ephemeral mode

## [0.2.1] - 2026-12-17

## [0.2.1] - 2026-12-17

### <!-- 0 -->⛰️  Features

- Default 100.100.0.0/16 and --cidr flag

## [0.2.0] - 2026-12-17

## [0.2.0] - 2026-12-17

### <!-- 0 -->⛰️  Features

- Daemon proxy, cp -r, SIGWINCH, CI fix
- Blind data-plane fallback and roam
- Opt-in --dns, named TUN, Nix package

## [0.1.3] - 2026-12-15

## [0.1.3] - 2026-12-15

### <!-- 7 -->⚙️ Miscellaneous Tasks

- Static musl builds with zig 0.17.1

## [0.1.2] - 2026-12-15

## [0.1.0] - 2026-12-15

### <!-- 7 -->⚙️ Miscellaneous Tasks

- Static musl builds with zig 0.17.1

## [0.1.2] - 2026-12-15

## [0.1.2] - 2026-12-15

### <!-- 0 -->⛰️  Features

- Add session verb and args framing

## [0.1.1] - 2026-12-15

## [0.1.1] - 2026-12-15

### <!-- 0 -->⛰️  Features

- Route RBSR and pipe sync via daemon
- Stream.open raw QUIC bridge for CLI
- Wire full libdice STUN and ICE punch
- Colorful UI, per-command help, doctor
- Initial pure-QUIC zero-trust mesh and pipe

### <!-- 1 -->🐛 Bug Fixes

- Harden daemon rpc and client stub
- Allow ~/.local/bin exec in landlock
- Skip self-dial on relay startup
- Ignore SIGPIPE on client disconnect
- Encode dry_run as JSON boolean
- Pre-create home rw dirs for Landlock
- Enforce blind relay and fix stream UAF

### <!-- 2 -->🚜 Refactor

- Remove RBSR, pure QUIC pipes


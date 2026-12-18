# Installation & Building

`knot` compiles to a single, self-contained static musl binary with zero runtime dependencies (Lua 5.4 and all post-quantum cryptography are compiled directly into the executable).

## Prebuilt Static Releases

Download the latest static binary from the [GitHub Releases](https://github.com/termworks/knot/releases) page for `linux-amd64` (`x86_64-linux-musl`) or `linux-arm64` (`aarch64-linux-musl`):

```sh
# Linux x86_64
curl -L https://github.com/termworks/knot/releases/latest/download/knot-linux-amd64.tar.gz \
  | tar -xz -C ~/.local/bin

# Linux aarch64 (ARM64)
curl -L https://github.com/termworks/knot/releases/latest/download/knot-linux-arm64.tar.gz \
  | tar -xz -C ~/.local/bin
```

Verify the install:

```sh
knot --version
knot n doctor
```

## Nix Flake

Build or run directly via the flake in the repository root:

```sh
# Build static binary into ./result/bin/knot
nix build github:termworks/knot

# Run directly
nix run github:termworks/knot -- --version
```

For declarative NixOS hosts (with automatic firewall rules, systemd service, and optional `CAP_NET_ADMIN`), see the [Nix Flake & NixOS Module](../config/nixos.md) chapter.

## Building from Source

Requires **Zig 0.17.1** (or enter the pinned dev shell with `nix develop`):

```sh
git clone https://github.com/termworks/knot.git
cd knot

# Run the full ReleaseSafe test suite (unit + live QUIC PQ integration tests)
zig build test -Doptimize=ReleaseSafe

# Build static x86_64 binary
zig build -Doptimize=ReleaseSafe -Dtarget=x86_64-linux-musl

# Cross-compile static aarch64 binary
zig build -Doptimize=ReleaseSafe -Dtarget=aarch64-linux-musl --prefix ./dist-arm64
```

If you use `oslo` with `.make.lua`:

```sh
oslo make test
oslo make build
oslo make install
```

## Enabling Unprivileged L3 TUN (`knot0`)

`knot n run --userspace` needs **no root privileges** for SSH, fleet commands, file copy, tool pipes, L4 port forwarding, and SOCKS5 proxies.

If you also want the split-tunnel L3 `knot0` network interface (`--tun`) while running as your normal user, grant only `CAP_NET_ADMIN` to the binary once:

```sh
sudo setcap cap_net_admin+ep ~/.local/bin/knot
```

> **Note:** Replacing the binary on disk clears Linux file capabilities, so re-run `setcap` after upgrading `~/.local/bin/knot` if you use `--userspace --tun`. On NixOS, `services.knot` grants `AmbientCapabilities = [ "CAP_NET_ADMIN" ]` automatically.

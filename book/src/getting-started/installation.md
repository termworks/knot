# Installation & Building

`knot` compiles to a single, self-contained static musl binary with zero runtime dependencies (Lua 5.4 and all post-quantum cryptography are compiled directly into the executable).

## Prebuilt Static Releases

Download the latest static binary from the [GitHub Releases](https://github.com/termworks/knot/releases) page (`knot-<version>-linux-amd64.tar.gz` or `knot-<version>-linux-arm64.tar.gz`):

```sh
# Example for Linux x86_64 (replace VERSION, e.g. 0.7.0)
VERSION=0.7.0
curl -fL "https://github.com/termworks/knot/releases/download/v${VERSION}/knot-${VERSION}-linux-amd64.tar.gz" \
  | tar -xz --strip-components=1 -C ~/.local/bin "knot-${VERSION}-linux-amd64/knot"

# Example for Linux aarch64 (ARM64)
curl -fL "https://github.com/termworks/knot/releases/download/v${VERSION}/knot-${VERSION}-linux-arm64.tar.gz" \
  | tar -xz --strip-components=1 -C ~/.local/bin "knot-${VERSION}-linux-arm64/knot"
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
oslo make verify   # zig fmt --check + ReleaseSafe test suite
oslo make build    # static musl binary -> zig-out/bin/knot
oslo make install  # install to ~/.local/bin/knot
```

## Enabling Unprivileged L3 TUN (`knot0`)

`knot n run --userspace` needs **no root privileges** for remote shells, fleet commands, file copy, tool pipes, L4 port forwarding, and SOCKS5 proxies.

If you also want the split-tunnel L3 `knot0` network interface (`--tun`) while running as your normal user, grant only `CAP_NET_ADMIN` to the binary once:

```sh
sudo setcap cap_net_admin+ep ~/.local/bin/knot
```

> **Note:** `knot` drops all Linux capabilities (`CAP_NET_ADMIN` included) immediately and unconditionally right after initializing `knot0`. Replacing the binary on disk clears Linux file capabilities, so re-run `setcap` after upgrading `~/.local/bin/knot` if you use `--userspace --tun`. On NixOS, `services.knot` grants `AmbientCapabilities = [ "CAP_NET_ADMIN" ]` automatically when `vpn.enable = true`.

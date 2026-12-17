# Nix Flake & NixOS Module

`knot` ships with a fully offline, reproducible Nix Flake (`flake.nix`) and a declarative NixOS module (`nixos-module.nix`) supporting both regular mesh peers and public relay servers.

## Adding `knot` to Your NixOS Flake

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    knot.url = "github:termworks/knot";
  };

  outputs = { self, nixpkgs, knot, ... }: {
    nixosConfigurations.workstation = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        knot.nixosModules.default
        ./configuration.nix
      ];
    };
  };
}
```

## Workstation / Peer Configuration

```nix
services.knot = {
  enable = true;
  package = inputs.knot.packages.${pkgs.system}.knot;

  nodeName = "tron";
  role = "peer";
  tags = [ "dev" "workstation" ];
  port = 7443;
  openFirewall = true;
  relays = [ "179.67.215.154:7443" ];

  vpn = {
    enable = true;
    interface = "knot0";
    cidr = "100.100.0.0/16";
    # Strictly opt-in: false ensures knot never touches system DNS
    dns.enable = false;
  };

  extraLuaConfig = ''
    knot.acl("dev", {
      match = { tag = "dev" },
      allow = { "ssh", "cp", "vpn", "tunnel", "pipe:*" },
    })
  '';
};
```

## Public Relay Server Configuration

```nix
services.knot = {
  enable = true;
  package = inputs.knot.packages.${pkgs.system}.knot;

  nodeName = "gate";
  role = "relay";
  port = 7443;
  openFirewall = true;
  vpn.enable = false;
};
```

## NixOS Module Options Reference

| Option | Type | Default | Description |
|---|---|---|---|
| `services.knot.enable` | `bool` | `false` | Enable the `knot` systemd daemon |
| `services.knot.package` | `package` | — | The `knot` package to execute |
| `services.knot.nodeName` | `str` | `networking.hostName` | Logical mesh node name |
| `services.knot.role` | `"peer" \| "relay" \| "admin"` | `"peer"` | Node role in the mesh |
| `services.knot.tags` | `listOf str` | `[ ]` | Zero-trust ACL tags advertised for this node |
| `services.knot.port` | `port` | `7443` | Unified QUIC UDP port |
| `services.knot.openFirewall` | `bool` | `true` | Open `port` in `networking.firewall.allowedUDPPorts` |
| `services.knot.relays` | `listOf str` | `[ ]` | Self-hosted relay endpoints (`host:port`) |
| `services.knot.fallbackHttp3` | `bool` | `true` | Enable `libflux` HTTP/3 fallback |
| `services.knot.vpn.enable` | `bool` | `true` | Enable `knot0` L3 TUN (grants `CAP_NET_ADMIN`) |
| `services.knot.vpn.interface` | `str` | `"knot0"` | TUN interface name |
| `services.knot.vpn.cidr` | `str` | `"100.100.0.0/16"` | Split-tunnel IPv4 overlay CIDR |
| `services.knot.vpn.dns.enable` | `bool` | `false` | Opt-in local `*.knot` MagicDNS (`systemd-resolved` hook) |
| `services.knot.vpn.dns.domain` | `str` | `"knot"` | MagicDNS domain suffix |
| `services.knot.vpn.dns.port` | `port` | `5354` | Localhost MagicDNS UDP port |
| `services.knot.vpn.exitNode` | `bool` | `false` | Advertise this node as an internet exit node |
| `services.knot.vpn.subnets` | `listOf str` | `[ ]` | LAN CIDRs routed through this node |
| `services.knot.extraLuaConfig` | `lines` | `""` | Extra Lua statements appended to `/etc/knot/init.lua` |

## Systemd Security Hardening

The generated `knot.service` unit runs with `NoNewPrivileges = true`, `PrivateTmp = true`, `StateDirectoryMode = "0700"`, and grants only `AmbientCapabilities = [ "CAP_NET_ADMIN" ]` when `vpn.enable = true`.

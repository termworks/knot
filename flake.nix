{
  description = "knot — pure-QUIC zero-trust mesh, SSH-over-QUIC & universal pipe broker";

  nixConfig = {
    extra-substituters = [ "https://cache.bresilla.com/bresilla" ];
    extra-trusted-public-keys = [
      "bresilla:zsecaZYIrjCJQS4AuGPmEVU5PRkiMmB/Mds3KaCzTvE="
    ];
  };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs?rev=78cc855faf4382e44b781c23bf9f456b924ef0e2";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    { nixpkgs, flake-utils, ... }:
    (flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        zig = pkgs.zig_0_17;
      in
      {
        devShells.default = pkgs.mkShell {
          packages = [
            zig
            pkgs.zls
            pkgs.git-cliff
            pkgs.pkg-config
            pkgs.binutils
            pkgs.iproute2
          ];
        };

        devShells.ci = pkgs.mkShell {
          packages = [
            zig
            pkgs.binutils
          ];
        };
      }
    ))
    // {
      nixosModules.knot = import ./nixos-module.nix;
      nixosModules.default = import ./nixos-module.nix;
    };
}

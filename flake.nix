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
        lib = pkgs.lib;
        zig = pkgs.zig_0_17;
        version = builtins.head (builtins.match
          ''.*\.version = "([^"]+)";?.*''
          (builtins.readFile ./build.zig.zon));
        zigTarget = "${pkgs.stdenv.hostPlatform.parsed.cpu.name}-linux-musl";
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./build.zig
            ./build.zig.zon
            ./src
            ./README.md
          ];
        };

        dependencies = pkgs.runCommand "knot-dependencies" {
          nativeBuildInputs = [ zig pkgs.gitMinimal pkgs.cacert ];
          outputHashMode = "recursive";
          outputHashAlgo = "sha256";
          outputHash = "sha256-LEJn359zrmrNNyrDc3C3isHQIpIxDhOxU3cJo0PubfA=";
        } ''
          export HOME="$TMPDIR/home"
          export ZIG_GLOBAL_CACHE_DIR="$TMPDIR/zig-cache"
          mkdir -p "$HOME"
          cp -r ${src} source
          chmod -R u+w source
          cd source
          zig build --help -Doptimize=ReleaseSafe -Dtarget=${zigTarget} > /dev/null
          mkdir -p "$out"
          cp -r "$ZIG_GLOBAL_CACHE_DIR/p" "$out/p"
        '';

        knot = pkgs.stdenvNoCC.mkDerivation {
          pname = "knot";
          inherit version src;
          nativeBuildInputs = [ zig pkgs.binutils ];
          dontConfigure = true;
          dontStrip = true;
          buildPhase = ''
            runHook preBuild
            export HOME="$TMPDIR/home"
            export ZIG_GLOBAL_CACHE_DIR="$TMPDIR/zig-cache"
            mkdir -p "$HOME" "$ZIG_GLOBAL_CACHE_DIR"
            cp -r ${dependencies}/p "$ZIG_GLOBAL_CACHE_DIR/p"
            chmod -R u+w "$ZIG_GLOBAL_CACHE_DIR"
            zig build -j$NIX_BUILD_CORES \
              -Doptimize=ReleaseSafe -Dstrip=true -Dtarget=${zigTarget} -Dversion=${version}
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            install -Dm755 zig-out/bin/knot "$out/bin/knot"
            runHook postInstall
          '';
          doInstallCheck = true;
          installCheckPhase = ''
            runHook preInstallCheck
            "$out/bin/knot" --help > /dev/null
            if readelf -l "$out/bin/knot" | grep -q 'program interpreter'; then
              echo "error: knot requests a dynamic loader" >&2
              exit 1
            fi
            if readelf -d "$out/bin/knot" | grep -q NEEDED; then
              echo "error: knot has dynamic dependencies" >&2
              exit 1
            fi
            runHook postInstallCheck
          '';
          meta = {
            description = "Pure-QUIC zero-trust mesh, SSH-over-QUIC & universal pipe broker";
            homepage = "https://github.com/termworks/knot";
            mainProgram = "knot";
            platforms = [ "x86_64-linux" "aarch64-linux" ];
          };
        };

        knotApp = {
          type = "app";
          program = "${knot}/bin/knot";
          meta.description = "Run knot";
        };
      in
      {
        packages = {
          inherit knot;
          default = knot;
        };
        apps = {
          knot = knotApp;
          default = knotApp;
        };
        checks = { inherit knot; };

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

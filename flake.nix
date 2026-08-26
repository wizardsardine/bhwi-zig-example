{
  description = "bhwi sans-io demo: a Zig CLI drives bhwi's BitBox02 interpreter over C FFI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # Speculos + the Ledger Bitcoin app, and the Jade QEMU emulator + its
    # pinserver, are built by bhwi's flake; those apps are re-exported below
    # rather than replicating that packaging here.
    bhwi.url = "github:wizardsardine/bhwi";
  };

  outputs = {
    self,
    nixpkgs,
    bhwi,
  }: let
    systems = ["x86_64-linux" "aarch64-linux"];
    forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    # The simulator ships as a prebuilt linux/amd64 release binary only.
    simSystems = ["x86_64-linux"];
    forSim = f: nixpkgs.lib.genAttrs simSystems (system: f nixpkgs.legacyPackages.${system});
    simulatorVersion = "9.26.1";
  in {
    devShells = forAll (pkgs: {
      default = pkgs.mkShell {
        packages = with pkgs; [
          zig
          cargo
          rustc
          gcc
          pkg-config
        ];
      };
    });

    # BitBox02 firmware simulator, pinned by hash and autopatched for NixOS.
    # Same pin as bhwi's flake (version/hash from bitbox-api-rs's simulators.json).
    packages = forSim (pkgs: {
      bitbox-simulator = pkgs.stdenv.mkDerivation {
        name = "bitbox02-simulator-${simulatorVersion}";
        src = pkgs.fetchurl {
          url = "https://github.com/BitBoxSwiss/bitbox02-firmware/releases/download/firmware%2Fv${simulatorVersion}/bitbox02-multi-v${simulatorVersion}-simulator1.0.0-linux-amd64";
          sha256 = "91ddf47eb0653ce8b3d3344a8e329fc7fef90adfa51e39c5214830cf6e21cccf";
        };
        dontUnpack = true;
        nativeBuildInputs = [pkgs.autoPatchelfHook];
        buildInputs = [pkgs.stdenv.cc.cc.lib];
        installPhase = ''
          mkdir -p $out/bin
          install -m755 $src $out/bin/bitbox02-simulator
        '';
      };
    });

    apps = forSim (pkgs: {
      ledger = bhwi.apps.${pkgs.system}.ledger;
      jade = bhwi.apps.${pkgs.system}.jade;
      jade-init = bhwi.apps.${pkgs.system}.jade-init;
      jade-pinserver = bhwi.apps.${pkgs.system}.jade-pinserver;

      bitbox = {
        type = "app";
        program = nixpkgs.lib.getExe (pkgs.writeShellApplication {
          name = "bhwi-start-bitbox";
          runtimeInputs = [pkgs.coreutils];
          text = ''
            # Run in a scratch directory so simulator state does not litter the tree.
            workdir="$(mktemp -d)"
            trap 'rm -rf "$workdir"' EXIT
            cd "$workdir"
            echo "Starting BitBox02 simulator on 127.0.0.1:15423"
            exec ${self.packages.${pkgs.system}.bitbox-simulator}/bin/bitbox02-simulator
          '';
        });
      };
    });

    formatter = forAll (pkgs: pkgs.alejandra);
  };
}

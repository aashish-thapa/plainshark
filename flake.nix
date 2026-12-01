{
  description = "plainshark — turn plain English into Wireshark filters, offline";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      plainshark = pkgs.python3Packages.buildPythonApplication {
        pname = "plainshark";
        version = "0.1.0";
        src = ./.;
        pyproject = true;
        build-system = [ pkgs.python3Packages.setuptools ];
        nativeBuildInputs = [ pkgs.makeWrapper ];
        doCheck = false;
        # `grep` needs tshark; `serve` needs llama-server. Put them on PATH.
        postInstall = ''
          wrapProgram $out/bin/plainshark \
            --prefix PATH : ${pkgs.lib.makeBinPath [ pkgs.wireshark-cli pkgs.llama-cpp ]}
        '';
      };
    in {
      packages.${system}.default = plainshark;
      apps.${system}.default = {
        type = "app";
        program = "${plainshark}/bin/plainshark";
      };
    };
}

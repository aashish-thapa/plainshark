{
  description = "plainshark — turn plain English into Wireshark filters, offline";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      plainshark = pkgs.python3Packages.buildPythonApplication {
        pname = "plainshark";
        version = "0.1.1";
        src = ./.;
        pyproject = true;
        build-system = [ pkgs.python3Packages.setuptools ];
        nativeBuildInputs = [ pkgs.makeWrapper ];
        doCheck = false;
        # llama-server is bundled (prefix). tshark is a *suffix*: if the system
        # has one (e.g. programs.wireshark.enable, with capture-capable dumpcap),
        # prefer it — that's what makes `watch` live-capture work — and fall back
        # to the bundled wireshark-cli (fine for reading pcap files) otherwise.
        postInstall = ''
          wrapProgram $out/bin/plainshark \
            --prefix PATH : ${pkgs.lib.makeBinPath [ pkgs.llama-cpp ]} \
            --suffix PATH : ${pkgs.lib.makeBinPath [ pkgs.wireshark-cli ]}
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

# Consumer evaluation test. A downstream host adds bunker-mode as a
# flake input and imports nixosModules.default with typical options.
# Evaluating config.system.build.toplevel.drvPath must succeed; it
# fails when any input points at a live URL whose upstream content
# moved (narHash mismatch), which is the defect this check guards.
# The crowdsecOff variant drops CrowdSec (and the Caddy edge, which
# needs it for tripwire logging) from the same host shape, so an
# unguarded read of optional-service config (the bouncer assertion)
# fails evaluation there even though the default variant passes.
{
  nixpkgs,
  bunkerMode,
  system,
  crowdsecOff ? false,
}:
let
  lib = nixpkgs.lib;
  config = (lib.nixosSystem {
    modules = [
      bunkerMode.nixosModules.default
      {
        nixpkgs.hostPlatform = system;
        networking.nftables.enable = true;
        networking.interfaces.eth0.ipv4.addresses = [
          {
            address = "203.0.113.5";
            prefixLength = 24;
          }
        ];
        networking.firewall.allowedTCPPorts = [
          22
          80
          443
        ];
        services.openssh.enable = true;
        users.users.alice = {
          isNormalUser = true;
          openssh.authorizedKeys.keys = [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForEvalOnly alice@example.invalid"
          ];
        };
        services.caddy = {
          enable = true;
          virtualHosts."example.invalid".extraConfig = ''
            respond "ok" 200
          '';
        };
        boot.loader.grub.enable = true;
        boot.loader.grub.devices = [ "/dev/sda" ];
        fileSystems."/" = {
          device = "/dev/sda1";
          fsType = "ext4";
        };
        services.bunker-mode = {
          enable = true;
          listsUrl = "https://example.invalid/lists";
          minisignPublicKey = "RWTestKeyForConsumerEvalOnly000000000000000000000000";
          allowlist4 = [ "198.51.100.1/32" ];
          crowdsec.enable = !crowdsecOff;
          caddy = lib.mkIf (!crowdsecOff) {
            enable = true;
            vhosts = [ "example.invalid" ];
          };
        };
      }
    ];
  }).config;
in
{
  drvPath = config.system.build.toplevel.drvPath;
  inherit config;
}

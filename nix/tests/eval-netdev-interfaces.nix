# Renders a full system with a listed netdev interface that does
# not exist in the build sandbox, and returns the nftables
# ruleset script derivation (systemd.services.nftables.serviceConfig
# ExecStart[1]) plus the preCheckRuleset lines the module sets.
# The flake check builds that derivation, which runs `nft --check`
# in the sandbox with preCheckRuleset applied. Without the hook,
# the netdev ingress chain naming `eth-absent0` fails the check.
{ pkgs, nixpkgs }:
let
  lib = pkgs.lib;
  host = (nixpkgs.lib.nixosSystem {
    inherit pkgs;
    modules = [
      ../nixos-module.nix
      {
        networking.nftables.enable = true;
        networking.nameservers = [ "192.0.2.53" "2001:db8::53" ];
        networking.defaultGateway.address = "192.0.2.1";
        networking.defaultGateway6.address = "2001:db8::1";
        services.bunker-mode = {
          enable = true;
          lists = [ "blocklist" ];
          listsUrl = "https://example.invalid/lists";
          minisignPublicKey = "RWQMDnMDO4BU0dZ6gBM5rq6/6JSBbAogdLYtIkKQGekmC8A2S5k4g=";
          allowlist4 = [ "203.0.113.7/32" ];
          allowEmptyAllowlist = true;
          interfaces = [ "eth-absent0" ];
        };
      }
    ];
  }).config;
  rulesScript = lib.head (lib.tail host.systemd.services.nftables.serviceConfig.ExecStart);
  rulesText = builtins.readFile rulesScript;
in
{
  inherit rulesScript;
  preCheckRuleset = host.networking.nftables.preCheckRuleset;
  hasIngress = lib.hasInfix "eth-absent0" rulesText;
}

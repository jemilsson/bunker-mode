# Renders the boot ruleset for a host with no `interfaces` value
# (the laptop shape: inet prerouting drops only). Imported by the
# flake as checks.<system>.inetCountersNoInterfaces, which runs
# `nft -c -f` on the text in the Nix sandbox. Regression guard:
# the inet input chain references the named static-drop counters
# `bunker_list__<list>__mixed__none__none_4/_6`, which were declared only in the
# netdev table; nft named counters are table-scoped, so the
# whole ruleset failed to load at boot on such a host.
{ lib, pkgs, nixpkgs }:
let
  host = (nixpkgs.lib.nixosSystem {
    inherit pkgs;
    modules = [
      ../nixos-module.nix
      {
        networking.nftables.enable = true;
        networking.nameservers = [ "192.0.2.53" "2001:db8::53" ];
        networking.defaultGateway.address = "192.0.2.1";
        networking.defaultGateway6.address = "2001:db8::1";
        networking.firewall.trustedInterfaces = [ "wg0" "docker0" ];
        services.bunker-mode = {
          enable = true;
          lists = [ "blocklist" ];
          listsUrl = "https://example.invalid/lists";
          minisignPublicKey = "RWQMDnMDO4BU0dZ6gBM5rq6/6JSBbAogdLYtIkKQGekmC8A2S5k4g=";
          # No `interfaces` value: services.bunker-mode.interfaces
          # defaults to [ ], so no netdev ingress chains render.
          directions = [ "input" ];
          allowlist4 = [ "203.0.113.7/32" ];
          extraCidrs = [ "198.51.100.0/24" ];
          crowdsec.enable = true;
          scanDetect.enable = true;
        };
      }
    ];
  }).config;
  tables = host.networking.nftables.tables;
  tableText =
    tbl: ''
      table ${tbl.family} ${tbl.name} {
      ${tbl.content}
      }
    '';
  # The netdev table is excluded: its ingress chains name
  # devices, which a parse-only run in a fresh netns cannot
  # resolve. With `interfaces = [ ]` it carries no chains, so
  # nothing under test lives there.
  inetTables = lib.filter (tbl: tbl.family != "netdev") (lib.attrValues tables);
in
{
  text = lib.concatStringsSep "\n" (map tableText inetTables);
}

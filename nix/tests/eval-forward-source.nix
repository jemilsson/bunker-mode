# Renders the boot ruleset for a host with directions input and
# forward (the nl1 hypervisor shape: DNAT'd guest traffic must drop
# listed sources on the forward path, not only listed destinations).
# Imported by the flake as checks.<system>.forwardSourceCheck, which
# runs `nft -c -f` on the text in the Nix sandbox and greps the
# forward chain for the saddr drops. Regression guard: the forward
# chain used to carry destination drops only, so a listed source
# reached every forwarded guest through a port forward.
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
          lists = [ "blocklist" "scanners" ];
          listsUrl = "https://example.invalid/lists";
          minisignPublicKey = "RWQMDnMDO4BU0dZ6gBM5rq6/6JSBbAogdLYtIkKQGekmC8A2S5k4g=";
          # No `interfaces` value: no netdev ingress chains render.
          directions = [ "input" "forward" ];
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
  # The netdev table is excluded: with `interfaces = [ ]` it carries
  # no chains, so nothing under test lives there.
  inetTables = lib.filter (tbl: tbl.family != "netdev") (lib.attrValues tables);
  text = lib.concatStringsSep "\n" (map tableText inetTables);
  # The forward chain substring, for order assertions in the check.
  fwdRest = lib.head (lib.tail (lib.splitString "chain forward {" text));
  lineOf =
    needle:
    let
      lines = lib.splitString "\n" fwdRest;
      matches = lib.filter (l: lib.hasInfix needle l) lines;
    in
    if matches == [ ] then -1 else lib.elemAt (lib.filter (i: lib.hasInfix needle (lib.elemAt lines i)) (lib.range 0 (lib.length lines - 1))) 0;
in
{
  inherit text;
  assertions = {
    hasForwardChain = lib.hasInfix "chain forward {" text && lib.hasInfix "hook forward priority -150" text;
    hasSourceDrops = lib.hasInfix "ip saddr @blocklist_inet_4" fwdRest
      && lib.hasInfix "ip6 saddr @blocklist_inet_6" fwdRest
      && lib.hasInfix "ip saddr @scanners_inet_4" fwdRest
      && lib.hasInfix "ip saddr @extra_inet_4" fwdRest;
    sourceAfterDestination = lineOf "ip saddr @blocklist_inet_4" > lineOf "ip daddr @blocklist_inet_4";
    sourceAfterEstablished = lineOf "ip saddr @blocklist_inet_4" > lineOf "ct state established,related accept";
  };
}

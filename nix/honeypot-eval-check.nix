# Pure eval check for the honeypot forward option set (R21).
# Builds nothing; evaluates the module against three configs
# (valid, honeypot in the allowlist, honeypot on a local
# interface address) and greps the rendered firings. Run via
# the `honeypotEval` flake check. Keep the valid config's
# honeypot address off every local address and allowlist.
{
  nixpkgs,
  lib,
  pkgs,
}:
let
  evalCfg = modules:
    (import "${nixpkgs}/nixos/lib/eval-config.nix" {
      inherit lib;
      inherit modules;
      system = pkgs.stdenv.hostPlatform.system;
      specialArgs = { };
    }).config;

  base =
    { ... }:
    {
      imports = [ ./nixos-module.nix ];
      networking.nftables.enable = true;
      networking.hostName = "honeypot-eval";
      networking.networkmanager.enable = false;
      networking.useNetworkd = false;
      services.openssh.enable = true;
      services.bunker-mode = {
        enable = true;
        listsUrl = "http://127.0.0.1:8137/plain";
        interfaces = [ "lo" ];
        allowlist4 = [ "192.0.2.7/32" ];
        scanDetect.enable = true;
        crowdsec.enable = true;
        caddy.enable = true;
        honeypot = {
          enable = true;
          address = "10.0.0.17";
        };
      };
    };

  valid = evalCfg [ base ];

  inAllowlistCfg = evalCfg [
    base
    (
      { ... }:
      {
        services.bunker-mode.allowlist4 = [ "10.0.0.17/32" ];
      }
    )
  ];

  onLocalCfg = evalCfg [
    base
    (
      { ... }:
      {
        networking.interfaces.lo.ipv4.addresses = [
          {
            address = "10.0.0.17";
            prefixLength = 24;
          }
        ];
      }
    )
  ];

  failedMessages =
    cfg:
    lib.concatMapStringsSep "\n" (a: a.message)
      (lib.filter (a: !a.assertion) (cfg.assertions or [ ]));

  inet = valid.networking.nftables.tables.bunker-mode-inet.content;
  cs4 = valid.networking.nftables.tables.bunker-mode-crowdsec4.content;
  cs6 = valid.networking.nftables.tables.bunker-mode-crowdsec6.content;
  # The UA refresh ExecStart is a shell script derivation; its
  # text carries the rendered reverse_proxy target. Grep it at
  # build time in the runCommand below (forcing the whole unit
  # hits undefined options, and the ExecStart store path alone
  # carries no script text).
  uaScript = valid.systemd.services.bunker-mode-ua-refresh.serviceConfig.ExecStart or "";
  # The list-refresh ExecStart, for the protocol-pin grep below.
  updateScript = valid.systemd.services.bunker-mode-refresh.serviceConfig.ExecStart or "";

  # Fix 5: both bad configs must fail with the named messages,
  # and the valid config must fail neither.
  fix5ok =
    (lib.strings.hasInfix "must not itself be" (failedMessages inAllowlistCfg))
    && (lib.strings.hasInfix "must not be a local" (failedMessages onLocalCfg))
    && !(lib.strings.hasInfix "honeypot" (failedMessages valid));

  # Fix 1: default attrset renders the 22 to 2222 dnat map.
  fix1ok =
    (valid.services.bunker-mode.honeypot.ports == {
      "22" = 2222;
      "80" = 80;
      "443" = 443;
    })
    && (lib.strings.hasInfix "22 : 10.0.0.17 . 2222" inet);

  # Fix 2: gate sets and defined priorities render; each
  # dedicated CrowdSec table marks ahead of its drop and
  # accepts out of its chain only on a gate hit (plain sets,
  # not verdict maps: a map lookup never applies its verdict
  # in these chains, proven by VM counters). Fail closed
  # means no gate elements, so a marked packet still reaches
  # the drop.
  fix2ok =
    (lib.strings.hasInfix "set hp_gate {" inet)
    && (lib.strings.hasInfix "set hp_gate {" cs4)
    && (lib.strings.hasInfix "set hp_gate {" cs6)
    && (lib.strings.hasInfix "ip saddr @crowdsec_v4 tcp dport @hp_gate meta mark set 0x424d accept" cs4)
    && (lib.strings.hasInfix "ip6 saddr @crowdsec_v6 tcp dport @hp_gate meta mark set 0x424d accept" cs6)
    && (lib.strings.hasInfix "priority dstnat - 1" inet)
    && (lib.strings.hasInfix "chain scan_detect" inet)
    && (let beforeDrop = lib.head (lib.splitString "ip saddr @crowdsec_v4 counter" cs4); in lib.strings.hasInfix "tcp dport @hp_gate meta mark set 0x424d accept" beforeDrop);

  # Fix 3: httpPort defaults to 80; the rendered proxy script
  # grep at build time below proves it targets that port, never
  # the head of the ports collection.
  fix3ok = valid.services.bunker-mode.honeypot.httpPort == 80;

  # Fix 4: the empty sources default resolves to all six, so the
  # ua-ban forwarding path renders without naming it.
  fix4ok =
    (lib.strings.hasInfix "meta mark set 0x424d" cs4)
    && (lib.strings.hasInfix "@scan_ban4" inet);

  results = {
    fix1 = fix1ok;
    fix2 = fix2ok;
    fix3 = fix3ok;
    fix4 = fix4ok;
    fix5 = fix5ok;
  };
in
pkgs.runCommand "bunker-mode-honeypot-eval" { uaScript = "${uaScript}"; updateScript = "${updateScript}"; } ''
  set -eu
  bad=0
  if ! grep -qF 'reverse_proxy 10.0.0.17:80' "$uaScript"; then
    echo "honeypot eval check FAILED: fix3 (refresh script lacks reverse_proxy 10.0.0.17:80)"
    bad=1
  else
    echo "honeypot eval check ok: fix3 (refresh script targets httpPort 80)"
  fi
  # Protocol pin: this fixture sets a loopback http listsUrl, so
  # both fetch scripts carry the loopback exception pin, never the
  # bare https pin and never an unpinned curl.
  for script in "$uaScript" "$updateScript"; do
    if ! grep -qF -- "--proto '=http,https'" "$script" || ! grep -qF -- "--proto-redir '=http,https'" "$script"; then
      echo "honeypot eval check FAILED: protocol pin (fetch script lacks loopback --proto/--proto-redir)"
      bad=1
    else
      echo "honeypot eval check ok: protocol pin (loopback --proto/--proto-redir present)"
    fi
  done
  ${lib.concatMapStringsSep "\n" (name: ''
    if [ "${lib.boolToString results.${name}}" != true ]; then
      echo "honeypot eval check FAILED: ${name}"
      bad=1
    else
      echo "honeypot eval check ok: ${name}"
    fi
  '') (lib.attrNames results)}
  test "$bad" = 0
  touch $out
''

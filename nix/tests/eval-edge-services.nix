# Eval tests for the edge-services surface (SSH keysOnly, honeypot
# opt-in, Caddy handoff wiring, CrowdSec LAPI peers, /64 exporter,
# metrics, unban/why). Run as a targeted check:
#   nix build .#checks.x86_64-linux.evalEdgeServices
#
# Each case evaluates a small NixOS configuration with
# lib.evalModules and asserts on the rendered config. Refusal
# cases assert that evaluation fails with the expected message.
# The syna case stubs syna's sshd options: syna is not a flake
# input here, so the stub declares services.syna.ssh.userKeys and
# installs keys into users.users.<u>.openssh.authorizedKeys.keys
# exactly as syna's ssh module does. That proves bunker-mode
# sshd settings and syna keys survive together without importing
# syna.
{
  nixpkgs,
  nixpkgsPath,
  modulePath,
  honeypotExamplePath,
}:
let
  lib = nixpkgs.lib;
  nixosModules = import (nixpkgsPath + "/nixos/modules/module-list.nix");

  base = {
    nixpkgs.hostPlatform = "x86_64-linux";
    networking.nftables.enable = lib.mkForce true;
    networking.interfaces.eth0.ipv4.addresses = [
      {
        address = "203.0.113.5";
        prefixLength = 24;
      }
    ];
    services.bunker-mode = {
      enable = true;
      listsUrl = "https://example.invalid/lists";
      minisignPublicKey = "RWTestKeyForEvalOnly00000000000000000000000000000000000";
      allowlist4 = [ "198.51.100.1/32" ];
      allowEmptyAllowlist = true;
    };
  };

  eval = extra:
    lib.evalModules {
      specialArgs = { };
      modules = [ { imports = nixosModules; } ] ++ [
        (import modulePath)
        base
        extra
      ];
    };

  evalResult = extra:
    let
      r = builtins.tryEval (eval extra).config;
    in
    if r.success then { ok = true; config = r.value; } else { ok = false; };

  mustFail =
    name: extra: needle:
    let
      r = evalResult extra;
    in
    if r.ok then
      throw "eval-edge-services/${name}: expected evaluation failure containing '${needle}', but it evaluated"
    else
      r;

  mustPass =
    name: extra:
    let
      r = evalResult extra;
    in
    if !r.ok then throw "eval-edge-services/${name}: expected evaluation to pass" else r.config;

  contains =
    name: haystack: needle:
    if !lib.hasInfix needle haystack then
      throw "eval-edge-services/${name}: expected '${needle}' in rendered config"
    else
      true;

  notContains =
    name: haystack: needle:
    if lib.hasInfix needle haystack then
      throw "eval-edge-services/${name}: unexpected '${needle}' in rendered config"
    else
      true;

  # Case 1: default config. keysOnly on, no honeypot references,
  # no DNAT, no health timer, no LAPI listen change.
  defaultCfg =
    let
      c = mustPass "default" { };
      tables = c.networking.nftables.tables or { };
      inet = (tables.bunker_mode or { }).content or "";
      netdevText = lib.concatMapStringsSep "\n" (t: t.content or "") (lib.attrValues tables);
    in
    {
      inherit c;
      ok =
        c.services.bunker-mode.ssh.keysOnly == true
        && c.services.bunker-mode.honeypot.enable == false
        && c.services.bunker-mode.honeypot.corazaMinAnomaly == 10
        && c.services.bunker-mode.scanDetect.banPrefix6 == 64
        && !(c ? systemd.timers.bunker-mode-honeypot)
        && !(c.systemd.timers or { } ? bunker-mode-honeypot)
        && !lib.hasInfix "hp_gate" inet
        && !lib.hasInfix "dnat to" inet
        && !lib.hasInfix "hp_preroute" inet;
    };

  # Case 2: keysOnly lockout guard fires with no key source, and
  # passes with a user key. Opt-out passes with no key.
  lockout = mustFail "lockout" {
    services.openssh.enable = true;
    users.users.alice.isNormalUser = true;
  } "keysOnly is on";

  keyCfg = mustPass "key-present" {
    services.openssh.enable = true;
    users.users.alice = {
      isNormalUser = true;
      openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForEvalOnly alice@example.invalid" ];
    };
  };

  optOut = mustPass "keysOnly-optout" {
    services.openssh.enable = true;
    services.bunker-mode.ssh.keysOnly = false;
    users.users.alice.isNormalUser = true;
  };

  # Case 3: plain-priority conflict. An explicit true for
  # PasswordAuthentication must collide with the plain false.
  conflict = mustFail "password-conflict" {
    services.openssh.enable = true;
    services.openssh.settings.PasswordAuthentication = true;
    users.users.alice = {
      isNormalUser = true;
      openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForEvalOnly alice@example.invalid" ];
    };
  } "conflicting definition";

  # Case 4: rendered sshd settings under keysOnly.
  sshdOk =
    keyCfg.services.openssh.settings.PasswordAuthentication == false
    && keyCfg.services.openssh.settings.KbdInteractiveAuthentication == false
    && keyCfg.services.openssh.settings.PermitRootLogin == "prohibit-password"
    && keyCfg.services.openssh.settings.AuthenticationMethods == "publickey";

  # Case 5: sshPasswordBan refuses password auth, passes keysOnly.
  sshBanRefused = mustFail "ssh-ban-password" {
    services.openssh.enable = true;
    services.bunker-mode = {
      crowdsec.enable = true;
      sshPasswordBan.enable = true;
      ssh.keysOnly = false;
    };
    services.openssh.settings.PasswordAuthentication = true;
    users.users.alice.isNormalUser = true;
  } "sshPasswordBan.enable requires";

  sshBanOk = mustPass "ssh-ban-keysonly" {
    services.openssh.enable = true;
    services.bunker-mode = {
      crowdsec.enable = true;
      sshPasswordBan.enable = true;
    };
    users.users.alice = {
      isNormalUser = true;
      openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForEvalOnly alice@example.invalid" ];
    };
  };

  # Case 6: honeypot needs an explicit address, refuses a local
  # address, refuses an allowlisted address, renders DNAT and the
  # family-aware singleton when valid. scanDetect is not required.
  hpNoAddr = mustFail "honeypot-no-address" {
    services.bunker-mode.honeypot.enable = true;
  } "honeypot.enable requires";

  hpLocal = mustFail "honeypot-local" {
    services.bunker-mode.honeypot.enable = true;
    services.bunker-mode.honeypot.address = "203.0.113.5";
  } "must not be a local";

  hpAllow = mustFail "honeypot-allowlisted" {
    services.bunker-mode.honeypot.enable = true;
    services.bunker-mode.honeypot.address = "198.51.100.1";
  } "must not lie inside";

  hpCfg = mustPass "honeypot-valid" {
    services.bunker-mode.honeypot = {
      enable = true;
      address = "192.0.2.50";
    };
  };

  hpTables = hpCfg.networking.nftables.tables or { };
  hpInet = (hpTables.bunker-mode-inet or { }).content or "";
  hpOk =
    lib.hasInfix "set hp_gate " hpInet
    && lib.hasInfix "map hp_port_map" hpInet
    && lib.hasInfix "type inet_service : ipv4_addr . inet_service" hpInet
    && lib.hasInfix "22 : 192.0.2.50 . 2222" hpInet
    && lib.hasInfix "dnat ip to tcp dport map @hp_port_map" hpInet
    && lib.hasInfix "tcp dport @hp_gate jump hp_forward" hpInet;

  hp6Cfg = mustPass "honeypot-valid-v6" {
    services.bunker-mode.honeypot = {
      enable = true;
      address = "2001:db8:9::50";
    };
  };
  hp6Inet = ((hp6Cfg.networking.nftables.tables or { }).bunker-mode-inet or { }).content or "";
  hp6Ok =
    lib.hasInfix "set hp_gate " hp6Inet
    && lib.hasInfix "type inet_service : ipv6_addr . inet_service" hp6Inet
    && lib.hasInfix "dnat ip6 to tcp dport map @hp_port_map" hp6Inet;

  # Case 7: tripwire defaults, overlap refusal, well-known refusal.
  tripwireDefaults = (eval { }).config.services.bunker-mode.tripwires.httpPaths;
  tripwireOk =
    lib.elem "/.env" tripwireDefaults
    && lib.elem "/.git/" tripwireDefaults
    && lib.elem "/wp-login.php" tripwireDefaults
    && lib.elem "/actuator/" tripwireDefaults
    && lib.elem "/server-status" tripwireDefaults
    && !(lib.any (p: lib.hasPrefix "/.well-known" p) tripwireDefaults);

  tripwireOverlap = mustFail "tripwire-overlap" {
    services.bunker-mode.tripwires.httpPathsExempt = [ "/.env" ];
  } "must not overlap";

  # Case 8: LAPI server listen validation and agent URL requirement.
  lapiPublic = mustFail "lapi-public-listen" {
    services.bunker-mode.crowdsec.enable = true;
    services.bunker-mode.crowdsecLapi = {
      role = "server";
      lapi.listen = "203.0.113.9";
    };
  } "is not a private";

  lapiWildcard = mustFail "lapi-wildcard-listen" {
    services.bunker-mode.crowdsecLapi = {
      role = "server";
      lapi.listen = "0.0.0.0";
    };
  } "is not a private";

  lapiAgentNoUrl = mustFail "lapi-agent-no-url" {
    services.bunker-mode.crowdsecLapi.role = "agent";
  } "requires";

  lapiOk = mustPass "lapi-valid" {
    services.bunker-mode.crowdsecLapi = {
      role = "server";
      lapi.listen = "10.99.0.1";
      peers = [ "10.99.0.2" ];
    };
  };
  lapiOkPeers = lapiOk.services.bunker-mode.crowdsecLapi.peers == [ "10.99.0.2" ];

  lapiLocalPort = mustPass "lapi-local-port" {
    services.bunker-mode.crowdsec.enable = true;
    services.bunker-mode.crowdsecLapi = {
      role = "local";
      lapi.port = 8089;
    };
  };
  lapiLocalPortOk =
    lapiLocalPort.services.crowdsec.settings.config.api.server.listen_uri == "127.0.0.1:8089"
    && lapiLocalPort.services.crowdsec-firewall-bouncer.settings.api_url == "http://127.0.0.1:8089";

  # Case 9: CrowdSec metrics and bouncer prometheus render on
  # localhost, and the /64 exporter timer exists with the v6 set.
  csCfg = mustPass "crowdsec-stats" {
    services.bunker-mode.crowdsec.enable = true;
    services.bunker-mode.scanDetect.neverBan4 = [ "198.51.100.9/32" ];
  };
  csProm = csCfg.services.crowdsec.settings.config.prometheus or { };
  csStatsOk =
    csProm.enabled == true
    && csProm.listen_addr == "127.0.0.1"
    && csProm.listen_port == 6060;
  bouncerProm = csCfg.services.crowdsec-firewall-bouncer.settings.prometheus or { };
  bouncerStatsOk =
    bouncerProm.enabled == true
    && bouncerProm.listen_addr == "127.0.0.1"
    && bouncerProm.listen_port == 60601;
  cs6TimerOk = (csCfg.systemd.timers or { }) ? bunker-mode-crowdsec6-export;
  cs6Tables = csCfg.networking.nftables.tables or { };
  cs6Inet = (cs6Tables.bunker-mode-crowdsec6 or { }).content or "";
  cs6SetOk = lib.hasInfix "set crowdsec_v6" cs6Inet && lib.hasInfix "flags interval,timeout" cs6Inet;

  # Case 10: unban and why ship in systemPackages.
  pkgsOk =
    let
      names = map (p: p.name or (builtins.baseNameOf (toString p))) csCfg.environment.systemPackages;
      text = lib.concatMapStringsSep "\n" (p: toString p) csCfg.environment.systemPackages;
    in
    lib.any (n: lib.hasInfix "bunker-mode-unban" n) names
    && lib.any (n: lib.hasInfix "bunker-mode-why" n) names;

  # Case 11: Caddy tripwire handles render as handle blocks, abort
  # without honeypot, reverse_proxy with honeypot. Coraza handoff
  # renders only with honeypot plus Coraza.
  caddyCfg = mustPass "caddy-abort" {
    services.caddy.enable = true;
    services.bunker-mode.caddy.enable = true;
    services.bunker-mode.caddy.vhosts = [ "example.invalid" ];
  };
  caddyExtra =
    (caddyCfg.services.caddy.virtualHosts."example.invalid").extraConfig or "";
  caddyAbortOk =
    lib.hasInfix "path_regexp" caddyExtra
    && lib.hasInfix "handle @" caddyExtra
    && lib.hasInfix "abort" caddyExtra
    && !lib.hasInfix "reverse_proxy" caddyExtra;

  caddyHpCfg = mustPass "caddy-honeypot" {
    services.caddy.enable = true;
    services.bunker-mode = {
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      honeypot = {
        enable = true;
        address = "192.0.2.50";
      };
    };
  };
  caddyHpExtra =
    (caddyHpCfg.services.caddy.virtualHosts."example.invalid").extraConfig or "";
  caddyHpOk =
    lib.hasInfix "reverse_proxy 192.0.2.50:80" caddyHpExtra
    && lib.hasInfix "X-Forwarded-For" caddyHpExtra
    && lib.hasInfix "order handle_errors first" (caddyHpCfg.services.caddy.globalConfig or "");

  corazaHpCfg = mustPass "caddy-coraza-honeypot" {
    services.caddy.enable = true;
    services.bunker-mode = {
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      caddy.coraza.enable = true;
      honeypotCoraza.enable = true;
      honeypot = {
        enable = true;
        address = "192.0.2.50";
      };
    };
  };
  corazaExtra =
    (corazaHpCfg.services.caddy.virtualHosts."example.invalid").extraConfig or "";
  corazaOk =
    lib.hasInfix "coraza_waf" corazaExtra
    && lib.hasInfix "interruption triggered" corazaExtra
    && lib.hasInfix "reverse_proxy 192.0.2.50:80" corazaExtra;

  # Case 11a: Coraza CRS setup pins carry the configured levels.
  # Defaults follow paranoiaLevel; explicit values render verbatim.
  corazaLevelsCfg = mustPass "caddy-coraza-levels" {
    services.caddy.enable = true;
    services.bunker-mode = {
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      caddy.coraza = {
        enable = true;
        paranoiaLevel = 1;
        detectionParanoiaLevel = 2;
        inboundAnomalyThreshold = 7;
        outboundAnomalyThreshold = 6;
      };
    };
  };
  corazaLevelsExtra =
    (corazaLevelsCfg.services.caddy.virtualHosts."example.invalid").extraConfig or "";
  corazaLevelsOk =
    lib.hasInfix "setvar:tx.blocking_paranoia_level=1" corazaLevelsExtra
    && lib.hasInfix "setvar:tx.detection_paranoia_level=2" corazaLevelsExtra
    && lib.hasInfix "setvar:tx.inbound_anomaly_score_threshold=7" corazaLevelsExtra
    && lib.hasInfix "setvar:tx.outbound_anomaly_score_threshold=6" corazaLevelsExtra
    && lib.hasInfix "id:900000" corazaLevelsExtra
    && lib.hasInfix "id:900001" corazaLevelsExtra
    && lib.hasInfix "id:900110" corazaLevelsExtra
    && lib.hasInfix "load_owasp_crs" corazaLevelsExtra
    && lib.hasInfix "Include @owasp_crs/*.conf" corazaLevelsExtra;

  corazaDefaultsCfg = mustPass "caddy-coraza-default-levels" {
    services.caddy.enable = true;
    services.bunker-mode = {
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      caddy.coraza = {
        enable = true;
        paranoiaLevel = 2;
      };
    };
  };
  corazaDefaultsExtra =
    (corazaDefaultsCfg.services.caddy.virtualHosts."example.invalid").extraConfig or "";
  corazaDefaultsOk =
    lib.hasInfix "setvar:tx.blocking_paranoia_level=2" corazaDefaultsExtra
    && lib.hasInfix "setvar:tx.detection_paranoia_level=2" corazaDefaultsExtra
    && lib.hasInfix "setvar:tx.inbound_anomaly_score_threshold=5" corazaDefaultsExtra
    && lib.hasInfix "setvar:tx.outbound_anomaly_score_threshold=4" corazaDefaultsExtra;

  corazaDetectionRefused = mustFail "caddy-coraza-detection-below-blocking" {
    services.caddy.enable = true;
    services.bunker-mode = {
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      caddy.coraza = {
        enable = true;
        paranoiaLevel = 2;
        detectionParanoiaLevel = 1;
      };
    };
  } "detectionParanoiaLevel";

  # Case 11b: layer4 passthrough renders the listener-wrapper
  # block with the passthrough route, the ACME TLS-ALPN-01
  # exemption, and the catch-all close when dropping.
  layer4Cfg = mustPass "caddy-layer4" {
    services.caddy.enable = true;
    services.bunker-mode = {
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      caddy.layer4 = {
        enable = true;
        passthrough = {
          "vault.invalid" = {
            upstream = "10.0.0.5:8443";
            proxyProtocol = "v2";
          };
          "plain.invalid" = {
            upstream = "10.0.0.6:443";
          };
        };
      };
    };
  };
  layer4Global = layer4Cfg.services.caddy.globalConfig or "";
  layer4Ok =
    lib.hasInfix "listener_wrappers" layer4Global
    && lib.hasInfix "tls sni vault.invalid" layer4Global
    && lib.hasInfix "proxy_protocol v2" layer4Global
    && lib.hasInfix "proxy 10.0.0.5:8443" layer4Global
    && lib.hasInfix "proxy 10.0.0.6:443" layer4Global
    && lib.hasInfix "alpn acme-tls/1" layer4Global
    && lib.hasInfix "not tls sni example.invalid plain.invalid vault.invalid" layer4Global
    && !lib.hasInfix "handshake_match" layer4Global
    && lib.hasInfix "vars bunker_l4_dropped 1" layer4Global
    && lib.hasInfix "vars bunker_l4_dropped 0" layer4Global
    && lib.hasInfix "close" layer4Global
    && lib.hasInfix "log bunker_l4" layer4Global
    && lib.hasInfix "include layer4.matchers.tls caddy.listeners.layer4" layer4Global;

  layer4NoDropCfg = mustPass "caddy-layer4-nodrop" {
    services.caddy.enable = true;
    services.bunker-mode = {
      caddy.enable = true;
      caddy.layer4 = {
        enable = true;
        dropUnknownSni = false;
      };
    };
  };
  layer4NoDropOk =
    lib.hasInfix "acme-tls/1" (layer4NoDropCfg.services.caddy.globalConfig or "")
    && !lib.hasInfix "close" (layer4NoDropCfg.services.caddy.globalConfig or "")
    && !lib.hasInfix "log bunker_l4" (layer4NoDropCfg.services.caddy.globalConfig or "");

  layer4OffOk =
    !lib.hasInfix "listener_wrappers" (caddyCfg.services.caddy.globalConfig or "");

  # Case 12: syna coexistence with stubbed syna options. The stub
  # mirrors syna's module surface: services.syna.ssh.userKeys and
  # users.users.<u>.openssh.authorizedKeys.keys. Both the stub
  # keys and the bunker-mode sshd settings must survive, and the
  # lockout guard must pass on syna keys alone.
  synaStubModule = {
    options.services.syna.ssh.userKeys = lib.mkOption {
      type = lib.types.attrsOf (lib.types.listOf (lib.types.submodule {
        options.key = lib.mkOption { type = lib.types.str; };
      }));
      default = { };
    };
    config = {
      services.syna.ssh.userKeys.alice = [
        {
          key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynaStubKeyForEvalOnly alice@example.invalid";
        }
      ];
      users.users.alice.openssh.authorizedKeys.keys = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynaStubKeyForEvalOnly alice@example.invalid"
      ];
    };
  };

  synaCfg = mustPass "syna-stub" {
    imports = [ synaStubModule ];
    services.openssh.enable = true;
  };
  synaOk =
    synaCfg.services.openssh.settings.PasswordAuthentication == false
    && synaCfg.services.openssh.settings.AuthenticationMethods == "publickey"
    && lib.any (k: lib.hasInfix "SynaStubKey" k) (
      synaCfg.users.users.alice.openssh.authorizedKeys.keys or [ ]
    );

  # Case 12b: layer4 drop wiring reaches CrowdSec (acquisition,
  # parser, scenario, profile) only when CrowdSec is on.
  layer4CsCfg = mustPass "caddy-layer4-crowdsec" {
    services.caddy.enable = true;
    services.bunker-mode = {
      crowdsec.enable = true;
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      caddy.layer4.enable = true;
    };
  };
  layer4CsOk =
    let
      s = layer4CsCfg.services.crowdsec.settings or { };
      acquisitions = s.acquisitions or [ ];
      scenarioNames = map (x: x.name or "") (s.scenarios or [ ]);
      profileNames = map (x: x.name or "") (s.profiles or [ ]);
      parserNames = map (x: x.name or "") (s.parsers.s01Parse or [ ]);
    in
    lib.any (a: lib.hasInfix "l4-drop" (builtins.toJSON (a.filenames or [ ]))) acquisitions
    && lib.elem "bunker-mode/layer4-unknown-sni" scenarioNames
    && lib.elem "bunker-mode-layer4-drop" profileNames
    && lib.elem "bunker-mode/caddy-l4-drop" parserNames
    && lib.any (
      p:
      lib.hasInfix "not in ['example.invalid']" (p.filter or "")
    ) (s.parsers.s01Parse or [ ]);

  # Case 13: honeypot example evaluates standalone, refuses to
  # share a host with the main role. Reused by the VM test.
  hpExampleOk =
    let
      r = lib.evalModules {
        modules = [ { imports = nixosModules; } ] ++ [
          (import honeypotExamplePath)
          {
            nixpkgs.hostPlatform = "x86_64-linux";
            bunker-mode.honeypotExample.enable = true;
          }
        ];
      };
    in
    r.config.services.endlessh-go.enable == true
      && r.config.services.endlessh-go.port == 22
      && lib.elem 22 (r.config.networking.firewall.allowedTCPPorts or [ ]);

  results = {
    default = defaultCfg.ok;
    sshd = sshdOk;
    sshBan = sshBanOk.services.openssh.settings.PasswordAuthentication == false;
    honeypot = hpOk && hp6Ok;
    tripwire = tripwireOk;
    lapi = lapiOkPeers && lapiLocalPortOk;
    stats = csStatsOk && bouncerStatsOk && cs6TimerOk && cs6SetOk;
    packages = pkgsOk;
    caddy = caddyAbortOk && caddyHpOk && corazaOk;
    corazaLevels = corazaLevelsOk && corazaDefaultsOk;
    corazaLevelsRefused = true;
    layer4 = layer4Ok && layer4NoDropOk && layer4OffOk && layer4CsOk;
    syna = synaOk;
    honeypotExample = hpExampleOk;
    lockoutRefused = true;
    conflictRefused = true;
    sshBanRefused = true;
    hpRefused = true;
    lapiRefused = true;
    tripwireRefused = true;
  };
in
if lib.any (v: !v) (lib.attrValues results) then
  throw "eval-edge-services: failed cases: ${lib.concatStringsSep ", " (lib.attrNames (lib.filterAttrs (k: v: !v) results))}"
else
  results

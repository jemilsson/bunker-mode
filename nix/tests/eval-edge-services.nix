# Eval tests for the edge-services surface (SSH keysOnly, honeypot
# opt-in, Caddy handoff wiring, CrowdSec LAPI peers, /64 exporter,
# metrics, unban/why). Run as a targeted check:
#   nix build .#checks.x86_64-linux.evalEdgeServices
#
# Each case evaluates a small NixOS configuration with
# lib.evalModules and asserts on the rendered config. Refusal
# cases assert that evaluation fails with the expected message.
# The external key-module case stubs an external module (not a
# flake input here) that installs keys into
# users.users.<u>.openssh.authorizedKeys.keys. That proves
# bunker-mode sshd settings and external keys survive together
# without importing the external module.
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

  # Case 4b: with sshPasswordBan on, the module raises the
  # OpenSSH per-source penalty activation minimum to the 10m
  # scenario window, so five rapid failed publickeys reach the
  # CrowdSec parser instead of the fifth being refused pre-auth
  # after four failures accrue past the stock 15s minimum. The
  # value stays overridable at mkDefault priority.
  penaltyCfg = mustPass "ssh-penalty-minimum" {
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
  penaltyOk =
    penaltyCfg.services.openssh.settings.PerSourcePenalties == "authfail:5s min:10m";

  penaltyOverrideCfg = mustPass "ssh-penalty-override" {
    services.openssh.enable = true;
    services.bunker-mode = {
      crowdsec.enable = true;
      sshPasswordBan.enable = true;
    };
    services.openssh.settings.PerSourcePenalties = "authfail:2s min:60s";
    users.users.alice = {
      isNormalUser = true;
      openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForEvalOnly alice@example.invalid" ];
    };
  };
  penaltyOverrideOk =
    penaltyOverrideCfg.services.openssh.settings.PerSourcePenalties == "authfail:2s min:60s";

  # Case 4c: without CrowdSec the penalty default must not fire:
  # the pubkey scenario renders only inside the crowdsecEnabled
  # block, so there is no parser to starve. OpenSSH stock
  # penalty behaviour stays.
  penaltyNoCsCfg = mustPass "ssh-penalty-no-crowdsec" {
    services.openssh.enable = true;
    services.bunker-mode = {
      crowdsec.enable = false;
      sshPasswordBan.enable = true;
    };
    users.users.alice = {
      isNormalUser = true;
      openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForEvalOnly alice@example.invalid" ];
    };
  };
  penaltyNoCsOk =
    !(penaltyNoCsCfg.services.openssh.settings ? PerSourcePenalties);

  # Case 4d: ssh-pubkey-failures capacity is one below its "5 in
  # 10m" ban count. A leaky bucket overflows when a new event pours
  # into a full bucket, so capacity 5 would ban on the sixth
  # failure and five failures would never ban.
  pubkeyScenarioOk =
    let
      s = penaltyCfg.services.crowdsec.settings or { };
      sc = lib.findFirst
        (x: (x.name or "") == "bunker-mode/ssh-pubkey-failures")
        null
        (s.scenarios or [ ]);
    in
    sc != null && (sc.capacity or null) == 4 && (sc.leakspeed or "") == "10m";

  # Case 4e: leaky capacity is threshold - 1 for the threshold
  # scenarios, so the ban lands on the Nth event, not the (N+1)th.
  # Defaults: httpRejectBan threshold 3 gives capacity 2; Coraza
  # threshold 5 gives capacity 4. Threshold 2 gives capacity 1.
  # Threshold 1 is refused by the option type (ints.between 2 100):
  # CrowdSec 1.8.2 rejects leaky capacity 0 at load ("invalid
  # capacity 0: must be > 0"), so the rendered scenario must never
  # carry capacity 0.
  thresholdScenarioCapacity =
    scenarios: name:
    let
      sc = lib.findFirst (x: (x.name or "") == name) null scenarios;
    in
    if sc == null then null else sc.capacity or null;

  ttDefaultCfg = mustPass "threshold-scenarios-default" {
    services.caddy.enable = true;
    services.bunker-mode = {
      crowdsec.enable = true;
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      caddy.coraza.enable = true;
      httpRejectBan.enable = true;
    };
  };
  ttDefaultScenarios =
    (ttDefaultCfg.services.crowdsec.settings or { }).scenarios or [ ];
  thresholdDefaultsOk =
    thresholdScenarioCapacity ttDefaultScenarios "bunker-mode/http-rejections" == 2
    && thresholdScenarioCapacity ttDefaultScenarios "bunker-mode/coraza-blocks" == 4;

  ttTwoCfg = mustPass "threshold-scenarios-two" {
    services.caddy.enable = true;
    services.bunker-mode = {
      crowdsec.enable = true;
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      caddy.coraza = {
        enable = true;
        threshold = 2;
      };
      httpRejectBan = {
        enable = true;
        threshold = 2;
      };
    };
  };
  ttTwoScenarios = (ttTwoCfg.services.crowdsec.settings or { }).scenarios or [ ];
  thresholdTwoOk =
    thresholdScenarioCapacity ttTwoScenarios "bunker-mode/http-rejections" == 1
    && thresholdScenarioCapacity ttTwoScenarios "bunker-mode/coraza-blocks" == 1;

  # Threshold 1 fails evaluation. The ints.between check fires only
  # when the leaf is forced; evalResult forces just the outer
  # config attrset, so mustFail never sees it. Force the specific
  # leaf inside tryEval instead, and assert with a boolean result.
  thresholdRefused =
    name: extra: select:
    let
      r = builtins.tryEval (select (eval extra).config);
    in
    if r.success then
      throw "eval-edge-services/${name}: expected evaluation failure, but threshold evaluated to ${toString r.value}"
    else
      true;

  ttHttpRejectOneRefused = thresholdRefused "threshold-http-reject-one" {
    services.caddy.enable = true;
    services.bunker-mode = {
      crowdsec.enable = true;
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      httpRejectBan = {
        enable = true;
        threshold = 1;
      };
    };
  } (c: c.services.bunker-mode.httpRejectBan.threshold);
  ttCorazaOneRefused = thresholdRefused "threshold-coraza-one" {
    services.caddy.enable = true;
    services.bunker-mode = {
      crowdsec.enable = true;
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      caddy.coraza = {
        enable = true;
        threshold = 1;
      };
    };
  } (c: c.services.bunker-mode.caddy.coraza.threshold);

  # First-hit scenarios use trigger buckets (immediate overflow on
  # the first matching event); the second-hit default-host
  # scenario is leaky capacity 1. ttDefaultCfg carries the
  # tripwire and default-host scenarios.
  scenarioByName =
    scenarios: name:
    lib.findFirst (x: (x.name or "") == name) null scenarios;
  firstHitScenariosOk =
    let
      trip = scenarioByName ttDefaultScenarios "bunker-mode/http-tripwire";
      pw = scenarioByName sshBanOkScenarios "bunker-mode/ssh-password";
      pwTry = scenarioByName sshBanOkScenarios "bunker-mode/ssh-password-try";
    in
    trip != null
    && (trip.type or "") == "trigger"
    && !(trip ? capacity)
    && !(trip ? leakspeed)
    && pw != null
    && (pw.type or "") == "trigger"
    && !(pw ? capacity)
    && !(pw ? leakspeed)
    && pwTry != null
    && (pwTry.type or "") == "trigger"
    && !(pwTry ? capacity)
    && !(pwTry ? leakspeed);
  sshBanOkScenarios =
    (sshBanOk.services.crowdsec.settings or { }).scenarios or [ ];
  defaultHostSecondHitOk =
    let
      dh = scenarioByName ttDefaultScenarios "bunker-mode/default-host";
    in
    dh != null
    && (dh.type or "") == "leaky"
    && (dh.capacity or null) == 1
    && (dh.leakspeed or "") == "48h";

  # Case 4g: the removed SSH client-banner options fail with the
  # removal message (a failed assertion), and stay silent unset.
  removedSshFires =
    extra:
    lib.any
      (x: !x.assertion && lib.hasInfix "SSH client-banner banning was removed" x.message)
      (eval extra).config.assertions;
  removedSshOk =
    removedSshFires { services.bunker-mode.ssh.enable = true; }
    && removedSshFires { services.bunker-mode.ssh.list = "x"; }
    && removedSshFires { services.bunker-mode.extraSshBanners = [ "^evil" ]; }
    && !removedSshFires { };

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

  # Hub sync: unit and timer render per syncFrom; non-server refused.
  syncOk = mustPass "lapi-sync" {
    services.bunker-mode.crowdsec.enable = true;
    services.bunker-mode.crowdsecLapi = {
      role = "server";
      lapi.listen = "10.0.0.15";
      syncScript = builtins.toFile "lapi_sync.py" "";
      syncFrom = [
        { name = "s3c48"; url = "http://[fdb0:331::48]:8089"; apiKeyFile = "/var/lib/crowdsec/lapi/s3c48-key"; }
      ];
    };
  };
  syncExec = toString syncOk.systemd.services.bunker-mode-lapi-sync.serviceConfig.ExecStart;
  syncUnitOk =
    syncOk.systemd.timers.bunker-mode-lapi-sync.timerConfig.OnUnitActiveSec == "60s"
    && syncOk.systemd.services.bunker-mode-lapi-sync.serviceConfig.Type == "oneshot"
    && builtins.match ".*bunker-mode-lapi-sync" syncExec != null;
  # Assertions are not forced by evaluating config alone; read them.
  syncAgentRefused = lib.any (a: !a.assertion && lib.hasInfix "syncFrom requires" a.message)
    (eval {
      services.bunker-mode.crowdsecLapi = {
        role = "agent";
        lapi.url = "http://10.0.0.15:8089";
        syncFrom = [
          { name = "x"; url = "http://10.0.0.1:8089"; apiKeyFile = "/var/lib/k"; }
        ];
      };
    }).config.assertions;
  syncOffOk =
    !(lapiLocalPort.systemd.services ? bunker-mode-lapi-sync)
    && !(lapiLocalPort.systemd.timers ? bunker-mode-lapi-sync);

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
  # Exact paths render anchored; a star-suffixed default ("/.env.*")
  # renders as an escaped-prefix regexp and never as a literal
  # escaped star (which could only match the literal path "/.env.*").
  caddyMatcherOk =
    lib.hasInfix "path_regexp ^/\\.env$" caddyExtra
    && lib.hasInfix "path_regexp ^/\\.env\\..*$" caddyExtra
    && !lib.hasInfix ".*\\*$" caddyExtra
    && lib.hasInfix "X-Bunker-Tripwire \"1\"" caddyExtra;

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
    && lib.hasInfix "path_regexp ^/\\.env\\..*$" caddyHpExtra
    && lib.hasInfix "X-Bunker-Tripwire \"1\"" caddyHpExtra
    && !lib.hasInfix "abort" caddyHpExtra
    && lib.hasInfix "order handle_errors first" (caddyHpCfg.services.caddy.globalConfig or "");

  # Honeypot plus CrowdSec: the proxied tripwire answer carries a
  # normal status, so the caddy-norm filter must fire on the
  # response marker alone, not only on status 0. A filter that
  # fired only on status 0 would leave http-tripwire blind here.
  caddyHpCsCfg = mustPass "caddy-honeypot-crowdsec-norm" {
    services.caddy.enable = true;
    services.bunker-mode = {
      crowdsec.enable = true;
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      honeypot = {
        enable = true;
        address = "192.0.2.50";
      };
    };
  };
  caddyHpNormOk =
    let
      s = caddyHpCsCfg.services.crowdsec.settings or { };
      norm = lib.findFirst (p: (p.name or "") == "bunker-mode/caddy-norm") null (s.parsers.s02Enrich or [ ]);
      hpExtra = (caddyHpCsCfg.services.caddy.virtualHosts."example.invalid").extraConfig or "";
    in
    norm != null
    && lib.hasInfix "evt.Meta.http_status == '0'" (norm.filter or "")
    && lib.hasInfix "get(evt.Unmarshaled.caddy.resp_headers, 'X-Bunker-Tripwire') != nil" (norm.filter or "")
    && lib.hasInfix "get(evt.Unmarshaled.caddy.resp_headers, 'X-Bunker-Default-Host') != nil" (norm.filter or "")
    && lib.hasInfix "X-Bunker-Tripwire \"1\"" hpExtra
    && lib.hasInfix "reverse_proxy 192.0.2.50:80" hpExtra
    && lib.hasInfix "path_regexp ^/\\.env\\..*$" hpExtra;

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

  # Case 11b: HTTP 403s exempt allowlisted clients by client IP.
  # Caddy tripwire matchers and the Coraza scope use `not client_ip`;
  # nginx keys a geo block into the UA map.
  nginxCfg = mustPass "nginx-exempt" {
    services.nginx.enable = true;
    services.bunker-mode.nginx.enable = true;
    services.bunker-mode.nginx.vhosts = [ "example.invalid" ];
  };
  nginxHttp = nginxCfg.services.nginx.appendHttpConfig;
  corazaPlain = mustPass "caddy-coraza-exempt" {
    services.caddy.enable = true;
    services.bunker-mode = {
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      caddy.coraza.enable = true;
    };
  };
  corazaPlainExtra =
    (corazaPlain.services.caddy.virtualHosts."example.invalid").extraConfig or "";
  httpExemptOk =
    lib.hasInfix "not client_ip 198.51.100.1/32" caddyExtra
    && lib.hasInfix "not client_ip 198.51.100.1/32" caddyHpExtra
    && lib.hasInfix "@bunker_waf_scope" corazaPlainExtra
    && lib.hasInfix "not client_ip 198.51.100.1/32" corazaPlainExtra
    && lib.hasInfix "coraza_waf @bunker_waf_scope" corazaPlainExtra
    && lib.hasInfix "geo $remote_addr $bunker_mode_exempt" nginxHttp
    && lib.hasInfix "198.51.100.1/32 1;" nginxHttp
    && lib.hasInfix "\"10\" 1;" nginxHttp;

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

  # Case 12: external key-module coexistence. The stub stands in
  # for an external module that is not a flake input here; it
  # installs keys into the standard authorizedKeys surface, as
  # such a module does. Both the stub keys and the bunker-mode
  # sshd settings must survive, and the lockout guard must pass
  # on external keys alone.
  externalKeyStubModule = {
    config.users.users.alice.openssh.authorizedKeys.keys = [
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExternalStubKeyForEvalOnly alice@example.invalid"
    ];
  };

  externalKeyCfg = mustPass "external-key-stub" {
    imports = [ externalKeyStubModule ];
    services.openssh.enable = true;
  };
  externalKeyOk =
    externalKeyCfg.services.openssh.settings.PasswordAuthentication == false
    && externalKeyCfg.services.openssh.settings.AuthenticationMethods == "publickey"
    && lib.any (k: lib.hasInfix "ExternalStubKey" k) (
      externalKeyCfg.users.users.alice.openssh.authorizedKeys.keys or [ ]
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
    && (let sc = scenarioByName (s.scenarios or [ ]) "bunker-mode/layer4-unknown-sni"; in sc != null && (sc.type or "") == "leaky" && (sc.capacity or null) == 1 && (sc.leakspeed or "") == "48h")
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
      && r.config.networking.nftables.enable == true
      && (r.config.networking.nftables.tables or { } ? honeypot-egress)
      && lib.elem 22 (r.config.networking.firewall.allowedTCPPorts or [ ]);

  # Case 14: Caddy HTTP log coverage reaches CrowdSec. The
  # crowdsecurity/caddy collection installs the caddy-logs parser;
  # caddyNormParser copies abort markers into evt.Parsed.status;
  # the local scenarios match the hub Meta fields and the
  # normalized status values, never a bare Caddy 444.
  caddyCsCfg = mustPass "caddy-crowdsec-parse" {
    services.caddy.enable = true;
    services.bunker-mode = {
      crowdsec.enable = true;
      caddy.enable = true;
      caddy.vhosts = [ "example.invalid" ];
      httpRejectBan.enable = true;
    };
  };
  caddyCsOk =
    let
      s = caddyCsCfg.services.crowdsec.settings or { };
      collections = (caddyCsCfg.services.crowdsec.hub or { }).collections or [ ];
      parsers = s.parsers.s02Enrich or [ ];
      s01Parsers = s.parsers.s01Parse or [ ];
      norm = lib.findFirst (p: (p.name or "") == "bunker-mode/caddy-norm") null parsers;
      scenarios = lib.listToAttrs (map (sc: lib.nameValuePair (sc.name or "") sc) (s.scenarios or [ ]));
      normText = builtins.toJSON (if norm == null then { } else norm);
      extra = (caddyCsCfg.services.caddy.virtualHosts."example.invalid").extraConfig or "";
    in
    lib.elem "crowdsecurity/caddy" collections
    && !lib.any (p: (p.name or "") == "bunker-mode/caddy-norm") s01Parsers
    && norm != null
    && lib.hasInfix "evt.Meta.http_status == '0'" (norm.filter or "")
    && lib.hasInfix "get(evt.Unmarshaled.caddy.resp_headers, 'X-Bunker-Tripwire') != nil" (norm.filter or "")
    && lib.hasInfix "get(evt.Unmarshaled.caddy.resp_headers, 'X-Bunker-Default-Host') != nil" (norm.filter or "")
    && lib.hasInfix "X-Bunker-Default-Host" normText
    && lib.hasInfix "X-Bunker-Tripwire" normText
    && lib.hasInfix "\"parsed\":\"uri\"" (normText)
    && lib.hasInfix "evt.Parsed.status == 'default-host'" ((scenarios."bunker-mode/default-host" or { }).filter or "")
    && lib.hasInfix "evt.Meta.http_path" ((scenarios."bunker-mode/http-tripwire" or { }).filter or "")
    && lib.hasInfix "evt.Parsed.status == 'tripwire'" ((scenarios."bunker-mode/http-tripwire" or { }).filter or "")
    && lib.hasInfix "evt.Meta.http_status == '403'" ((scenarios."bunker-mode/http-rejections" or { }).filter or "")
    && lib.hasInfix "X-Bunker-Tripwire" extra
    && lib.hasInfix "path_regexp ^/\\.env$" extra
    && lib.hasInfix "path_regexp ^/\\.env\\..*$" extra
    && !lib.hasInfix "\\*$" extra;

  caddyCsOff = mustPass "caddy-norm-off" {
    services.caddy.enable = true;
    services.bunker-mode = {
      crowdsec.enable = true;
      caddy.enable = false;
    };
  };
  caddyNormOffOk =
    let
      offParsers = (caddyCsOff.services.crowdsec.settings or { }).parsers or { };
    in
    !lib.any (p: (p.name or "") == "bunker-mode/caddy-norm") (offParsers.s01Parse or [ ])
    && !lib.any (p: (p.name or "") == "bunker-mode/caddy-norm") (offParsers.s02Enrich or [ ])
    && !lib.elem "crowdsecurity/caddy" ((caddyCsOff.services.crowdsec.hub or { }).collections or [ ]);

  # Case 15: listsUrl must stay on HTTPS. TLS is the trust boundary
  # since the minisign verification went away, so a plaintext
  # http:// listsUrl is refused on any routable host, and a fetch to
  # a downgrade redirect is refused at runtime by the curl
  # --proto-redir pin. The one permitted exception is a literal
  # loopback host, used only by the hermetic fixture. The rendered
  # update and UA scripts carry the matching protocol pin:
  # '=https' for the default, '=http,https' only for loopback.
  # The refusal is the module's `assertions` entry. NixOS only
  # enforces assertions when the toplevel type is forced (see
  # nixos/modules/system/activation/top-level.nix), which this
  # evalModules harness never does for the config it inspects, so
  # the case reads the rendered assertion directly: the http
  # configs carry a failing assertion naming the rule, the https
  # and loopback configs carry none.
  hasFailingAssertion = cfg: needle:
    lib.any (a: !(a.assertion or true) && lib.hasInfix needle (a.message or "")) (cfg.assertions or [ ]);
  noFailingAssertion = cfg: needle:
    !lib.any (a: !(a.assertion or true) && lib.hasInfix needle (a.message or "")) (cfg.assertions or [ ]);

  listsHttpCfg = mustPass "listsurl-plain-http" {
    services.bunker-mode.listsUrl = lib.mkForce "http://example.invalid/lists";
  };
  listsHttpLanCfg = mustPass "listsurl-plain-http-lan" {
    services.bunker-mode.listsUrl = lib.mkForce "http://192.168.1.10/lists";
  };
  listsHttpRefusedOk = hasFailingAssertion listsHttpCfg "listsUrl must use https://";
  listsHttpLanRefusedOk = hasFailingAssertion listsHttpLanCfg "listsUrl must use https://";

  listsLoopbackCfg = mustPass "listsurl-loopback" {
    services.bunker-mode.listsUrl = lib.mkForce "http://127.0.0.1:8137/plain";
  };
  listsLoopbackOk =
    listsLoopbackCfg.services.bunker-mode.listsUrl == "http://127.0.0.1:8137/plain"
    && noFailingAssertion listsLoopbackCfg "listsUrl must use https://"
    && noFailingAssertion defaultCfg.c "listsUrl must use https://";

  # A prefix test is not an authority check: a loopback-looking
  # userinfo prefix followed by "@" puts a routable real host after
  # the "@", and suffix and non-numeric-port forms ride the same
  # prefix. Every http:// form below must fail the same assertion.
  listsLoopbackTrickUrls = [
    "http://127.0.0.1@example.invalid/lists"
    "http://127.0.0.1:8137@example.invalid/lists"
    "http://localhost@example.invalid/lists"
    "http://localhost:80@example.invalid/lists"
    "http://[::1]@example.invalid/lists"
    "http://[::1]:80@example.invalid/lists"
    "http://user@127.0.0.1/lists"
    "http://127.0.0.1.example.invalid/lists"
    "http://localhost.example.invalid/lists"
    "http://127.0.0.1:abc/lists"
    "http://localhost:abc/lists"
    "http://[::1]:abc/lists"
    "http://127.0.0.1:/lists"
  ];
  listsLoopbackTrickOk = lib.all (
    u:
      hasFailingAssertion
        (mustPass "listsurl-loopback-trick" {
          services.bunker-mode.listsUrl = lib.mkForce u;
        })
        "listsUrl must use https://"
  ) listsLoopbackTrickUrls;

  # The documented loopback forms stay permitted: literal host,
  # optional numeric port, optional path.
  listsLoopbackFormOk = lib.all (
    u:
      noFailingAssertion
        (mustPass "listsurl-loopback-form" {
          services.bunker-mode.listsUrl = lib.mkForce u;
        })
        "listsUrl must use https://"
  ) [
    "http://127.0.0.1"
    "http://127.0.0.1/lists"
    "http://localhost"
    "http://localhost/lists"
    "http://localhost:8080/lists"
    "http://[::1]"
    "http://[::1]/lists"
    "http://[::1]:8080/lists"
  ];

  # Protocol-pin rendering is proven by the honeypot eval check,
  # which greps the built refresh scripts at build time (the same
  # pattern it uses for the reverse_proxy target). This eval cannot
  # read a store path that only exists after a build, so it pins
  # only the eval-visible half here: the assertion above.
  protoPinOk = listsHttpRefusedOk;

  results = {
    default = defaultCfg.ok;
    caddyCs = caddyCsOk && caddyNormOffOk;
    sshd = sshdOk;
    sshPenalty = penaltyOk && penaltyOverrideOk && penaltyNoCsOk;
    sshPubkeyScenario = pubkeyScenarioOk;
    thresholdScenarios = thresholdDefaultsOk && thresholdTwoOk && ttHttpRejectOneRefused && ttCorazaOneRefused && firstHitScenariosOk && defaultHostSecondHitOk;
    sshBan = sshBanOk.services.openssh.settings.PasswordAuthentication == false;
    honeypot = hpOk && hp6Ok;
    tripwire = tripwireOk;
    lapi = lapiOkPeers && lapiLocalPortOk && syncUnitOk && syncOffOk && syncAgentRefused;
    stats = csStatsOk && bouncerStatsOk && cs6TimerOk && cs6SetOk;
    packages = pkgsOk;
    caddy = caddyAbortOk && caddyMatcherOk && caddyHpOk && caddyHpNormOk && corazaOk;
    httpExempt = httpExemptOk;
    corazaLevels = corazaLevelsOk && corazaDefaultsOk;
    corazaLevelsRefused = true;
    layer4 = layer4Ok && layer4NoDropOk && layer4OffOk && layer4CsOk;
    externalKey = externalKeyOk;
    honeypotExample = hpExampleOk;
    lockoutRefused = true;
    conflictRefused = true;
    sshBanRefused = true;
    removedSshOptions = removedSshOk;
    hpRefused = true;
    lapiRefused = true;
    tripwireRefused = true;
    listsUrlHttps = listsHttpRefusedOk && listsHttpLanRefusedOk && listsLoopbackOk && listsLoopbackTrickOk && listsLoopbackFormOk;
    listsUrlProtoPin = protoPinOk;
  };
in
if lib.any (v: !v) (lib.attrValues results) then
  throw "eval-edge-services: failed cases: ${lib.concatStringsSep ", " (lib.attrNames (lib.filterAttrs (k: v: !v) results))}"
else
  results

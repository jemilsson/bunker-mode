# Firewall eval tests. Imported by the flake as
# checks.<system>.firewallEvalTest; evaluation itself is the test.
# Uses nixpkgs.lib.nixosSystem so every service option the module
# references (openssh, nginx, caddy, crowdsec, the bouncer) exists.
{ lib, pkgs, nixpkgs, nftables-exporter }:
let
  mkHost =
    extra:
    (nixpkgs.lib.nixosSystem {
      inherit pkgs;
      modules = [
        ../nixos-module.nix
        {
          networking.nftables.enable = true;
          networking.nameservers = [ "192.0.2.53" "2001:db8::53" ];
          networking.defaultGateway.address = "192.0.2.1";
          networking.defaultGateway6.address = "2001:db8::1";
          services.openssh.enable = true;
          # keysOnly lockout guard input: ssh is enabled, so one
          # user must hold a key for evaluation to pass.
          users.users.alice = {
            isNormalUser = true;
            openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForEvalOnly alice@example.invalid" ];
          };
          services.crowdsec.settings.config.api.server.listen_uri = "192.0.2.99:8080";
          services.bunker-mode = {
            enable = true;
            lists = [ "blocklist" ];
            listsUrl = "https://example.invalid/lists";
            interfaces = [ "eth0" ];
            directions = [ "input" ];
            allowlist4 = [ "203.0.113.7/32" ];
            crowdsec.enable = true;
            scanDetect.enable = true;
          } // (if lib.attrByPath [ "scanDetect" ] null extra != null then extra // { scanDetect = { enable = true; } // extra.scanDetect; } else extra);
        }
      ];
    }).config;
  host = mkHost { };
  tables = host.networking.nftables.tables;
  inet = tables.bunker-mode-inet.content;
  netdev = tables.bunker-mode-netdev.content;
  has = needle: text: lib.assertMsg (lib.hasInfix needle text) "missing: ${needle}";
  test = name: cond: if cond then { inherit name; value = true; } else throw "firewall eval failed: ${name}";
  neverBan6Host = mkHost { scanDetect.neverBan6 = [ "2001:db8:9::99/128" ]; };
  neverBan6HostInet = neverBan6Host.networking.nftables.tables.bunker-mode-inet.content;
  noOpenTCPHost = (nixpkgs.lib.nixosSystem {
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
          interfaces = [ "eth0" ];
          directions = [ "input" ];
          allowlist4 = [ "203.0.113.7/32" ];
          crowdsec.enable = true;
          scanDetect = { enable = true; };
        };
      }
    ];
  }).config;
  noOpenTCPInet = noOpenTCPHost.networking.nftables.tables.bunker-mode-inet.content;
  # A Caddy hostName with an explicit port joins the open set, so
  # the closed-port tripwire never synproxies a served port.
  caddyPortHost = (nixpkgs.lib.nixosSystem {
    inherit pkgs;
    modules = [
      ../nixos-module.nix
      {
        networking.nftables.enable = true;
        networking.nameservers = [ "192.0.2.53" "2001:db8::53" ];
        networking.defaultGateway.address = "192.0.2.1";
        networking.defaultGateway6.address = "2001:db8::1";
        services.caddy.enable = true;
        services.caddy.virtualHosts = {
          "default" = {
            # http:// scheme: a bare :18081 block is an HTTPS
            # candidate whose empty automation policy conflicts
            # with the default-host :443 block's internal issuer
            # at Caddy adapt time (both hostname-less), so the
            # whole Caddyfile is refused. The scheme keeps this
            # listener plain HTTP; the port extraction below
            # still sees 18081.
            hostName = "http://:18081";
            extraConfig = "respond \"ok\" 200";
          };
          "example.org" = {
            hostName = "example.org:8443";
          };
          "plain.example.org" = {
            hostName = "plain.example.org";
          };
        };
        services.bunker-mode = {
          enable = true;
          lists = [ "blocklist" ];
          listsUrl = "https://example.invalid/lists";
          interfaces = [ "eth0" ];
          directions = [ "input" ];
          crowdsec.enable = false;
          caddy.enable = false;
          scanDetect.enable = true;
        };
      }
    ];
  }).config;
  caddyPortInet = caddyPortHost.networking.nftables.tables.bunker-mode-inet.content;
  ifacePortHost = (nixpkgs.lib.nixosSystem {
    inherit pkgs;
    modules = [
      ../nixos-module.nix
      {
        networking.nftables.enable = true;
        networking.nameservers = [ "192.0.2.53" "2001:db8::53" ];
        networking.defaultGateway.address = "192.0.2.1";
        networking.defaultGateway6.address = "2001:db8::1";
        services.openssh.enable = true;
        users.users.alice = {
          isNormalUser = true;
          openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForEvalOnly alice@example.invalid" ];
        };
        services.crowdsec.settings.config.api.server.listen_uri = "192.0.2.99:8080";
        networking.firewall.interfaces.eth0.allowedTCPPorts = [ 9090 ];
        networking.firewall.interfaces.eth0.allowedTCPPortRanges = [ { from = 9100; to = 9101; } ];
        services.bunker-mode = {
          enable = true;
          lists = [ "blocklist" ];
          listsUrl = "https://example.invalid/lists";
          interfaces = [ "eth0" ];
          directions = [ "input" ];
          allowlist4 = [ "203.0.113.7/32" ];
          crowdsec.enable = true;
          scanDetect.enable = true;
        };
      }
    ];
  }).config;
  metricsHost = mkHost { metrics = { enable = true; package = nftables-exporter; }; };
  metricsExec = metricsHost.systemd.services.bunker-mode-metrics.serviceConfig.ExecStart;
  metricsConfigParts = lib.splitString " --config " metricsExec;
  metricsConfigPath = lib.elemAt metricsConfigParts (lib.length metricsConfigParts - 1);
  # No `interfaces` value: the inet prerouting drop must still
  # render. Loopback and trusted interfaces accept ahead of it.
  laptopHost = (nixpkgs.lib.nixosSystem {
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
          directions = [ "input" ];
          allowlist4 = [ "203.0.113.7/32" ];
          extraCidrs = [ "198.51.100.0/24" ];
          crowdsec.enable = true;
        };
      }
    ];
  }).config;
  laptopInet = laptopHost.networking.nftables.tables.bunker-mode-inet.content;
  laptopNetdev = laptopHost.networking.nftables.tables.bunker-mode-netdev.content;
  laptopCs4 = laptopHost.networking.nftables.tables.bunker-mode-crowdsec4.content;
  laptopCs6 = laptopHost.networking.nftables.tables.bunker-mode-crowdsec6.content;
  laptopBouncer = laptopHost.services.crowdsec-firewall-bouncer;
  fwdHost = mkHost { directions = [ "input" "forward" ]; };
  fwdInet = fwdHost.networking.nftables.tables.bunker-mode-inet.content;
  fwdLines = lib.splitString "\n" fwdInet;
  fwdIdx = lib.head (lib.filter (i: lib.hasInfix "chain forward {" (lib.elemAt fwdLines i)) (lib.range 0 (lib.length fwdLines - 1)));
  fwdLine =
    needle:
    lib.head (
      lib.filter (i: i > fwdIdx && lib.hasInfix needle (lib.elemAt fwdLines i)) (lib.range 0 (lib.length fwdLines - 1))
    );
  fwdRel = needle: (fwdLine needle) - fwdIdx;
  # Text of one chain, from its header to the next chain header.
  chainOf = name: text: lib.head (builtins.split "\n *chain " (lib.elemAt (lib.splitString "chain ${name}" text) 1));
  # a appears in body, and before b when b is present.
  before = a: b: body: lib.hasInfix a body && (!lib.hasInfix b body || lib.hasInfix a (lib.head (lib.splitString b body)));
  exemptIn = body: has "ip saddr { 203.0.113.7/32 } accept" body && has "ip saddr @never_ban4_inet accept" body && has "ip6 saddr @never_ban6_inet accept" body;
  scanHost = mkHost { extraCidrs = [ "198.51.100.0/24" ]; scanDetect = { enable = true; hardening = true; synRateLimit.enable = true; }; };
  scanNetdev = scanHost.networking.nftables.tables.bunker-mode-netdev.content;
  scanInet = scanHost.networking.nftables.tables.bunker-mode-inet.content;
  hostInet = scanInet;
  tests = [
    (test "counters default on" host.services.bunker-mode.counters)
    (test "inet input prerouting chain" (has "chain input_filter" laptopInet && has "hook prerouting priority -320" laptopInet))
    (test "inet input drops on inet sets" (has "ip saddr @blocklist_inet_4 counter name \"bunker_list__blocklist__mixed__none__none_4\"" laptopInet && has "ip6 saddr @blocklist_inet_6 counter name \"bunker_list__blocklist__mixed__none__none_6\"" laptopInet && has "ip saddr @extra_inet_4" laptopInet && has "ip6 saddr @extra_inet_6" laptopInet))
    # Counters are table-scoped: the inet table declares its own
    # static-drop counters (same names as netdev). Without this
    # declaration the ruleset fails `nft -c` when no interface is
    # listed; see checks.inetCountersNoInterfaces.
    (test "inet table declares static drop counters" (has "counter bunker_list__blocklist__mixed__none__none_4 {" laptopInet && has "counter bunker_list__blocklist__mixed__none__none_6 {" laptopInet && has "counter bunker_list__blocklist__mixed__none__none_4 {" netdev))
    (test "inet input loopback accept first" (has "iifname lo accept" laptopInet))
    (test "inet input trusted accept" (has "iifname { wg0, docker0, lo } accept" laptopInet))
    (test "inet input allowlist before drop" (has "ip saddr { 203.0.113.7/32 } accept" laptopInet))
    (test "no interfaces means no netdev ingress chains" (host.services.bunker-mode.interfaces == [ "eth0" ] && laptopHost.services.bunker-mode.interfaces == [ ] && !lib.hasInfix "hook ingress" laptopNetdev))
    (test "listed interface keeps netdev ingress" (has "hook ingress device \"eth0\"" netdev))
    (test "named counter decl" (has "counter bunker_zmap_legacy" netdev))
    (test "neverBan resolver" (has "192.0.2.53/32" inet))
    (test "neverBan gateway" (has "192.0.2.1/32" inet))
    (test "neverBan lapi host" (has "192.0.2.99/32" inet))
    (test "neverBan loopback" (has "127.0.0.0/8" inet))
    (test "synproxy at input hook" (has "hook input priority -150" inet))
    (test "synproxy rule present" (has "synproxy mss" inet))
    (test "mask64" (has "ffff:ffff:ffff:ffff:" inet))
    (test "hardening null counter" (has "bunker_hardening_null" inet))
    (test "syn rate meter" (has "bunker_syn_rate4" inet))
    (test "sysctl redirects off" (host.boot.kernel.sysctl."net.ipv4.conf.all.accept_redirects" == 0))
    (test "metrics off default" (!host.services.bunker-mode.metrics.enable))
    # Upstream parses every key under a top-level nftables_exporter
    # map; flat keys are ignored, so nft_location falls back to
    # /sbin/nft and bind_to to ":9630" (all interfaces).
    (test "metrics config nested" (has "nftables_exporter:" (builtins.readFile metricsConfigPath) && has "nft_location:" (builtins.readFile metricsConfigPath)))
    (test "metrics listen loopback" (has "127.0.0.1:9630" (builtins.readFile metricsConfigPath)))
    (test "scan window default 48h" (host.services.bunker-mode.scanDetect.window == "48h"))
    (test "exact SYN match" (has "tcp flags & (fin | syn | rst | ack) == syn" inet))
    (test "synproxy ct state gate" (has "ct state invalid,untracked" inet))
    (test "nd accepts lead synproxy_trip" (has "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept" inet && !lib.hasInfix "nd-neighbor-advert, nd-redirect" inet))
    (test "dhcpv6 accept leads synproxy_trip" (has "meta nfproto ipv6 meta l4proto udp udp sport 547 udp dport 546 accept" inet && !lib.hasInfix "udp sport 546 accept" inet))
    (test "synproxy trailing drop is tcp only" (has "ct state invalid,untracked meta l4proto tcp drop" inet && !lib.hasInfix "ct state invalid,untracked drop" inet))
    (test "nd and dhcpv6 accepts precede trailing drop" (let beforeDrop = lib.head (lib.splitString "ct state invalid,untracked meta l4proto tcp drop" inet); in lib.hasInfix "icmpv6 type { nd-router-solicit" beforeDrop && lib.hasInfix "udp sport 547 udp dport 546 accept" beforeDrop && !lib.hasInfix "udp sport 546 accept" beforeDrop))
    (test "dhcpv6 reply not dropped by hardening_closed" (let closed = lib.head (lib.splitString "chain hardening_closed" inet); hcBody = lib.head (lib.splitString "\n          }" (lib.last (lib.splitString "chain hardening_closed" inet))); in has "chain hardening_closed" inet && lib.hasInfix "meta nfproto ipv6 meta l4proto udp udp sport 547 udp dport 546 accept" hcBody && !lib.hasInfix "ct state invalid,untracked drop" closed && !lib.hasInfix "udp dport != { 546 }" hcBody && !lib.hasInfix "{ 546 }" hcBody))
    (test "dhcpv6 accept precedes hardening_closed udp drop" (let hcBody = lib.head (lib.splitString "\n          }" (lib.last (lib.splitString "chain hardening_closed" inet))); acceptIdx = lib.head (lib.filter (i: lib.hasInfix "udp sport 547 udp dport 546 accept" (lib.elemAt (lib.splitString "\n" hcBody) i)) (lib.range 0 ((lib.length (lib.splitString "\n" hcBody)) - 1))); dropIdx = lib.head (lib.filter (i: lib.hasInfix "hardening_closed_udp" (lib.elemAt (lib.splitString "\n" hcBody) i) && lib.hasInfix "drop" (lib.elemAt (lib.splitString "\n" hcBody) i)) (lib.range 0 ((lib.length (lib.splitString "\n" hcBody)) - 1))); in dropIdx > acceptIdx))
    (test "sshd port 22 in hardening_closed open set" (has "tcp dport != { 22 }" inet))
    (test "caddy explicit hostName ports in open set" (has "18081" caddyPortInet && has "8443" caddyPortInet && has "tcp dport != { 80, 443, 18081, 8443 }" caddyPortInet))
    # The scan open set is not the substrate firewall: a served
    # port must also sit in networking.firewall.allowedTCPPorts
    # (or a per-interface grant), or nixos-fw drops its SYN at
    # the input hook after every module chain passes it. This
    # eval host sets no firewall grant for 18081, so the grant
    # stays empty; the VM test sets the grant explicitly. The
    # assertion pins the distinction: knowing the port is open
    # (above) never implies the firewall passes it.
    (test "caddy port not auto-granted to substrate firewall" ((caddyPortHost.networking.firewall.allowedTCPPorts or [ ]) == [ ]))
    # A bare :<port> vhost beside the default-host :443 block
    # (tls internal) fails Caddy adapt: both blocks are
    # hostname-less, so both claim the default automation
    # policy, and the empty policy (nil issuers) conflicts with
    # the internal issuer. Caddy then refuses the whole config
    # and caddy.service never starts. The http:// scheme prefix
    # opts the block out of automation entirely (plain HTTP,
    # no policy), which is what the VM test's :18081 vhost
    # needs.
    (test "caddy plain http vhost scheme-qualified" ((caddyPortHost.services.caddy.virtualHosts."default".hostName or "") == "http://:18081"))
    (test "conntrack loose off" (host.boot.kernel.sysctl."net.netfilter.nf_conntrack_tcp_loose" == 0))
    (test "iface ports in open set" (has "9090" ifacePortHost.networking.nftables.tables.bunker-mode-inet.content && has "9100" ifacePortHost.networking.nftables.tables.bunker-mode-inet.content))
    (test "banPrefix6 64" (host.services.bunker-mode.scanDetect.banPrefix6 == 64))
    (test "cookie ack match" (has "tcp flags ack tcp dport" inet))
    (test "seen-syn gate ahead of synproxy" (has "ip saddr . tcp dport @scan_seen4" inet && has "ip6 saddr . tcp dport @scan_seen6" inet))
    (test "neverBan6 bases set" (has "never_ban6_bases" neverBan6HostInet && has "2001:0DB8:0009:0000:0000:0000:0000:0000/64" neverBan6HostInet))
    (test "ipv6 ban-add guards on bases" (has "!= @never_ban6_bases add @scan_ban6" inet))
    (test "closed ack proves source" (has "tcp flags ack tcp dport != { 22 }" inet && has "add @proven4" inet && has "add @proven6" inet))
    (test "second distinct port SYN ban" (has "ip saddr . tcp dport != @scan_seen4" inet && has "ip6 saddr . tcp dport != @scan_seen6" inet))
    (test "established accept ahead of counting" (has "ct state established,related accept" inet))
    (test "proven sets declared" (has "set proven4" inet && has "set proven6" inet))
    (test "scanner fp counters" (has "counter bunker_fp_nooptions_seen" inet && has "counter bunker_fp_zmap_legacy_ban" inet && has "counter bunker_fp_masscan_naabu_seen" inet && has "counter bunker_fp_win512_seen" inet && has "counter bunker_fp_masscan_naabu_refresh" inet))
    (test "banTimeout default 48h" (host.services.bunker-mode.scanDetect.banTimeout == "48h"))
    (test "sliding ban refresh" (has "update @scan_ban4" inet && has "update @scan_ban6" inet && has "update @scan_fp_masscan_naabu_ban4" inet))
    (test "fragsyn drop counter" (has "counter bunker_fragsyn" netdev && has "0x2000" netdev))
    (test "scan export service" (host.systemd.services ? bunker-mode-scan-export && host.systemd.timers ? bunker-mode-scan-export))
    (test "scanner fp seen sets" (has "set scan_fp_masscan_naabu_seen4" inet && has "set scan_fp_masscan_naabu_src4" inet && has "set scan_fp_masscan_naabu_ban4" inet && has "set scan_fp_nooptions_ban6" inet))
    (test "clear fingerprint ban rule" (has "ip id 54321" inet))
    (test "no open TCP hardening exemption" (has "!= syn meta l4proto tcp" noOpenTCPInet))
    (test "no open TCP ack rules" (has "meta l4proto tcp tcp flags ack" noOpenTCPInet && !lib.hasInfix "tcp dport != {  }" noOpenTCPInet))
    (test "inet trusted accept precedes drops" (let beforeDrop = lib.head (lib.splitString "ip saddr @blocklist_inet_4" laptopInet); in lib.hasInfix "iifname lo accept" beforeDrop && lib.hasInfix "iifname { wg0, docker0, lo } accept" beforeDrop))
    (test "crowdsec sets in dedicated inet tables" (has "set crowdsec_v4 {" laptopCs4 && has "set crowdsec_v6 {" laptopCs6 && has "flags interval,timeout" laptopCs6 && !lib.hasInfix "crowdsec_v4" laptopInet))
    (test "crowdsec drops in dedicated inet chains" (has "chain crowdsec4_filter" laptopCs4 && has "hook prerouting priority -320" laptopCs4 && has "ip saddr @crowdsec_v4" laptopCs4 && has "chain crowdsec6_filter" laptopCs6 && has "ip6 saddr @crowdsec_v6" laptopCs6))
    (test "crowdsec counters in dedicated tables" (has "counter bunker_crowdsec4" laptopCs4 && has "counter bunker_crowdsec6" laptopCs6))
    (test "crowdsec drop after trusted and allowlist" (let beforeDrop = lib.head (lib.splitString "ip saddr @crowdsec_v4" laptopCs4); in lib.hasInfix "iifname lo accept" beforeDrop && lib.hasInfix "iifname { wg0, docker0, lo } accept" beforeDrop && lib.hasInfix "ip saddr { 203.0.113.7/32 } accept" beforeDrop))
    (test "crowdsec absent from netdev" (!lib.hasInfix "crowdsec_v4" laptopNetdev && !lib.hasInfix "crowdsec_v6" laptopNetdev && !lib.hasInfix "bunker_crowdsec" laptopNetdev))
    (test "no hp_gate reference without honeypot" (!lib.hasInfix "@hp_gate" laptopInet && !lib.hasInfix "@hp_gate" laptopCs4 && !lib.hasInfix "@hp_gate" laptopCs6))
    (test "bouncer points at dedicated inet tables set-only" ((laptopBouncer.settings.nftables.ipv4.table or null) == "bunker_mode_cs4" && (laptopBouncer.settings.nftables.ipv6.table or null) == "bunker_mode_cs6" && laptopBouncer.settings.nftables.ipv4.set-only == true && laptopBouncer.settings.nftables.ipv6.set-only == true && laptopBouncer.createRulesets == false && laptopBouncer.settings.blacklists_ipv4 == "crowdsec_v4" && laptopBouncer.settings.blacklists_ipv6 == "crowdsec_v6"))
    # Exporter coverage: metal-stack/nftables-exporter has no
    # table, chain or counter filter (options.go, nftables.go). It
    # runs `nft -j list ruleset` and exports every named counter as
    # nftables_counter_packets{name,table,family}, so all four
    # bunker tables are covered whenever counters are on. No filter
    # key means no table can be excluded.
    (test "exporter config has no table filter" (!lib.hasInfix "tables:" (builtins.readFile metricsConfigPath) && !lib.hasInfix "counters:" (builtins.readFile metricsConfigPath) && !lib.hasInfix "chains:" (builtins.readFile metricsConfigPath) && !lib.hasInfix "  table:" (builtins.readFile metricsConfigPath)))
    (test "bunker tables carry named counters" (has "counter bunker_list__blocklist__mixed__none__none_4" laptopInet && has "counter bunker_crowdsec4" laptopCs4 && has "counter bunker_crowdsec6" laptopCs6 && has "counter bunker_list__blocklist__mixed__none__none_4" laptopNetdev && has "counter bunker_zmap_legacy" laptopNetdev))
    (test "exporter table names match module tables" (laptopHost.networking.nftables.tables.bunker-mode-inet.name == "bunker_mode" && laptopHost.networking.nftables.tables.bunker-mode-crowdsec4.name == "bunker_mode_cs4" && laptopHost.networking.nftables.tables.bunker-mode-crowdsec6.name == "bunker_mode_cs6" && laptopHost.networking.nftables.tables.bunker-mode-netdev.name == "bunker_mode_netdev"))
    # Forward direction: listed sources drop alongside listed
    # destinations, on the same named counters as input. The
    # established accept leads, destination drops follow, source
    # drops last, so reply traffic on an open flow still passes
    # while a DNAT'd packet from a listed source never reaches
    # the guest.
    (test "forward chain exists" (has "chain forward {" fwdInet && has "hook forward priority -150" fwdInet))
    (test "forward established accept leads the chain" (fwdRel "ct state established,related accept" > 0 && fwdRel "ct state established,related accept" < fwdRel "ip daddr @blocklist_inet_4"))
    (test "forward destination drops kept" (has "ip daddr @blocklist_inet_4" fwdInet && has "ip6 daddr @blocklist_inet_6" fwdInet))
    (test "forward source drops on inet sets" (has "ip saddr @blocklist_inet_4 counter name \"bunker_list__blocklist__mixed__none__none_4\"" fwdInet && has "ip6 saddr @blocklist_inet_6 counter name \"bunker_list__blocklist__mixed__none__none_6\"" fwdInet))
    (test "forward source drop after destination drop" (fwdRel "ip saddr @blocklist_inet_4" > fwdRel "ip daddr @blocklist_inet_4"))
    (test "forward source drop after established accept" (fwdRel "ip saddr @blocklist_inet_4" > fwdRel "ct state established,related accept"))
    (test "no forward chain without direction" (!lib.hasInfix "chain forward {" laptopInet))    # Allowlist and neverBan exempt a source from every block.
    # The accept leads each chain, before any drop it must beat.
    (test "netdev allow and neverBan precede list and extraCidrs drops" (let ing = chainOf "ingress_" scanNetdev; in before "ip saddr { 203.0.113.7/32 } accept" "@blocklist" ing && before "ip saddr @never_ban4 accept" "@blocklist" ing && before "ip saddr @never_ban4 accept" "198.51.100.0/24" ing && before "ip saddr { 203.0.113.7/32 } accept" "198.51.100.0/24" ing))
    (test "forward exempt accept precedes source drops" (let f = chainOf "forward" fwdInet; in exemptIn f && before "ip saddr { 203.0.113.7/32 } accept" "ip saddr @blocklist_inet_4" f && before "ip daddr @blocklist_inet_4" "ip saddr { 203.0.113.7/32 } accept" f))
    (test "input_filter exempt accept present" (exemptIn (chainOf "input_filter" hostInet)))
    (test "hardening chains lead with exempt accepts" (lib.all (c: exemptIn (chainOf c hostInet)) [ "hardening_in" "hardening_flags" ]))
    (test "hardening_closed stays default drop, no allowlist accept" (let c = chainOf "hardening_closed" hostInet; in has "drop" c && !lib.hasInfix "203.0.113.7" c))
    (test "scan_detect syn_rate synproxy_trip raw_trip lead with exempt accepts" (lib.all (c: exemptIn (chainOf c scanInet)) [ "scan_detect" "syn_rate" "synproxy_trip" "raw_trip" ]))
    (test "raw_trip exempt precedes refresh rule" (let c = chainOf "raw_trip" scanInet; in before "ip saddr { 203.0.113.7/32 } accept" "update @" c))
    (test "scan_detect has no masked neverBan test" (!lib.hasInfix "& " (lib.concatStringsSep "\n" (lib.filter (l: lib.hasInfix "never_ban6" l) (lib.splitString "\n" (chainOf "scan_detect" scanInet))))))
    (test "syn_rate meters keep a family qualifier" (let c = chainOf "syn_rate" scanInet; in has "meta nfproto ipv4 tcp flags syn" c && has "meta nfproto ipv6 tcp flags syn" c))
    (test "crowdsec tables accept allowlist and neverBan before the ban" (before "accept" "@crowdsec_v4" laptopCs4 && before "accept" "@crowdsec_v6" laptopCs6 && has "set never_ban4_cs" laptopCs4 && has "set never_ban6_cs" laptopCs6 && has "ip saddr @never_ban4_cs accept" laptopCs4 && has "ip6 saddr @never_ban6_cs accept" laptopCs6))
  ];
in
lib.listToAttrs tests

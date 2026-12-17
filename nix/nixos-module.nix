# NixOS module: services.bunker-mode
#
# Loads published blocklist outputs (blocklist.py, see README) into
# nftables at runtime and keeps them fresh with an hourly timer.
# The rules are declarative and part of the configuration; the set
# elements are fetched at runtime from
# `services.bunker-mode.listsUrl`, so a list update never needs a
# rebuild. Lists are fetched over HTTPS; TLS is the trust
# boundary. Every fetched file is checked with `nft -c` before
# use; on any failure the last good copy in
# /var/lib/bunker-mode stays loaded and the unit fails loudly.
#
# For each list L in `lists` the module creates sets `<set>_4` and
# `<set>_6` (`<set>` is L with dashes as underscores) in
# `table netdev bunker_mode_netdev` and matching `<set>_inet_4/_6`
# sets in `table inet bunker_mode`, filled by the same update
# transaction. Inbound sources drop in the inet prerouting chain
# on every interface except loopback and
# `networking.firewall.trustedInterfaces`; interfaces named in
# `interfaces` additionally get a netdev ingress chain that drops
# earlier. Output/forward destination drops use the inet sets.
# The boot ruleset creates the tables with empty sets, and the
# update service then fills them from the last good copy in
# /var/lib/bunker-mode (or a fresh fetch). A set is replaced in a
# single nft transaction (flush set + add elements), so a failed
# fetch or validation leaves the last loaded elements in place
# and fails the unit visibly.
#
# Why netdev ingress where listed: drops happen before conntrack
# and routing, so listed sources and stateless scanners never
# allocate state. The inet prerouting chain (priority -320, ahead
# of the conntrack hook) covers every other interface, including
# laptop wifi, USB and dock ethernet and tunnels, and needs no
# interface list, so an absent device cannot fail the ruleset
# load. XDP was considered and skipped; xdp-filter from xdp-tools
# is the upgrade path under floods.
#
# Dynamic bans (SSH client banners, bad User-Agents, Coraza CRS
# hits) run through a LOCAL CrowdSec instance (services.crowdsec,
# no CAPI or community blocklists): acquisition reads the sshd
# journal and the web server logs, and crowdsec-firewall-bouncer
# in nftables set-only mode owns the `crowdsec_v4`/`crowdsec_v6`
# sets inside dedicated inet tables. The inet prerouting
# chain drops on those sets after the trusted and allowlist
# accepts, so dynamic bans drop before conntrack on every
# non-trusted interface. Netdev ingress keeps the static lists
# and scanner rules only; it cannot reference the inet sets.
# Static lists stay out of CrowdSec; it never sees them.
{
  config,
  lib,
  options,
  pkgs,
  ...
}:

let
  cfg = config.services.bunker-mode;

  # nixpkgs crowdsec layout probe. The new layout (nixos-26.11)
  # declares services.crowdsec.settings.parsers.s02Enrich; the old
  # layout (nixos-26.05, services.crowdsec.localConfig.*) declares
  # no settings.parsers at all, and a bridge may declare only
  # s01Parse next to it. A definition still registers its option
  # path even under lib.mkIf false, so writing s02Enrich at all
  # fails eval on the old layout ("option does not exist"); the
  # attrset passed to services.crowdsec must therefore be built
  # conditionally. On the old layout the same parser goes to
  # localConfig.parsers.s02Enrich, which the old module renders
  # into /etc/crowdsec/parsers/s02-enrich/, the same stage s02
  # directory the new module renders settings.parsers into. The
  # `?` check on the options tree never forces a value, so it is
  # safe on either layout and when CrowdSec itself is absent.
  hasCrowdsecS02EnrichOption =
    let
      csSettings = (options.services.crowdsec or { }).settings;
      csSettingsType = if csSettings == null then null else csSettings.type;
      csSettingsSubs =
        if csSettingsType == null || !(csSettingsType ? getSubOptions) then
          { }
        else
          csSettingsType.getSubOptions [ ];
      parsersOpt = csSettingsSubs.parsers or null;
      parsersType = if parsersOpt == null then null else (parsersOpt.type or null);
      parsersSubs =
        if parsersType == null || !(parsersType ? getSubOptions) then
          { }
        else
          parsersType.getSubOptions [ ];
    in
    parsersSubs ? s02Enrich;
  caddyNormViaSettings = hasCrowdsecS02EnrichOption;

  # nft object and set names cannot contain "-". Map a list name such
  # as "blocklist-expanded" to "blocklist_expanded".
  sanitize = name: lib.replaceStrings [ "-" ] [ "_" ] name;

  # List labels (see `labels` below): counter names
  # `bunker_list__<list>__<type>__<tool>__<cluster>`. A sanitized part
  # never holds "__", so the Prometheus relabel regex recovers the
  # four parts. Empty folds to one fallback label so the rule order
  # and counter declarations stay total.
  fallbackLabel = "bunker_list__offensive_agency__agent__other__none";
  listLabels =
    if cfg.labels == [ ] then [ fallbackLabel ] else cfg.labels;
  listNameRe = "^bunker_list__[a-z0-9_]+__[a-z0-9_]+__[a-z0-9_]+__[a-z0-9_]+$";
  labelValid =
    name:
    ((name == fallbackLabel)
      || (builtins.match listNameRe name != null
        && !(lib.hasInfix "___" name)
        && lib.stringLength name <= 64));
  # Specificity tier of one label name, for drop-rule order:
  # 0 tool+cluster, 1 tool, 2 specific type no tool, 3 mixed.
  labelTier =
    name:
    let
      parts = lib.splitString "__" (
        lib.removePrefix "bunker_list__" name
      );
    in
    if lib.length parts != 4 then
      3
    else if
      (lib.elem (lib.elemAt parts 2) [ "none" "other" ] == false
      && lib.elem (lib.elemAt parts 3) [ "none" "other" ] == false)
    then
      0
    else if lib.elemAt parts 2 != "none" then
      1
    else if lib.elemAt parts 1 != "mixed" then
      2
    else
      3;
  # Labels in drop order: the operator list is already in builder
  # order (stats.json list_labels); a stable sort by tier only
  # re-groups ties the operator may have mixed up. lib.sort is
  # stable, so within-tier order is preserved.
  orderedLabels = lib.sort (a: b: labelTier a < labelTier b) listLabels;

  enabledLists = cfg.lists;

  # One drop verdict: optional counter, optional rate-limited log,
  # then drop. Dynamic bans and scanner drops reuse it.
  dropVerdict =
    dir: fam:
    lib.optionalString cfg.counters "counter "
    + lib.optionalString (cfg.log.enable && cfg.log.${dir}) "log prefix \"${cfg.log.prefix}-${dir}-${fam}-drop \" flags all "
    + "drop";


  # Named counter reference (probe-validated: `counter name "x"`).
  # Stable per-reason names let the exporter emit one series per
  # reason; anonymous rule counters cannot.
  counterStmt = name: lib.optionalString cfg.counters ''counter name "${name}" '';

  dropVerdictNamed =
    name: dir: fam:
    counterStmt name
    + lib.optionalString (cfg.log.enable && cfg.log.${dir}) "log prefix \"${cfg.log.prefix}-${dir}-${fam}-drop \" flags all "
    + "drop";

  # Per-table counter declarations. Empty body loads; `type filter`
  # inside a counter object is a syntax error (probe-validated).
  counterDecls =
    names:
    lib.optionalString cfg.counters (
      lib.concatMapStringsSep "\n" (n: ''
        counter ${n} {
        }
      '') names
    );

  # --- neverBan defaults -------------------------------------------------
  # Loopback, configured resolvers, default gateways and, when
  # CrowdSec is on, its LAPI listen host never take a dynamic ban
  # (scan, SSH, tripwire, Coraza via CrowdSec). Static list drops
  # still apply: netdev order is allowlist, static, neverBan accept,
  # then crowdsec/scanner/dynamic. LAPI host parsing: strip the
  # port; bracketed IPv6 keeps the bracket content; a bare IPv6
  # string with many colons is taken whole; empty, wildcard and
  # loopback hosts are skipped (loopback is already a default).
  lapiHost =
    let
      uri = config.services.crowdsec.settings.config.api.server.listen_uri or "";
    in
    if uri == "" || uri == null then
      ""
    else if lib.hasPrefix "[" uri then
      let
        inner = lib.removeSuffix "]" (lib.removePrefix "[" uri);
        host = lib.head (lib.splitString "]" inner);
      in
      host
    else
      let
        parts = lib.splitString ":" uri;
      in
      if lib.length parts == 2 then lib.head parts else if lib.hasInfix ":" uri then uri else lib.head parts;
  neverBanDefault4 =
    [ "127.0.0.0/8" ]
    ++ (map (ns: if lib.hasInfix "/" ns then ns else "${ns}/32") (
      lib.filter (ns: !(lib.hasInfix ":" ns)) config.networking.nameservers
    ))
    ++ lib.optionals (config.networking.defaultGateway.address or null != null) [ "${config.networking.defaultGateway.address}/32" ];
  neverBanDefault6 =
    [ "::1/128" ]
    ++ (map (ns: if lib.hasInfix "/" ns then ns else "${ns}/128") (
      lib.filter (lib.hasInfix ":") config.networking.nameservers
    ))
    ++ lib.optionals (config.networking.defaultGateway6.address or null != null) [ "${config.networking.defaultGateway6.address}/128" ]
    ++ lib.optional (crowdsecEnabled && lapiHost != "" && lib.hasInfix ":" lapiHost && lapiHost != "::" && lapiHost != "::1") "${lapiHost}/128";
  neverBan4 =
    lib.unique (
      neverBanDefault4
      ++ lib.optionals (
        crowdsecEnabled && lapiHost != "" && !(lib.hasInfix ":" lapiHost) && lapiHost != "0.0.0.0" && lapiHost != "127.0.0.1"
      ) [ "${lapiHost}/32" ]
      ++ cfg.scanDetect.neverBan4
      ++ (map (p: if lib.hasInfix "/" p then p else "${p}/32") (lib.filter (p: !(lib.hasInfix ":" p)) cfg.crowdsecLapi.peers))
    );
  neverBan6 =
    lib.unique (
      neverBanDefault6
      ++ cfg.scanDetect.neverBan6
      ++ lib.filter (lib.hasInfix ":") cfg.crowdsecLapi.peers
    );
  neverBan4Text = lib.concatStringsSep ", " neverBan4;
  neverBan6Text = lib.concatStringsSep ", " neverBan6;

  # neverBan IPv6 bases at banPrefix6, for the ban-add overlap guard.
  # The guard must test the masked base a ban would store against the
  # masked bases of neverBan entries: testing the masked source
  # against never_ban6_inet directly never blocked a ban, because a
  # /64 base can never equal a bare /128 host entry, so a sibling
  # could ban the base over a neverBan host (the masked accept in
  # scan_detect then exempted the host alone, splitting the prefix;
  # VM-proven). Masking every entry to its ban prefix base fixes the
  # test. Entries may be bare addresses or CIDR strings; only the
  # address part is masked. Compressed (::) forms expand to eight
  # groups first. Anything unparsable here (an IPv4-embedded form,
  # a double ::, a short group list) passes through literally, so
  # it simply never blocks a ban base; the masked accept in
  # scan_detect still protects that host itself.
  neverBan6Bases =
    let
      pow2 = k: lib.foldl' (acc: _: acc * 2) 1 (lib.genList (_: 0) k);
      addrPart = e: lib.head (lib.splitString "/" e);
      expandGroups = e:
        let
          addr = addrPart e;
        in
        if lib.hasInfix "::" addr then
          let
            halves = lib.splitString "::" addr;
            lp = if lib.head halves == "" then [ ] else lib.splitString ":" (lib.head halves);
            rp = if lib.last halves == "" then [ ] else lib.splitString ":" (lib.last halves);
            missing = 8 - lib.length lp - lib.length rp;
            expanded = lp ++ lib.genList (_: "0") missing ++ rp;
          in
          if lib.length halves != 2 || missing < 1 || lib.elem "" expanded || lib.any (g: lib.hasInfix "." g) expanded then
            null
          else
            expanded
        else
          let
            parts = lib.splitString ":" addr;
          in
          if lib.length parts == 8 && !(lib.elem "" parts) && !(lib.any (g: lib.hasInfix "." g) parts) then parts else null;
      hexDigit = c:
        let
          digits = "0123456789abcdef";
          idx = lib.lists.findFirstIndex (d: d == c) (-1) (lib.stringToCharacters digits);
        in
        if idx < 0 then 0 else idx;
      hexValue = s: lib.foldl' (acc: c: acc * 16 + hexDigit c) 0 (lib.stringToCharacters s);
      maskGroup = i: g:
        let
          bitsInGroup = banPrefix6 - i * 16;
          v = hexValue g;
          masked =
            if bitsInGroup >= 16 then
              v
            else if bitsInGroup <= 0 then
              0
            else
              (v / pow2 (16 - bitsInGroup)) * pow2 (16 - bitsInGroup);
          hex = lib.toHexString masked;
          paddedHex = if lib.stringLength hex < 4 then lib.concatStrings (lib.genList (_: "0") (4 - lib.stringLength hex)) + hex else hex;
        in
        if bitsInGroup >= 16 then paddedHex else if bitsInGroup <= 0 then "0000" else paddedHex;
      baseOf = e:
        let
          groups = expandGroups e;
        in
        if groups == null then e else "${lib.concatStringsSep ":" (lib.imap0 maskGroup groups)}/${toString banPrefix6}";
    in
    lib.unique (map baseOf neverBan6);
  neverBan6BasesText = lib.concatStringsSep ", " neverBan6Bases;

  # IPv6 ban prefix mask for banPrefix6 (default 64). Full eight-group
  # form. Prefix length 0 gives an all-zero mask (every address in one
  # ban); the overlap guard still protects neverBan via the accept-first
  # rule, and the bases set collapses to ::/0.
  banPrefix6 = cfg.scanDetect.banPrefix6;
  maskGroups =
    let
      full = lib.genList (_: "ffff") 8;
      zero = lib.genList (_: "0000") 8;
      bits = lib.genList (i: if i * 16 + 16 <= banPrefix6 then "ffff" else if i * 16 >= banPrefix6 then "0000" else "partial") 8;
      partialGroup =
        let
          rem = banPrefix6 - lib.mod banPrefix6 16;
          n = banPrefix6 - rem;
          pow2 = k: lib.foldl' (acc: _: acc * 2) 1 (lib.genList (_: 0) k);
        in
        if n == 0 then "0000" else if n >= 16 then "ffff" else lib.toHexString ((pow2 n - 1) * pow2 (16 - n));
      withPartial = lib.imap0 (i: g: if g == "partial" then partialGroup else g) bits;
    in
    withPartial;
  mask6 = lib.concatStringsSep ":" maskGroups;

  # Open UDP ports for the silent-closed rule, mirroring openTCPPorts.
  openUDPPorts =
    config.networking.firewall.allowedUDPPorts
    ++ lib.flatten (
      map (r: lib.range r.from r.to) config.networking.firewall.allowedUDPPortRanges
    )
    ++ cfg.scanDetect.extraOpenUDPPorts;
  openUDPSet = lib.unique (map toString openUDPPorts);
  openUDPText = lib.concatStringsSep ", " openUDPSet;

  hardeningOn = cfg.scanDetect.hardening;
  synRateOn = cfg.scanDetect.synRateLimit.enable;

  # Stateless-scanner SYN fingerprints, data-driven. Two tiers:
  # - clear: fields no real OS stack sends in a SYN, verified
  #   upstream. A clear match bans on the second distinct closed
  #   port within `window` (see raw_trip).
  # - weak: scanner-shaped but reproducible by a crafted client
  #   or a rare stack. Drop and count only, never ban.
  # Each entry renders one rule. `match` is the nft expression
  # after the exact-SYN test; IPv4-only entries carry `v4 = true`.
  # Extend the lists; the rule machinery needs no change. The
  # research table in DESIGN.md gives the evidence per entry.
  scanFingerprintsClear = [
    {
      name = "nooptions";
      tool = "nooptions";
      match = "tcp doff 5";
    }
    {
      name = "zmap_legacy";
      tool = "zmap_legacy";
      v4 = true;
      match = "ip id 54321";
    }
    {
      name = "masscan_naabu";
      tool = "masscan_naabu";
      v4 = true;
      # exact SYN is rendered ahead of this match, mirroring the
      # coordinator tuple. nft sees TTL after routing decrements
      # it, so the match is ttl > 128, not 255. The missing-option
      # tests keep a normal stack (which sends window-scale and
      # timestamps) out.
      match = "tcp flags == syn tcp window 1024 tcp doff 6 tcp option maxseg size 1460 tcp option window missing tcp option sack-perm missing tcp option timestamp missing ip frag-off & 0x4000 == 0 ip ttl > 128";
    }
  ];
  scanFingerprintsWeak = [
    {
      name = "win1024_mss";
      tool = "win1024_mss";
      match = "tcp window 1024 tcp doff 6 tcp option maxseg size 1460";
    }
    {
      name = "win512";
      tool = "win512";
      match = "tcp window 512";
    }
    {
      name = "sx";
      tool = "sx";
      match = "tcp window 64240 tcp doff 8 tcp option mss exists tcp option sack-permitted exists tcp option timestamp missing";
    }
  ];

  # Ports whose cookie ACK must survive the no-SYN hardening drop
  # at prerouting. A synproxy SYN is untracked, so the validating
  # ACK arrives tracked as ct state new with ACK set and no SYN.
  # Excluding these ports from that one rule (probe-proven) lets
  # the ACK reach scan_input and the synproxy verdict at input.
  # The exemption is a dport exclusion, not an accept: later
  # prerouting chains still run. It applies only while scan
  # detection is on.
  synproxyAckExempt =
    if !cfg.scanDetect.enable then
      ""
    else if openTCPSet == [ ] then
      # Every TCP port is closed, so every cookie ACK must pass
      # hardening_in. No dport test can express "all", so the
      # no-SYN rule matches only TCP. The rule still drops every
      # new-without-SYN TCP packet; cookie ACKs reach input
      # because raw_trip records closed-port SYNs in scan_seen
      # and synproxy validates them at input -150.
      " meta l4proto tcp"
    else
      # Every non-open port is a closed (tripwire) port, rendered
      # directly rather than through a port list.
      " tcp dport != { ${openTCPText} }";

  # Dynamic bans live in CrowdSec (local only). The bouncer owns
  # crowdsec_v4 and crowdsec_v6 in dedicated inet tables (set-only
  # mode, one per family because nixpkgs keys its bouncer tables
  # by name and equal names collide); the inet prerouting chain
  # consults them after the trusted and allowlist accepts. Netdev
  # ingress cannot reference inet sets, so CrowdSec drops move out
  # of the netdev chains entirely and the static lists keep the
  # early netdev drop alone.
  # crowdsecEnabled is true when the bouncer is on, which requires
  # the linked crowdsec engine (assertion in
  # services.crowdsec-firewall-bouncer).
  crowdsecEnabled = cfg.crowdsec.enable;
  # Effective layer4 dropUnknownSni: the option defaults to null,
  # which means true when layer4 is enabled. Drops (and the
  # CrowdSec acquisition, parser, scenario and profile below)
  # exist only when the drop route renders.
  layer4DropEffective =
    cfg.caddy.layer4.enable
    && (cfg.caddy.layer4.dropUnknownSni != false);
  crowdsecV4Set = "crowdsec_v4";
  crowdsecV6Set = "crowdsec_v6";
  # Exporter-owned /64 ranges. The bouncer writes single addresses
  # without interval end markers; in an interval set nft stores those
  # as open ranges to ffff:..., which swallow later /64 adds. So the
  # bouncer keeps a plain timeout set and ranges live here.
  crowdsecV6RangeSet = "crowdsec_v6_range";
  inetTable = "bunker_mode";
  crowdsecV4Table = "bunker_mode_cs4";
  crowdsecV6Table = "bunker_mode_cs6";

  # LAPI server listen guard: the shared LAPI binds a private
  # interface only, never a wildcard or a public address.
  lapiListenIsPrivate =
    addr:
    let
      v4PrivatePrefixes = [
        "10."
        "192.168."
        "172.16."
        "172.17."
        "172.18."
        "172.19."
        "172.20."
        "172.21."
        "172.22."
        "172.23."
        "172.24."
        "172.25."
        "172.26."
        "172.27."
        "172.28."
        "172.29."
        "172.30."
        "172.31."
        "127."
      ]
      ++ map (n: "100.${toString n}.") (lib.range 64 127);
    in
    addr == "::1"
    || lib.any (p: lib.hasPrefix p addr) v4PrivatePrefixes
    || lib.any (p: lib.hasPrefix p addr) [
      "fc"
      "fd"
      "fe8"
      "fe9"
      "fea"
      "feb"
    ];

  # keysOnly lockout guard inputs. An external key module installs
  # its keys into the standard
  # users.users.<u>.openssh.authorizedKeys.keys surface, so checking
  # final user keys covers those keys with no import needed. The
  # stubbed key-module eval test pins that behaviour.
  anyUserKey = lib.any (
    u:
    ((u.openssh.authorizedKeys.keys or [ ]) != [ ])
    || ((u.openssh.authorizedKeys.keyFiles or [ ]) != [ ])
  ) (lib.attrValues (config.users.users or { }));
  sshKeySourcePresent =
    anyUserKey || ((config.services.openssh.authorizedKeysCommand or "") != "");


  # Static list sets and the scanner SYN rules live in one netdev
  # table. Ingress chains run before conntrack and routing, so
  # listed sources and stateless scanners drop at line rate and
  # never allocate conntrack entries. Sets must be defined in the
  # netdev table to be usable from ingress chains; the update
  # service replaces their elements in one nft transaction.
  netdevTableContent =
    let
      allow4 = lib.optionalString (cfg.allowlist4 != [ ]) ''
        ip saddr { ${lib.concatStringsSep ", " cfg.allowlist4} } accept
      '';
      allow6 = lib.optionalString (cfg.allowlist6 != [ ]) ''
        ip6 saddr { ${lib.concatStringsSep ", " cfg.allowlist6} } accept
      '';
      scannerRules =
        lib.optionalString cfg.scanners.enable
          ''
            # Stateless-scanner SYN fingerprints. Only signatures with
            # published evidence are included:
            # - ZMap: IPv4 identification 54321 on every probe
            #   (https://github.com/ZMap/zmap/blob/main/src/probe_modules/packet.c,
            #   "iph->ip_id = htons(54321)").
            # - masscan: SYN template with window fixed to 1024 and a
            #   zeroed identification field
            #   (https://github.com/robertdavidgraham/masscan/blob/master/src/templ-tcp-hdr.c,
            #   "window fixed to 1024", identification bytes 0x0000).
            tcp flags syn ip id 54321 ${dropVerdictNamed "bunker_zmap_legacy" "input" "zmap_legacy"}
            tcp flags syn tcp window 1024 ip id 0 ${dropVerdictNamed "bunker_masscan" "input" "masscan"}
            # Fragmented SYN (nmap -f / --mtu stealth modes).
            # Drop only, no ban: this hook runs at ingress -500,
            # ahead of conntrack defrag at prerouting -400, so it
            # sees raw fragments. Non-first fragments carry no TCP
            # header, so only the first fragment (MF set, offset 0:
            # frag-off & 0x3fff == 0x2000) can match. No real client
            # fragments a SYN. The ban path cannot see fragments
            # (defrag reassembles before raw_trip at -300), so this
            # stays drop plus counter.
            meta l4proto tcp ip frag-off & 0x3fff == 0x2000 ${dropVerdictNamed "bunker_fragsyn" "input" "fragsyn"}
          '';
      sets =
        lib.concatMapStringsSep "\n" (
          name: ''
            set ${sanitize name}_4 {
              type ipv4_addr
              flags interval
            }

            set ${sanitize name}_6 {
              type ipv6_addr
              flags interval
            }
          ''
        ) enabledLists;
      # Per-label given IP sets, fixed order (= the drop rule
      # order): an IP in several labels drops on the first matching
      # label and counts there only.
      labelSets = lib.optionalString cfg.labelsSplit (
        lib.concatMapStringsSep "\n" (name: ''
          set ${name}_4 {
            type ipv4_addr
            flags interval
          }

          set ${name}_6 {
            type ipv6_addr
            flags interval
          }
        '') orderedLabels
      );
      extraSets = lib.optionalString (cfg.extraCidrs != [ ]) ''
        set extra_4 {
          type ipv4_addr
          flags interval
        }

        set extra_6 {
          type ipv6_addr
          flags interval
        }
      '';
      neverSetsNetdev = ''
        set never_ban4 {
          type ipv4_addr
          flags interval
          elements = { ${neverBan4Text} }
        }

        set never_ban6 {
          type ipv6_addr
          flags interval
          elements = { ${neverBan6Text} }
        }
      '';
      # Netdev counter names: one per static list per family, zmap,
      # masscan. CrowdSec counters live in the inet table.
      netdevCounters =
        [ "bunker_zmap_legacy" "bunker_masscan" "bunker_fragsyn" ]
        ++ lib.concatLists (
          map (n: [ "bunker_list__${sanitize n}__mixed__none__none_4" "bunker_list__${sanitize n}__mixed__none__none_6" ]) enabledLists
        )
        ++ lib.optionals cfg.labelsSplit (
          lib.concatLists (map (n: [ "${n}_4" "${n}_6" ]) orderedLabels)
        );
      ingressChain =
        iface:
        let
          i = sanitize iface;
        in
        ''
          chain ingress_${i} {
            type filter hook ingress device "${iface}" priority -500; policy accept;
            ${allow4}
            ${allow6}
            # Static lists drop before the neverBan accept, so
            # neverBan never exempts static drops. Labeled rules run
            # first, most specific label first (tool+cluster, tool,
            # specific type, mixed); the aggregate list drops follow,
            # so an IP in both a labeled set and an aggregate list
            # counts under the best label only.
            ${lib.optionalString cfg.labelsSplit (
              lib.concatMapStringsSep "\n" (name: ''
                ip saddr @${name}_4 ${dropVerdictNamed "${name}_4" "input" "4"}
                ip6 saddr @${name}_6 ${dropVerdictNamed "${name}_6" "input" "6"}
              '') orderedLabels
            )}
            ${lib.concatMapStringsSep "\n" (
              name: ''
                ip saddr @${sanitize name}_4 ${dropVerdictNamed "bunker_list__${sanitize name}__mixed__none__none_4" "input" "4"}
                ip6 saddr @${sanitize name}_6 ${dropVerdictNamed "bunker_list__${sanitize name}__mixed__none__none_6" "input" "6"}
              ''
            ) enabledLists}
            ip saddr @never_ban4 accept
            ip6 saddr @never_ban6 accept
            ${scannerRules}
            ${lib.optionalString (cfg.extraCidrs != [ ]) ''
              ip saddr @extra_4 ${dropVerdict "input" "4"}
              ip6 saddr @extra_6 ${dropVerdict "input" "6"}
            ''}
          }
        '';
      chains =
        lib.optionalString (lib.elem "input" cfg.directions)
          (lib.concatMapStringsSep "\n" ingressChain cfg.interfaces);
    in
    ''
      ${counterDecls netdevCounters}
      ${neverSetsNetdev}
      ${sets}
      ${labelSets}
      ${extraSets}
      ${chains}
    '';

  # inet table: input source drops in prerouting on every
  # interface, plus destination drops on output/forward. Sets and
  # named counters are table-scoped in nftables, so input gets
  # its own inet sets (and its own declaration of the static-drop
  # counters, same names as the netdev table) with the same
  # elements as the netdev sets, filled by the same update
  # transaction. On a listed interface the netdev ingress chain
  # drops static sources first, so the packet never reaches this
  # table and a drop counts in exactly one of the two counters;
  # readers sum across tables. CrowdSec drops live here only, so
  # counters count once there too. The inet table is always
  # declared (empty sets when no direction needs it) so the
  # bouncer finds its sets in place.
  inetTableContent =
    let
      inetSets =
        lib.concatMapStringsSep "\n" (
          name: ''
            set ${sanitize name}_inet_4 {
              type ipv4_addr
              flags interval
            }

            set ${sanitize name}_inet_6 {
              type ipv6_addr
              flags interval
            }
          ''
        ) enabledLists;
      labelInetSets = lib.optionalString cfg.labelsSplit (
        lib.concatMapStringsSep "\n" (name: ''
          set ${name}_inet_4 {
            type ipv4_addr
            flags interval
          }

          set ${name}_inet_6 {
            type ipv6_addr
            flags interval
          }
        '') orderedLabels
      );
      extraInetSets = lib.optionalString (cfg.extraCidrs != [ ]) ''
        set extra_inet_4 {
          type ipv4_addr
          flags interval
        }

        set extra_inet_6 {
          type ipv6_addr
          flags interval
        }
      '';
      outputChain =
        lib.optionalString (lib.elem "output" cfg.directions)
          ''
            chain output {
              type filter hook output priority -150; policy accept;
              oifname lo accept
              ct state established,related accept
              ${lib.concatMapStringsSep "\n" (
                name: ''
                  ip daddr @${sanitize name}_inet_4 ${dropVerdict "output" "4"}
                  ip6 daddr @${sanitize name}_inet_6 ${dropVerdict "output" "6"}
                ''
              ) enabledLists}
              ${lib.optionalString (cfg.extraCidrs != [ ]) ''
                ip daddr @extra_inet_4 ${dropVerdict "output" "4"}
                ip6 daddr @extra_inet_6 ${dropVerdict "output" "6"}
              ''}
            }
          '';
      forwardChain =
        lib.optionalString (lib.elem "forward" cfg.directions)
          ''
            chain forward {
              type filter hook forward priority -150; policy accept;
              ct state established,related accept
              ${lib.concatMapStringsSep "\n" (
                name: ''
                  ip daddr @${sanitize name}_inet_4 ${dropVerdict "forward" "4"}
                  ip6 daddr @${sanitize name}_inet_6 ${dropVerdict "forward" "6"}
                ''
              ) enabledLists}
              ${lib.optionalString (cfg.extraCidrs != [ ]) ''
                ip daddr @extra_inet_4 ${dropVerdict "forward" "4"}
                ip6 daddr @extra_inet_6 ${dropVerdict "forward" "6"}
              ''}
              # Listed sources drop on forward too, after the
              # destination drops: DNAT'd traffic to guests comes
              # from the internet, so a listed source must not
              # reach the guest through a port forward. Same sets,
              # named counters and tier order as input (labels
              # first, then the aggregate list drops); the rules
              # sit after ct established so reply traffic to an
              # already-open flow still passes.
              ${lib.optionalString cfg.labelsSplit (
                lib.concatMapStringsSep "\n" (name: ''
                  ip saddr @${name}_inet_4 ${dropVerdictNamed "${name}_4" "forward" "4"}
                  ip6 saddr @${name}_inet_6 ${dropVerdictNamed "${name}_6" "forward" "6"}
                '') orderedLabels
              )}
              ${lib.concatMapStringsSep "\n" (
                name: ''
                  ip saddr @${sanitize name}_inet_4 ${dropVerdictNamed "bunker_list__${sanitize name}__mixed__none__none_4" "forward" "4"}
                  ip6 saddr @${sanitize name}_inet_6 ${dropVerdictNamed "bunker_list__${sanitize name}__mixed__none__none_6" "forward" "6"}
                ''
              ) enabledLists}
              ${lib.optionalString (cfg.extraCidrs != [ ]) ''
                ip saddr @extra_inet_4 ${dropVerdict "forward" "4"}
                ip6 saddr @extra_inet_6 ${dropVerdict "forward" "6"}
              ''}
            }
          '';
      # CrowdSec sets live in dedicated inet tables (one per
      # family, declared in tables below) with their own
      # prerouting chains at this chain's priority, because a
      # set can only be consulted inside its own table. The
      # honeypot handoff lives in those chains, ahead of the
      # drop: the mark line is non-terminal, so a gate-off
      # packet still hits the drop below it; the gate-on line
      # accepts out of the chain into prerouting continuation,
      # where hp_preroute DNATs it in the main inet table. The
      # gate is a plain set with an explicit accept, never a
      # verdict map. Fail closed on an empty gate. The gate set
      # itself must be declared in each CrowdSec table, because
      # the health service only owns hp_gate in the main table;
      # a plain empty set here means the gate line never fires
      # unless the health service also fills it. To keep one
      # owner, the health service fills hp_gate in all three
      # tables while the honeypot is on.
      # Input source drops on every interface. Priority -320 puts
      # the chain ahead of the conntrack prerouting hook (-200) and
      # ahead of dstnat (-100) and raw_trip (-300), so a listed
      # source allocates no conntrack state and never reaches DNAT
      # or scan detection. Later prerouting chains share the hook
      # point by priority order; code below raw_trip (hardening,
      # scan chains) keeps its order unchanged. Loopback and
      # trusted interfaces accept first; the allowlist accepts
      # next, then the static lists drop on the same named
      # counters as netdev ingress, then the CrowdSec sets drop
      # on their own counters. A packet dropped at netdev ingress
      # never reaches this chain, so counters count once.
      trustedIfaces = config.networking.firewall.trustedInterfaces or [ ];
      inputChain =
        lib.optionalString (lib.elem "input" cfg.directions)
          ''
            chain input_filter {
              type filter hook prerouting priority -320; policy accept;
              iifname lo accept
              ${lib.optionalString (trustedIfaces != [ ]) ''
                iifname { ${lib.concatStringsSep ", " trustedIfaces} } accept
              ''}
              ${lib.optionalString (cfg.allowlist4 != [ ]) ''
                ip saddr { ${lib.concatStringsSep ", " cfg.allowlist4} } accept
              ''}
              ${lib.optionalString (cfg.allowlist6 != [ ]) ''
                ip6 saddr { ${lib.concatStringsSep ", " cfg.allowlist6} } accept
              ''}
              ${lib.optionalString cfg.labelsSplit (
                lib.concatMapStringsSep "\n" (name: ''
                  ip saddr @${name}_inet_4 ${dropVerdictNamed "${name}_4" "input" "4"}
                  ip6 saddr @${name}_inet_6 ${dropVerdictNamed "${name}_6" "input" "6"}
                '') orderedLabels
              )}
              ${lib.concatMapStringsSep "\n" (
                name: ''
                  ip saddr @${sanitize name}_inet_4 ${dropVerdictNamed "bunker_list__${sanitize name}__mixed__none__none_4" "input" "4"}
                  ip6 saddr @${sanitize name}_inet_6 ${dropVerdictNamed "bunker_list__${sanitize name}__mixed__none__none_6" "input" "6"}
                ''
              ) enabledLists}
              ${lib.optionalString (cfg.extraCidrs != [ ]) ''
                ip saddr @extra_inet_4 ${dropVerdict "input" "4"}
                ip6 saddr @extra_inet_6 ${dropVerdict "input" "6"}
              ''}
              # CrowdSec drops run in the dedicated inet tables
              # (sets are table scoped): see tables below.
            }
          '';
    in
    ''
      ${inetSets}
      ${labelInetSets}
      ${extraInetSets}
      ${inputChain}
      ${outputChain}
      ${forwardChain}
      ${
        lib.optionalString honeypotEnabled ''
          # Honeypot forward (R21): active only while the health
          # check owns one hp_gate element per honeypot port. The
          # prerouting chain jumps to hp_forward when the dport
          # is in the gate set; an empty set never jumps, so the
          # forward fails closed without a ruleset reload.
          # Destination NAT sits above the scan chains
          # (dstnat - 1 vs raw_trip -300 and scan_detect -100),
          # so the order is defined: DNAT first, then scan
          # detection sees the rewritten destination.
          set hp_gate {
            type inet_service
            flags dynamic,timeout
          }

          map hp_port_map {
            type inet_service : ${honeypotAddrKw} . inet_service
            elements = { ${honeypotPortMapText} }
          }

          chain hp_preroute {
            type nat hook prerouting priority dstnat - 1; policy accept;
            ${lib.optionalString (cfg.allowlist4 != [ ]) ''
              ip saddr { ${lib.concatStringsSep ", " cfg.allowlist4} } accept
            ''}
            ${lib.optionalString (cfg.allowlist6 != [ ]) ''
              ip6 saddr { ${lib.concatStringsSep ", " cfg.allowlist6} } accept
            ''}
            tcp dport @hp_gate jump hp_forward
          }

          chain hp_forward {
            ${honeypotRules}
          }
        ''
      }
      ${counterDecls (
        # Static-drop counters: same names as the netdev table.
        # Counters are table-scoped, so each table declares its
        # own object; a packet counts in one table only (netdev
        # ingress drops first on listed interfaces).
        (lib.concatLists (
          map (n: [ "bunker_list__${sanitize n}__mixed__none__none_4" "bunker_list__${sanitize n}__mixed__none__none_6" ]) enabledLists
        ))
        ++ lib.optionals cfg.labelsSplit (
          lib.concatLists (map (n: [ "${n}_4" "${n}_6" ]) orderedLabels)
        )
        ++ [
          "bunker_honeypot_dnat"
          "bunker_scan_ban4"
          "bunker_scan_ban6"
          "bunker_tripwire4"
          "bunker_tripwire6"
          "bunker_syn_rate4"
          "bunker_syn_rate6"
          "bunker_hardening_null"
          "bunker_hardening_fin"
          "bunker_hardening_xmas"
          "bunker_hardening_syn_fin"
          "bunker_hardening_syn_rst"
          "bunker_hardening_no_syn"
          "bunker_hardening_invalid"
          "bunker_hardening_closed_tcp"
          "bunker_hardening_closed_udp"
        ]
        ++ lib.concatMap (
          fp: [
            "bunker_fp_${fp.tool}_seen"
            "bunker_fp_${fp.tool}_ban"
            "bunker_fp_${fp.tool}_refresh"
          ]
        ) scanFingerprintsClear
        ++ map (fp: "bunker_fp_${fp.tool}_seen") scanFingerprintsWeak
      )}
      set never_ban4_inet {
        type ipv4_addr
        flags interval
        elements = { ${neverBan4Text} }
      }

      set never_ban6_inet {
        type ipv6_addr
        flags interval
        elements = { ${neverBan6Text} }
      }

      # Ban-prefix bases of the neverBan IPv6 entries. The ban-add
      # guard tests the masked source against this set: a /64 base
      # can never equal a bare /128 host entry, so guarding against
      # never_ban6_inet directly never blocked a ban (VM-proven).
      set never_ban6_bases {
        type ipv6_addr
        flags interval
        elements = { ${neverBan6BasesText} }
      }

      ${
        lib.optionalString hardeningOn ''
          chain hardening_in {
            type filter hook prerouting priority -110; policy accept;
            # Count but do not drop: a mid-flow ACK marked INVALID by
                # conntrack (no handshake) would otherwise die here,
                # ahead of scan_input, and never reach the gated
                # proven-add or the counters there.
                ct state invalid tcp flags != 0 ${counterStmt "bunker_hardening_invalid"}
            ct state new tcp flags & (fin | syn | rst | psh | ack | urg) != syn${synproxyAckExempt} ${dropVerdictNamed "bunker_hardening_no_syn" "input" "hardening_no_syn"}
          }

          # Priority -250 runs ahead of the conntrack prerouting hook
          # (-200). With nf_conntrack_tcp_be_liberal=0 (the default),
          # conntrack drops impossible-flag TCP without a verdict a
          # later chain can count, so this chain must see the packet
          # first to count and drop it by name.
          chain hardening_flags {
            type filter hook prerouting priority -250; policy accept;
            tcp flags == 0 ${dropVerdictNamed "bunker_hardening_null" "input" "hardening_null"}
            tcp flags == fin ${dropVerdictNamed "bunker_hardening_fin" "input" "hardening_fin"}
            tcp flags == fin | psh | urg ${dropVerdictNamed "bunker_hardening_xmas" "input" "hardening_xmas"}
            tcp flags & (fin | syn) == (fin | syn) ${dropVerdictNamed "bunker_hardening_syn_fin" "input" "hardening_syn_fin"}
            tcp flags & (syn | rst) == (syn | rst) ${dropVerdictNamed "bunker_hardening_syn_rst" "input" "hardening_syn_rst"}
          }
        ''
      }
      ${
        lib.optionalString (synRateOn && openTCPSet != [ ]) ''
          chain syn_rate {
            type filter hook prerouting priority -105; policy accept;
            ip saddr != @never_ban4_inet tcp flags syn tcp dport { ${openTCPText} } meter syn_meter4 size 65535 { ip saddr timeout ${cfg.scanDetect.window} limit rate over ${cfg.scanDetect.synRateLimit.rate} burst ${toString cfg.scanDetect.synRateLimit.burst} packets } ${counterStmt "bunker_syn_rate4"} drop
            ip6 saddr != @never_ban6_inet tcp flags syn tcp dport { ${openTCPText} } meter syn_meter6 size 65535 { ip6 saddr timeout ${cfg.scanDetect.window} limit rate over ${cfg.scanDetect.synRateLimit.rate} burst ${toString cfg.scanDetect.synRateLimit.burst} packets } ${counterStmt "bunker_syn_rate6"} drop
          }
        ''
      }
      ${
        lib.optionalString cfg.scanDetect.enable ''
          # Entries live for `window` (48h default), so every set
          # carries an explicit size cap (the meters already use
          # 65535). On overflow the `add` fails and the packet
          # falls through to the trailing drop; for seen sets the
          # gate then misses and the source never bans, which is
          # the safe direction under a flood of distinct sources.
          set scan_ban4 {
            type ipv4_addr
            flags dynamic,timeout
            size 65535
          }

          set scan_ban6 {
            type ipv6_addr
            flags dynamic,timeout
            size 65535
          }

          set scan_seen4 {
            type ipv4_addr . inet_service
            flags dynamic,timeout
            size 65535
          }

          set scan_seen6 {
            type ipv6_addr . inet_service
            flags dynamic,timeout
            size 65535
          }

          # Sources with a completed handshake on a closed port,
          # for `window`. Set by scan_input on the gated ACK; read
          # by raw_trip for the second-port ban. IPv6 stores the
          # masked base, like scan_ban.
          set proven4 {
            type ipv4_addr
            flags dynamic,timeout
            size 65535
          }

          set proven6 {
            type ipv6_addr
            flags dynamic,timeout
            size 65535
          }

          # Clear-fingerprint state, for `window`, per tool: a
          # scan_fp_<tool>_ban set (the ban attribution lookup
          # for `bunker-mode-why`), a source set
          # (scan_fp_<tool>_src, IPv6 masked base) and a seen set
          # (saddr . dport). A second distinct closed port
          # matching the same clear fingerprint bans into the
          # tool set (see raw_trip). Same port retried never
          # counts. scan_detect and the exporter drop on the
          # union of scan_ban and every scan_fp_<tool>_ban set.
          ${
            lib.concatMapStringsSep "\n" (fp: ''
              set scan_fp_${fp.tool}_ban4 {
                type ipv4_addr
                flags dynamic,timeout
                size 65535
              }

              set scan_fp_${fp.tool}_ban6 {
                type ipv6_addr
                flags dynamic,timeout
                size 65535
              }

              set scan_fp_${fp.tool}_src4 {
                type ipv4_addr
                flags dynamic,timeout
                size 65535
              }

              set scan_fp_${fp.tool}_src6 {
                type ipv6_addr
                flags dynamic,timeout
                size 65535
              }

              set scan_fp_${fp.tool}_seen4 {
                type ipv4_addr . inet_service
                flags dynamic,timeout
                size 65535
              }

              set scan_fp_${fp.tool}_seen6 {
                type ipv6_addr . inet_service
                flags dynamic,timeout
                size 65535
              }
            '') scanFingerprintsClear
          }

          chain raw_trip {
            type filter hook prerouting priority -300; policy accept;
            # exact SYN only: `tcp flags syn` is a bit test and
            # also matches a SYN-ACK (the reply to an outbound
            # connection), which must stay tracked and count
            # nothing here.
            # notrack on the SYN: no connection state is allocated
            # for a spoofed source, and synproxy answers it at
            # input. The SYN is also recorded in scan_seen with
            # its port: scan_input bans only an ACK whose source
            # and port were seen here, so a blind forged ACK
            # drops without banning.
            # The cookie ACK is tracked (no notrack) and slips
            # past hardening_in through the synproxyAckExempt
            # dport exclusion on the no-SYN rule (probe-proven).
            # Ban path, ahead of recording: an exact SYN from a
            # proven source to a closed port not already in
            # scan_seen (a different port than the completed
            # handshake) bans for banTimeout and drops, before
            # notrack and synproxy see it. Retrying the proven
            # port never bans (it is in scan_seen, so the
            # anti-match fails). neverBan sources skip the path,
            # and allowlisted sources never become proven
            # (scan_input accepts them ahead of the proven add).
            # Fingerprint path, alongside proven: an exact SYN
            # to a closed port matching a clear stateless-scanner
            # fingerprint (scanFingerprintsClear) drops and
            # counts under bunker_fp_<tool>_seen; a second
            # distinct port from the same source bans into the
            # scan_fp_<tool>_ban set for banTimeout and counts
            # under bunker_fp_<tool>_ban.
            # Weak fingerprints (scanFingerprintsWeak) drop and
            # count under bunker_fp_<tool>_seen and never ban.
            # Allowlisted sources accept ahead of every rule
            # below; neverBan sources skip every test.
            # Sliding-ban refresh, ahead of the proven-ban rule
            # below: an exact SYN from a source already in
            # scan_ban to a closed port refreshes the timeout
            # (`update`) and drops. The proven-ban rule would
            # otherwise match first and `add` would not refresh
            # an existing element. scan_detect repeats the same
            # refresh for sources that reach it (non-proven
            # banned sources, fragmented first packets).
            ${
              if openTCPSet == [ ] then ''
                meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn ip saddr @scan_ban4 update @scan_ban4 { ip saddr timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_scan_ban4"} drop
                meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn ip6 saddr & ${mask6} @scan_ban6 update @scan_ban6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_scan_ban6"} drop
              '' else ''
                tcp flags & (fin | syn | rst | ack) == syn tcp dport != { ${openTCPText} } ip saddr @scan_ban4 update @scan_ban4 { ip saddr timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_scan_ban4"} drop
                tcp flags & (fin | syn | rst | ack) == syn tcp dport != { ${openTCPText} } ip6 saddr & ${mask6} @scan_ban6 update @scan_ban6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_scan_ban6"} drop
                tcp flags & (fin | syn | rst | ack) == syn tcp dport != { ${openTCPText} } ip saddr @proven4 ip saddr . tcp dport != @scan_seen4 ip saddr != @never_ban4_inet add @scan_ban4 { ip saddr timeout ${cfg.scanDetect.banTimeout} } ${dropVerdictNamed "bunker_tripwire4" "input" "tripwire4"}
                tcp flags & (fin | syn | rst | ack) == syn tcp dport != { ${openTCPText} } ip6 saddr & ${mask6} @proven6 ip6 saddr . tcp dport != @scan_seen6 ip6 saddr & ${mask6} != @never_ban6_bases add @scan_ban6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.banTimeout} } ${dropVerdictNamed "bunker_tripwire6" "input" "tripwire6"}
              ''
            }
            ${
              let
                dportTest = if openTCPSet == [ ] then "" else "tcp dport != { ${openTCPText} } ";
                famTest = if openTCPSet == [ ] then "meta l4proto tcp " else "";
                allowPrefix =
                  (lib.optionalString (cfg.allowlist4 != [ ]) ''
                    ip saddr { ${lib.concatStringsSep ", " cfg.allowlist4} } accept
                  '')
                  + (lib.optionalString (cfg.allowlist6 != [ ]) ''
                    ip6 saddr { ${lib.concatStringsSep ", " cfg.allowlist6} } accept
                  '');
                exactSyn = "tcp flags & (fin | syn | rst | ack) == syn";
                clearRefreshRule = fp: ''
                  ${famTest}${dportTest}${exactSyn} ip saddr @scan_fp_${fp.tool}_ban4 update @scan_fp_${fp.tool}_ban4 { ip saddr timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_fp_${fp.tool}_refresh"} drop
                  ${famTest}${dportTest}${exactSyn} ip6 saddr & ${mask6} @scan_fp_${fp.tool}_ban6 update @scan_fp_${fp.tool}_ban6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_fp_${fp.tool}_refresh"} drop
                '';
                clearRefreshRuleV4 = fp: ''
                  ${famTest}${dportTest}${exactSyn} ip saddr @scan_fp_${fp.tool}_ban4 update @scan_fp_${fp.tool}_ban4 { ip saddr timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_fp_${fp.tool}_refresh"} drop
                '';
                clearRule = fp: ''
                  ${famTest}${dportTest}${exactSyn} ${fp.match} ip saddr @scan_fp_${fp.tool}_src4 ip saddr . tcp dport != @scan_fp_${fp.tool}_seen4 ip saddr != @never_ban4_inet add @scan_fp_${fp.tool}_ban4 { ip saddr timeout ${cfg.scanDetect.banTimeout} } ${dropVerdictNamed "bunker_fp_${fp.tool}_ban" "input" "fp_${fp.tool}_ban"}
                  ${famTest}${dportTest}${exactSyn} ${fp.match} ip6 saddr & ${mask6} @scan_fp_${fp.tool}_src6 ip6 saddr . tcp dport != @scan_fp_${fp.tool}_seen6 ip6 saddr & ${mask6} != @never_ban6_bases add @scan_fp_${fp.tool}_ban6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.banTimeout} } ${dropVerdictNamed "bunker_fp_${fp.tool}_ban" "input" "fp_${fp.tool}_ban"}
                  ${famTest}${dportTest}${exactSyn} ${fp.match} ip saddr != @never_ban4_inet add @scan_fp_${fp.tool}_src4 { ip saddr timeout ${cfg.scanDetect.window} } add @scan_fp_${fp.tool}_seen4 { ip saddr . tcp dport timeout ${cfg.scanDetect.window} } ${dropVerdictNamed "bunker_fp_${fp.tool}_seen" "input" "fp_${fp.tool}_seen"}
                  ${famTest}${dportTest}${exactSyn} ${fp.match} ip6 saddr & ${mask6} != @never_ban6_bases add @scan_fp_${fp.tool}_src6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.window} } add @scan_fp_${fp.tool}_seen6 { ip6 saddr . tcp dport timeout ${cfg.scanDetect.window} } ${dropVerdictNamed "bunker_fp_${fp.tool}_seen" "input" "fp_${fp.tool}_seen"}
                '';
                clearRuleV4 = fp: ''
                  ${famTest}${dportTest}${exactSyn} ${fp.match} ip saddr @scan_fp_${fp.tool}_src4 ip saddr . tcp dport != @scan_fp_${fp.tool}_seen4 ip saddr != @never_ban4_inet add @scan_fp_${fp.tool}_ban4 { ip saddr timeout ${cfg.scanDetect.banTimeout} } ${dropVerdictNamed "bunker_fp_${fp.tool}_ban" "input" "fp_${fp.tool}_ban"}
                  ${famTest}${dportTest}${exactSyn} ${fp.match} ip saddr != @never_ban4_inet add @scan_fp_${fp.tool}_src4 { ip saddr timeout ${cfg.scanDetect.window} } add @scan_fp_${fp.tool}_seen4 { ip saddr . tcp dport timeout ${cfg.scanDetect.window} } ${dropVerdictNamed "bunker_fp_${fp.tool}_seen" "input" "fp_${fp.tool}_seen"}
                '';
                weakRule = fp: ''
                  ${famTest}${dportTest}${exactSyn} ${fp.match} ip saddr != @never_ban4_inet ${dropVerdictNamed "bunker_fp_${fp.tool}_seen" "input" "fp_${fp.tool}_seen"}
                  ${famTest}${dportTest}${exactSyn} ${fp.match} ip6 saddr & ${mask6} != @never_ban6_bases ${dropVerdictNamed "bunker_fp_${fp.tool}_seen" "input" "fp_${fp.tool}_seen"}
                '';
                weakRuleV4 = fp: ''
                  ${famTest}${dportTest}${exactSyn} ${fp.match} ip saddr != @never_ban4_inet ${dropVerdictNamed "bunker_fp_${fp.tool}_seen" "input" "fp_${fp.tool}_seen"}
                '';
              in
              allowPrefix
              + lib.concatMapStringsSep "\n" (fp: if fp.v4 or false then clearRefreshRuleV4 fp else clearRefreshRule fp) scanFingerprintsClear
              + lib.concatMapStringsSep "\n" (fp: if fp.v4 or false then clearRuleV4 fp else clearRule fp) scanFingerprintsClear
              + lib.concatMapStringsSep "\n" (fp: if fp.v4 or false then weakRuleV4 fp else weakRule fp) scanFingerprintsWeak
            }
            ${
              if openTCPSet == [ ] then ''
                meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn add @scan_seen4 { ip saddr . tcp dport timeout ${cfg.scanDetect.window} } notrack
                meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn add @scan_seen6 { ip6 saddr . tcp dport timeout ${cfg.scanDetect.window} } notrack
              '' else ''
                tcp flags & (fin | syn | rst | ack) == syn tcp dport != { ${openTCPText} } add @scan_seen4 { ip saddr . tcp dport timeout ${cfg.scanDetect.window} } notrack
                tcp flags & (fin | syn | rst | ack) == syn tcp dport != { ${openTCPText} } add @scan_seen6 { ip6 saddr . tcp dport timeout ${cfg.scanDetect.window} } notrack
              ''
            }
          }

          chain synproxy_trip {
            type filter hook input priority -150; policy accept;
            icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
            meta nfproto ipv6 meta l4proto udp udp sport 547 udp dport 546 accept
            iifname "lo" accept
            ct state established,related accept
            # Canonical synproxy shape (nftables wiki): the SYN is
            # untracked (notrack in raw_trip), synproxy answers it,
            # the cookie ACK validates, and anything still
            # untracked or invalid drops. The exact-SYN match and
            # the established accept keep outbound replies (tracked
            # SYN-ACKs) out of both verdicts. The trailing drop is
            # TCP-only, and two accepts lead the chain, because
            # conntrack never tracks ICMPv6 neighbor discovery and
            # DHCPv6 replies arrive untracked: an unqualified
            # untracked drop here killed ND before the NixOS
            # firewall input chain (priority 0) could accept it,
            # and a host with no working neighbor entry loses L2
            # reachability entirely; the same drop killed RA and
            # DHCPv6 on networkd hosts. An accept in this base chain ends
            # only the current base chain, not the whole input hook, so
            # ND/DHCPv6 continue to later base chains, including
            # hardening_closed and the NixOS firewall. These accepts
            # deliberately match the NixOS firewall verdicts (icmpv6 type != {
            # nd-redirect, 139 } and DHCPv6 server replies accepted):
            # nd-redirects stay dropped everywhere (this module
            # sets accept_redirects = 0). DHCPv6 replies need the
            # same narrow accept in hardening_closed, ahead of its
            # generic UDP drop: dport 546 is not in the open UDP
            # set, so the synproxy_trip accept alone does not
            # carry a reply past that later chain.
            ${
              if openTCPSet == [ ] then ''
                ct state invalid,untracked meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn synproxy mss 1460 wscale 9 timestamp sack-perm
                ct state invalid,untracked meta l4proto tcp tcp flags ack synproxy mss 1460 wscale 9 timestamp sack-perm
              '' else ''
                ct state invalid,untracked tcp flags & (fin | syn | rst | ack) == syn tcp dport != { ${openTCPText} } synproxy mss 1460 wscale 9 timestamp sack-perm
                ct state invalid,untracked tcp flags ack tcp dport != { ${openTCPText} } synproxy mss 1460 wscale 9 timestamp sack-perm
              ''
            }
            ct state invalid,untracked meta l4proto tcp drop
          }

          chain scan_detect {
            type filter hook prerouting priority -100; policy accept;
            ${lib.optionalString (cfg.allowlist4 != [ ]) ''
              ip saddr { ${lib.concatStringsSep ", " cfg.allowlist4} } accept
            ''}
            ${lib.optionalString (cfg.allowlist6 != [ ]) ''
              ip6 saddr { ${lib.concatStringsSep ", " cfg.allowlist6} } accept
            ''}
            ip saddr @never_ban4_inet accept
            ip6 saddr & ${mask6} @never_ban6_inet accept
            ${
              lib.optionalString honeypotEnabled ''
                meta mark ${honeypotMark} accept
                ${
                  lib.optionalString (honeypotAddrFam == "ip") ''
                    ip saddr @scan_ban4 ip daddr ${honeypotAddr} accept
                    ${lib.concatMapStringsSep "\n" (fp: "ip saddr @scan_fp_${fp.tool}_ban4 ip daddr ${honeypotAddr} accept") hpFpClear}
                  ''
                  + lib.optionalString (honeypotAddrFam == "ip6") ''
                    ip6 saddr @scan_ban6 ip6 daddr ${honeypotAddr} accept
                    ${lib.concatMapStringsSep "\n" (fp: "ip6 saddr & ${mask6} @scan_fp_${fp.tool}_ban6 ip6 daddr ${honeypotAddr} accept") (lib.filter (fp: !(fp.v4 or false)) hpFpClear)}
                  ''
                }
              ''
            }
            # Sliding ban: an exact SYN from an already banned
            # source to a closed port resets the element timeout
            # to the full banTimeout (`update`, since `add` does
            # not refresh). Scoped to closed ports and exact SYNs;
            # every other packet from a banned source just drops.
            # A forged SYN can only extend a ban that already
            # exists. bunker-mode-unban removes it outright.
            # Fingerprint sets refresh the same way, counted under
            # bunker_fp_<tool>_refresh. CrowdSec bouncer sets are
            # never touched here; CrowdSec owns those timeouts.
            ${
              if openTCPSet == [ ] then ''
                meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn ip saddr @scan_ban4 update @scan_ban4 { ip saddr timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_scan_ban4"} drop
                meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn ip6 saddr & ${mask6} @scan_ban6 update @scan_ban6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_scan_ban6"} drop
              '' else ''
                tcp flags & (fin | syn | rst | ack) == syn tcp dport != { ${openTCPText} } ip saddr @scan_ban4 update @scan_ban4 { ip saddr timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_scan_ban4"} drop
                tcp flags & (fin | syn | rst | ack) == syn tcp dport != { ${openTCPText} } ip6 saddr & ${mask6} @scan_ban6 update @scan_ban6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_scan_ban6"} drop
              ''
            }
            ${
              lib.concatMapStringsSep "\n" (fp: ''
                ${
                  if openTCPSet == [ ] then
                    "meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn ip saddr @scan_fp_${fp.tool}_ban4 update @scan_fp_${fp.tool}_ban4 { ip saddr timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_fp_${fp.tool}_refresh"} drop"
                  else
                    "tcp flags & (fin | syn | rst | ack) == syn tcp dport != { ${openTCPText} } ip saddr @scan_fp_${fp.tool}_ban4 update @scan_fp_${fp.tool}_ban4 { ip saddr timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_fp_${fp.tool}_refresh"} drop"
                }
                ${
                  if openTCPSet == [ ] then
                    "meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn ip6 saddr & ${mask6} @scan_fp_${fp.tool}_ban6 update @scan_fp_${fp.tool}_ban6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_fp_${fp.tool}_refresh"} drop"
                  else
                    "tcp flags & (fin | syn | rst | ack) == syn tcp dport != { ${openTCPText} } ip6 saddr & ${mask6} @scan_fp_${fp.tool}_ban6 update @scan_fp_${fp.tool}_ban6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.banTimeout} } ${counterStmt "bunker_fp_${fp.tool}_refresh"} drop"
                }
              '') scanFingerprintsClear
            }
            ip saddr @scan_ban4 ${dropVerdictNamed "bunker_scan_ban4" "input" "scan4"}
            ip6 saddr & ${mask6} @scan_ban6 ${dropVerdictNamed "bunker_scan_ban6" "input" "scan6"}
            ${
              lib.concatMapStringsSep "\n" (fp: ''
                ip saddr @scan_fp_${fp.tool}_ban4 ${dropVerdictNamed "bunker_scan_ban4" "input" "scan4"}
                ip6 saddr & ${mask6} @scan_fp_${fp.tool}_ban6 ${dropVerdictNamed "bunker_scan_ban6" "input" "scan6"}
              '') scanFingerprintsClear
            }
            iifname "lo" accept
          }

          chain scan_input {
            type filter hook input priority mangle - 10; policy accept;
            iifname "lo" accept
            ct state established,related accept
            ${lib.optionalString (cfg.allowlist4 != [ ]) ''
              ip saddr { ${lib.concatStringsSep ", " cfg.allowlist4} } accept
            ''}
            ${lib.optionalString (cfg.allowlist6 != [ ]) ''
              ip6 saddr { ${lib.concatStringsSep ", " cfg.allowlist6} } accept
            ''}
            # The ban-add inspection runs ahead of synproxy_trip
            # (mangle - 10 beats mangle -150): nft_synproxy_eval
            # validates the cookie ACK and returns NF_STOLEN from
            # inside the synproxy rule, so a chain behind synproxy
            # never sees the ACK (VM-proven). An ACK here is
            # unvalidated, so the gated rule marks the source
            # proven only when the same source and port were
            # recorded in scan_seen by raw_trip (the SYN); a blind
            # forged ACK with no prior SYN drops on the trailing
            # rules and never proves. A forged SYN plus ACK pair
            # from one source can still satisfy the gate; that
            # residual needs an off-path sender that also forges
            # the SYN, and the VM probes measure it. neverBan
            # sources skip the gate (the != tests) and fall
            # through to the count rules, which drop without
            # proving. For IPv6 the gate key drops the mask: the
            # seen set holds the full source, the proven set holds
            # the masked base, so the neverBan guard tests the
            # masked base against never_ban6_bases, the ban-prefix
            # bases of the neverBan entries (a base can never equal
            # a bare /128 host in never_ban6_inet, so testing that
            # set directly never blocked a ban; VM-proven).
            # The first completed handshake is free: it marks
            # proven and drops; the ban lands in raw_trip on a
            # later SYN to a different closed port.
            ${
              if openTCPSet == [ ] then ''
                meta l4proto tcp tcp flags ack ip saddr . tcp dport @scan_seen4 ip saddr != @never_ban4_inet add @proven4 { ip saddr timeout ${cfg.scanDetect.window} } add @scan_seen4 { ip saddr . tcp dport timeout ${cfg.scanDetect.window} } ${dropVerdictNamed "bunker_tripwire4" "input" "tripwire4"}
                meta l4proto tcp tcp flags ack ip6 saddr . tcp dport @scan_seen6 ip6 saddr & ${mask6} != @never_ban6_bases add @proven6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.window} } add @scan_seen6 { ip6 saddr . tcp dport timeout ${cfg.scanDetect.window} } ${dropVerdictNamed "bunker_tripwire6" "input" "tripwire6"}
                meta l4proto tcp tcp flags ack ${dropVerdictNamed "bunker_tripwire4" "input" "tripwire4"}
                meta l4proto tcp tcp flags ack ${dropVerdictNamed "bunker_tripwire6" "input" "tripwire6"}
              '' else ''
                tcp flags ack tcp dport != { ${openTCPText} } ip saddr . tcp dport @scan_seen4 ip saddr != @never_ban4_inet add @proven4 { ip saddr timeout ${cfg.scanDetect.window} } add @scan_seen4 { ip saddr . tcp dport timeout ${cfg.scanDetect.window} } ${dropVerdictNamed "bunker_tripwire4" "input" "tripwire4"}
                tcp flags ack tcp dport != { ${openTCPText} } ip6 saddr . tcp dport @scan_seen6 ip6 saddr & ${mask6} != @never_ban6_bases add @proven6 { ip6 saddr & ${mask6} timeout ${cfg.scanDetect.window} } add @scan_seen6 { ip6 saddr . tcp dport timeout ${cfg.scanDetect.window} } ${dropVerdictNamed "bunker_tripwire6" "input" "tripwire6"}
                tcp flags ack tcp dport != { ${openTCPText} } ${dropVerdictNamed "bunker_tripwire4" "input" "tripwire4"}
                tcp flags ack tcp dport != { ${openTCPText} } ${dropVerdictNamed "bunker_tripwire6" "input" "tripwire6"}
              ''
            }
          }
        ''
      }
      ${
        lib.optionalString hardeningOn ''
          chain hardening_closed {
            type filter hook input priority 0; policy accept;
            iifname "lo" accept
            ct state established,related accept
            # DHCPv6 server replies arrive untracked and dport 546
            # is not in the open UDP set, so this chain needs the
            # same narrow accept as synproxy_trip ahead of the
            # generic UDP drop below; the synproxy accept ends
            # only that base chain.
            meta nfproto ipv6 meta l4proto udp udp sport 547 udp dport 546 accept
            ${
              if openTCPSet == [ ] then ''
                meta l4proto tcp ${dropVerdictNamed "bunker_hardening_closed_tcp" "input" "hardening_closed_tcp"}
              '' else ''
                tcp dport != { ${openTCPText} } ${dropVerdictNamed "bunker_hardening_closed_tcp" "input" "hardening_closed_tcp"}
              ''
            }
            ${
              if openUDPSet == [ ] then ''
                meta l4proto udp ${dropVerdictNamed "bunker_hardening_closed_udp" "input" "hardening_closed_udp"}
              '' else ''
                udp dport != { ${openUDPText} } ${dropVerdictNamed "bunker_hardening_closed_udp" "input" "hardening_closed_udp"}
              ''
            }
          }
        ''
      }
    '';

  # Upstream options.go parses every key under a top-level
  # nftables_exporter map (yaml:"nftables_exporter"), so flat keys
  # are ignored and the exporter falls back to /sbin/nft and
  # bind_to ":9630" (all interfaces). Nest all four keys. The
  # exporter has no table, chain or counter filter option: it runs
  # `nft -j list ruleset` and exports every named counter with
  # labels {name,table,family}, so the bunker tables need no
  # config entry and none can be excluded.
  metricsConfig = pkgs.writeText "nftables-exporter.yaml" ''
    nftables_exporter:
      bind_to: "${cfg.metrics.listen}"
      url_path: "${cfg.metrics.urlPath}"
      nft_location: "${pkgs.nftables}/bin/nft"
      log_level: "info"
  '';

  # The netdev table name must differ from the inet table name:
  # the firewall bouncer (v0.0.38) looks tables up by name across
  # all families and takes the first match (lookupTable in
  # pkg/nftables/nftables_context.go), so a shared name makes it
  # bind whichever family the kernel lists first and create its
  # set there, silently dropping decisions (VM-proven).
  netdevTable = "bunker_mode_netdev";

  # Dedicated inet tables for the CrowdSec sets, one per family.
  # nixpkgs keys its bouncer tables by the configured table
  # name, so equal names collide in its own attrset even with
  # createRulesets = false; distinct names also keep the
  # bouncer's by-name lookup (first match) unambiguous. A set
  # can only be consulted inside its own table, so each table
  # carries a prerouting chain at input_filter's priority that
  # repeats the loopback, trusted and allowlist accepts, then
  # the honeypot mark, then the drop on its own counter. The
  # health service fills hp_gate in all three inet tables.
  crowdsecTrustedIfaces = config.networking.firewall.trustedInterfaces or [ ];
  crowdsecAccepts4 = ''
    iifname lo accept
    ${lib.optionalString (crowdsecTrustedIfaces != [ ]) ''
      iifname { ${lib.concatStringsSep ", " crowdsecTrustedIfaces} } accept
    ''}
    ${lib.optionalString (cfg.allowlist4 != [ ]) ''
      ip saddr { ${lib.concatStringsSep ", " cfg.allowlist4} } accept
    ''}
  '';
  crowdsecAccepts6 = ''
    iifname lo accept
    ${lib.optionalString (crowdsecTrustedIfaces != [ ]) ''
      iifname { ${lib.concatStringsSep ", " crowdsecTrustedIfaces} } accept
    ''}
    ${lib.optionalString (cfg.allowlist6 != [ ]) ''
      ip6 saddr { ${lib.concatStringsSep ", " cfg.allowlist6} } accept
    ''}
  '';
  crowdsecV4TableContent = lib.optionalString (crowdsecEnabled && (lib.elem "input" cfg.directions)) ''
    set ${crowdsecV4Set} {
      type ipv4_addr
      flags timeout
    }

    ${counterDecls [ "bunker_crowdsec4" ]}
    ${
      lib.optionalString (honeypotEnabled && honeypotForwardCrowdsec4) ''
        set hp_gate {
          type inet_service
          flags dynamic,timeout
        }
      ''
    }

    chain crowdsec4_filter {
      type filter hook prerouting priority -320; policy accept;
      ${crowdsecAccepts4}
      ${
        lib.optionalString (honeypotEnabled && honeypotForwardCrowdsec4) ''
          ip saddr @${crowdsecV4Set} tcp dport { ${honeypotPortsText} } meta mark set ${honeypotMark}
          ip saddr @${crowdsecV4Set} tcp dport @hp_gate meta mark set ${honeypotMark} accept
        ''
      }
      ip saddr @${crowdsecV4Set} ${dropVerdictNamed "bunker_crowdsec4" "input" "crowdsec4"}
    }
  '';
  crowdsecV6TableContent = lib.optionalString (crowdsecEnabled && (lib.elem "input" cfg.directions)) ''
    set ${crowdsecV6Set} {
      type ipv6_addr
      flags timeout
    }

    set ${crowdsecV6RangeSet} {
      type ipv6_addr
      flags interval,timeout
    }

    ${counterDecls [ "bunker_crowdsec6" ]}
    ${
      lib.optionalString (honeypotEnabled && honeypotForwardCrowdsec6) ''
        set hp_gate {
          type inet_service
          flags dynamic,timeout
        }
      ''
    }

    chain crowdsec6_filter {
      type filter hook prerouting priority -320; policy accept;
      ${crowdsecAccepts6}
      ${
        lib.optionalString (honeypotEnabled && honeypotForwardCrowdsec6) ''
          ip6 saddr @${crowdsecV6Set} tcp dport { ${honeypotPortsText} } meta mark set ${honeypotMark}
          ip6 saddr @${crowdsecV6Set} tcp dport @hp_gate meta mark set ${honeypotMark} accept
          ip6 saddr @${crowdsecV6RangeSet} tcp dport { ${honeypotPortsText} } meta mark set ${honeypotMark}
          ip6 saddr @${crowdsecV6RangeSet} tcp dport @hp_gate meta mark set ${honeypotMark} accept
        ''
      }
      ip6 saddr @${crowdsecV6Set} ${dropVerdictNamed "bunker_crowdsec6" "input" "crowdsec6"}
      ip6 saddr @${crowdsecV6RangeSet} ${dropVerdictNamed "bunker_crowdsec6" "input" "crowdsec6"}
    }
  '';

  tables = {
    bunker-mode-netdev = {
      family = "netdev";
      name = netdevTable;
      content = netdevTableContent;
    };
    bunker-mode-inet = {
      family = "inet";
      name = inetTable;
      content = inetTableContent;
    };
    bunker-mode-crowdsec4 = lib.mkIf crowdsecEnabled {
      family = "inet";
      name = crowdsecV4Table;
      content = crowdsecV4TableContent;
    };
    bunker-mode-crowdsec6 = lib.mkIf crowdsecEnabled {
      family = "inet";
      name = crowdsecV6Table;
      content = crowdsecV6TableContent;
    };
  };

  stateDir = "/var/lib/bunker-mode";
  uaMapFile = "${stateDir}/ua-offensive.nginx";
  uaPatternFile = "${stateDir}/ua-offensive.txt";
  sshListFile = "${stateDir}/${cfg.ssh.list}.txt";

  # Operator-supplied extra data (extraCidrs / extraUserAgents /
  # extraSshBanners). These are baked into the module as plain
  # files under the store; the update and UA scripts merge them
  # into the fetched data before loading. Extra CIDRs ride the
  # same elements path as the published lists and follow the
  # same allowlist semantics (see `allowlist4`): ingress accept
  # rules run first, so allowlisted sources pass; output and
  # forwarded traffic to an extra CIDR still drops.
  extraV4 = lib.filter (c: !(lib.hasInfix ":" c)) cfg.extraCidrs;
  extraV6 = lib.filter (c: lib.hasInfix ":" c) cfg.extraCidrs;
  extraUaFile = pkgs.writeText "bunker-mode-extra-ua.txt" (
    lib.concatStringsSep "\n" cfg.extraUserAgents
    + lib.optionalString (cfg.extraUserAgents != [ ]) "\n"
  );
  extraSshFile = pkgs.writeText "bunker-mode-extra-ssh.txt" (
    lib.concatStringsSep "\n" cfg.extraSshBanners
    + lib.optionalString (cfg.extraSshBanners != [ ]) "\n"
  );
  crowdsecDataDir = "${stateDir}/crowdsec-data";
  # RegexFile (RegexpInFile) data files, keyed by scenario data name.
  uaRegexDataFile = "${crowdsecDataDir}/ua-offensive.regex";
  sshDataFile = "${crowdsecDataDir}/${cfg.ssh.list}.regex";
  caddySnippetFile = "${stateDir}/bunker-mode-bad-ua.caddy";
  nginxAccessLog = "/var/log/nginx/bunker-mode-access.log";
  caddyAccessLog = "/var/log/caddy/bunker-mode-access.log";
  corazaRuntimeLog = "/var/log/caddy/bunker-mode-coraza.log";
  # caddy-l4 listener-wrapper drops go here (see the layer4
  # rendering); acquired by CrowdSec only when layer4 dropUnknownSni
  # is effective. The drop rule writes a named logger through the
  # http-app-level `log` global option, so these lines keep zap
  # JSON shape. Mode is fixed by the tmpfiles rule, like the
  # access log above.
  l4DropLog = "/var/log/caddy/bunker-mode-l4-drop.log";

  needsUa = cfg.nginx.enable || cfg.caddy.enable || crowdsecEnabled;

  # Fetch protocol pinning for listsUrl. TLS is the trust boundary
  # since the minisign verification went away, so every remote fetch
  # must stay on HTTPS, initial URL and every redirect alike:
  # --proto '=https' rejects a plain-HTTP initial URL and
  # --proto-redir '=https' rejects an HTTPS-to-HTTP downgrade
  # redirect. The one exception: a loopback http:// listsUrl, used
  # only by the hermetic VM/eval fixtures that serve lists from
  # 127.0.0.1. That exception is rendered only for a literal
  # loopback host (127.0.0.1, localhost, [::1]) and only ever
  # permits http to that same host (http,https); evaluation refuses
  # every other http:// listsUrl (see the listsUrl assertion), so
  # this never silently permits arbitrary HTTP.
  listsUrlIsHttps = lib.hasPrefix "https://" cfg.listsUrl;
  # A prefix test alone is not an authority check:
  # http://127.0.0.1@example.invalid/ carries a routable real host
  # after the "@" and would pass one. Match the whole URL against
  # a literal loopback host with an optional numeric port and an
  # optional path, so userinfo, a suffix host and a non-numeric
  # port all fail. ([.] and [[]/[]] avoid regex escapes Nix's
  # POSIX engine rejects.)
  listsUrlIsLoopbackHttp =
    builtins.match
      "^http://(127[.]0[.]0[.]1|localhost|[[]::1[]])(:[0-9]+)?(/.*)?$"
      cfg.listsUrl
    != null;
  curlProtoArgs =
    if listsUrlIsLoopbackHttp then "--proto '=http,https' --proto-redir '=http,https'"
    else "--proto '=https' --proto-redir '=https'";

  # Closed-port synproxy uses "not in the open set". The open set is
  # derived from config the module can see: allowedTCPPorts, firewall
  # ranges, OpenSSH (only when openssh is on), nginx vhost listen
  # ports (only when nginx is on), explicit Caddy hostName ports
  # plus 80/443 defaults (only when caddy is on), plus
  # scanDetect.extraOpenPorts. A Caddy hostName without an
  # explicit port uses the 80/443 defaults; an explicit port such
  # as ":18081" joins the set, so a served port is never treated
  # as closed. Ports reached only through unnamed listeners still
  # need extraOpenPorts.
  #
  # Per-interface firewall grants
  # (networking.firewall.interfaces.<name>) join the same set
  # without an interface test: the rendered rules carry no iifname
  # match, so treating an interface-scoped port as closed on other
  # interfaces would synproxy and count it there. Ceiling: a port
  # opened only on one interface also counts open on all others;
  # keep per-interface ports out of scanDetect when that matters,
  # or warn with bunker-mode-openport-check, which names any
  # non-loopback listener the set does not cover.
  openCaddyPorts =
    [ 80 443 ]
    ++ lib.flatten (
      map (
        v:
          let
            hn = v.hostName or "";
            # A site address may end in :<port> (":18081",
            # "example.org:8443"). A bare hostname has no port.
            portText = lib.last (lib.splitString ":" hn);
          in
          if lib.match "[0-9]+" portText != null then [ (lib.toInt portText) ] else [ ]
      ) (lib.attrValues config.services.caddy.virtualHosts)
    );
  ifaceTCPPorts =
    let
      ifaces = config.networking.firewall.interfaces or { };
    in
    lib.flatten (
      map
        (name: (ifaces.${name}.allowedTCPPorts or [ ]) ++ lib.flatten (map (r: lib.range r.from r.to) (ifaces.${name}.allowedTCPPortRanges or [ ])))
        (lib.attrNames ifaces)
    );
  openTCPPorts =
    config.networking.firewall.allowedTCPPorts
    ++ lib.flatten (
      map (r: lib.range r.from r.to) config.networking.firewall.allowedTCPPortRanges
    )
    ++ ifaceTCPPorts
    ++ lib.optionals config.services.openssh.enable config.services.openssh.ports
    ++ lib.optionals config.services.nginx.enable (
      lib.flatten (
        map (
          v: map (l: if l ? port && l.port != null then l.port else 80) (v.listen or [ ])
        ) (lib.attrValues config.services.nginx.virtualHosts)
      )
    )
    ++ lib.optionals config.services.caddy.enable openCaddyPorts
    ++ cfg.scanDetect.extraOpenPorts;
  effectiveHttpRejectBan =
    cfg.httpRejectBan.enable && crowdsecEnabled && (cfg.nginx.enable || cfg.caddy.enable);
  openTCPSet = lib.unique (map toString openTCPPorts);
  openTCPText = lib.concatStringsSep ", " openTCPSet;

  # Honeypot forward (R21). Destination NAT runs in the inet
  # table at prerouting (dstnat - 1), ahead of the scan chains
  # (raw_trip -300, scan_detect -100), because destination NAT
  # must happen before routing. The health gate is a set keyed
  # by TCP dport, owned by the health service in the inet table:
  # the set holds one element per honeypot port while probes
  # succeed and is empty on failure, so banned traffic drops
  # again (fail closed, never into local services) without a
  # ruleset reload. CrowdSec decisions live in the dedicated
  # inet crowdsec sets, so the dedicated prerouting chains mark
  # matching packets (meta mark) ahead of the drop and accept
  # them out of the
  # chain, where the gate decides: DNAT when it holds, drop
  # when it is empty. The mark line comes first and is
  # non-terminal, so a gate-off packet is marked but still hits
  # the drop rule below it in the same chain. Scan bans live in
  # the inet table too, so their DNAT sits in hp_forward, and
  # the scan chains accept marked or honeypot-destined packets
  # from banned sources. Ports render
  # through one dnat map (external : honeypotAddr . honeypotPort),
  # so an external port can land on a different honeypot port
  # (22 to 2222). Replies return by conntrack reverse
  # translation, so the reply source keeps the address the
  # attacker connected to; no postroute NAT is needed.
  localAddresses =
    lib.flatten (
      lib.mapAttrsToList (
        _iface: iface:
          (map (a: a.address) (iface.ipv4.addresses or [ ]))
          ++ (map (a: a.address) (iface.ipv6.addresses or [ ]))
      ) (config.networking.interfaces or { })
    );
  honeypotEnabled = cfg.honeypot.enable;
  # The address option defaults to null; `or ""` alone would pass
  # null through and fail string coercion when the honeypot is off.
  honeypotAddr = if cfg.honeypot.address == null then "" else cfg.honeypot.address;
  honeypotIsV6 = lib.hasInfix ":" honeypotAddr;
  honeypotAddrFam = if honeypotIsV6 then "ip6" else "ip";
  honeypotAddrKw = if honeypotIsV6 then "ipv6_addr" else "ipv4_addr";
  honeypotUpstream = "${honeypotAddr}:${toString cfg.honeypot.httpPort}";
  corazaToHoneypot = honeypotEnabled && cfg.caddy.enable && cfg.caddy.coraza.enable;
  honeypotPortMapOf =
    p:
    if lib.isAttrs p then
      p
    else if lib.isList p then
      lib.listToAttrs (map (port: lib.nameValuePair (toString port) port) p)
    else
      { };
  honeypotPortMap = honeypotPortMapOf cfg.honeypot.ports;
  honeypotExternalPorts = lib.naturalSort (lib.attrNames honeypotPortMap);
  honeypotPortsText = lib.concatStringsSep ", " honeypotExternalPorts;
  honeypotPortMapText =
    if honeypotPortMap == { } then
      ""
    else
      lib.concatStringsSep ", " (
        map (ext: "${ext} : ${honeypotAddr} . ${toString honeypotPortMap.${ext}}") honeypotExternalPorts
      );
  honeypotMark = "0x424d";
  honeypotSources =
    if cfg.honeypot.sources != [ ] then
      cfg.honeypot.sources
    else
      [
        "scan-ban"
        "scan-ban6"
        "crowdsec"
        "crowdsec4"
        "ua-ban"
        "ua-ban6"
      ]
      ++ map (fp: "scan-fp-${fp.tool}") scanFingerprintsClear;
  hpFpClear = lib.filter (fp: lib.elem "scan-fp-${fp.tool}" honeypotSources) scanFingerprintsClear;
  honeypotInetSources =
    lib.filter (name: name == "scan-ban" || name == "scan-ban6" || lib.hasPrefix "scan-fp-" name) honeypotSources;
  # UA bans are CrowdSec decisions, so ua-ban sources forward
  # through the crowdsec sets like the other local decisions.
  honeypotForwardCrowdsec4 =
    lib.elem "crowdsec4" honeypotSources || lib.elem "ua-ban" honeypotSources;
  honeypotForwardCrowdsec6 =
    lib.elem "crowdsec" honeypotSources || lib.elem "ua-ban6" honeypotSources;
  honeypotForwardRule =
    name:
    let
      fam =
        if name == "scan-ban" then
          "ip saddr @scan_ban4"
        else if name == "scan-ban6" then
          "ip6 saddr @scan_ban6"
        else if lib.hasPrefix "scan-fp-" name then
          "ip saddr @scan_fp_${lib.removePrefix "scan-fp-" name}_ban4"
        else
          "";
      ruleFam = if lib.hasPrefix "ip6" fam then "ip6" else "ip";
    in
    lib.optionalString (fam != "" && honeypotPortMap != { } && ruleFam == honeypotAddrFam) ''
      ${fam} tcp dport { ${honeypotPortsText} } ${counterStmt "bunker_honeypot_dnat"} dnat ${honeypotAddrFam} to tcp dport map @hp_port_map
    '';
  honeypotMarkedRule =
    lib.optionalString (honeypotPortMap != { }) ''
      meta mark ${honeypotMark} tcp dport { ${honeypotPortsText} } ${counterStmt "bunker_honeypot_dnat"} dnat ${honeypotAddrFam} to tcp dport map @hp_port_map
    '';
  honeypotRules =
    lib.optionalString honeypotEnabled
      (
        lib.concatStringsSep "\n" (
          [ honeypotMarkedRule ] ++ map honeypotForwardRule honeypotInetSources
        )
      );

  # Caddy normalization for the local HTTP scenarios. The hub
  # caddy-logs parser (installed via the crowdsecurity/caddy
  # collection) puts the status in evt.Meta.http_status and the
  # path in evt.Meta.http_path, never in evt.Parsed. A Caddy abort
  # logs status 0 (proven with Caddy 2.11.9), not 444; nginx 444
  # is the only real 444. A honeypot tripwire proxy is no abort:
  # reverse_proxy returns a normal status carrying the
  # X-Bunker-Tripwire response header, so the filter must fire on
  # the marker headers as well as on status 0. This parser copies
  # the marker headers into evt.Parsed.status ("444" for an abort
  # without a marker, "default-host" for the catch-all site,
  # "tripwire" for a tripwire) and evt.Parsed.uri from
  # evt.Meta.http_path so every local scenario matches both
  # servers with one filter. get() on a missing resp_headers key
  # returns nil (the hub caddy-logs parser relies on the same
  # shape), so marker-less events stay on the status-0 path.
  # The scenarios must exclude the marker values from each
  # other: tripwire requires status "tripwire", http-rejections
  # accepts "444" or "tripwire" but never "default-host", and
  # default-host requires its marker.
  #
  # Stage placement is load-bearing. The filter reads fields only
  # caddy-logs sets (Meta.service, Meta.log_type,
  # Meta.http_status), and caddy-logs runs in s01-parse with
  # onsuccess next_stage. In s01-parse itself the engine tries
  # parsers in file order and the first success advances the
  # stage, so a same-stage norm parser either runs before the
  # fields exist (filter false) or never runs at all (proven by
  # cscli explain: caddy-logs green first, norm red). The norm
  # therefore lives in s02-enrich, after caddy-logs, where every
  # event still passes before scenario evaluation. The status
  # expression reads evt.Unmarshaled.caddy.resp_headers directly
  # in one shot; the earlier chained-statics form assumed each
  # static sees the write above it, which the VM disproved.
  caddyNormParser = {
    name = "bunker-mode/caddy-norm";
    description = "Normalize Caddy abort logs for the local HTTP scenarios";
    filter = "evt.Meta.service == 'http' && evt.Meta.log_type == 'http_access-log' && (evt.Meta.http_status == '0' || get(evt.Unmarshaled.caddy.resp_headers, 'X-Bunker-Tripwire') != nil || get(evt.Unmarshaled.caddy.resp_headers, 'X-Bunker-Default-Host') != nil)";
    onsuccess = "next_stage";
    statics = [
      {
        parsed = "uri";
        expression = "evt.Meta.http_path";
      }
      {
        parsed = "status";
        expression = "get(evt.Unmarshaled.caddy.resp_headers, 'X-Bunker-Default-Host') != nil ? 'default-host' : (get(evt.Unmarshaled.caddy.resp_headers, 'X-Bunker-Tripwire') != nil ? 'tripwire' : '444')";
      }
    ];
  };

  # Capacity is threshold - 1: a leaky bucket overflows when a new
  # event pours into a full bucket, so capacity N bans on event
  # N+1 (see sshPubkeyScenario). The threshold type enforces >= 2,
  # because CrowdSec rejects leaky capacity 0 at load ("invalid
  # capacity 0: must be > 0"), so a first-hit threshold cannot be
  # expressed with a leaky bucket.
  httpRejectScenario = {
    type = "leaky";
    name = "bunker-mode/http-rejections";
    description = "Ban clients with ${toString cfg.httpRejectBan.threshold} rejected HTTP requests in ${cfg.httpRejectBan.window}";
    filter = "((evt.Meta.log_type in [\"http_access-log\", \"http_error-log\"]) && (evt.Parsed.status == '444' || evt.Parsed.status == 'tripwire')) || ((evt.Meta.log_type in [\"http_access-log\", \"http_error-log\"]) && evt.Meta.http_status == '403' && RegexpInFile(evt.Parsed.http_user_agent, 'ua-offensive.regex')) || evt.Meta.log_type == 'modsecurity'";
    groupby = "evt.Meta.source_ip";
    capacity = cfg.httpRejectBan.threshold - 1;
    leakspeed = cfg.httpRejectBan.window;
  };

  # HTTP tripwire paths (R20): matched on the path only,
  # case-insensitive, before any vhost route. Caddy aborts the
  # connection (logged as status 0, normalized to a tripwire
  # marker by caddyNormParser), or proxies to the honeypot with
  # the marker header when the honeypot is on; the scenario bans
  # on the first hit for 24h. A star-suffixed path ("/.env.*")
  # renders as an escaped-prefix regexp, mirroring the prefix
  # semantics of tripwireUriFilter; exact paths stay anchored.
  # Arbitrary regex is not accepted: only a trailing star widens.
  tripwireMatcherName = p: "bunker_tripwire_${builtins.hashString "sha256" p}";
  tripwireMatcherRe =
    p:
    if lib.hasSuffix "*" p then
      "^${lib.escapeRegex (lib.removeSuffix "*" p)}.*$"
    else
      "^${lib.escapeRegex p}$";
  tripwireMatchers = lib.concatMapStringsSep "\n" (
    p: "@${tripwireMatcherName p} path_regexp ${tripwireMatcherRe p}"
  ) cfg.tripwires.httpPaths;
  tripwireHandles =
    let
      honeypotHandle = p: ''
        handle @${tripwireMatcherName p} {
          header {
            -X-Bunker-Mode-Internal*
            X-Bunker-Tripwire "1"
          }
          reverse_proxy ${honeypotUpstream} {
            header_up X-Forwarded-For {remote_host}
            header_up -X-Bunker-Mode-Internal*
          }
        }'';
      abortHandle = p: ''
        handle @${tripwireMatcherName p} {
          header X-Bunker-Tripwire "1"
          abort
        }'';
    in
    lib.concatMapStringsSep "\n"
      (if honeypotEnabled then honeypotHandle else abortHandle)
      cfg.tripwires.httpPaths;

  tripwireUriFilter =
    let
      # CrowdSec's expression parser rejects every backslash in
      # single-quoted strings (fatal at load, seen in the VM), so
      # the URI check uses contains / startsWith on plain strings
      # instead of a regex. The .* suffix paths match by prefix;
      # the rest match the full URI. Escape-proof by construction.
      exact = lib.filter (p: !lib.hasSuffix "*" p) cfg.tripwires.httpPaths;
      prefixes = lib.map (p: lib.removeSuffix "*" p) (lib.filter (p: lib.hasSuffix "*" p) cfg.tripwires.httpPaths);
      # Both sources in one check: evt.Meta.http_path is the hub
      # field on every server; evt.Parsed.uri comes from caddyNormParser
      # for Caddy aborts and from the nginx grok otherwise. A missing
      # field evaluates to nil and the comparison stays false.
      exactCheck =
        if exact == [ ] then "false"
        else "(evt.Meta.http_path in [" + lib.concatMapStringsSep ", " (p: "'${p}'") exact + "] || evt.Parsed.uri in [" + lib.concatMapStringsSep ", " (p: "'${p}'") exact + "])";
      prefixCheck =
        if prefixes == [ ] then "false"
        else lib.concatMapStringsSep " || " (p: "evt.Meta.http_path startsWith '${p}' || evt.Parsed.uri startsWith '${p}'") prefixes;
    in
    "(${exactCheck} || ${prefixCheck})";

  # First hit bans: a trigger bucket overflows on the first
  # matching event. A leaky bucket with capacity 1 would need a
  # second hit, and capacity 0 is rejected at load, so trigger is
  # the only immediate-overflow shape CrowdSec 1.8.2 accepts here.
  httpTripwireScenario = {
    type = "trigger";
    name = "bunker-mode/http-tripwire";
    description = "Ban IPs requesting tripwire paths (first hit, 24h)";
    filter = "(evt.Meta.log_type in [\"http_access-log\", \"http_error-log\"]) && (evt.Parsed.status == '444' || evt.Parsed.status == 'tripwire') && (${tripwireUriFilter})";
    groupby = "evt.Meta.source_ip";
  };

  httpTripwireProfile = {
    name = "bunker-mode-http-tripwire";
    filters = [ "Alert.GetScenario() == 'bunker-mode/http-tripwire'" ];
    decisions = [
      {
        type = "ban";
        duration = "24h";
      }
    ];
    on_success = "break";
  };

  # Default-host aborts (bare IP, unknown Host or unknown SNI):
  # the catch-all site marks each abort with the
  # X-Bunker-Default-Host header, and caddyNormParser copies that
  # marker into evt.Parsed.status, so this scenario tells them
  # apart from tripwire aborts (status "tripwire"). Two hits ban:
  # the source completed a handshake, so it cannot be forged,
  # and the second hit absorbs stale DNS after a vhost is
  # removed. On by default whenever both defaultHost444 and
  # CrowdSec are enabled.
  # Capacity 1: the first hit fills the bucket, the second hit
  # overflows it, so the ban lands on the second hit.
  httpDefaultHostScenario = {
    type = "leaky";
    name = "bunker-mode/default-host";
    description = "Ban IPs hitting the default host (second hit, 48h)";
    filter = "(evt.Meta.log_type in [\"http_access-log\", \"http_error-log\"]) && evt.Parsed.status == 'default-host'";
    groupby = "evt.Meta.source_ip";
    capacity = 1;
    leakspeed = "48h";
  };

  httpDefaultHostProfile = {
    name = "bunker-mode-default-host";
    filters = [ "Alert.GetScenario() == 'bunker-mode/default-host'" ];
    decisions = [
      {
        type = "ban";
        duration = "48h";
      }
    ];
    on_success = "break";
  };

  # SSH password attempts (R21): first password or
  # keyboard-interactive failure bans for 24h; failed public-key
  # attempts ban only at 5 in 10 minutes.
  # Trigger bucket: the first matching failure overflows it.
  # sshPasswordTryScenario inherits this shape.
  sshPasswordScenario = {
    type = "trigger";
    name = "bunker-mode/ssh-password";
    description = "Ban password/keyboard-interactive attempts on keys-only sshd (first hit, 24h)";
    # Invalid-user password lines carry no auth_type, so the msg
    # checks cover them: a blind password attempt against an
    # invalid user still bans on the first hit.
    filter = "evt.Meta.log_type == 'ssh_failed-auth' && (evt.Parsed.sshd_auth_type in ['password', 'keyboard-interactive'] || evt.Parsed.msg contains 'Failed password for' || evt.Parsed.msg contains 'Failed keyboard-interactive/pam for')";
    groupby = "evt.Meta.source_ip";
  };

  # Keys-only variant: bans on the lines a password attempt
  # actually leaves. VM-proven (2026-12-13): with
  # AuthenticationMethods=publickey, OpenSSH_10.6 rejects a
  # password packet before auth and logs only the preauth close;
  # no Failed line appears at any LogLevel. The Failed lines below
  # appear when sshd actually checks a password (password auth
  # enabled, or older OpenSSH that logged them pre-auth). The hub
  # parser files them under ssh_failed-auth. A failed publickey
  # attempt logs "Failed publickey ..." and then the same preauth
  # close line; the close line carries no source-method proof, so
  # it must never ban on its own. Only an attempt that actually
  # sends password or keyboard-interactive gets a first-hit ban.
  # Same filter as ssh-password: the two names stay separate so
  # existing decisions and docs keep one name per profile era.
  sshPasswordTryScenario = sshPasswordScenario // {
    name = "bunker-mode/ssh-password-try";
    description = "Ban first password attempt against keys-only sshd (Failed password/invalid user line, 24h)";
  };

  # Capacity is one below the ban count: a leaky bucket overflows
  # when a new event pours into a full bucket (pkg/leakybucket
  # README, v1.8.2), so capacity 4 bans on the fifth failure.
  sshPubkeyScenario = {
    type = "leaky";
    name = "bunker-mode/ssh-pubkey-failures";
    description = "Ban repeated failed public-key attempts (5 in 10m)";
    filter = "evt.Meta.log_type == 'ssh_failed-auth' && evt.Parsed.sshd_auth_type == 'publickey'";
    groupby = "evt.Meta.source_ip";
    capacity = 4;
    leakspeed = "10m";
  };

  sshPasswordProfile = {
    name = "bunker-mode-ssh-password";
    filters = [ "Alert.GetScenario() in ['bunker-mode/ssh-password', 'bunker-mode/ssh-password-try', 'bunker-mode/ssh-pubkey-failures']" ];
    decisions = [
      {
        type = "ban";
        duration = "24h";
      }
    ];
    on_success = "break";
  };

  httpRejectProfile = {
    name = "bunker-mode-http-rejections";
    filters = [ "Alert.Remediation == true && Alert.GetScope() == 'Ip' && Alert.GetScenario() == 'bunker-mode/http-rejections'" ];
    decisions = [
      {
        type = "ban";
        duration = cfg.httpRejectBan.duration;
      }
    ];
    on_success = "break";
  };

  defaultHost444Vhosts = lib.optionalAttrs cfg.defaultHost444 {
    ":80" = {
      extraConfig = ''
        header -Server
        header X-Bunker-Default-Host "default-host"
        abort
        log {
          output file ${caddyAccessLog} {
            mode 0644
          }
          format json
        }
      '';
    };
    ":443" = {
      extraConfig = ''
        tls internal
        header -Server
        header X-Bunker-Default-Host "default-host"
        abort
        log {
          output file ${caddyAccessLog} {
            mode 0644
          }
          format json
        }
      '';
    };
  };
  # The UA fetch also feeds the CrowdSec bad-user-agent scenario, so
  # it runs whenever CrowdSec is on even without a web server guard.

  # Runtime updater. For every list it fetches <list>.nft from the
  # configured base URL, falling back to <list>.txt (converted to an
  # elements line) when no .nft file exists. The fetched file is
  # checked with `nft -c -f`, stored as the last good copy under
  # /var/lib/bunker-mode, and its elements are loaded with one
  # `nft -f` transaction per set (flush set + add elements). Any
  # failure aborts the service without touching the loaded sets.
  # Published .nft files define sets <nft-set>_4/_6 (see config.toml
  # nft_set); the module maps list -> set prefix for the shipped
  # lists (blocklist, blocklist-expanded, scanners) and falls back
  # to them, then to the module prefix. Lists outside that map are
  # served from .txt only. The last good copy is replaced only after
  # both family sets load, and a list with no elements in either
  # family is refused.
  publishedSetPrefix =
    name:
    {
      "blocklist" = "blocklist";
      "blocklist-expanded" = "blocklist_expanded";
      "scanners" = "scanners";
    }
    .${name} or (sanitize name);

  # List labels file: published alongside the lists as
  # list-labels.nft with one <counter>_4/_6 set pair per label (see
  # blocklist.py). The updater fills this host's label sets from it
  # after the aggregate lists load; a label the file no longer
  # carries flushes empty, so a stale label never keeps dropping
  # under a dead counter.
  labelsFile = "list-labels.nft";
  loadLabelsScript = lib.optionalString cfg.labelsSplit ''
    load_labels() {
      file="$state_dir/${labelsFile}"
      if [ ! -f "$file" ]; then
        echo "bunker-mode: no persisted ${labelsFile}; label sets stay empty" >&2
        return 0
      fi
      if ! nft -c -f "$file" 2>/tmp/bunker-mode-labels-error.$$; then
        echo "bunker-mode: $file failed nft -c validation:" >&2
        cat /tmp/bunker-mode-labels-error.$$ >&2
        rm -f /tmp/bunker-mode-labels-error.$$
        return 1
      fi
      rm -f /tmp/bunker-mode-labels-error.$$
      ${lib.concatMapStringsSep "\n" (name: ''
        tx=$(mktemp)
        {
          echo "flush set netdev ${netdevTable} ${name}_4"
          echo "flush set inet bunker_mode ${name}_inet_4"
          if elems=$(extract_set "$file" "${name}_4"); then
            if [ -n "$elems" ]; then
              echo "add element netdev ${netdevTable} ${name}_4 { $elems }"
              echo "add element inet bunker_mode ${name}_inet_4 { $elems }"
            fi
          fi
          echo "flush set netdev ${netdevTable} ${name}_6"
          echo "flush set inet bunker_mode ${name}_inet_6"
          if elems=$(extract_set "$file" "${name}_6"); then
            if [ -n "$elems" ]; then
              echo "add element netdev ${netdevTable} ${name}_6 { $elems }"
              echo "add element inet bunker_mode ${name}_inet_6 { $elems }"
            fi
          fi
        } > "$tx"
        if ! nft -c -f "$tx" 2>/tmp/bunker-mode-labels-error.$$; then
          echo "bunker-mode: generated transaction for ${name} failed nft -c validation:" >&2
          cat /tmp/bunker-mode-labels-error.$$ >&2
          rm -f "$tx" /tmp/bunker-mode-labels-error.$$
          return 1
        fi
        rm -f /tmp/bunker-mode-labels-error.$$
        if ! nft -f "$tx" 2>/tmp/bunker-mode-labels-error.$$; then
          echo "bunker-mode: loading ${name} in one transaction failed:" >&2
          cat /tmp/bunker-mode-labels-error.$$ >&2
          rm -f "$tx" /tmp/bunker-mode-labels-error.$$
          return 1
        fi
        rm -f "$tx" /tmp/bunker-mode-labels-error.$$
      '') orderedLabels}
      return 0
    }
  '';

  updateScript = pkgs.writeShellApplication {
    name = "bunker-mode-update";
    runtimeInputs = [
      pkgs.curl
      pkgs.nftables
      pkgs.gawk
    ];
    text = ''
      set -u

      base_url=${lib.escapeShellArg cfg.listsUrl}
      state_dir=${stateDir}
      fail=0
      ${loadLabelsScript}

      # Extract the elements of one set ("<prefix>_4" or "_6") from a
      # published .nft file. Prints the element list without braces.
      # Exit status distinguishes "set found, empty" (0, no output)
      # from "set not found" (1, no output).
      extract_set() {
        file=$1
        setname=$2
        awk -v setname="$setname" '
          $0 ~ "set " setname " \\{" {found=1; inset=1}
          inset && /elements =/ {
            sub(/^.*elements = \{ /, "")
            sub(/ \}.*$/, "")
            print
            exited=1
            exit
          }
          END { if (!exited && !found) exit 1 }
        ' "$file"
      }

      # Build a temporary elements file for one set from a .txt list:
      # one CIDR per line, comments and blanks ignored, split by family.
      txt_elements() {
        file=$1
        fam=$2
        awk -v fam="$fam" '
          /^[[:space:]]*(#|$)/ { next }
          {
            split($0, a, /[[:space:]]+/)
            tok = a[1]
            is6 = (tok ~ /:/)
            if (fam == "6" && is6) print tok
            if (fam == "4" && !is6) print tok
          }
        ' "$file" | paste -sd "," -
      }

      load_list() {
        list=$1
        setprefix=$2
        pubprefix=$3
        mkdir -p "$state_dir/etag"

        # Conditional fetch: send the stored ETag for each URL shape
        # and treat a 304 as "unchanged", keeping the last good copy
        # loaded. The ETag is persisted only after the new copy is
        # validated and loaded, so a bad publish is refetched, not
        # skipped as unchanged.
        etag_nft="$state_dir/etag/$list.nft.etag"
        etag_txt="$state_dir/etag/$list.txt.etag"
        new_etag_nft=""
        new_etag_txt=""
        tmptxt=""

        # Try the .nft file first, then the .txt file. A bash array
        # keeps the If-None-Match header value in one word.
        tmpnft=$(mktemp)
        hdr=$(mktemp)
        curlargs=()
        if [ -s "$etag_nft" ]; then
          curlargs+=( -H "If-None-Match: $(cat "$etag_nft")" )
        fi
        code=$(curl -sSL ${curlProtoArgs} --retry 3 --connect-timeout 15 --max-time 120 \
            -D "$hdr" -o "$tmpnft" -w '%{http_code}' \
            "''${curlargs[@]}" \
            "$base_url/$list.nft") || code=000
        new_etag_nft=$(awk 'BEGIN{IGNORECASE=1} /^etag:/ { sub(/^[^:]*:[[:space:]]*/, ""); sub(/\r$/, ""); print; exit }' "$hdr" 2>/dev/null || true)
        if [ "$code" = 200 ]; then
          kind=nft
        elif [ "$code" = 304 ]; then
          kind=nft-unchanged
        else
          kind=nft-miss
        fi
        rm -f "$hdr"

        if [ "$kind" = nft-unchanged ]; then
          echo "bunker-mode: $list unchanged (304)"
          return 0
        fi

        if [ "$kind" = nft ]; then
          # Validate the published file as-is, then keep it as the
          # last good copy.
          if ! nft -c -f "$tmpnft" 2>/tmp/bunker-mode-nft-error.$$; then
            echo "bunker-mode: $list.nft failed nft -c -f validation:" >&2
            cat /tmp/bunker-mode-nft-error.$$ >&2
            rm -f "$tmpnft" /tmp/bunker-mode-nft-error.$$
            return 1
          fi
          rm -f /tmp/bunker-mode-nft-error.$$
        else
          rm -f "$tmpnft"
          tmptxt=$(mktemp)
          new_etag_txt=""
          hdr=$(mktemp)
          curlargs=()
          if [ -s "$etag_txt" ]; then
            curlargs+=( -H "If-None-Match: $(cat "$etag_txt")" )
          fi
          code=$(curl -sSL ${curlProtoArgs} --retry 3 --connect-timeout 15 --max-time 120 \
              -D "$hdr" -o "$tmptxt" -w '%{http_code}' \
              "''${curlargs[@]}" \
              "$base_url/$list.txt") || code=000
          new_etag_txt=$(awk 'BEGIN{IGNORECASE=1} /^etag:/ { sub(/^[^:]*:[[:space:]]*/, ""); sub(/\r$/, ""); print; exit }' "$hdr" 2>/dev/null || true)
          if [ "$code" = 304 ]; then
            echo "bunker-mode: $list unchanged (304)"
            rm -f "$hdr" "$tmptxt"
            return 0
          fi
          rm -f "$hdr"
          if [ "$code" != 200 ]; then
            echo "bunker-mode: cannot fetch $list.nft or $list.txt from $base_url" >&2
            rm -f "$tmptxt"
            return 1
          fi
          # Convert the .txt copy into the same elements form.
          tmpnft=$(mktemp)
          {
            echo "table inet bunker_mode_pub {"
            echo "    set ''${pubprefix}_4 {"
            echo "        type ipv4_addr"
            echo "        flags interval"
            e4=$(txt_elements "$tmptxt" 4)
            if [ -n "$e4" ]; then echo "        elements = { $e4 }"; fi
            echo "    }"
            echo "    set ''${pubprefix}_6 {"
            echo "        type ipv6_addr"
            echo "        flags interval"
            e6=$(txt_elements "$tmptxt" 6)
            if [ -n "$e6" ]; then echo "        elements = { $e6 }"; fi
            echo "    }"
            echo "}"
          } > "$tmpnft"
          if ! nft -c -f "$tmpnft" 2>/tmp/bunker-mode-nft-error.$$; then
            echo "bunker-mode: generated $list rules from .txt failed nft -c -f validation:" >&2
            cat /tmp/bunker-mode-nft-error.$$ >&2
            rm -f "$tmpnft" /tmp/bunker-mode-nft-error.$$
            return 1
          fi
          rm -f /tmp/bunker-mode-nft-error.$$
        fi

        # Build one file covering both tables and both families:
        # flush + add elements per set. The file is validated whole
        # with nft -c before anything applies, so a malformed list
        # leaves every set untouched; the apply itself runs command
        # by command. Refuse to flush
        # when the published list has no elements at all: an empty
        # publish would fail open. A set that is present but empty
        # is valid for one family only.
        e4=""
        e6=""
        if elems=$(extract_set "$tmpnft" "''${pubprefix}_4"); then
          e4=$elems
        elif elems=$(extract_set "$tmpnft" "''${setprefix}_4"); then
          e4=$elems
        else
          echo "bunker-mode: $list set ''${pubprefix}_4 not found in published file" >&2
          rm -f "$tmpnft"
          [ "$kind" != nft ] && [ -n "$tmptxt" ] && rm -f "$tmptxt"
          return 1
        fi
        if elems=$(extract_set "$tmpnft" "''${pubprefix}_6"); then
          e6=$elems
        elif elems=$(extract_set "$tmpnft" "''${setprefix}_6"); then
          e6=$elems
        else
          echo "bunker-mode: $list set ''${pubprefix}_6 not found in published file" >&2
          rm -f "$tmpnft"
          [ "$kind" != nft ] && [ -n "$tmptxt" ] && rm -f "$tmptxt"
          return 1
        fi
        if [ -z "$e4" ] && [ -z "$e6" ]; then
          echo "bunker-mode: $list has 0 prefixes in both families; refusing to publish an empty list" >&2
          rm -f "$tmpnft"
          [ "$kind" != nft ] && [ -n "$tmptxt" ] && rm -f "$tmptxt"
          return 1
        fi
        tx=$(mktemp)
        {
          echo "flush set netdev ${netdevTable} ''${setprefix}_4"
          if [ -n "$e4" ]; then
            echo "add element netdev ${netdevTable} ''${setprefix}_4 { $e4 }"
          fi
          echo "flush set netdev ${netdevTable} ''${setprefix}_6"
          if [ -n "$e6" ]; then
            echo "add element netdev ${netdevTable} ''${setprefix}_6 { $e6 }"
          fi
          echo "flush set inet bunker_mode ''${setprefix}_inet_4"
          if [ -n "$e4" ]; then
            echo "add element inet bunker_mode ''${setprefix}_inet_4 { $e4 }"
          fi
          echo "flush set inet bunker_mode ''${setprefix}_inet_6"
          if [ -n "$e6" ]; then
            echo "add element inet bunker_mode ''${setprefix}_inet_6 { $e6 }"
          fi
          ${lib.optionalString (extraV4 != [ ]) ''
            echo "flush set netdev ${netdevTable} extra_4"
            echo "flush set inet bunker_mode extra_inet_4"
            echo "add element netdev ${netdevTable} extra_4 { ${lib.concatStringsSep ", " extraV4} }"
            echo "add element inet bunker_mode extra_inet_4 { ${lib.concatStringsSep ", " extraV4} }"
          ''}
          ${lib.optionalString (extraV6 != [ ]) ''
            echo "flush set netdev ${netdevTable} extra_6"
            echo "flush set inet bunker_mode extra_inet_6"
            echo "add element netdev ${netdevTable} extra_6 { ${lib.concatStringsSep ", " extraV6} }"
            echo "add element inet bunker_mode extra_inet_6 { ${lib.concatStringsSep ", " extraV6} }"
          ''}
        } > "$tx"
        if ! nft -c -f "$tx" 2>/tmp/bunker-mode-nft-error.$$; then
          echo "bunker-mode: generated transaction for $list failed nft -c validation:" >&2
          cat /tmp/bunker-mode-nft-error.$$ >&2
          rm -f "$tx" "$tmpnft" /tmp/bunker-mode-nft-error.$$
          [ "$kind" != nft ] && [ -n "$tmptxt" ] && rm -f "$tmptxt"
          return 1
        fi
        rm -f /tmp/bunker-mode-nft-error.$$
        if ! nft -f "$tx" 2>/tmp/bunker-mode-nft-error.$$; then
          echo "bunker-mode: loading $list in one transaction failed:" >&2
          cat /tmp/bunker-mode-nft-error.$$ >&2
          rm -f "$tx" "$tmpnft" /tmp/bunker-mode-nft-error.$$
          [ "$kind" != nft ] && [ -n "$tmptxt" ] && rm -f "$tmptxt"
          return 1
        fi
        rm -f "$tx" /tmp/bunker-mode-nft-error.$$
        # Both families loaded. Only now replace the last good copy
        # and persist the ETag that names it.
        if [ "$kind" = nft ]; then
          cp "$tmpnft" "$state_dir/$list.nft"
          if [ -n "$new_etag_nft" ]; then printf '%s\n' "$new_etag_nft" > "$etag_nft"; fi
        else
          cp "$tmptxt" "$state_dir/$list.txt"
          if [ -n "$new_etag_txt" ]; then printf '%s\n' "$new_etag_txt" > "$etag_txt"; fi
          rm -f "$tmptxt"
        fi
        rm -f "$tmpnft"
        echo "bunker-mode: $list updated"
      }

      ${lib.concatMapStringsSep "\n" (name: ''
        load_list ${lib.escapeShellArg name} ${lib.escapeShellArg (sanitize name)} ${lib.escapeShellArg (publishedSetPrefix name)} || fail=1
      '') enabledLists}

      ${lib.optionalString cfg.labelsSplit ''
        # offensive.agency labels: one conditional fetch, validated
        # like the lists; a failed fetch keeps the loaded
        # label sets and fails the unit. A 404 leaves the persisted
        # copy (if any) in place; with no copy the label sets stay
        # empty and the aggregate drops still apply.
        labels_tmp=$(mktemp)
        labels_hdr=$(mktemp)
        labels_code=$(curl -sSL ${curlProtoArgs} --retry 3 --connect-timeout 15 --max-time 120 -D "$labels_hdr" -o "$labels_tmp" -w '%{http_code}' "$base_url/${labelsFile}") || labels_code=000
        if [ "$labels_code" = 200 ]; then
          if nft -c -f "$labels_tmp" 2>/tmp/bunker-mode-nft-error.$$; then
            cp "$labels_tmp" "$state_dir/${labelsFile}"
            labels_etag=$(awk 'BEGIN{IGNORECASE=1} /^etag:/ { sub(/^[^:]*:[[:space:]]*/, ""); sub(/\\r$/, ""); print; exit }' "$labels_hdr" 2>/dev/null || true)
            if [ -n "$labels_etag" ]; then printf '%s\\n' "$labels_etag" > "$state_dir/etag/${labelsFile}.etag"; fi
          else
            echo "bunker-mode: ${labelsFile} failed nft -c -f validation:" >&2
            cat /tmp/bunker-mode-nft-error.$$ >&2
            fail=1
          fi
        elif [ "$labels_code" != 404 ]; then
          echo "bunker-mode: cannot fetch ${labelsFile} from $base_url (HTTP $labels_code); keeping last good copy" >&2
          fail=1
        fi
        rm -f "$labels_tmp" "$labels_hdr" /tmp/bunker-mode-nft-error.$$
        load_labels || fail=1
      ''}

      exit $fail
    '';
  };

  # Boot loader: loads the last good copies from /var/lib/bunker-mode
  # into the (empty) boot sets, before network-online. With no
  # persisted copy it succeeds silently and the hourly timer fills
  # the sets on its first run.
  # Warn-only open-port check: any non-loopback TCP listener the
  # rendered open set does not cover will be synproxied and
  # counted as a closed port. Runs after network-online and the
  # nftables load; never fails boot (exit 0 always).
  openPortScript = pkgs.writeShellApplication {
    name = "bunker-mode-openport-check";
    runtimeInputs = [
      pkgs.iproute2
      pkgs.gawk
    ];
    text = ''
      set -u
      open_csv=", ${openTCPText}, "
      # One warning per port: a listener bound to several
      # addresses must not spam the journal. ss prints one
      # row per address; dedupe by port in a file (the loop
      # is fed through a pipe so it runs in a subshell and a
      # shell variable would reset per row).
      warned_file=$(mktemp)
      trap 'rm -f "$warned_file" "$warned_file.rows"' EXIT
      : > "$warned_file"
      # ss column shape: state recv-q send-q local:port ...
      # Local is the first numeric addr:port token (the peer
      # 0.0.0.0:* is later and carries no digits). Read the
      # rows with a here-string, not a pipe: the piped while
      # runs in a subshell, so `$warned_file` written inside
      # never persists and the subshell also loses the
      # trap'd cleanup file on some shells. A redirect keeps
      # one shell for the whole loop. Rows go through awk
      # only for the local token; grep is not in runtimeInputs.
      ss -Htln > "$warned_file.rows"
      while read -r rest; do
        local_addr=$(echo "$rest" | awk '{for(i=1;i<=NF;i++) if ($i ~ /^[A-Za-z0-9_.:\[\]%*-]+:[0-9]+$/) {print $i; exit}}')
        [ -n "$local_addr" ] || continue
        # Skip rows ss printed without a concrete port
        # (wildcard *): only a numeric port warns. The last
        # token is the peer address (0.0.0.0:*), so only the
        # FIRST colon token is the local address.
        case "$local_addr" in
          *[!0-9]) continue ;;
        esac
        addr=''${local_addr%:*}
        port=''${local_addr##*:}
        case "$addr" in
          127.0.0.1|::1|\[::1\]) continue ;;
        esac
        # Membership in the comma-joined open set. Testing
        # the space-joined "$open" string substring-matches
        # every port (e.g. " 22" appears in " 2200"), which
        # silently suppresses every warning.
        case "$open_csv" in
          *", $port,"*) continue ;;
        esac
        if awk -v p="$port" '$0 == p {found=1} END {exit !found}' "$warned_file" 2>/dev/null; then
          :
        else
          echo "$port" >> "$warned_file"
          echo "bunker-mode-openport-check: WARNING port $port ($local_addr) is not in the rendered open set and will be treated as closed; add it to services.bunker-mode.scanDetect.extraOpenPorts" >&2
        fi
      done < "$warned_file.rows"
      exit 0
    '';
  };

  bootScript = pkgs.writeShellApplication {
    name = "bunker-mode-boot";
    runtimeInputs = [
      pkgs.nftables
      pkgs.gawk
    ];
    text = ''
      set -u
      state_dir=${stateDir}

      # Same distinction as the updater: "set found, empty" (0, no
      # output) versus "set not found" (1, no output).
      extract_set() {
        file=$1
        setname=$2
        awk -v setname="$setname" '
          $0 ~ "set " setname " \\{" {found=1; inset=1}
          inset && /elements =/ {
            sub(/^.*elements = \{ /, "")
            sub(/ \}.*$/, "")
            print
            exited=1
            exit
          }
          END { if (!exited && !found) exit 1 }
        ' "$file"
      }

      txt_elements() {
        file=$1
        fam=$2
        awk -v fam="$fam" '
          /^[[:space:]]*(#|$)/ { next }
          {
            split($0, a, /[[:space:]]+/)
            tok = a[1]
            is6 = (tok ~ /:/)
            if (fam == "6" && is6) print tok
            if (fam == "4" && !is6) print tok
          }
        ' "$file" | paste -sd "," -
      }

      fail=0
      load_file() {
        list=$1
        tbl=$2
        setprefix=$3
        pubprefix=$4
        file=$5
        generated=""
        # Fall back to the .txt copy when no .nft copy is persisted:
        # convert it to the elements form first.
        if [ ! -f "$file" ]; then
          txtfile="$state_dir/$list.txt"
          [ -f "$txtfile" ] || return 0
          file=$(mktemp)
          generated=1
          {
            echo "table inet bunker_mode_pub {"
            echo "    set ''${pubprefix}_4 {"
            echo "        type ipv4_addr"
            echo "        flags interval"
            e4=$(txt_elements "$txtfile" 4)
            if [ -n "$e4" ]; then echo "        elements = { $e4 }"; fi
            echo "    }"
            echo "    set ''${pubprefix}_6 {"
            echo "        type ipv6_addr"
            echo "        flags interval"
            e6=$(txt_elements "$txtfile" 6)
            if [ -n "$e6" ]; then echo "        elements = { $e6 }"; fi
            echo "    }"
            echo "}"
          } > "$file"
        fi
        # A persisted file exists. Validate it before touching any set,
        # and fail the unit if it does not load.
        if ! nft -c -f "$file" 2>/tmp/bunker-mode-boot-nft-error.$$; then
          echo "bunker-mode: persisted $list file $file failed nft -c validation:" >&2
          cat /tmp/bunker-mode-boot-nft-error.$$ >&2
          rm -f /tmp/bunker-mode-boot-nft-error.$$
          [ -n "$generated" ] && rm -f "$file"
          return 1
        fi
        rm -f /tmp/bunker-mode-boot-nft-error.$$
        for fam in 4 6; do
          if elems=$(extract_set "$file" "''${pubprefix}_$fam"); then
            :
          elif elems=$(extract_set "$file" "''${setprefix}_$fam"); then
            :
          else
            echo "bunker-mode: persisted $list file $file has no set ''${pubprefix}_$fam" >&2
            [ -n "$generated" ] && rm -f "$file"
            return 1
          fi
          tx=$(mktemp)
          {
            # The family argument ($tbl) is not the table name: the
            # netdev pass loads into bunker_mode_netdev, the inet
            # pass into bunker_mode. Passing the family through as
            # the table emitted "flush set netdev bunker_mode ...",
            # which nft rejects, so no seeded set ever loaded.
            if [ "$tbl" = "${netdevTable}" ]; then
              echo "flush set netdev ${netdevTable} ''${setprefix}_$fam"
              if [ -n "$elems" ]; then
                echo "add element netdev ${netdevTable} ''${setprefix}_$fam { $elems }"
              fi
            else
              echo "flush set inet bunker_mode ''${setprefix}_$fam"
              if [ -n "$elems" ]; then
                echo "add element inet bunker_mode ''${setprefix}_$fam { $elems }"
              fi
            fi
          } > "$tx"
          if ! nft -f "$tx" 2>/tmp/bunker-mode-boot-nft-error.$$; then
            echo "bunker-mode: boot load of $list set ''${setprefix}_$fam failed:" >&2
            cat /tmp/bunker-mode-boot-nft-error.$$ >&2
            rm -f /tmp/bunker-mode-boot-nft-error.$$ "$tx"
            [ -n "$generated" ] && rm -f "$file"
            return 1
          fi
          rm -f /tmp/bunker-mode-boot-nft-error.$$ "$tx"
        done
        [ -n "$generated" ] && rm -f "$file"
        return 0
      }

      ${lib.concatMapStringsSep "\n" (name: ''
        load_file ${lib.escapeShellArg name} ${lib.escapeShellArg netdevTable} ${lib.escapeShellArg (sanitize name)} ${lib.escapeShellArg (publishedSetPrefix name)} "$state_dir/${name}.nft" || fail=1
        load_file ${lib.escapeShellArg name} inet ${lib.escapeShellArg ((sanitize name) + "_inet")} ${lib.escapeShellArg (publishedSetPrefix name)} "$state_dir/${name}.nft" || fail=1
      '') enabledLists}
      ${lib.optionalString cfg.labelsSplit ''
        # offensive.agency label sets from the persisted labels file:
        # a missing set name flushes empty (that label folded away),
        # same as the updater.
        labels_file="$state_dir/${labelsFile}"
        if [ -f "$labels_file" ]; then
          if nft -c -f "$labels_file" 2>/tmp/bunker-mode-boot-nft-error.$$; then
            ${lib.concatMapStringsSep "\n" (name: ''
              for fam in 4 6; do
                elems=""
                if got=$(extract_set "$labels_file" "${name}_$fam"); then elems=$got; fi
                tx=$(mktemp)
                {
                  echo "flush set netdev ${netdevTable} ${name}_$fam"
                  echo "flush set inet bunker_mode ${name}_inet_$fam"
                  if [ -n "$elems" ]; then
                    echo "add element netdev ${netdevTable} ${name}_$fam { $elems }"
                    echo "add element inet bunker_mode ${name}_inet_$fam { $elems }"
                  fi
                } > "$tx"
                if ! nft -f "$tx" 2>/tmp/bunker-mode-boot-nft-error.$$; then
                  echo "bunker-mode: boot load of ${name}_$fam failed:" >&2
                  cat /tmp/bunker-mode-boot-nft-error.$$ >&2
                  fail=1
                fi
                rm -f /tmp/bunker-mode-boot-nft-error.$$ "$tx"
              done
            '') orderedLabels}
          else
            echo "bunker-mode: persisted ${labelsFile} failed nft -c validation:" >&2
            cat /tmp/bunker-mode-boot-nft-error.$$ >&2
            rm -f /tmp/bunker-mode-boot-nft-error.$$
            fail=1
          fi
          rm -f /tmp/bunker-mode-boot-nft-error.$$
        fi
      ''}
      ${lib.optionalString (cfg.extraCidrs != [ ]) ''
        # Operator extra CIDRs: baked at eval time. Allowlist
        # semantics match the published lists: ingress accept
        # rules run first, so allowlisted sources pass.
        tx=$(mktemp)
        {
          echo "flush set netdev ${netdevTable} extra_4"
          echo "flush set netdev ${netdevTable} extra_6"
          echo "flush set inet bunker_mode extra_inet_4"
          echo "flush set inet bunker_mode extra_inet_6"
          ${lib.optionalString (extraV4 != [ ]) ''
            echo "add element netdev ${netdevTable} extra_4 { ${lib.concatStringsSep ", " extraV4} }"
            echo "add element inet bunker_mode extra_inet_4 { ${lib.concatStringsSep ", " extraV4} }"
          ''}
          ${lib.optionalString (extraV6 != [ ]) ''
            echo "add element netdev ${netdevTable} extra_6 { ${lib.concatStringsSep ", " extraV6} }"
            echo "add element inet bunker_mode extra_inet_6 { ${lib.concatStringsSep ", " extraV6} }"
          ''}
        } > "$tx"
        if ! nft -f "$tx" 2>/tmp/bunker-mode-boot-nft-error.$$; then
          echo "bunker-mode: boot load of extra CIDRs failed:" >&2
          cat /tmp/bunker-mode-boot-nft-error.$$ >&2
          rm -f /tmp/bunker-mode-boot-nft-error.$$ "$tx"
          fail=1
        else
          rm -f /tmp/bunker-mode-boot-nft-error.$$ "$tx"
        fi
      ''}

      exit $fail
    '';
  };

  # UA and SSH refresh: fetch ua-offensive.nginx/.txt/.regex and the
  # SSH banner list, regenerate the CrowdSec data files and the
  # Caddy bad-UA snippet, then reload the web servers (and CrowdSec
  # scenarios read the data files by path, so a reload picks them
  # up; the scenarios use RegexpInFile over the fetched regex).
  # Failure keeps the last good copies and fails the unit visibly.
  uaFetchScript = pkgs.writeShellApplication {
    name = "bunker-mode-ua-fetch";
    runtimeInputs = [
      pkgs.curl
      pkgs.python3
      pkgs.systemd
    ];
    text = ''
      set -u
      base_url=${lib.escapeShellArg cfg.listsUrl}
      state_dir=${stateDir}
      mkdir -p "$state_dir" "$state_dir/crowdsec-data"
      fail=0
      fetch() {
        tmpf=$(mktemp)
        if ! curl -fsSL ${curlProtoArgs} --retry 3 --connect-timeout 15 --max-time 120 -o "$tmpf" "$base_url/$2"; then
          rm -f "$tmpf"; return 1
        fi
        mv "$tmpf" "$1"
      }
      tmp=$(mktemp)
      if fetch "$tmp" ua-offensive.nginx; then
        cp "$tmp" "$state_dir/ua-offensive.nginx"
      else
        echo "bunker-mode: cannot fetch ua-offensive.nginx from $base_url" >&2
        fail=1
      fi
      rm -f "$tmp"
      fetch "$state_dir/ua-offensive.txt" ua-offensive.txt || fail=1
      if fetch "$state_dir/crowdsec-data/ua-offensive.regex" ua-offensive.regex; then
        : # Copied into CrowdSec's data dir below, after extra merges.
      else
        echo "bunker-mode: cannot fetch ua-offensive.regex" >&2
        fail=1
      fi
      ${lib.optionalString cfg.ssh.enable ''
        ssh_fetched=0
        if fetch "$state_dir/${cfg.ssh.list}.txt" ${lib.escapeShellArg "${cfg.ssh.list}.txt"}; then
          # CrowdSec scenario data: one pattern per line (RegexpInFile
          # reads the file as regular expressions, one per line).
          # Read by the extraSshBanners merge below when set.
          # shellcheck disable=SC2034
          cp "$state_dir/${cfg.ssh.list}.txt" "$state_dir/crowdsec-data/${cfg.ssh.list}.regex" && ssh_fetched=1
        else
          echo "bunker-mode: cannot fetch ${cfg.ssh.list}.txt" >&2
          fail=1
        fi
      ''}
      ${lib.optionalString (cfg.extraUserAgents != [ ]) ''
        # Operator extra UA patterns (extraUserAgents): appended to
        # the fetched list as escaped literals, so the Caddy snippet
        # and the CrowdSec RegexpInFile data both match them.
        python3 - "$state_dir/crowdsec-data/ua-offensive.regex" ${lib.escapeShellArg "${extraUaFile}"} <<'PYEOF'
      import re, sys
      dst, extra = sys.argv[1], sys.argv[2]
      body = open(dst, encoding="utf-8").read().strip()
      m = re.match(r"^\(\?i:(.*)\)$", body, re.S)
      inner = m.group(1) if m else body
      pats = []
      for line in open(extra, encoding="utf-8"):
          p = line.strip()
          if p:
              pats.append(re.escape(p))
      if pats:
          parts = [inner] if inner else []
          parts += pats
          joined = "|".join(parts)
          open(dst, "w", encoding="utf-8").write(f"(?i:{joined})\n")
      PYEOF
        # Keep the txt copy in step for operators debugging locally.
        cat ${lib.escapeShellArg "${extraUaFile}"} >> "$state_dir/ua-offensive.txt" || fail=1
      ''}
      ${lib.optionalString (cfg.extraSshBanners != [ ]) ''
        # Operator extra SSH banners (extraSshBanners): merged
        # into the SSH data file. When ssh.enable is on, the
        # fetched copy written above is the base. When only extras
        # are set, the fetch is skipped, so rebuild the data file
        # from the extras alone; never append to last run's file.
        ${if cfg.ssh.enable then ''
        if [ "''${ssh_fetched:-0}" = 1 ]; then
          cat ${lib.escapeShellArg "${extraSshFile}"} >> "$state_dir/crowdsec-data/${cfg.ssh.list}.regex" || fail=1
        else
          cat ${lib.escapeShellArg "${extraSshFile}"} > "$state_dir/crowdsec-data/${cfg.ssh.list}.regex" || fail=1
        fi
        '' else ''
        cat ${lib.escapeShellArg "${extraSshFile}"} > "$state_dir/crowdsec-data/${cfg.ssh.list}.regex" || fail=1
        ''}
      ''}
      ${lib.optionalString crowdsecEnabled ''
        # CrowdSec resolves RegexpInFile(name) against its own data
        # directory, not the source_url path. Install the merged
        # data files there before the reload below.
        mkdir -p /var/lib/crowdsec/data
        install -m 0644 -o ${config.services.crowdsec.user} -g ${config.services.crowdsec.group} "$state_dir/crowdsec-data/ua-offensive.regex" /var/lib/crowdsec/data/ua-offensive.regex
        ${lib.optionalString (cfg.ssh.enable || cfg.extraSshBanners != [ ]) ''
          install -m 0644 -o ${config.services.crowdsec.user} -g ${config.services.crowdsec.group} "$state_dir/crowdsec-data/${cfg.ssh.list}.regex" "/var/lib/crowdsec/data/${cfg.ssh.list}.regex"
        ''}
      ''}
      ${lib.optionalString cfg.caddy.enable ''
        # Caddy bad-UA snippet. ua-offensive.regex is one big
        # case-insensitive alternation; Caddy header_regexp takes a
        # RE2 pattern. Split the alternation at top-level "|" so no
        # single matcher is huge, keep the (?i:) scope per chunk,
        # and let the snippet define one matcher per chunk plus a
        # combined matcher OR expressions cannot be nested in one
        # @matcher name, so emit one named matcher per chunk and a
        # respond block per chunk. RE2 has no lookahead; the
        # published regex uses only alternation and escaped
        # literals, which RE2 accepts.
        python3 - "$state_dir/crowdsec-data/ua-offensive.regex" "$state_dir/bunker-mode-bad-ua.caddy" <<'PYEOF'
      import re, sys
      src, dst = sys.argv[1], sys.argv[2]
      body = open(src, encoding="utf-8").read().strip()
      # Strip the outer (?i:...) wrapper; re-add per chunk.
      m = re.match(r"^\(\?i:(.*)\)$", body, re.S)
      inner = m.group(1) if m else body
      # Split on top-level | (depth 0, not escaped).
      parts, depth, cur, esc = [], 0, "", False
      for ch in inner:
          if esc:
              cur += ch; esc = False; continue
          if ch == "\\":
              cur += ch; esc = True; continue
          if ch == "(": depth += 1
          elif ch == ")": depth -= 1
          if ch == "|" and depth == 0:
              parts.append(cur); cur = ""; continue
          cur += ch
      if cur: parts.append(cur)
      # Chunk to <= 4000 chars per matcher.
      chunks, buf = [], ""
      for p in parts:
          if buf and len(buf) + 1 + len(p) > 4000:
              chunks.append(buf); buf = p
          else:
              buf = (buf + "|" + p) if buf else p
      if buf: chunks.append(buf)
      lines = [
          "# Generated by bunker-mode: bad User-Agent matchers.",
          "# Source: ua-offensive.regex. Do not edit.",
      ]
      for i, c in enumerate(chunks):
          lines.append(f"@bunker_bad_ua_{i} header_regexp User-Agent (?i:{c})")
      for i in range(len(chunks)):
          if ${if honeypotEnabled then "True" else "False"}:
              lines.extend([
                  f"handle @bunker_bad_ua_{i} {{",
                  "  header -X-Bunker-Mode-Internal*",
                  f"  reverse_proxy ${honeypotUpstream} {{",
                  "    header_up X-Forwarded-For {remote_host}",
                  "    header_up -X-Bunker-Mode-Internal*",
                  "  }",
                  "}",
              ])
          else:
              lines.extend([
                  f"handle @bunker_bad_ua_{i} {{",
                  "  abort",
                  "}",
              ])
      open(dst, "w", encoding="utf-8").write("\n".join(lines) + "\n")
      PYEOF
      ''}
      if [ "$fail" = 0 ]; then
        ${lib.optionalString cfg.nginx.enable "systemctl reload nginx || true"}
        ${lib.optionalString cfg.caddy.enable "systemctl reload caddy || true"}
        ${lib.optionalString crowdsecEnabled "systemctl reload crowdsec.service || true"}
      fi
      exit $fail
    '';
  };

  # CrowdSec custom SSH banner parser. OpenSSH at LogLevel DEBUG1
  # logs: "Remote protocol version 2.0, remote software version
  # SSH-2.0-ZGrab ..." (debug() in kex.c, SYSLOG_LEVEL_DEBUG1).
  # The hub sshd-logs parser has no remote-software-version grok,
  # so this s01-parse parser extracts it. It only fires on sshd
  # lines; the filter keeps other parsers untouched.
  sshBannerParser = {
    name = "bunker-mode/sshd-banner";
    description = "Extract SSH client banner from sshd DEBUG1 logs";
    filter = "evt.Meta.service == 'sshd' && evt.Parsed.msg contains 'remote software version'";
    onsuccess = "next_stage";
    grok.pattern = "^.*remote software version %{DATA:ssh_client_version}%{SPACE}?.*$";
    grok.apply_on = "message";
    statics = [
      {
        meta = "ssh_client_version";
        value = "evt.Parsed.ssh_client_version";
      }
      {
        meta = "log_type";
        value = "sshd_banner";
      }
    ];
  };

  # Whitelist: the module allowlist becomes CrowdSec postoverflow
  # whitelist entries, so an allowlisted source can never be banned
  # by a scenario even when it matches (defence in depth next to
  # the ingress allowlist accept, which already wins in nft).
  crowdsecWhitelist =
    let
      # CrowdSec whitelist `ip` entries go through netip.ParseAddr
      # (bare addresses only) and `cidr` entries through
      # netip.ParsePrefix (crowdsec v1.8.2 pkg/parser/whitelist.go
      # CompileWLs; VM-proven: both "192.0.2.7/32" in `ip` and a
      # start-end range string are fatal at startup). Host entries
      # (/32, /128, or bare) go to `ip` as the bare address; wider
      # prefixes go to `cidr` unchanged.
      peerEntries =
        map (p: if lib.hasInfix ":" p then p else "${p}/32") cfg.crowdsecLapi.peers;
      allEntries = cfg.allowlist4 ++ cfg.allowlist6 ++ neverBan4 ++ neverBan6 ++ peerEntries;
      bareAddr = e: lib.head (lib.splitString "/" e);
    in
    {
      name = "bunker-mode/allowlist";
      description = "Never ban allowlisted sources (services.bunker-mode.allowlist4/6)";
      whitelist = {
        reason = "bunker-mode allowlist";
        ip = map bareAddr (lib.filter
          (e: let p = lib.splitString "/" e; in lib.length p < 2 || (lib.toInt (lib.elemAt p 1)) >= (if lib.hasInfix ":" (lib.head p) then 128 else 32))
          allEntries);
        cidr = lib.filter
          (e: let p = lib.splitString "/" e; in lib.length p >= 2 && (lib.toInt (lib.elemAt p 1)) < (if lib.hasInfix ":" (lib.head p) then 128 else 32))
          allEntries;
      };
    };

  bannerBansProfile = {
    name = "bunker-mode-banner-bans";
    filters = [ "Alert.GetScenario() in ['bunker-mode/http-bad-user-agent', 'bunker-mode/ssh-banner']" ];
    decisions = [
      {
        type = "ban";
        duration = cfg.crowdsec.banDuration;
      }
    ];
    on_success = "break";
  };

  # SSH banner scenario: leaky over the fetched patterns file.
  # RegexpInFile over evt.Meta.ssh_client_version with data = the
  # ssh list (one banner pattern per line, unanchored substring
  # match via .* wrapping in the data file format of CrowdSec's
  # bad-user-agent scenario; here the lines are literal prefixes
  # half-anchored by ".*pattern.*" semantics of RegexpInFile:
  # each line is a regex matched against the version string).
  sshBannerScenario = {
    type = "leaky";
    name = "bunker-mode/ssh-banner";
    description = "Ban SSH clients with scanner banners (data-driven patterns)";
    filter = "evt.Meta.log_type == 'sshd_banner' && RegexpInFile(evt.Meta.ssh_client_version, '${cfg.ssh.list}.regex')";
    groupby = "evt.Meta.source_ip";
    capacity = 1;
    leakspeed = "1m";
    data = [
      {
        dest_file = "${cfg.ssh.list}.regex";
        type = "regexp";
        source_url = "file://${sshDataFile}";
      }
    ];
  };

  # Bad User-Agent scenario override. The hub scenario
  # crowdsecurity/http-bad-user-agent downloads
  # bad_user_agents.regex.txt; this copy fixes the data URL to our
  # fetched ua-offensive.regex, so only our list is used. Identical
  # shape: leaky capacity 1, leakspeed 1m, groupby source_ip.
  badUaScenario = {
    type = "leaky";
    name = "bunker-mode/http-bad-user-agent";
    description = "Ban clients with offensive User-Agents (data: ua-offensive.regex)";
    filter = "evt.Meta.log_type in [\"http_access-log\", \"http_error-log\"] && RegexpInFile(evt.Parsed.http_user_agent, 'ua-offensive.regex')";
    groupby = "evt.Meta.source_ip";
    capacity = 1;
    leakspeed = "1m";
    data = [
      {
        dest_file = "ua-offensive.regex";
        type = "regexp";
        source_url = "file://${uaRegexDataFile}";
      }
    ];
  };

  # Coraza CRS count scenario: N Coraza blocks from one IP within
  # the window bans it. The barnoux/caddy-coraza hub parser groks
  # the Caddy runtime log into log_type modsecurity events with
  # meta.source_ip; this scenario counts them.
  # Capacity is threshold - 1 (see httpRejectScenario): the bucket
  # overflows on the Nth event. The threshold type enforces >= 2,
  # because CrowdSec rejects leaky capacity 0 at load.
  corazaScenario = {
    type = "leaky";
    name = "bunker-mode/coraza-blocks";
    description = "Ban IPs triggering >= ${toString cfg.caddy.coraza.threshold} Coraza/CRS blocks in ${cfg.caddy.coraza.window}";
    filter = "evt.Meta.log_type == 'modsecurity'";
    groupby = "evt.Meta.source_ip";
    capacity = cfg.caddy.coraza.threshold - 1;
    leakspeed = cfg.caddy.coraza.window;
  };

  # Unknown-SNI layer4 drops: the rendered config routes the
  # layer4.matchers.tls and caddy.listeners.layer4 loggers to
  # l4DropLog at DEBUG. A dropped connection is the one whose
  # layer4.matchers.tls "matched" line carries a server_name that
  # is neither a passthrough SNI nor a served vhost; this parser
  # groks the remote and server_name fields into Parsed.* and
  # stamps log_type layer4-drop. Two hits ban (48h), mirroring
  # httpDefaultHostScenario capacity 1 / 48h.
  l4DropParser = {
    name = "bunker-mode/caddy-l4-drop";
    description = "Parse caddy-l4 matched lines from the layer4 drop log";
    filter = "evt.Meta.log_type == 'layer4-drop' && evt.Parsed.l4_sni not in [" + lib.concatMapStringsSep ", " (h: "'${h}'") (cfg.caddy.vhosts ++ lib.attrNames cfg.caddy.layer4.passthrough) + "]";
    onsuccess = "next_stage";
    grok.pattern = "^.*\"remote\":\"%{IPV4:remote_ip}:%{NUMBER:remote_port}\".*\"server_name\":\"%{HOSTNAME:l4_sni}\".*$";
    grok.apply_on = "message";
    statics = [
      {
        meta = "log_type";
        value = "layer4-drop";
      }
      {
        meta = "source_ip";
        value = "evt.Parsed.remote_ip";
      }
    ];
  };

  l4DropScenario = {
    type = "leaky";
    name = "bunker-mode/layer4-unknown-sni";
    description = "Ban IPs opening TLS connections to no served SNI at layer4 (second hit, 48h)";
    filter = "evt.Meta.log_type == 'layer4-drop'";
    groupby = "evt.Meta.source_ip";
    capacity = 1;
    leakspeed = "48h";
  };

  l4DropProfile = {
    name = "bunker-mode-layer4-drop";
    filters = [ "Alert.GetScenario() == 'bunker-mode/layer4-unknown-sni'" ];
    decisions = [
      {
        type = "ban";
        duration = "48h";
      }
    ];
    on_success = "break";
  };

  # crowdsecurity/caddy installs the caddy-logs parser (without
  # it no Caddy access line parses at all) and pulls in
  # base-http-scenarios itself; http-cve stays listed explicitly.
  crowdsecCollections =
    [ "crowdsecurity/sshd" ]
    ++ lib.optional cfg.nginx.enable "crowdsecurity/nginx"
    ++ lib.optional cfg.caddy.enable "crowdsecurity/caddy"
    ++ lib.optional cfg.caddy.enable "crowdsecurity/http-cve"
    ++ lib.optional cfg.caddy.enable "crowdsecurity/base-http-scenarios"
    ++ lib.optional cfg.caddy.coraza.enable "barnoux/caddy-coraza";

  crowdsecAcquisitions =
    [
      {
        source = "journalctl";
        journalctl_filter = [ "_SYSTEMD_UNIT=sshd.service" ];
        labels.type = "syslog";
      }
    ]
    ++ lib.optional cfg.nginx.enable {
      source = "file";
      filenames = [ nginxAccessLog ];
      labels.type = "nginx";
    }
    ++ lib.optional cfg.caddy.enable {
      source = "file";
      filenames = [ caddyAccessLog ];
      labels.type = "caddy";
    }
    ++ lib.optional cfg.caddy.coraza.enable {
      source = "file";
      filenames = [ corazaRuntimeLog ];
      labels.type = "caddy";
    }
    ++ lib.optional layer4DropEffective {
      source = "file";
      filenames = [ l4DropLog ];
      labels.type = "layer4-drop";
    };

in
{
  imports = [
    (lib.mkRemovedOptionModule [ "services" "bunker-mode" "minisignPublicKey" ] "Lists are now trusted via HTTPS from listsUrl; no signature verification remains.")
  ];

  options.services.bunker-mode = {
    enable = lib.mkEnableOption "the bunker-mode nftables service";

    listsUrl = lib.mkOption {
      type = lib.types.str;
      default = "https://raw.githubusercontent.com/jemilsson/bunker-mode/lists";
      description = ''
        Base URL that serves the published outputs on the `lists`
        branch. Lists are fetched from `<listsUrl>/<list>.nft` at
        runtime (falling back to `<listsUrl>/<list>.txt`), so list
        updates apply without a rebuild. Lists are fetched over
        HTTPS only; TLS is the trust boundary, and every redirect
        must stay on HTTPS. An `http://` listsUrl fails evaluation,
        except a literal loopback host (`127.0.0.1`, `localhost`,
        `[::1]`) for a local test fixture.
      '';
      example = "https://raw.githubusercontent.com/jemilsson/bunker-mode/lists";
    };

    lists = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "blocklist" ];
      description = ''
        Published lists to load, by base name. Each list L is
        fetched as `<listsUrl>/<L>.nft` (falling back to
        `<listsUrl>/<L>.txt`)
        and loaded into `table netdev bunker_mode_netdev` sets `<L>_4` /
        `<L>_6` (dashes become underscores), plus matching
        `<L>_inet_4/_6` sets in `table inet bunker_mode` for the
        inet prerouting input drop and output/forward destination
        drops. Include "scanners" to
        also load the maltrail mass-scanner list; it is never
        expanded.
      '';
      example = [
        "blocklist"
        "blocklist-expanded"
      ];
    };

    extraCidrs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "203.0.113.0/24" ];
      description = ''
        Operator-supplied IPv4/IPv6 CIDRs (or bare addresses)
        dropped inbound and outbound like the published lists,
        in a dedicated `extra` set. Allowlist semantics match
        the published lists (see `allowlist4`): ingress accept
        rules run first, so allowlisted sources pass; output and
        forwarded traffic to an extra CIDR still drops. Extra
        CIDRs never publish and never touch the CrowdSec ban
        path. This is the host-local replacement for a seed
        file: put your own confirmed-bad ranges here.
      '';
    };

    extraUserAgents = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "eviltool/2.0" ];
      description = ''
        Operator-supplied User-Agent patterns (literal substrings,
        matched case-insensitively) merged into `ua-offensive` on
        this host: appended to the fetched regex data file and
        the local txt copy, so the Caddy bad-UA snippet, nginx
        map consumers and the CrowdSec bad-UA scenario all match
        them. Never published.
      '';
    };

    extraSshBanners = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "SSH-2.0-OpenSSH_9.9p9" ];
      description = ''
        Operator-supplied SSH client-version banner patterns
        (one regex per entry, as in the fetched SSH data file)
        appended to the SSH banner data file on this host, so the
        SSH banner scenario bans matching clients. Works without
        a fetched SSH list; never published. Requires
        `crowdsec.enable`.
      '';
    };

    interfaces = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = ''
        Fixed interfaces that also get a netdev ingress chain in
        `table netdev bunker_mode_netdev`, one chain per interface,
        as an early-drop optimisation for server NICs: listed
        sources and stateless scanners drop before conntrack and
        routing there. Optional and empty by default. Inbound
        source filtering does not depend on this list: the inet
        prerouting chain in `table inet bunker_mode` drops listed
        sources on every interface except loopback and
        `networking.firewall.trustedInterfaces`, so laptop wifi,
        USB or dock ethernet and tunnels are covered without
        naming them. A netdev chain on an absent device can fail
        the whole ruleset load, so list only interfaces that are
        always present. The build-time `nft --check` still passes
        with absent devices: `networking.nftables.preCheckRuleset`
        rewrites the sandbox copy of each device qualifier to
        loopback, so only the checked copy differs. A packet dropped
        at netdev ingress never reaches the inet chain, so drop
        counters count once.

        Features that still run only on listed interfaces, because
        they live in the netdev ingress chains or ahead of
        conntrack defrag: the stateless-scanner SYN fingerprints
        (ZMap, masscan, `scanners.enable`) and the fragmented-SYN
        drop. CrowdSec dynamic bans drop in the inet prerouting
        chain on every non-trusted interface, with no `interfaces`
        value. Scan detection and the hardening chains run in
        inet prerouting and input chains on every interface; see
        `scanDetect.enable`.
      '';
      example = [ "eth0" ];
    };

    directions = lib.mkOption {
      type = lib.types.listOf (
        lib.types.enum [
          "input"
          "output"
          "forward"
        ]
      );
      default = [ "input" ];
      description = ''
        Traffic directions to filter. "input" drops packets from
        listed sources in the inet prerouting chain on every
        interface except loopback and
        `networking.firewall.trustedInterfaces`, with an earlier
        netdev ingress drop on the interfaces named in
        `interfaces`; "output" and "forward" drop packets to
        listed destinations in `table inet bunker_mode`.
      '';
    };

    allowlist4 = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "203.0.113.10/32" ];
      description = ''
        IPv4 CIDRs that are never dropped inbound (evaluated
        first in every ingress chain, so they exempt inbound
        source traffic only; outbound and forwarded traffic to a
        listed destination still drops), for example your own
        admin addresses. With CrowdSec enabled they also become a
        CrowdSec whitelist, so allowlisted sources are never
        banned either. Put every management address you must
        never lose (SSH, VPN, monitoring) here. Enabling the
        module with both allowlists empty fails evaluation
        unless `allowEmptyAllowlist` is true.
      '';
    };

    allowlist6 = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "2001:db8::1/128" ];
      description = ''
        IPv6 counterpart of `allowlist4`.
      '';
    };

    allowEmptyAllowlist = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Allow enabling the module with both `allowlist4` and
        `allowlist6` empty. Off by default: an empty allowlist
        means a listed source range can lock out your own
        management addresses, so the module refuses to evaluate
        until you list them or opt in here explicitly.
      '';
    };

    counters = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Emit named nft counters per drop reason (stable series for the
        metrics exporter). Off keeps anonymous rule counters only where
        the legacy path used them.
      '';
    };

    labelsSplit = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Enforce the per-label split: in addition to the aggregate
        list drops, one named set pair and one named counter per
        (list, type, tool, cluster) label in `labels`, in
        specificity order (tool and cluster first, then tool, then
        specific type, then mixed aggregates), in both the netdev
        ingress chains and the inet prerouting chain. An IP in
        several labels drops on the first matching label and counts
        under that label only; the aggregate drop still applies, so
        turning the split off changes counters only, never matching.
        Counter names are
        `bunker_list__<list>__<type>__<tool>__<cluster>_4/_6`, for
        example `bunker_list__offensive_agency__agent__artex__pojun_4`.
        See `labels` for where the label list comes from, and the
        README Grafana section for the Prometheus relabel rule
        (`list`, `type`, `tool`, `cluster` labels).
      '';
    };

    labels = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "bunker_list__offensive_agency__agent__artex__none"
        "bunker_list__offensive_agency__agent__artex__pojun"
        "bunker_list__offensive_agency__agent__pentagi__none"
        "bunker_list__offensive_agency__agent__other__none"
        "bunker_list__viriback__c2__lokibot__none"
        "bunker_list__et_compromised__compromised__none__none"
        "bunker_list__firehol_level1__mixed__none__none"
      ];
      description = ''
        Counter base names for the labeled split, one per (list,
        type, tool, cluster) combo, in drop-rule order. The builder
        derives this list from the feeds at build time: copy
        `list_labels` from stats.json (keys, in order) or the
        `set bunker_list__...` headers of the published
        `list-labels.nft` into this option, then rebuild. Each name
        must match
        `bunker_list__<list>__<type>__<tool>__<cluster>` with parts
        in [a-z0-9_], no "__" inside a part, length at most 64, so
        the relabel regex recovers the four labels; evaluation
        fails on any other name (including a duplicate). Empty
        list: one fallback label keeps its set pair, counter and
        rules, empty until the real list lands. The updater fills
        each label set from the published `list-labels.nft` and
        clears label sets the published file no longer carries.
      '';
    };

    minLabelSize = lib.mkOption {
      type = lib.types.ints.positive;
      default = 50;
      description = ''
        Mirror of the builder fold threshold (config.toml
        `min_label_size` on a feed source, default 50). The builder
        folds feed-derived tools under this many distinct
        addresses (counted before widening) into
        `bunker_list__<list>__<type>__other__none`, and combos of a
        surviving tool under it into
        `bunker_list__<list>__<type>__<tool>__other`; a tool the
        list itself sets (cobaltstrike, feodo families) never folds.
        This option is
        documentation for the operator copying the label list; the
        ruleset uses `labels` only.
      '';
    };

    prometheusRelabel = lib.mkOption {
      type =
        lib.types.listOf (
          lib.types.submodule {
            options = {
              source_labels = lib.mkOption { type = lib.types.listOf lib.types.str; };
              regex = lib.mkOption { type = lib.types.str; };
              action = lib.mkOption { type = lib.types.str; default = "replace"; };
              target_label = lib.mkOption { type = lib.types.str; };
              replacement = lib.mkOption { type = lib.types.str; };
            };
          }
        );
      readOnly = true;
      default = [
        {
          source_labels = [ "name" ];
          regex = "^(bunker_list)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)(_[46])?$";
          action = "replace";
          target_label = "list";
          replacement = "$2";
        }
        {
          source_labels = [ "name" ];
          regex = "^(bunker_list)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)(_[46])?$";
          action = "replace";
          target_label = "type";
          replacement = "$3";
        }
        {
          source_labels = [ "name" ];
          regex = "^(bunker_list)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)(_[46])?$";
          action = "replace";
          target_label = "tool";
          replacement = "$4";
        }
        {
          source_labels = [ "name" ];
          regex = "^(bunker_list)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)(_[46])?$";
          action = "replace";
          target_label = "cluster";
          replacement = "$5";
        }
      ];
      description = ''
        Prometheus metric_relabel_configs for the nftables exporter
        scrape job: turn a counter `name` such as
        `bunker_list__offensive_agency__agent__artex__pojun_4` into
        labels list=offensive_agency, type=agent, tool=artex,
        cluster=pojun (the base `name` label stays). Paste into the
        scrape job:
        `metric_relabel_configs = config.services.bunker-mode.prometheusRelabel;`
      '';
    };

    # Deprecated alias kept for downstream hosts that still read the
    # old path; switch to `prometheusRelabel` at the top level.
    offensiveAgency = {
      prometheusRelabel = lib.mkOption {
        type = lib.types.listOf lib.types.anything;
        readOnly = true;
        apply = _:
          config.services.bunker-mode.prometheusRelabel;
        description = ''
          Deprecated alias. Use
          `config.services.bunker-mode.prometheusRelabel` instead.
        '';
      };
    };

    log = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Log dropped packets (rate limited by the kernel log).";
      };
      prefix = lib.mkOption {
        type = lib.types.str;
        default = "bunker-mode-drop";
        description = "Prefix prepended to drop log lines.";
      };
      input = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Log input drops.";
      };
      output = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Log output drops.";
      };
      forward = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Log forward drops.";
      };
    };

    scanners = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Drop inbound TCP SYNs with stateless-scanner
          fingerprints (ZMap IPv4 id 54321; masscan window 1024
          with ip id 0), each with its own counter. See the module
          source for the published evidence behind each signature.
          The rules live in the netdev ingress chains, so they run
          only on the interfaces named in `interfaces`; the inet
          prerouting chain does not repeat them. The fragmented
          SYN drop is in the same chains for the same reason: it
          must see raw fragments before conntrack defrag.
        '';
      };
    };

    scanDetect = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Ban inbound port scanners on the host. Every TCP port
          outside the rendered open set (firewall grants, SSH,
          nginx, Caddy, `extraOpenPorts`) goes through nft
          `synproxy` (untracked at raw priority -300, answered at
          input -150). The first completed cookie handshake to a
          closed port marks the source proven for `window`
          (default 48h) and never bans; it only records the port.
          A later exact SYN from a proven source to a different
          closed port bans for `banTimeout` (default 48h) in
          prerouting, before notrack and synproxy. Retrying the
          proven port never bans, and a forged SYN or ACK from a
          source with no proven entry never bans. The allowlist
          is checked first; `neverBan` sources never become
          proven. Bans live in dynamic nft sets in
          `table inet bunker_mode`, are local, and are never
          published. IPv6 bans cover the source prefix at
          `banPrefix6` (default 64); IPv4 stays /32. Detection
          runs in inet prerouting chains (after conntrack,
          because `ct state` is empty at netdev ingress) with the
          proven-add inspection at input ahead of synproxy.
        '';
      };
      extraOpenPorts = lib.mkOption {
        type = lib.types.listOf lib.types.port;
        default = [ ];
        description = ''
          TCP ports served by something the module cannot see (it
          reads `networking.firewall.allowedTCPPorts`, ranges,
          OpenSSH, nginx and Caddy). A SYN to such a port never
          counts as a closed-port probe.
        '';
      };
      window = lib.mkOption {
        type = lib.types.str;
        default = "48h";
        description = "nft time for the scan-set entry lifetime: how long a completed handshake stays proven and recorded. Tests may shorten it (default 48h).";
      };
      banTimeout = lib.mkOption {
        type = lib.types.str;
        default = "48h";
        description = ''
          Ban length after a proven source sends a SYN to a second
          distinct closed port. Sliding: a new exact SYN from an
          already banned source to a closed port refreshes the
          element to the full banTimeout. A forged SYN can only
          extend a ban that already exists, never create one.
          bunker-mode-unban removes the ban outright.
        '';
      };
      udp = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Not implemented: UDP source addresses are spoofable, so
          UDP never triggers a ban. The option exists so a future
          change cannot enable UDP by accident; setting it true
          fails evaluation.
        '';
      };
      banPrefix6 = lib.mkOption {
        type = lib.types.ints.between 0 128;
        default = 64;
        description = ''
          Prefix length for IPv6 scan bans. Bans store the masked
          source (ip6 saddr & mask) so one ban covers the prefix;
          the default 64 covers an attacker's /64 rotation range.
        '';
      };
      neverBan4 = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = ''
          Extra IPv4 CIDRs that never take a dynamic ban (scan, SSH,
          tripwire, Coraza via CrowdSec). Defaults already cover
          loopback, resolvers, gateways and the CrowdSec LAPI host.
          Static list drops still apply.
        '';
      };
      neverBan6 = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Extra IPv6 counterpart of neverBan4.";
      };
      extraOpenUDPPorts = lib.mkOption {
        type = lib.types.listOf lib.types.port;
        default = [ ];
        description = "UDP ports served by something the module cannot see; exempt from the silent-closed drop.";
      };
      hardening = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Drop-only stealth-scan hardening (never bans): impossible
          TCP flags, new without SYN, invalid conntrack state, and
          silent closed ports. Each rule carries a named counter.
        '';
      };
      synRateLimit = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Drop-only per-source SYN rate limit on open ports. Never bans.";
        };
        rate = lib.mkOption {
          type = lib.types.str;
          default = "50/second";
          description = ''
            Per-source SYN rate on open ports (nft meter over-rate).
            50/s with burst 100 admits normal bursts and cuts floods;
            see DESIGN.
          '';
        };
        burst = lib.mkOption {
          type = lib.types.int;
          default = 100;
          description = "Burst packets allowed above rate before drops start.";
        };
      };
    };

    hardening = {
      icmpRedirects = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Ignore ICMP redirects (mkDefault sysctls): accept_redirects
          and secure_redirects off for IPv4 and IPv6, source routing
          off, and send_redirects off unless forwarding is on.
          PMTUD, NDP and accept_ra stay untouched.
        '';
      };
    };

    metrics = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Run the nftables exporter on loopback only (no firewall
          port). Requires `metrics.package`; the flake provides
          `.#nftables-exporter`.
        '';
      };
      package = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = ''
          nftables exporter package. Set to the flake output
          `.#nftables-exporter` when enabling metrics.
        '';
      };
      listen = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:9630";
        description = "Exporter bind address. Loopback only unless remoteScrape.";
      };
      remoteScrape = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Allow metrics.listen to bind a private bridge address so a
          monitoring host can scrape it directly. The consumer must
          open the port to the monitoring host only (its nftables).
        '';
      };
      urlPath = lib.mkOption {
        type = lib.types.str;
        default = "/metrics";
        description = "Exporter URL path.";
      };
    };

    refreshInterval = lib.mkOption {
      type = lib.types.str;
      default = "hourly";
      description = ''
        systemd timer interval for fetching new lists, for
        example "hourly" or "daily". A randomized delay of up to
        10 minutes is added.
      '';
      example = "daily";
    };

    crowdsec = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Run a local-only CrowdSec instance and the nftables
          firewall bouncer for dynamic bans. Local only: no CAPI
          enrollment and no community blocklist pull (asserted
          below). The bouncer runs in nftables set-only mode and
          owns `crowdsec_v4`/`crowdsec_v6` inside dedicated
          inet tables; dedicated prerouting chains drop on
          them after the trusted and allowlist accepts, on
          every non-trusted interface, with no `interfaces`
          value. Netdev ingress keeps the static lists only.
          Requires
          `services.crowdsec` and
          `services.crowdsec-firewall-bouncer` support in nixpkgs
          (both exist upstream).
        '';
      };
      banDuration = lib.mkOption {
        type = lib.types.str;
        default = "24h";
        description = "CrowdSec ban duration written by the bouncer sets (default 24h).";
      };
    };

    ssh = {
      keysOnly = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Key-only SSH login (default on whenever the module is
          enabled). Sets PasswordAuthentication false and
          KbdInteractiveAuthentication false at plain priority, so
          an explicit true elsewhere fails evaluation instead of
          silently reopening password login. PermitRootLogin is
          "prohibit-password" at mkDefault and
          AuthenticationMethods is "publickey". Evaluation fails
          when no user has authorizedKeys keys or keyFiles, no
          AuthorizedKeysCommand is set, and no externally managed
          keys are present: that lockout guard names the fix and
          the opt-out (keysOnly = false). Keys from an external
          key module count: such a module installs into the
          standard authorizedKeys surface, so both modules coexist
          without bunker-mode importing it.
          On OpenSSH 10.6, a password packet to a keys-only sshd
          logs no Failed line, so sshPasswordBan cannot fire on it
          as configured; five failed publickeys still ban.
        '';
      };
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Ban SSH clients whose version banner matches the
          fetched SSH list (default `ssh-offensive`: ZGrab,
          masscan, Nmap banners). Sets sshd LogLevel to DEBUG1:
          OpenSSH logs "remote software version ..." with
          debug() (SYSLOG_LEVEL_DEBUG1), so INFO and VERBOSE do
          not carry the banner. Requires `crowdsec.enable` and an
          OpenSSH server (`services.openssh.enable`). The extra
          DEBUG1 log volume is the cost of this feature.
        '';
      };
      list = lib.mkOption {
        type = lib.types.str;
        default = "ssh-offensive";
        description = ''
          Published SSH banner list to ban on, fetched from
          `<listsUrl>/<list>.txt` hourly. "ssh-broad" also bans the
          general SSH libraries (paramiko, Go, AsyncSSH, libssh):
          Ansible and Terraform use them, so prefer the default.
        '';
      };
    };

    nginx = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          When `services.nginx` is enabled, fetch
          `ua-offensive.nginx` hourly to /var/lib/bunker-mode,
          include its $bad_ua map, and reload nginx after each
          update. Opt individual vhosts in with
          `services.bunker-mode.nginx.vhosts`.
        '';
      };
      vhosts = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "example.com" ];
        description = ''
          Names of `services.nginx.virtualHosts` that return 403
          for requests whose User-Agent matches the $bad_ua map.
        '';
      };
      banOnMatch = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Also feed nginx access logs to CrowdSec, whose
          bunker-mode bad-user-agent scenario (data:
          ua-offensive.regex) bans matching clients. Requires
          `crowdsec.enable` and `nginx.enable`. The 403 map
          stays in place either way.
        '';
      };
    };

    caddy = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          When `services.caddy` is enabled, fetch
          ua-offensive outputs hourly, regenerate the Caddyfile
          bad-UA snippet (`@bunker_bad_ua_*` matchers plus
          `handle ... respond 403`), and reload Caddy after each
          update. Opt vhosts in with
          `services.bunker-mode.caddy.vhosts`. The
          caddy-crowdsec-bouncer plugin is not used (it needs a
          custom Caddy build); bans go through the nftables
          bouncer.
        '';
      };
      vhosts = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "example.com" ];
        description = ''
          Names of `services.caddy.virtualHosts` that get JSON
          access logging to a CrowdSec-acquired file, the bad-UA
          snippet import, and (with Coraza) the WAF directives.
        '';
      };
      coraza = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = ''
            Build Caddy with the Coraza WAF plugin
            (github.com/corazawaf/coraza-caddy) and apply the
            OWASP CRS ruleset embedded in the plugin to opted-in
            vhosts. CrowdSec counts Coraza blocks (barnoux
            hub parser over the Caddy runtime log) and bans
            repeat offenders (`caddy.coraza.threshold` blocks
            within `caddy.coraza.window`). Requires
            `caddy.enable`.
          '';
        };
        mode = lib.mkOption {
          type = lib.types.enum [
            "blocking"
            "detection-only"
          ];
          default = "blocking";
          description = ''
            Coraza SecRuleEngine mode: "blocking" rejects
            CRS matches with 403, "detection-only" only logs.
          '';
        };
        paranoiaLevel = lib.mkOption {
          type = lib.types.int;
          default = 1;
          description = ''
            OWASP CRS blocking paranoia level (default 1). Only
            rules up to this level count toward the anomaly score
            and can block. Rendered as the CRS setup pin
            tx.blocking_paranoia_level (SecAction id 900000).
          '';
        };
        detectionParanoiaLevel = lib.mkOption {
          type = lib.types.ints.between 1 4;
          default = cfg.caddy.coraza.paranoiaLevel;
          description = ''
            OWASP CRS detection paranoia level. Rules up to this
            level run and log, but only rules up to
            `paranoiaLevel` block. The default follows
            `paranoiaLevel`; set it higher, for example PL1
            blocking with detection PL2, to watch higher-level
            matches in the audit log before raising the blocking
            level. Must not be lower than `paranoiaLevel`.
            Rendered as tx.detection_paranoia_level (SecAction
            id 900001).
          '';
        };
        inboundAnomalyThreshold = lib.mkOption {
          type = lib.types.ints.between 1 100;
          default = 5;
          description = ''
            CRS inbound anomaly score at or above which a request
            blocks (default 5, the CRS default). Rendered as
            tx.inbound_anomaly_score_threshold (SecAction id
            900110).
          '';
        };
        outboundAnomalyThreshold = lib.mkOption {
          type = lib.types.ints.between 1 100;
          default = 4;
          description = ''
            CRS outbound anomaly score at or above which a
            response blocks (default 4, the CRS default).
            Rendered as tx.outbound_anomaly_score_threshold
            (SecAction id 900110).
          '';
        };
        threshold = lib.mkOption {
          type = lib.types.ints.between 2 100;
          default = 5;
          description = ''
            Coraza blocks from one IP within the window before
            CrowdSec bans it. Minimum 2: the scenario is a leaky
            bucket with capacity `threshold - 1`, and CrowdSec
            rejects capacity 0 at load.
          '';
        };
        window = lib.mkOption {
          type = lib.types.str;
          default = "1m";
          description = "CrowdSec leaky window for Coraza blocks (default 1m).";
        };
      };
      extraPlugins = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "github.com/caddyserver/redis-storage" ];
        description = ''
          Additional Caddy plugins to build into the package,
          each as "module-path@version" (a version tag is
          required). They merge into the same withPlugins build
          as the Coraza v2.7.0 and caddy-l4 v0.1.3 pins, so one
          binary carries every plugin. Changing this list
          changes the source derivation hash: set
          `pluginsHash` to the hash a failing build prints;
          a change without a matching hash fails the build
          with the correct hash in the error, so copy that
          value in.
        '';
      };
      serversExtraConfig = lib.mkOption {
        type = lib.types.lines;
        default = "";
        description = ''
          Extra lines merged into the single `servers { ... }`
          global block this module emits when `layer4.enable` is
          on, inside the block alongside `listener_wrappers`, for
          host `servers` options such as `timeouts`. The nixpkgs
          caddy module concatenates `globalConfig` definitions,
          so a second host `servers` block conflicts with this
          module's block; put host lines here, or in
          `layer4.extraRoutes` for routes, instead of overriding
          `services.caddy.globalConfig`. Requires `caddy.enable`;
          with layer4 off the lines render nothing.
        '';
      };
      pluginsHash = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Vendor hash for the withPlugins build when
          `extraPlugins` (or any plugin-list change) alters the
          default plugin set. Null keeps the built-in hash for
          the shipped combinations (Coraza only, caddy-l4 only,
          both). Setting it overrides the built-in hash; use the
          value a failing build prints.
        '';
      };
      layer4 = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = ''
            Build Caddy with the caddy-l4 plugin
            (github.com/mholt/caddy-l4 v0.1.3) and route raw TLS
            to upstream servers by SNI before the HTTP app, on
            the same :443 listener (the documented listener
            wrapper pattern, caddy-l4 docs/servers.md: `servers`
            global, `layer4` before `tls`). Pass-through traffic
            bypasses Coraza by design: it never reaches the HTTP
            app, so no WAF sees it. Requires `caddy.enable`.
          '';
        };
        extraRoutes = lib.mkOption {
          type = lib.types.lines;
          default = "";
          description = ''
            Extra layer4 routes as Caddyfile lines, inserted
            inside the `layer4` listener wrapper after the
            passthrough routes and the ACME exemption, before the
            unknown-SNI drop route. Each extra matcher needs its
            own `@name` line and `route @name { ... }` block, in
            the same form the passthrough rendering uses. Use this
            for host-specific SNI routes instead of overriding
            `services.caddy.globalConfig`; a route that matches
            every connection shadows the drop. Requires
            `layer4.enable`.
          '';
        };
        passthrough = lib.mkOption {
          type = lib.types.attrsOf (
            lib.types.submodule {
              options = {
                upstream = lib.mkOption {
                  type = lib.types.str;
                  description = "Upstream address as host:port for raw TLS pass-through.";
                };
                proxyProtocol = lib.mkOption {
                  type = lib.types.nullOr (lib.types.enum [
                    "v1"
                    "v2"
                  ]);
                  default = null;
                  description = "Proxy Protocol version to prepend for the upstream, or null for raw pass-through.";
                };
                terminate = lib.mkOption {
                  type = lib.types.bool;
                  default = false;
                  description = ''
                    Terminate TLS at layer4 with a connection
                    policy whose `default_sni` is this entry's SNI,
                    then proxy the decrypted plaintext to
                    `upstream`. For plaintext backends behind TLS
                    on :443, such as sshd. The certificate comes
                    from Caddy automatic HTTPS for this SNI, so the
                    hostname needs a matching site or an on-demand
                    decision. False keeps raw pass-through of the
                    original TLS bytes.
                  '';
                };
              };
            }
          );
          default = { };
          example = {
            vault.example.com = {
              upstream = "10.0.0.5:8443";
              proxyProtocol = "v2";
            };
          };
          description = ''
            Per-SNI layer4 routes, keyed by SNI hostname. Each
            entry proxies to `upstream` (host:port), optionally
            with a Proxy Protocol header (`proxyProtocol` "v1" or
            "v2", null for none). With `terminate` false (the
            default) the original TLS bytes pass through raw;
            with `terminate` true Caddy terminates TLS first and
            proxies the plaintext. Matched on SNI at :443 before
            the HTTP app and before Coraza. TCP only: listener
            wrappers are TCP, so UDP/QUIC :443 traffic is
            unaffected.
          '';
        };
        dropUnknownSni = lib.mkOption {
          type = lib.types.nullOr lib.types.bool;
          default = null;
          description = ''
            When non-null, takes that value; null means true
            whenever `layer4.enable` is on. A TLS ClientHello
            whose SNI matches no passthrough entry and no served
            HTTP vhost in `caddy.vhosts` is closed at layer4
            instead of reaching the HTTP default host; a
            ClientHello with no SNI drops too. ACME TLS-ALPN-01
            challenges (ALPN `acme-tls/1`) are exempt and pass
            to the HTTP app. Non-TLS traffic is unaffected.
            With CrowdSec on, the tls matcher and listener
            loggers route at DEBUG to
            /var/log/caddy/bunker-mode-l4-drop.log, and the
            bunker-mode/layer4-unknown-sni scenario counts the
            matched lines for unserved names, banning on the
            second hit (48h). CrowdSec's TCP/UDP file source
            means QUIC (HTTP/3) SNI is not gated here.
          '';
        };
      };
    };

    tripwires = {
      httpPaths = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [
          "/.env"
          "/.env.*"
          "/.git/"
          "/.svn/"
          "/.aws/"
          "/.ssh/"
          "/.DS_Store"
          "/wp-login.php"
          "/wp-admin/"
          "/xmlrpc.php"
          "/phpinfo.php"
          "/phpmyadmin/"
          "/actuator/"
          "/server-status"
          "/config.json"
          "/.vscode/"
          "/backup.sql"
          "/vendor/phpunit/"
          "/cgi-bin/"
        ];
        description = ''
          Paths that abort the request with no response on
          any Caddy vhost and ban the source IP on the first hit
          for 24h through the local CrowdSec decision path.
          Matching is on the path only, case-insensitive, before
          any vhost route. A path that a vhost would legitimately
          serve fails evaluation unless exempted in
          `httpPathsExempt`. `/.well-known/` is never a tripwire.
        '';
      };
      httpPathsExempt = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Paths never treated as tripwires, for vhosts that legitimately serve them. Evaluation fails if a path appears in both lists.";
      };
    };

    honeypotCoraza = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Proxy high-scoring Coraza blocks to the honeypot instead
          of returning 403, via Caddy handle_errors. Only blocks
          at or above `minAnomalyScore` go to the honeypot;
          lower-scoring blocks get the normal 403. Requires
          honeypot mode and Coraza. Default false: reading the
          CRS anomaly score in Caddy requires the Coraza plugin
          to expose it, and a false positive sent silently to a
          fake site is worse than a 403 for a real user.
        '';
      };
      minAnomalyScore = lib.mkOption {
        type = lib.types.int;
        default = 10;
        description = "Minimum CRS inbound anomaly score for a Coraza block to proxy to the honeypot (default 10, the CRS threshold plus margin at paranoia level 1).";
      };
    };

    crowdsecLapi = {
      role = lib.mkOption {
        type = lib.types.enum [
          "local"
          "server"
          "agent"
        ];
        default = "local";
        description = ''
          Ban propagation across hosts. "server" runs the CrowdSec
          LAPI on this host; "agent" pushes local decisions to a
          shared LAPI (`lapi.url` over a private network) and
          pulls all decisions. "local" keeps the current
          host-only behaviour. No CAPI, console, or community
          blocklist in any role.
        '';
      };
      lapi = {
        url = lib.mkOption {
          type = lib.types.str;
          default = "";
          description = "LAPI URL for agent hosts, e.g. http://10.99.0.1:8080 over WireGuard.";
        };
        listen = lib.mkOption {
          type = lib.types.str;
          default = "127.0.0.1";
          description = "LAPI listen address on the server host. Must be a private-interface address, never 0.0.0.0, ::, or a public address.";
        };
        port = lib.mkOption {
          type = lib.types.port;
          default = 8080;
          description = "LAPI listen port. Renders services.crowdsec.settings.config.api.server.listen_uri and, in local role, the firewall bouncer api_url.";
        };
        machineCredentials = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Path to the LAPI machine credentials file (agenix or sops, outside /nix/store).";
        };
        bouncerCredentials = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Path to the bouncer credentials file (agenix or sops, outside /nix/store).";
        };
      };
      peers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "10.99.0.1" ];
        description = ''
          Addresses of the other hosts sharing this LAPI. They are
          added to neverBan, so neither a CrowdSec decision nor an
          IPv6 /64 ban element can cover a fleet peer.
        '';
      };
      syncScript = lib.mkOption {
        type = lib.types.path;
        default = ../lapi_sync.py;
        internal = true;
        description = "The sync script; tests substitute a stub because they load this file outside the repo.";
      };
      syncInterval = lib.mkOption {
        type = lib.types.str;
        default = "60s";
        description = "How often syncFrom polls (systemd time span).";
      };
      syncFrom = lib.mkOption {
        default = [ ];
        description = ''
          Other LAPI hubs whose local bans this server imports.
          A timer polls each hub's /v1/decisions with a bouncer
          key (read-only), keeps decisions that hub made itself
          (origin crowdsec or cscli, never CAPI, lists or earlier
          imports, so two hubs never ping-pong) and imports them
          with `cscli decisions import`: same value, scope, type
          and remaining duration, reason tagged `sync/<name>`.
          Peers and allowlists still win at the firewall.
          Requires role = "server". Register the bouncer key on
          the remote hub (`cscli bouncers add`) and put it in
          `apiKeyFile` (outside /nix/store). A failed poll or
          import fails the unit.
        '';
        type = lib.types.listOf (
          lib.types.submodule {
            options = {
              name = lib.mkOption {
                type = lib.types.strMatching "[a-zA-Z0-9_-]+";
                description = "Source hub name; tags the reason and names the unit and state file.";
              };
              url = lib.mkOption {
                type = lib.types.str;
                example = "http://[fdb0:331::48]:8089";
                description = "Remote hub LAPI URL.";
              };
              apiKeyFile = lib.mkOption {
                type = lib.types.str;
                description = "Path to a file holding the remote bouncer API key.";
              };
            };
          }
        );
      };
    };

    sshPasswordBan = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          With keys-only login, ban a source IP on the first
          password or keyboard-interactive attempt for 24h.
          Detection uses the CrowdSec sshd parsing over the
          existing acquisition (`Failed password`, `Invalid user`
          and keyboard-interactive failures). On OpenSSH 10.6
          keys-only sshd, a password packet is rejected before
          any auth method runs and logs no Failed line, so these
          scenarios cannot fire as configured; they are retained
          for a future non-keys-only mode. Failed public-key
          attempts ban only at 5 in 10 minutes, so users can offer
          a wrong key first. Allowlisted IPs are never banned.
          Requires keys-only login: enabling with
          `PasswordAuthentication` or `KbdInteractiveAuthentication`
          true fails evaluation.
        '';
      };
    };

    httpRejectBan = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Ban a client at the IP level after `threshold` rejected
          requests within `window`. Rejected means an HTTP status
          444 (nginx) or an aborted Caddy connection (logged as
          status 0 and normalized to the abort marker), or a
          Coraza block. This sets a local CrowdSec leaky scenario
          (`bunker-mode/http-rejections`, capacity `threshold - 1`,
          grouped by source IP) on the Caddy access log. The
          scenario-specific profile bans for `duration`; the
          allowlist stays exempt through the CrowdSec whitelist.
          Opt-in: enable it together with `crowdsec.enable` and
          `caddy.enable`; set false to keep first-match bans only.
          With `defaultHost444`, the catch-all aborts do not count
          here; they feed `bunker-mode/default-host` instead.
        '';
      };
      threshold = lib.mkOption {
        type = lib.types.ints.between 2 100;
        default = 3;
        description = ''
          Rejected requests from one IP within `window` that
          trigger a ban. Minimum 2: the scenario is a leaky bucket
          with capacity `threshold - 1`, and CrowdSec rejects
          capacity 0 at load.
        '';
      };
      window = lib.mkOption {
        type = lib.types.str;
        default = "60s";
        description = "CrowdSec leakspeed window for the rejection scenario.";
      };
      duration = lib.mkOption {
        type = lib.types.str;
        default = "1h";
        description = "Ban duration for the rejection scenario.";
      };
    };

    honeypot = {
      corazaMinAnomaly = lib.mkOption {
        type = lib.types.int;
        default = 10;
        description = ''
          Minimum CRS inbound anomaly score for a Coraza block to
          take the same-request honeypot handoff (default 10).
          Note: coraza-caddy v2.7.0 exposes no anomaly score to
          the Caddyfile, only the interrupting rule id and action,
          so the handoff currently proxies every Coraza block
          when honeypotCoraza.enable is on. This option is kept
          so score gating can be wired the moment the plugin
          exposes the score; it does not gate today. See DESIGN.
        '';
      };
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Forward banned hosts to a honeypot instead of dropping
          them. Packets from the sources named in `sources` to
          `ports` are DNATed to `address`, so attacker traffic
          lands on the honeypot and replies return by conntrack
          reverse translation. All other banned traffic keeps
          dropping.
          Feed-list bans always drop and never forward. The
          allowlist wins over every ban. The module does not
          configure the tunnel that reaches the honeypot; the
          address must be routable over an existing interface.
        '';
      };
      address = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          IPv4 or IPv6 address of the honeypot. Must not be a local
          address of this machine, must not lie inside a configured
          allowlist or the host's own public /24, and must not be
          in the blocklist. Enabling the option without an address
          fails evaluation.
        '';
      };
      ports = lib.mkOption {
        type = lib.types.either (lib.types.attrsOf lib.types.port) (lib.types.listOf lib.types.port);
        default = {
          "22" = 2222;
          "80" = 80;
          "443" = 443;
        };
        example = {
          "22" = 22;
          "80" = 8080;
          "443" = 443;
        };
        description = ''
          Destination ports forwarded to the honeypot for banned
          sources, as a mapping from the port the client connects
          to (the attribute name) to the port on the honeypot
          (the value). Rendered as one nft dnat map, so an
          external port can land on a different honeypot port,
          for example `"22" = 2222` when the honeypot SSH listens
          on 2222. A list of ports is accepted as the identity
          mapping (each port maps to itself).
        '';
      };
      httpPort = lib.mkOption {
        type = lib.types.port;
        default = 80;
        description = ''
          Port on the honeypot that the Caddy bad-User-Agent
          `reverse_proxy` targets and the health check probes.
          Independent of `ports`: the DNAT map governs nft
          forwarding, this port governs the HTTP proxy handover.
        '';
      };
      probeAddress = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Address the health check probes instead of `address`.
          Null probes `address`. Set it only when the honeypot
          answers probes on a different address than forwarded
          traffic, for example a local stub in the VM test.
        '';
      };
      sources = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = ''
          Ban sets whose new connections forward to the honeypot.
          Valid names: `scan-ban`, `scan-ban6`, `crowdsec` (IPv6),
          `crowdsec4` (IPv4), `ua-ban`, `ua-ban6`, and
          `scan-fp-<tool>` for a clear-tier fingerprint ban set.
          The empty default resolves to all of them, so `enable`
          alone needs no per-set wiring. A source whose set does
          not exist on this host (scan bans without
          `scanDetect.enable`, CrowdSec without `crowdsec.enable`)
          contributes no forward rules.
        '';
      };
    };

    defaultHost444 = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Catch-all Caddy site for any Host or SNI that matches no
        configured vhost, including bare-IP requests: `:80` aborts
        the connection with no response, `:443` serves `tls internal`
        (self-signed, no public certificate; unknown SNI is
        rejected first) and aborts. Each hit is a logged rejection
        toward the HTTP rejection ban. No request body is logged.
        Default true when `caddy.enable`; set false to leave the
        host empty.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.networking.nftables.enable;
        message = ''
          services.bunker-mode requires networking.nftables.enable = true.
          Set networking.nftables.enable = true in your configuration.
        '';
      }
      {
        assertion = cfg.lists != [ ];
        message = "services.bunker-mode.lists must name at least one list.";
      }
      {
        # TLS is the trust boundary since the minisign verification
        # went away. An http:// listsUrl would fetch every list and
        # UA file in plaintext, and curl would follow a redirect
        # downgrade just as silently; the fetch scripts pin
        # --proto/--proto-redir to https as the runtime half of
        # this rule. The loopback exception exists only for the
        # hermetic VM/eval fixture that serves lists from
        # 127.0.0.1; it never extends to a routable host.
        assertion = listsUrlIsHttps || listsUrlIsLoopbackHttp;
        message = ''
          services.bunker-mode.listsUrl must use https:// (TLS is
          the trust boundary for the published lists; every fetch
          and redirect stays on HTTPS). Plain http:// is allowed
          only for a literal loopback host (127.0.0.1, localhost,
          [::1]) in a local test fixture. Got: ${cfg.listsUrl}
        '';
      }
      {
        assertion = cfg.directions != [ ];
        message = "services.bunker-mode.directions must name at least one direction.";
      }
      {
        assertion =
          lib.all labelValid cfg.labels
          && lib.length (lib.unique cfg.labels) == lib.length cfg.labels;
        message = ''
          services.bunker-mode.labels entries must be unique
          `bunker_list__<list>__<type>__<tool>__<cluster>` names with
          parts in [a-z0-9_], no "__" inside a part, length at most
          64. Copy the keys of `list_labels` from stats.json (or the
          published list-labels.nft set names without the _4/_6
          suffix) in order.
        '';
      }
      {
        assertion =
          cfg.allowEmptyAllowlist || cfg.allowlist4 != [ ] || cfg.allowlist6 != [ ];
        message = ''
          services.bunker-mode is enabled with both allowlist4 and
          allowlist6 empty. Put your management addresses (SSH, VPN,
          monitoring) in allowlist4/allowlist6, or set
          services.bunker-mode.allowEmptyAllowlist = true to accept
          that a listed range can lock you out.
        '';
      }
      {
        assertion = !(cfg.ssh.enable || cfg.extraSshBanners != [ ]) || crowdsecEnabled;
        message = ''
          services.bunker-mode.ssh.enable (or extraSshBanners) requires
          services.bunker-mode.crowdsec.enable = true.
        '';
      }
      {
        assertion =
          !(cfg.ssh.enable || cfg.extraSshBanners != [ ])
          || config.services.openssh.enable;
        message = ''
          services.bunker-mode.ssh.enable (or extraSshBanners) requires
          services.openssh.enable = true.
        '';
      }
      {
        assertion = !cfg.nginx.banOnMatch || crowdsecEnabled;
        message = ''
          services.bunker-mode.nginx.banOnMatch requires
          services.bunker-mode.crowdsec.enable = true.
        '';
      }
      {
        assertion = !cfg.nginx.banOnMatch || cfg.nginx.enable;
        message = ''
          services.bunker-mode.nginx.banOnMatch requires
          services.bunker-mode.nginx.enable = true.
        '';
      }
      {
        assertion = !cfg.nginx.enable || config.services.nginx.enable;
        message = ''
          services.bunker-mode.nginx.enable requires services.nginx.enable = true.
        '';
      }
      {
        assertion = !cfg.caddy.enable || config.services.caddy.enable;
        message = ''
          services.bunker-mode.caddy.enable requires services.caddy.enable = true.
        '';
      }
      {
        assertion = !cfg.caddy.coraza.enable || cfg.caddy.enable;
        message = ''
          services.bunker-mode.caddy.coraza.enable requires
          services.bunker-mode.caddy.enable = true.
        '';
      }
      {
        assertion =
          !cfg.caddy.coraza.enable
          || cfg.caddy.coraza.detectionParanoiaLevel >= cfg.caddy.coraza.paranoiaLevel;
        message = ''
          services.bunker-mode.caddy.coraza.detectionParanoiaLevel
          must not be lower than paranoiaLevel. CRS requires the
          detection paranoia level to be at least the blocking
          paranoia level.
        '';
      }
      {
        assertion = !cfg.caddy.layer4.enable || cfg.caddy.enable;
        message = ''
          services.bunker-mode.caddy.layer4.enable requires
          services.bunker-mode.caddy.enable = true.
        '';
      }
      {
        assertion =
          let
            validUpstream =
              entry:
              let
                parts = lib.splitString ":" entry.upstream;
                port = lib.toInt (lib.elemAt parts 1);
              in
              lib.length parts == 2
              && lib.elemAt parts 0 != ""
              && lib.all (c: c != "/" && c != "@" && c != " ") (lib.stringToCharacters entry.upstream)
              && port >= 1
              && port <= 65535
              && lib.toString port == lib.elemAt parts 1;
          in
          lib.all validUpstream (lib.attrValues cfg.caddy.layer4.passthrough);
        message = ''
          services.bunker-mode.caddy.layer4.passthrough upstreams must be host:port addresses with a numeric port in 1..65535.
        '';
      }
      {
        assertion =
          !crowdsecEnabled
          || !config.services.crowdsec.enable
          || (
            config.services.crowdsec.settings.config.api.server.online_client.credentials_path == null
            && config.services.crowdsec.settings.console.enrollKeyFile == null
            && config.services.crowdsec.settings.console.configuration.share_manual_decisions == false
            && config.services.crowdsec.settings.console.configuration.share_custom == false
            && config.services.crowdsec.settings.console.configuration.share_tainted == false
            && config.services.crowdsec.settings.console.configuration.share_context == false
          );
        message = ''
          services.bunker-mode.crowdsec runs local-only: set
          services.crowdsec.settings.config.api.server.online_client.credentials_path = null,
          services.crowdsec.settings.console.enrollKeyFile = null and all
          share_* console options false. No CAPI enrollment and no
          community blocklist pull.
        '';
      }
      {
        assertion =
          !crowdsecEnabled
          || (
            let
              nft = config.services.crowdsec-firewall-bouncer.settings.nftables or { };
            in
            ((nft.ipv4.table or null) == null || nft.ipv4.table == crowdsecV4Table)
            && ((nft.ipv6.table or null) == null || nft.ipv6.table == crowdsecV6Table)
            && (nft.ipv4.set-only or true) == true
            && (nft.ipv6.set-only or true) == true
          );
        message = ''
          services.bunker-mode.crowdsec points the firewall bouncer at
          tables "bunker_mode_cs4"/"bunker_mode_cs6" (inet, set-only).
          Do not override nftables.ipv4.table or nftables.ipv6.table
          to another table.
        '';
      }
      {
        assertion = !cfg.scanDetect.enable || !cfg.scanDetect.udp;
        message = ''
          services.bunker-mode.scanDetect.udp is not implemented and
          must stay false. UDP source addresses are spoofable, so
          UDP never triggers a scan ban.
        '';
      }
      {
        assertion = !cfg.httpRejectBan.enable || crowdsecEnabled;
        message = ''
          services.bunker-mode.httpRejectBan.enable requires
          services.bunker-mode.crowdsec.enable = true.
        '';
      }
      {
        assertion =
          !cfg.httpRejectBan.enable || cfg.nginx.enable || cfg.caddy.enable;
        message = ''
          services.bunker-mode.httpRejectBan.enable requires
          services.bunker-mode.nginx.enable or
          services.bunker-mode.caddy.enable: with no web server
          guard there is no rejection signal to count.
        '';
      }
      {
        assertion =
          !cfg.metrics.enable
          || lib.hasPrefix "127.0.0.1:" cfg.metrics.listen
          || lib.hasPrefix "[::1]:" cfg.metrics.listen
          || (cfg.metrics.remoteScrape && lib.hasPrefix "10." cfg.metrics.listen);
        message = "services.bunker-mode.metrics.listen must bind loopback, or a 10/8 bridge address with metrics.remoteScrape.";
      }
      {
        assertion = !cfg.metrics.enable || cfg.metrics.package != null;
        message = ''
          services.bunker-mode.metrics.enable requires
          services.bunker-mode.metrics.package to be set (for
          example the flake output .#nftables-exporter).
        '';
      }
      {
        assertion = !honeypotEnabled || honeypotAddr != "";
        message = ''
          services.bunker-mode.honeypot.enable requires
          services.bunker-mode.honeypot.address to be set.
        '';
      }
      {
        assertion =
          !honeypotEnabled || !lib.elem honeypotAddr localAddresses;
        message = ''
          services.bunker-mode.honeypot.address must not be a local
          address of this machine (${lib.concatStringsSep ", " localAddresses}).
        '';
      }
      {
        assertion =
          !honeypotEnabled
          || !lib.any (net: lib.strings.hasPrefix net honeypotAddr) (cfg.allowlist4 ++ cfg.allowlist6);
        message = ''
          services.bunker-mode.honeypot.address must not lie inside
          a configured allowlist.
        '';
      }
      {
        assertion =
          !honeypotEnabled
          || !lib.any (
            entry:
            let
              addr = lib.head (lib.splitString "/" entry);
              pfx = lib.toInt (lib.last (lib.splitString "/" entry));
            in
            addr == honeypotAddr && pfx >= (if honeypotAddrFam == "ip6" then 128 else 32)
          ) (cfg.allowlist4 ++ cfg.allowlist6);
        message = ''
          services.bunker-mode.honeypot.address must not itself be
          an allowlisted address.
        '';
      }
      {
        assertion =
          !(cfg.keysOnly or cfg.ssh.keysOnly)
          || !config.services.openssh.enable
          || sshKeySourcePresent;
        message = ''
          services.bunker-mode.ssh.keysOnly is on and services.openssh
          is enabled, but no public key source exists: no user has
          openssh.authorizedKeys.keys or keyFiles, no
          AuthorizedKeysCommand is set, and no externally managed
          keys were found. That would lock out every login. Fix it
          by giving a user a key
          (users.users.<name>.openssh.authorizedKeys.keys), or opt
          out with services.bunker-mode.ssh.keysOnly = false.
        '';
      }
      {
        assertion =
          cfg.crowdsecLapi.role != "server"
          || lapiListenIsPrivate cfg.crowdsecLapi.lapi.listen;
        message = ''
          services.bunker-mode.crowdsecLapi.lapi.listen =
          "${cfg.crowdsecLapi.lapi.listen}" is not a private
          interface address. The shared LAPI binds a private
          (RFC1918, CGNAT, ULA, link-local, or loopback) address
          only, never 0.0.0.0, ::, or a public address.
        '';
      }
      {
        assertion = cfg.crowdsecLapi.syncFrom == [ ] || cfg.crowdsecLapi.role == "server";
        message = ''
          services.bunker-mode.crowdsecLapi.syncFrom requires
          role = "server": the sync imports into the local LAPI.
        '';
      }
      {
        assertion =
          cfg.crowdsecLapi.role != "agent" || cfg.crowdsecLapi.lapi.url != "";
        message = ''
          services.bunker-mode.crowdsecLapi.role = "agent" requires
          crowdsecLapi.lapi.url (the shared LAPI on a private
          interface, for example http://10.99.0.1:8080).
        '';
      }
      {
        assertion =
          !honeypotEnabled || cfg.scanDetect.enable || cfg.honeypot.sources != [ ];
        message = ''
          services.bunker-mode.honeypot.enable forwards scan bans:
          enable services.bunker-mode.scanDetect or name explicit
          honeypot.sources.
        '';
      }
      {
        assertion =
          lib.intersectLists (map lib.toLower cfg.tripwires.httpPaths) (map lib.toLower cfg.tripwires.httpPathsExempt) == [ ];
        message = ''
          services.bunker-mode.tripwires.httpPaths and
          httpPathsExempt must not overlap.
        '';
      }
      {
        assertion =
          !lib.any (p: lib.hasPrefix "/.well-known" (lib.toLower p)) cfg.tripwires.httpPaths;
        message = ''
          "/.well-known/" must never be a tripwire path: it carries
          ACME challenges.
        '';
      }
      {
        assertion =
          !lib.any (p: lib.hasPrefix "/.well-known" (lib.toLower p)) cfg.tripwires.httpPathsExempt;
        message = ''
          "/.well-known/" exemption is implicit; remove it from
          httpPathsExempt.
        '';
      }
      {
        assertion =
          !cfg.sshPasswordBan.enable
          || cfg.ssh.keysOnly
          || (
            (config.services.openssh.settings.PasswordAuthentication or false) == false
            && (config.services.openssh.settings.KbdInteractiveAuthentication or false) == false
          );
        message = ''
          services.bunker-mode.sshPasswordBan.enable requires
          keys-only login: PasswordAuthentication and
          KbdInteractiveAuthentication must both be false, as
          services.bunker-mode.ssh.keysOnly (default) sets them.
          Set services.bunker-mode.ssh.keysOnly = true (default)
          and remove any explicit true for those two settings.
        '';
      }
    ];

    networking.nftables.tables = tables;

    # The build-time `nft --check` runs in the Nix sandbox, where a
    # listed netdev device does not exist, so an ingress chain naming
    # it fails the ruleset check. preCheckRuleset rewrites only the
    # sandbox copy: each `device "<iface>"` qualifier becomes
    # `device "lo"`, which exists in every namespace. The deployed
    # ruleset keeps the real device names, and every other rule is
    # still checked. Looping over the sanitised chain names keeps the
    # rewrite scoped to this module's own ingress chains.
    networking.nftables.preCheckRuleset = lib.mkIf (cfg.interfaces != [ ]) (
      lib.concatMapStringsSep "\n" (iface: ''
        sed -i 's/device "${iface}"/device "lo"/g' ruleset.conf
      '') cfg.interfaces
    );

    boot.kernelModules = lib.mkIf cfg.scanDetect.enable [
      "nft_synproxy"
      "nft_ct"
    ];

    boot.kernel.sysctl =
      lib.optionalAttrs cfg.hardening.icmpRedirects {
        "net.ipv4.conf.all.accept_redirects" = lib.mkDefault 0;
        "net.ipv4.conf.default.accept_redirects" = lib.mkDefault 0;
        "net.ipv6.conf.all.accept_redirects" = lib.mkDefault 0;
        "net.ipv6.conf.default.accept_redirects" = lib.mkDefault 0;
        "net.ipv4.conf.all.secure_redirects" = lib.mkDefault 0;
        "net.ipv6.conf.all.secure_redirects" = lib.mkDefault 0;
        "net.ipv4.conf.all.accept_source_route" = lib.mkDefault 0;
        "net.ipv4.conf.default.accept_source_route" = lib.mkDefault 0;
        "net.ipv6.conf.all.accept_source_route" = lib.mkDefault 0;
        "net.ipv6.conf.default.accept_source_route" = lib.mkDefault 0;
      }
      // lib.optionalAttrs (cfg.hardening.icmpRedirects && !(config.networking.ipv4.forwarding or false) && !lib.elem "forward" cfg.directions) {
        "net.ipv4.conf.all.send_redirects" = lib.mkDefault 0;
        "net.ipv4.conf.default.send_redirects" = lib.mkDefault 0;
      }
      // lib.optionalAttrs (cfg.scanDetect.enable) {
        # synproxy needs loose conntrack off: with loose mode a
        # mid-stream ACK is picked up as a new connection instead
        # of INVALID, which bypasses cookie validation (iptables
        # SYNPROXY man page).
        "net.netfilter.nf_conntrack_tcp_loose" = lib.mkDefault 0;
      }
      // lib.optionalAttrs honeypotEnabled {
        "net.ipv4.ip_forward" = 1;
      };

    systemd.services.bunker-mode-metrics = lib.mkIf cfg.metrics.enable {
      description = "nftables exporter (bunker-mode counters)";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig = {
        Type = "simple";
        DynamicUser = true;
        AmbientCapabilities = "CAP_NET_ADMIN";
        CapabilityBoundingSet = "CAP_NET_ADMIN";
        ExecStart = "${lib.getExe cfg.metrics.package} --config ${metricsConfig}";
      };
    };

    # OpenSSH must log at DEBUG1 to expose the client banner:
    # kex.c logs "Remote protocol version ..., remote software
    # version <banner>" with debug() (SYSLOG_LEVEL_DEBUG1). INFO and
    # VERBOSE do not carry it. CrowdSec consumes only the banner
    # lines; the extra DEBUG1 volume is the cost of this feature.
    # LogLevel lives in settings, not extraConfig: the generated
    # settings block already carries LogLevel INFO first, and sshd
    # keeps the first value seen, so an appended line never took
    # effect (VM-proven). DEBUG1 is not needed for the password
    # scenarios, which key on the INFO-level Failed lines.
    services.openssh.settings = lib.mkMerge [
      (lib.mkIf (cfg.ssh.keysOnly && config.services.openssh.enable) {
        PasswordAuthentication = false;
        KbdInteractiveAuthentication = false;
        PermitRootLogin = lib.mkDefault "prohibit-password";
        AuthenticationMethods = "publickey";
      })
      (lib.mkIf (cfg.ssh.enable || cfg.extraSshBanners != [ ]) {
        LogLevel = "DEBUG1";
      })
      # OpenSSH 10.6 enables per-source penalties by default:
      # five rapid failed authentications accrue 5s each, pass
      # the 15s activation minimum, and refuse the source before
      # authentication (observed in the VM run: penalty of
      # 19.228s after the fourth failure, fifth attempt reset in
      # 0.04s with no Failed line). That starves the CrowdSec
      # ssh-pubkey-failures scenario (5 in 10m): only
      # four events ever reach the parser, so the bucket never
      # overflows and no 24h decision exists. Raising the
      # activation minimum to the 10m scenario window with the
      # default 5s per-failure penalty lets repeated failures
      # reach the parser first; CrowdSec then owns the ban. Gate
      # on crowdsecEnabled too: the pubkey scenario renders only
      # inside services.crowdsec (mkIf crowdsecEnabled), so with
      # CrowdSec off there is no parser to starve and no reason
      # to weaken the stock penalty. The value stays overridable
      # at mkDefault priority.
      (lib.mkIf (crowdsecEnabled && cfg.sshPasswordBan.enable && config.services.openssh.enable) {
        PerSourcePenalties = lib.mkDefault "authfail:5s min:10m";
      })
    ];

    # Local-only CrowdSec. Hub collections install at activation
    # (crowdsec-setup runs cscli hub update + install and needs
    # network once); CAPI and console sharing stay off (asserted).
    # Custom parsers/scenarios land under /etc/crowdsec via the
    # module tmpfiles mechanism; data files are fetched hourly by
    # bunker-mode-ua-fetch and read by path (RegexpInFile).
    # The services.crowdsec attrset is built conditionally: on
    # the old crowdsec layout settings.parsers.s02Enrich does not
    # exist, and any definition of it fails eval even under
    # lib.mkIf false, so that leaf is present only when the
    # option exists (new layout). On the old layout the same
    # parser goes to localConfig.parsers.s02Enrich instead; both
    # modules render it into /etc/crowdsec/parsers/s02-enrich/.
    # caddyNormParser must run after the hub caddy-logs parser
    # (s01-parse, next_stage on success) has set the Meta fields
    # its filter reads, so it belongs in s02-enrich on both
    # layouts; see the stage-placement note on caddyNormParser
    # and the layout probe at the top of this module.
    services.crowdsec = lib.mkIf crowdsecEnabled (
      lib.recursiveUpdate
      {
        enable = true;
        # LAPI role wiring (R22): a server host listens on its
        # private interface; agent hosts point at it. CrowdSec in
        # agent mode still runs a local engine whose decisions push
        # locally; the shared LAPI is the fleet source of truth.
        settings.config.api.server.listen_uri =
          lib.mkIf (cfg.crowdsecLapi.role != "agent")
            (lib.mkDefault "${cfg.crowdsecLapi.lapi.listen}:${toString cfg.crowdsecLapi.lapi.port}");
        settings.config.api.client.credentials_path =
          lib.mkIf (cfg.crowdsecLapi.lapi.machineCredentials != null)
            cfg.crowdsecLapi.lapi.machineCredentials;
        hub.collections = crowdsecCollections;
        settings.acquisitions = crowdsecAcquisitions;
        settings.parsers.s01Parse =
          lib.optional (cfg.ssh.enable || cfg.extraSshBanners != [ ]) sshBannerParser
          ++ lib.optional layer4DropEffective l4DropParser;
        settings.postOverflows.s01Whitelist =
          lib.optionals (cfg.allowlist4 != [ ] || cfg.allowlist6 != [ ] || neverBan4 != [ ] || neverBan6 != [ ]) [ crowdsecWhitelist ];
        settings.scenarios =
          (lib.optional (cfg.ssh.enable || cfg.extraSshBanners != [ ]) sshBannerScenario)
          ++ (lib.optional (cfg.sshPasswordBan.enable) sshPasswordScenario)
          ++ (lib.optional (cfg.sshPasswordBan.enable) sshPasswordTryScenario)
          ++ (lib.optional (cfg.sshPasswordBan.enable) sshPubkeyScenario)
          ++ (lib.optional ((cfg.nginx.banOnMatch || cfg.caddy.enable) && !effectiveHttpRejectBan) badUaScenario)
          ++ (lib.optional effectiveHttpRejectBan httpRejectScenario)
          ++ (lib.optional (cfg.tripwires.httpPaths != [ ] && (cfg.caddy.enable || cfg.nginx.enable)) httpTripwireScenario)
          ++ (lib.optional (cfg.defaultHost444 && cfg.caddy.enable) httpDefaultHostScenario)
          ++ (lib.optional cfg.caddy.coraza.enable corazaScenario)
          ++ (lib.optional layer4DropEffective l4DropScenario);
        settings.profiles =
          lib.optional effectiveHttpRejectBan httpRejectProfile
          ++ lib.optional cfg.sshPasswordBan.enable sshPasswordProfile
          ++ lib.optional ((cfg.ssh.enable || cfg.extraSshBanners != [ ]) || ((cfg.nginx.banOnMatch || cfg.caddy.enable) && !effectiveHttpRejectBan)) bannerBansProfile
          ++ lib.optional (cfg.tripwires.httpPaths != [ ] && (cfg.caddy.enable || cfg.nginx.enable)) httpTripwireProfile
          ++ lib.optional (cfg.defaultHost444 && cfg.caddy.enable) httpDefaultHostProfile
          ++ lib.optional layer4DropEffective l4DropProfile
          ++ [
          {
            name = "default_ip_remediation";
            filters = [ "Alert.Remediation == true && Alert.GetScope() == 'Ip'" ];
            decisions = [
              {
                type = "ban";
                duration = cfg.crowdsec.banDuration;
              }
            ];
            on_success = "break";
          }
          {
            name = "default_range_remediation";
            filters = [ "Alert.Remediation == true && Alert.GetScope() == 'Range'" ];
            decisions = [
              {
                type = "ban";
                duration = cfg.crowdsec.banDuration;
              }
            ];
            on_success = "break";
          }
        ];
        settings.config.prometheus = {
          enabled = true;
          level = "full";
          listen_addr = "127.0.0.1";
          listen_port = 6060;
        };
        settings.config.api.server.online_client.credentials_path = lib.mkForce null;
        settings.console.enrollKeyFile = lib.mkForce null;
        settings.console.configuration = {
          share_manual_decisions = false;
          share_custom = false;
          share_tainted = false;
          share_context = false;
        };
      }
      (
        (lib.optionalAttrs caddyNormViaSettings {
          settings.parsers.s02Enrich =
            lib.optional cfg.caddy.enable caddyNormParser;
        })
        // (lib.optionalAttrs (!caddyNormViaSettings) {
          localConfig.parsers.s02Enrich =
            lib.optional cfg.caddy.enable caddyNormParser;
        })
      )
    );

    # Firewall bouncer in set-only mode against the dedicated
    # inet tables. createRulesets = false: this module declares
    # crowdsec_v4/crowdsec_v6 in crowdsecV4Table/crowdsecV6Table
    # plus their prerouting chains; the bouncer only maintains
    # set elements, so it never flushes or owns those tables.
    # Distinct names per family: nixpkgs keys its bouncer tables
    # by name (equal names collide), and the bouncer looks
    # tables up by name and takes the first match, so each name
    # must resolve to exactly its own inet table.
    services.crowdsec-firewall-bouncer = lib.mkIf crowdsecEnabled {
      enable = true;
      createRulesets = false;
      registerBouncer.enable = !(cfg.crowdsecLapi.role == "agent" && cfg.crowdsecLapi.lapi.bouncerCredentials != null);
      secrets.apiKeyPath =
        lib.mkIf (cfg.crowdsecLapi.role == "agent" && cfg.crowdsecLapi.lapi.bouncerCredentials != null)
          cfg.crowdsecLapi.lapi.bouncerCredentials;
      settings.api_url =
        if cfg.crowdsecLapi.lapi.url != "" then
          cfg.crowdsecLapi.lapi.url
        else if cfg.crowdsecLapi.role == "local" then
          lib.mkDefault "http://${cfg.crowdsecLapi.lapi.listen}:${toString cfg.crowdsecLapi.lapi.port}"
        else
          lib.mkIf false null;
      settings.mode = "nftables";
      settings.prometheus = {
        enabled = true;
        listen_addr = "127.0.0.1";
        listen_port = 60601;
      };
      settings.blacklists_ipv4 = crowdsecV4Set;
      settings.blacklists_ipv6 = crowdsecV6Set;
      settings.nftables.ipv4 = {
        enabled = true;
        set-only = true;
        table = crowdsecV4Table;
        chain = "crowdsec-chain";
      };
      settings.nftables.ipv6 = {
        enabled = true;
        set-only = true;
        table = crowdsecV6Table;
        chain = "crowdsec-chain";
      };
    };

    # Honeypot health check (R21). Probes the honeypot address over
    # TCP every 30s and owns the hp_gate sets in the
    # inet table: present while probes succeed, removed on failure,
    # so the forward falls back to drop within one interval.
    # (ip_forward sysctl merged into boot.kernel.sysctl above.)

    # Scan-ban exporter (R22): every ban this module writes
    # (scan_ban4/6, the fingerprint ban sets) propagates to the
    # local LAPI accountant so cscli and bunker-mode-why show the
    # same bans nft enforces, in every role (local included).
    # The timer polls the sets, batches the new or later-expiring
    # entries into one `cscli decisions import` JSON file per
    # reason, and keeps the exported expiries in a state file so
    # a sliding refresh re-pushes. Bouncer-written elements live
    # in the bouncer's own sets, never in ours, so a CrowdSec
    # decision that returns through the bouncer never re-triggers
    # an export. Failures are logged and exit nonzero (no silent
    # `|| true`); the journal shows them red.
    systemd.timers.bunker-mode-scan-export = lib.mkIf (crowdsecEnabled && cfg.scanDetect.enable) {
      description = "Export scan bans to the LAPI";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "1m";
        OnUnitActiveSec = "30s";
        Unit = "bunker-mode-scan-export.service";
      };
    };

    systemd.services.bunker-mode-scan-export = lib.mkIf (crowdsecEnabled && cfg.scanDetect.enable) {
      description = "Export scan bans to the LAPI";
      after = [ "crowdsec.service" ];
      wants = [ "crowdsec.service" ];
      serviceConfig = {
        Type = "oneshot";
        StateDirectory = "bunker-mode";
        ExecStart = toString (
          pkgs.writeShellScript "bunker-mode-scan-export" ''
            set -u
            # /run/current-system/sw/bin first: the NixOS crowdsec
            # module installs a cscli wrapper there that passes
            # -c=<store crowdsec.yaml> (the module writes no
            # /etc/crowdsec/config.yaml, so raw cscli fails). Raw
            # ${pkgs.crowdsec}/bin stays a fallback for contexts
            # without a system profile. Limit: this depends on the
            # system profile; upgrade path is a nixpkgs-exposed
            # cscli wrapper if one ever appears.
            export PATH=/run/current-system/sw/bin:${pkgs.nftables}/bin:${pkgs.python3}/bin:${pkgs.gnugrep}/bin:${pkgs.gawk}/bin:${pkgs.coreutils}/bin:${pkgs.crowdsec}/bin:$PATH
            state_dir=/var/lib/bunker-mode
            state="$state_dir/scan-exported.txt"
            mkdir -p "$state_dir"
            touch "$state"
            prefix=${toString cfg.scanDetect.banPrefix6}
            default_ttl=$(python3 -c 'import sys; print(sum(int(n)*u for n,u in __import__("re").findall(r"(\d+)([smhd])", sys.argv[1]) for u in [ {"s":1,"m":60,"h":3600,"d":86400}[u] ]))' "${cfg.scanDetect.banTimeout}")
            # One JSON decisions file per reason, imported in a
            # single cscli call each. Reasons name the source rule.
            tmpdir=$(mktemp -d "$state_dir/scan-export.XXXXXX")
            trap 'rm -rf -- "$tmpdir"' EXIT
            # nft output rows: "<value>[ timeout <n>s]" per element,
            # values may carry a trailing comma. ipv6 set elements
            # are the masked base WITHOUT /prefix (e.g.
            # 2001:db8:1:: ); the comma strip leaves a trailing
            # space we trim below.
            python3 - "$state" "$tmpdir" "$prefix" "$default_ttl" <<'PYEOF'
            import json, os, re, subprocess, sys, time
            state_path, outdir, prefix, default_ttl = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
            # nft -j elements are wrapped: {"elem": {"val": ...,
            # "timeout": <stored s>, "expires": <remaining s>}}.
            # Human-readable `nft list set` prints durations in
            # mixed units (9m59s) inside an `elements = { ... }`
            # block, which a line regex cannot parse; JSON can.
            def nft_rows(spec):
              try:
                p = subprocess.run(["nft", "-j", "list", "set"] + spec.split(),
                                   capture_output=True, text=True, timeout=10)
              except Exception as e:
                print(f"scan-export: nft list set {spec} failed: {e}", file=sys.stderr)
                sys.exit(1)
              if p.returncode != 0:
                print(f"scan-export: nft list set {spec} exited {p.returncode}: {p.stderr.strip()}", file=sys.stderr)
                sys.exit(1)
              out = {}
              try:
                data = json.loads(p.stdout)
              except Exception as e:
                print(f"scan-export: nft -j {spec} unparsable: {e}", file=sys.stderr)
                sys.exit(1)
              for node in data.get("nftables", []):
                s = node.get("set")
                if not s:
                  continue
                for wrapper in s.get("elem", []):
                  el = wrapper.get("elem", wrapper)
                  val = el.get("val")
                  if isinstance(val, dict):
                    if "prefix" in val:
                      pr = val["prefix"]
                      val = f"{pr.get('addr')}/{pr.get('len')}"
                    elif "concat" in val:
                      val = ".".join(str(x) for x in val["concat"])
                    else:
                      continue
                  ttl = el.get("expires", el.get("timeout", default_ttl))
                  out[str(val)] = int(ttl)
              return out
            prior = {}
            try:
              with open(state_path) as f:
                for line in f:
                  fields = line.rstrip("\n").split("\t")
                  if len(fields) == 3:
                    try: prior[f"{fields[0]}\t{fields[1]}"] = float(fields[2])
                    except ValueError: pass
            except FileNotFoundError:
              pass
            now = time.time()
            exports = {}
            current = {}
            def consider(reason, scope, value, ttl):
              key = (reason, value)
              current[key] = now + ttl
              prev = prior.get(f"{reason}\t{value}")
              if prev is None or current[key] > prev + 5:
                exports.setdefault(reason, []).append(
                  {"duration": f"{ttl}s", "reason": reason, "scope": scope.lower(),
                   "type": "ban", "value": value})
            for value, ttl in nft_rows("inet bunker_mode scan_ban4").items():
              consider("bunker-mode/scan-closed", "Ip", value, ttl)
            for value, ttl in nft_rows("inet bunker_mode scan_ban6").items():
              value = value.rstrip()
              if "/" not in value:
                value = f"{value}/{prefix}"
              consider("bunker-mode/scan-closed", "Range", value, ttl)
            ${lib.concatMapStringsSep "\n" (fp: ''
              for value, ttl in nft_rows("inet bunker_mode scan_fp_${fp.tool}_ban4").items():
                consider("bunker-mode/fp-${fp.tool}", "Ip", value, ttl)
              for value, ttl in nft_rows("inet bunker_mode scan_fp_${fp.tool}_ban6").items():
                value = value.rstrip()
                if "/" not in value:
                  value = f"{value}/${toString cfg.scanDetect.banPrefix6}"
                consider("bunker-mode/fp-${fp.tool}", "Range", value, ttl)
            '') scanFingerprintsClear}
            failed = False
            for reason, rows in exports.items():
              path = os.path.join(outdir, reason.replace("/", "_") + ".json")
              with open(path, "w") as f:
                json.dump(rows, f)
              print(f"{reason}: {len(rows)} decisions")
              r = subprocess.run(["cscli", "decisions", "import", "-i", path],
                                 capture_output=True, text=True, timeout=60)
              sys.stdout.write(r.stdout or ""); sys.stderr.write(r.stderr or "")
              if r.returncode != 0:
                print(f"scan-export: cscli import failed for {reason}", file=sys.stderr)
                failed = True
            if failed:
              sys.exit(1)
            with open(state_path, "w") as f:
              for (reason, value), expiry in sorted(current.items()):
                f.write(f"{reason}\t{value}\t{expiry}\n")
            PYEOF
            rc=$?
            if [ $rc -ne 0 ]; then
              echo "bunker-mode-scan-export: failed (exit $rc)" >&2
              exit $rc
            fi
          ''
        );
      };
    };

    # Hub sync: import other hubs' locally made bans (see
    # crowdsecLapi.syncFrom). Logic and tests in lapi_sync.py.
    # One unit walks all hubs; any failure fails the unit after
    # the remaining hubs ran.
    systemd.timers.bunker-mode-lapi-sync = lib.mkIf (cfg.crowdsecLapi.syncFrom != [ ]) {
      description = "Poll peer LAPI hubs";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "1m";
        OnUnitActiveSec = cfg.crowdsecLapi.syncInterval;
        Unit = "bunker-mode-lapi-sync.service";
      };
    };

    systemd.services.bunker-mode-lapi-sync = lib.mkIf (cfg.crowdsecLapi.syncFrom != [ ]) {
      description = "Import bans from peer LAPI hubs";
      after = [ "crowdsec.service" ];
      wants = [ "crowdsec.service" ];
      # cscli via the system wrapper (see scan-export above).
      path = [ "/run/current-system/sw" ];
      serviceConfig = {
        Type = "oneshot";
        StateDirectory = "bunker-mode";
        ExecStart = pkgs.writeShellScript "bunker-mode-lapi-sync" ''
          rc=0
          ${lib.concatMapStringsSep "\n" (h: ''
            ${pkgs.python3}/bin/python3 -I ${cfg.crowdsecLapi.syncScript} \
              --name ${lib.escapeShellArg h.name} --url ${lib.escapeShellArg h.url} \
              --key-file ${lib.escapeShellArg h.apiKeyFile} \
              --state /var/lib/bunker-mode/lapi-sync-${h.name}.json || rc=1
          '') cfg.crowdsecLapi.syncFrom}
          exit $rc
        '';
      };
    };

    # IPv6 /64 ban exporter: CrowdSec profiles cannot rewrite an
    # Ip decision value into a Range (value always comes from the
    # alert source), and cs-firewall-bouncer strips any "/" suffix
    # from decision values, so neither loads a /64 range. This
    # exporter materializes one: it polls Ip ban decisions, maps
    # each v6 address to its scanDetect.banPrefix6 CIDR, skips a
    # CIDR that would cover neverBan, a LAPI peer, or an allowlist
    # entry, and adds the CIDR to crowdsec_v6_range (interval set, inet table). The
    # bouncer still adds the single source address itself.
    systemd.timers.bunker-mode-crowdsec6-export = lib.mkIf crowdsecEnabled {
      description = "Materialize IPv6 /64 bans in crowdsec_v6";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "1m";
        OnUnitActiveSec = "30s";
        Unit = "bunker-mode-crowdsec6-export.service";
      };
    };

    systemd.services.bunker-mode-crowdsec6-export = lib.mkIf crowdsecEnabled {
      description = "Materialize IPv6 /64 bans in crowdsec_v6";
      after = [ "crowdsec.service" ];
      wants = [ "crowdsec.service" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = toString (
          pkgs.writeShellScript "bunker-mode-crowdsec6-export" ''
            # /run/current-system/sw/bin first: the NixOS crowdsec
            # module installs a cscli wrapper there that passes
            # -c=<store crowdsec.yaml> (the module writes no
            # /etc/crowdsec/config.yaml, so raw cscli fails). Raw
            # ${pkgs.crowdsec}/bin stays a fallback for contexts
            # without a system profile. Limit: this depends on the
            # system profile; upgrade path is a nixpkgs-exposed
            # cscli wrapper if one ever appears.
            export PATH=/run/current-system/sw/bin:${pkgs.nftables}/bin:${pkgs.python3}/bin:${pkgs.gawk}/bin:${pkgs.gnugrep}/bin:${pkgs.coreutils}/bin:${pkgs.crowdsec}/bin:$PATH
            state=/var/lib/bunker-mode/cs6-exported.txt
            mkdir -p "$(dirname "$state")"
            touch "$state"
            prefix=${toString cfg.scanDetect.banPrefix6}
            neverban=$(printf '%s\n' ${lib.escapeShellArgs (neverBan6 ++ cfg.crowdsecLapi.peers ++ cfg.allowlist6)})
            cscli decisions list -t ban --all -o raw 2>/dev/null \
              |awk -F, '$3 ~ /^Ip:/ { sub(/^Ip:/, "", $3); print $3 "," $9 }' \
              |grep -E '^[0-9a-fA-F:]+,[^,]*$' \
              |grep ':' \
              |sort -u > /tmp/cs6-current.txt || true
            while IFS=, read -r ip remaining || [ -n "$ip" ]; do
              [ -n "$ip" ] || continue
              cidr=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1]+"/"+sys.argv[2], strict=False))' "$ip" "$prefix" 2>/dev/null) || continue
              # Skip a CIDR that covers a never-ban address.
              skip=
              for nb in $neverban; do
                [ -n "$nb" ] || continue
                case "$nb" in
                  */*) python3 -c 'import ipaddress,sys
try:
    net=ipaddress.ip_network(sys.argv[1], strict=False); nb=ipaddress.ip_network(sys.argv[2], strict=False)
    sys.exit(0 if nb.subnet_of(net) else 1)
except Exception: sys.exit(1)' "$cidr" "$nb" && skip=1 ;;
                  :*) python3 -c 'import ipaddress,sys
try:
    net=ipaddress.ip_network(sys.argv[1], strict=False); addr=ipaddress.ip_address(sys.argv[2])
    sys.exit(0 if addr in net else 1)
except Exception: sys.exit(1)' "$cidr" "$nb" && skip=1 ;;
                esac
              done
              [ -n "$skip" ] && continue
              ttl=86400
              if [ -n "$remaining" ]; then
                ttl=$(python3 -c 'import re,sys
s=sys.argv[1]
parts=re.findall(r"(\d+)([hms])", s)
if parts and "".join(n+u for n,u in parts) == s:
    v=sum(int(n)*{"h":3600,"m":60,"s":1}[u] for n,u in parts)
    print(max(60,v))
else:
    print(86400)' "$remaining")
              fi
              nft add element inet ${crowdsecV6Table} ${crowdsecV6RangeSet} "{ $cidr timeout ''${ttl}s }" 2>/dev/null || true
              grep -qxF "$cidr" "$state" || echo "$cidr" >> "$state"
            done < /tmp/cs6-current.txt
          ''
        );
      };
    };

    systemd.timers.bunker-mode-honeypot = lib.mkIf honeypotEnabled {
      description = "Honeypot reachability health check (30s)";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "10s";
        OnUnitActiveSec = "30s";
        AccuracySec = "1s";
        Unit = "bunker-mode-honeypot.service";
      };
    };

    systemd.services.bunker-mode-honeypot = lib.mkIf honeypotEnabled {
      description = "Honeypot reachability health check";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = toString (
          pkgs.writeShellScript "bunker-mode-honeypot-health" ''
            hp_addr=${if cfg.honeypot.probeAddress != null then cfg.honeypot.probeAddress else honeypotAddr}
            hp_port=${toString cfg.honeypot.httpPort}
            # One gate element per external port, 45s timeout: a dead
            # health timer closes the gate on its own (fail closed).
            gate_elems='${lib.concatMapStringsSep ", " (p: "${p} timeout 45s") honeypotExternalPorts}'
            if timeout 3 ${pkgs.bash}/bin/bash -c "</dev/tcp/$hp_addr/$hp_port" 2>/dev/null; then
              ${pkgs.nftables}/bin/nft add element inet bunker_mode hp_gate "{ $gate_elems }" || true
              ${lib.optionalString crowdsecEnabled ''
                ${pkgs.nftables}/bin/nft add element inet ${crowdsecV4Table} hp_gate "{ $gate_elems }" 2>/dev/null || true
                ${pkgs.nftables}/bin/nft add element inet ${crowdsecV6Table} hp_gate "{ $gate_elems }" 2>/dev/null || true
              ''}
            else
              ${pkgs.nftables}/bin/nft flush set inet bunker_mode hp_gate || true
              ${lib.optionalString crowdsecEnabled ''
                ${pkgs.nftables}/bin/nft flush set inet ${crowdsecV4Table} hp_gate 2>/dev/null || true
                ${pkgs.nftables}/bin/nft flush set inet ${crowdsecV6Table} hp_gate 2>/dev/null || true
              ''}
            fi
          ''
        );
      };
    };

    # Operator tools (coordinator decision 2): why shows every
    # set, list and CrowdSec decision covering an address; unban
    # removes dynamic bans from CrowdSec and every dynamic nft set,
    # and refuses to touch a static-list member (it names the list
    # and points at allowlist4/allowlist6 instead).
    environment.systemPackages = [
      openPortScript
      (pkgs.writeShellApplication {
        name = "bunker-mode-why";
        # No raw pkgs.crowdsec runtime input: cscli must resolve to
        # the NixOS crowdsec module wrapper in
        # /run/current-system/sw/bin, which passes -c=<store
        # crowdsec.yaml>. Raw cscli reads /etc/crowdsec/config.yaml,
        # which the module does not write. Limit: depends on the
        # system profile; upgrade path is a nixpkgs-exposed wrapper.
        runtimeInputs = [
          "/run/current-system/sw/bin"
          pkgs.nftables
          pkgs.gnugrep
          pkgs.gawk
          pkgs.python3
        ];
        text = ''
          addr=''${1:?usage: bunker-mode-why <ip>}
          echo "== Address: $addr"
          echo "-- CrowdSec decisions"
          cscli decisions list -i "$addr" --all 2>/dev/null || true
          if case "$addr" in *:*) true;; *) false;; esac; then
            cidr=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1]+"/'+'${toString cfg.scanDetect.banPrefix6}'+'", strict=False))' "$addr" 2>/dev/null || true)
            if [ -n "$cidr" ]; then
              echo "-- CrowdSec decisions (range $cidr)"
              cscli decisions list --range "$cidr" --all 2>/dev/null || true
            fi
          fi
          echo "-- nftables membership"
          for famtable in "netdev ${netdevTable}" "inet ${inetTable}" ${lib.optionalString crowdsecEnabled "\"inet ${crowdsecV4Table}\" \"inet ${crowdsecV6Table}\""}; do
            fam=''${famtable%% *}; tbl=''${famtable##* }
            sets=$(nft list table "$fam" "$tbl" 2>/dev/null | grep -E '^[[:space:]]*set ' | awk '{print $2}' || true)
            for s in $sets; do
              if nft list set "$fam" "$tbl" "$s" 2>/dev/null | grep -qF "$addr"; then
                echo "$fam $tbl $s: contains $addr"
              elif case "$addr" in *:*) true;; *) false;; esac; then
                cidr=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1]+"/'+'${toString cfg.scanDetect.banPrefix6}'+'", strict=False))' "$addr" 2>/dev/null || true)
                [ -n "$cidr" ] && nft list set "$fam" "$tbl" "$s" 2>/dev/null | grep -qF "$cidr" && echo "$fam $tbl $s: contains $addr via $cidr"
              fi
            done
          done
        '';
      })
      (pkgs.writeShellApplication {
        name = "bunker-mode-unban";
        # No raw pkgs.crowdsec runtime input: cscli must resolve to
        # the NixOS crowdsec module wrapper in
        # /run/current-system/sw/bin, which passes -c=<store
        # crowdsec.yaml>. Raw cscli reads /etc/crowdsec/config.yaml,
        # which the module does not write. Limit: depends on the
        # system profile; upgrade path is a nixpkgs-exposed wrapper.
        runtimeInputs = [
          "/run/current-system/sw/bin"
          pkgs.nftables
          pkgs.gnugrep
          pkgs.gawk
          pkgs.python3
        ];
        text = ''
          addr=''${1:?usage: bunker-mode-unban <ip>}
          is_v6=0; case "$addr" in *:*) is_v6=1;; esac
          cidr=
          [ "$is_v6" = 1 ] && cidr=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1]+"/'+'${toString cfg.scanDetect.banPrefix6}'+'", strict=False))' "$addr" 2>/dev/null || true)
          # Static-list check first: refuse without changes.
          static_list=
          for s in ${lib.concatMapStringsSep " " (n: sanitize n + "_4 " + sanitize n + "_6") cfg.lists}; do
            if nft list set netdev ${netdevTable} "$s" 2>/dev/null | grep -qF "$addr"; then static_list="$s"; break; fi
          done
          if [ -n "$static_list" ]; then
            echo "bunker-mode-unban: $addr is in static list set $static_list (netdev ${netdevTable})." >&2
            echo "Static lists are published files, not dynamic bans; nothing was changed." >&2
            echo "To exempt this address, add it to services.bunker-mode.allowlist4 / allowlist6 and rebuild." >&2
            exit 1
          fi
          removed=0
          echo "== Removing dynamic bans for $addr"
          if cscli decisions delete -i "$addr" >/dev/null 2>&1; then echo "crowdsec: deleted Ip decision for $addr"; removed=1; fi
          if [ -n "$cidr" ] && cscli decisions delete --range "$cidr" >/dev/null 2>&1; then echo "crowdsec: deleted range decision for $cidr"; removed=1; fi
          for spec in "inet ${crowdsecV4Table} ${crowdsecV4Set}" "inet bunker_mode scan_ban4" "inet bunker_mode scan_ban6" "inet ${crowdsecV6Table} ${crowdsecV6Set}" "inet ${crowdsecV6Table} ${crowdsecV6RangeSet}" ${lib.concatMapStringsSep " " (fp: "\"inet bunker_mode scan_fp_${fp.tool}_ban4\" \"inet bunker_mode scan_fp_${fp.tool}_ban6\"") scanFingerprintsClear}; do
            # Intentional word splitting: spec is "fam table set".
            # shellcheck disable=SC2086
            set -- $spec; fam=$1; tbl=$2; sname=$3
            for elem in "$addr" $cidr; do
              [ -n "$elem" ] || continue
              if nft list set "$fam" "$tbl" "$sname" 2>/dev/null | grep -qF "$elem"; then
                if nft delete element "$fam" "$tbl" "$sname" "{ $elem }" 2>/dev/null; then echo "nft $fam $tbl $sname: removed $elem"; removed=1; fi
              fi
            done
          done
          if [ "$removed" = 0 ]; then echo "nothing found to remove for $addr"; fi
        '';
      })
    ];

    systemd.timers.bunker-mode = {
      description = "Hourly bunker-mode refresh";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.refreshInterval;
        RandomizedDelaySec = "10min";
        Persistent = true;
        Unit = "bunker-mode-refresh.service";
      };
    };

    systemd.services.bunker-mode-refresh = {
      description = "Refresh bunker-mode nft sets from ${cfg.listsUrl}";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${updateScript}/bin/bunker-mode-update";
        # The loaded sets survive a failed fetch; the unit still
        # fails visibly so the failure shows in journal and status.
      };
    };

    systemd.services.bunker-mode-openport-check = lib.mkIf (cfg.scanDetect.enable) {
      description = "Warn about TCP listeners missing from the rendered open set";
      after = [
        "network-online.target"
        "nftables.service"
      ];
      wants = [
        "network-online.target"
        "nftables.service"
      ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${openPortScript}/bin/bunker-mode-openport-check";
        # Warn only: the script always exits 0.
      };
    };

    systemd.services.bunker-mode-boot = {
      description = "Load persisted bunker-mode sets (last good copy)";
      after = [ "nftables.service" ];
      wants = [ "nftables.service" ];
      before = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${bootScript}/bin/bunker-mode-boot";
        RemainAfterExit = true;
      };
    };

    systemd.timers.bunker-mode-ua = lib.mkIf needsUa {
      description = "Hourly UA/SSH list refresh";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.refreshInterval;
        RandomizedDelaySec = "10min";
        Persistent = true;
        Unit = "bunker-mode-ua-refresh.service";
      };
    };

    systemd.services.bunker-mode-ua-refresh = lib.mkIf needsUa {
      description = "Refresh UA/SSH lists, CrowdSec data files and reload web servers";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${uaFetchScript}/bin/bunker-mode-ua-fetch";
      };
    };

    systemd.tmpfiles.rules = [
      "d ${stateDir} 0755 root root -"
      "d ${crowdsecDataDir} 0755 root root -"
    ]
    ++ lib.optional cfg.nginx.enable "d /var/log/nginx 0755 nginx nginx -"
    ++ lib.optional cfg.caddy.enable "d /var/log/caddy 0755 caddy caddy -"
    # The CrowdSec file tail reads this log as the crowdsec user.
    # Caddy applies the mode only when it creates the file, so a
    # file created before the mode landed (or by another vhost)
    # keeps its old mode; the tmpfiles rule fixes ownership and
    # mode on every activation.
    ++ lib.optional cfg.caddy.enable "f ${caddyAccessLog} 0644 caddy caddy -"
    ++ lib.optional layer4DropEffective "f ${l4DropLog} 0644 caddy caddy -";

    # mkIf on the whole stanza: with CrowdSec off, a bare
    # users.users.crowdsec.extraGroups declaration would still
    # create the user and fail the user assertions.
    users.users.crowdsec = lib.mkIf (crowdsecEnabled && cfg.caddy.enable) {
      extraGroups = [ "caddy" ];
    };

    system.activationScripts.bunker-mode-caddy-snippet = lib.mkIf cfg.caddy.enable {
      text = ''
        if [ ! -e ${caddySnippetFile} ]; then
          install -d -m 0755 ${stateDir}
          printf '# Generated by bunker-mode: no UA data yet.\n' > ${caddySnippetFile}
        fi
      '';
    };

    # nginx includes the fetched UA map at config load, and the
    # module's own map block references $bad_ua, which only the
    # fetched file defines. Seed a default map defining $bad_ua as
    # 0 when no fetched copy exists yet, so nginx starts before
    # the first fetch lands. The fetch overwrites it in place.
    system.activationScripts.bunker-mode-ua-map = lib.mkIf cfg.nginx.enable {
      text = ''
        if [ ! -e ${uaMapFile} ]; then
          install -d -m 0755 ${stateDir}
          printf 'map $http_user_agent $bad_ua {\n    default 0;\n}\n' > ${uaMapFile}
        fi
      '';
    };


    services.nginx = lib.mkIf cfg.nginx.enable {
      appendHttpConfig = ''
        include ${uaMapFile};
        map $bad_ua $bunker_mode_ua_blocked {
          default 0;
          1 1;
        }
      '';
      virtualHosts = lib.listToAttrs (
        map
          (vhost: {
            name = vhost;
            value = {
              extraConfig = ''
                access_log ${nginxAccessLog} combined;
                if ($bunker_mode_ua_blocked) {
                  return 403;
                }
              '';
            };
          })
          cfg.nginx.vhosts
      );
    };

    # Caddy: JSON access log for opted-in vhosts (CrowdSec caddy
    # collection), bad-UA snippet import (regenerated hourly),
    # reload on refresh. Coraza: plugin build via withPlugins
    # (plugin carries the OWASP CRS ruleset), per-vhost directive,
    # runtime log acquired by the barnoux/caddy-coraza parser.
    services.caddy = lib.mkIf cfg.caddy.enable (
      let
        corazaEngine =
          if cfg.caddy.coraza.mode == "blocking" then "On" else "DetectionOnly";
        vhostConfig = {
          logFormat = ''
            output file ${caddyAccessLog} {
              mode 0644
            }
            format json
          '';
          extraConfig = ''
            header -Server
            ${tripwireMatchers}
            ${tripwireHandles}
            import ${caddySnippetFile}
            ${
              lib.optionalString cfg.caddy.coraza.enable ''
                coraza_waf {
                  load_owasp_crs
                  directives `
                    Include @coraza.conf-recommended
                    Include @crs-setup.conf.example
                    Include @owasp_crs/*.conf
                    SecRuleEngine ${corazaEngine}
                    SecAction "id:900000, phase:1, pass, t:none, nolog, tag:'OWASP_CRS', setvar:tx.blocking_paranoia_level=${toString cfg.caddy.coraza.paranoiaLevel}"
                    SecAction "id:900001, phase:1, pass, t:none, nolog, tag:'OWASP_CRS', setvar:tx.detection_paranoia_level=${toString cfg.caddy.coraza.detectionParanoiaLevel}"
                    SecAction "id:900110, phase:1, pass, t:none, nolog, tag:'OWASP_CRS', setvar:tx.inbound_anomaly_score_threshold=${toString cfg.caddy.coraza.inboundAnomalyThreshold}, setvar:tx.outbound_anomaly_score_threshold=${toString cfg.caddy.coraza.outboundAnomalyThreshold}"
                  `
                }
                ${
                  lib.optionalString corazaToHoneypot ''
                    handle_errors {
                      @bunker_coraza_block {
                        expression {http.error.message}.startsWith("interruption triggered")
                      }
                      handle @bunker_coraza_block {
                        header {
                          -X-Bunker-Mode-Internal*
                          X-Bunker-Coraza "1"
                        }
                        reverse_proxy ${honeypotUpstream} {
                          header_up X-Forwarded-For {remote_host}
                          header_up -X-Bunker-Mode-Internal*
                        }
                      }
                      handle {
                        respond "Forbidden" 403
                      }
                    }
                  ''
                }
              '' 
            }
          '';
        };
        # Plugin build: one withPlugins binary carries the Coraza
        # pin (when coraza is on), the caddy-l4 pin (when layer4
        # is on) and cfg.caddy.extraPlugins. Hashes are per plugin
        # set: the shipped combinations carry built-in hashes;
        # any other set takes cfg.caddy.pluginsHash, and null
        # falls back to lib.fakeHash so the first build prints
        # the correct hash. Coraza-only keeps the pre-layer4 hash.
        # Coraza pin matches the plugin's go.mod (caddy v2.11.7,
        # coraza v3.8.1, CRS v4.30.0); crsPin reads this line.
        caddyPlugins =
          (lib.optional cfg.caddy.coraza.enable "github.com/corazawaf/coraza-caddy/v2@v2.7.0")
          ++ (lib.optional cfg.caddy.layer4.enable "github.com/mholt/caddy-l4@v0.1.3")
          ++ cfg.caddy.extraPlugins;
        caddyPluginsHash =
          if cfg.caddy.pluginsHash != null then
            cfg.caddy.pluginsHash
          else if cfg.caddy.coraza.enable && cfg.caddy.layer4.enable && cfg.caddy.extraPlugins == [ ] then
            "sha256-TO9fF4AejaXSxb51ndj2kEY2jZeo19uXejk5LwnTK9Y="
          else if cfg.caddy.layer4.enable && !cfg.caddy.coraza.enable && cfg.caddy.extraPlugins == [ ] then
            "sha256-twZqaTXvLUkywYEut5nYvFM3zoXa8AotXltz+gUZV30="
          else if cfg.caddy.coraza.enable && !cfg.caddy.layer4.enable && cfg.caddy.extraPlugins == [ ] then
            "sha256-X6niv3on5KM3vMgdJtdSMhQPA8f+AcocGvlolR07iHU="
          else
            lib.fakeHash;
        # Layer4 listener-wrapper block (caddy-l4 docs/servers.md):
        # `layer4` before `tls` in listener_wrappers, so routes see
        # the TCP connection before TLS termination. Empirically
        # (built binary, loopback probes), a no-matcher catch-all
        # route matches everything, including connections whose
        # earlier tls matchers reported "needs more data", and a
        # matched route with non-terminal handlers (vars) that is
        # not the last route also blocks fall-through. The drop
        # route therefore carries an explicit matcher: tls with
        # SNI not in the passthrough or served-vhost sets (empty
        # SNI never equals a literal name, so no-SNI TLS drops
        # too), followed by a vars route that matches only the
        # un-stamped remainder and hands it to the HTTP app.
        # Non-TLS traffic matches no tls matcher and falls
        # through. The named bunker_l4 log block (only when the
        # drop route renders) DEBUG-routes the tls matcher and
        # listener loggers to the drop log the parser reads;
        # caddy-l4 has no log handler and the close handler does
        # not log.
        #
        # The drop negates at the layer4 level (`not tls sni ...`,
        # layer4.matchers.not wrapping layer4.matchers.tls), not
        # inside the tls matcher. The nested `tls { not { sni ...
        # } }` form needs tls.handshake_match.not from the Caddy
        # core tls app, which older nixpkgs Caddy builds lack
        # (caddy-l4 v0.1.2 era binaries list only
        # tls.handshake_match.{local_ip,remote_ip,sni,sni_regexp,
        # alpn} and adapt fails with "module not registered:
        # tls.handshake_match.not"). The layer4-level not ships
        # with caddy-l4 itself, so the rendered config adapts on
        # either build; the caddyLayer4 check adapts it with both
        # the bunker binary and a v0.1.2 build.
        #
        # The bare `tls` matcher ahead of the `not` emits the
        # layer4.matchers.tls "matched" line (remote and
        # server_name) for every TLS ClientHello the drop set
        # evaluates, known SNI included; the `not` alone would
        # match unknown SNIs without logging a server_name at
        # all, leaving the CrowdSec parser nothing to grok. The
        # parser then keeps only unknown-SNI lines (its filter
        # excludes the served names), so the log shape and the
        # parser stay as they were. Empty SNI still logs an
        # empty server_name, which the parser grok rejects, so
        # no-SNI connections drop but never count toward a ban.
        layer4MatcherName =
          sni:
          "bunker_l4_" + (lib.replaceStrings [ "." "-" ] [ "_" "_" ] sni);
        layer4PassthroughRoutes = lib.concatStringsSep "\n" (
          lib.mapAttrsToList
            (sni: entry: ''
              @${layer4MatcherName sni} tls sni ${sni}
              route @${layer4MatcherName sni} {
              ${lib.optionalString entry.terminate ''
                    tls {
                        connection_policy {
                            default_sni ${sni}
                        }
                    }
              ''}${lib.optionalString (entry.proxyProtocol != null) ''
                    proxy ${entry.upstream} {
                        proxy_protocol ${entry.proxyProtocol}
                    }
              ''}${lib.optionalString (entry.proxyProtocol == null) ''
                    proxy ${entry.upstream}
              ''}
              }
            '')
            cfg.caddy.layer4.passthrough
        );
        layer4ServedNames =
          cfg.caddy.vhosts ++ lib.attrNames cfg.caddy.layer4.passthrough;
        # The sni Caddyfile directive needs at least one argument,
        # so an empty served list (no vhosts, no passthrough) renders
        # a name no client SNI equals; the not matcher stays true
        # for every real SNI either way.
        layer4DropSniList =
          if layer4ServedNames == [ ] then
            "bunker-mode.invalid"
          else
            lib.concatStringsSep " " layer4ServedNames;
        layer4DropRoutes = lib.optionalString layer4DropEffective ''
          @bunker_l4_drop {
              tls
              not tls sni ${layer4DropSniList}
          }
          route @bunker_l4_drop {
              vars bunker_l4_dropped 1
              close
          }
          @bunker_l4_pass vars bunker_l4_dropped 0
          route @bunker_l4_pass {
          }
        '';
        layer4GlobalConfig = lib.optionalString cfg.caddy.layer4.enable ''
          servers {
              listener_wrappers {
                  layer4 {
          ${layer4PassthroughRoutes}
                      @bunker_l4_acme tls {
                          alpn acme-tls/1
                      }
                      route @bunker_l4_acme {
                      }
          ${cfg.caddy.layer4.extraRoutes}
          ${layer4DropRoutes}
                  }
                  tls
              }
          ${
            lib.optionalString (cfg.caddy.serversExtraConfig != "") ''
                ${cfg.caddy.serversExtraConfig}
            ''
          }
          }
        '';
        layer4LogConfig = lib.optionalString layer4DropEffective ''
          log bunker_l4 {
              output file ${l4DropLog} {
                  mode 0644
              }
              format json
              level DEBUG
              include layer4.matchers.tls caddy.listeners.layer4
          }
        '';
      in
      {
        virtualHosts =
          lib.listToAttrs (
            map (vhost: {
              name = vhost;
              value = vhostConfig;
            }) cfg.caddy.vhosts
          )
          // defaultHost444Vhosts;
        globalConfig = ''
          order handle_errors first
          ${
            lib.optionalString cfg.caddy.coraza.enable ''
              order coraza_waf first
            ''
          }
          ${layer4GlobalConfig}
          ${layer4LogConfig}
        '';
      }
      // lib.optionalAttrs (caddyPlugins != [ ]) {
        package = pkgs.caddy.withPlugins {
          plugins = caddyPlugins;
          hash = caddyPluginsHash;
        };
      }
    );
  };
}

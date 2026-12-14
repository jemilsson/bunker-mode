# Per-list label split proof: renders the boot ruleset for a host
# with the split on (and a netdev interface, so both tables carry
# the label rules), builds the per-label sets from the fixture feeds
# with the builder, and asserts the counter names and the drop
# order. Imported by the flake as checks.<system>.listLabels, which
# runs `nft -c -f` on the text in the Nix sandbox and greps the
# generated sets.
#
# Fixture (list-labels-fixture.ndjson, min_label_size = 2):
#   artex none x2 (+1 v6), artex pojun x1, pentagi none x1 (+1 v6
#   pojun), tiny x1.
#   artex (3 IPs) and pentagi (2 IPs) keep their labels; artex pojun
#   (1 IP) folds to artex__other; pentagi pojun (1 IP) folds to
#   pentagi__other; tiny (1 IP) folds to other__none.
# Counters (per family _4/_6, in each table that uses them):
#   bunker_list__offensive_agency__agent__artex__none,
#   bunker_list__offensive_agency__agent__artex__other,
#   bunker_list__offensive_agency__agent__other__none,
#   bunker_list__offensive_agency__agent__pentagi__none,
#   bunker_list__offensive_agency__agent__pentagi__other,
#   bunker_list__firehol_level1__mixed__none__none
# Drop order (specificity): tool+cluster and tool labels run ahead
# of the mixed firehol label and the aggregate blocklist drop, so
# an IP in both offensive-agency/pojun and firehol counts under
# the offensive.agency counter only. The check proves the order
# from the ruleset text; the builder test in the pytest check
# proves the fixture sets.
{ lib, pkgs, nixpkgs }:
let
  labels = [
    "bunker_list__offensive_agency__agent__pentagi__other"
    "bunker_list__offensive_agency__agent__artex__none"
    "bunker_list__offensive_agency__agent__artex__other"
    "bunker_list__offensive_agency__agent__other__none"
    "bunker_list__offensive_agency__agent__pentagi__none"
    "bunker_list__firehol_level1__mixed__none__none"
  ];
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
          interfaces = [ "eth0" ];
          directions = [ "input" ];
          allowlist4 = [ "203.0.113.7/32" ];
          allowEmptyAllowlist = true;
          labelsSplit = true;
          labels = labels;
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
  inetTables = lib.filter (tbl: tbl.family != "netdev") (lib.attrValues tables);
  text = lib.concatStringsSep "\n" (map tableText inetTables);
  # The relabel regex the Prometheus module option ships; kept in
  # sync with prometheusRelabel by construction (both are asserted
  # against the same fixture names below).
  relabel =
    (host.services.bunker-mode.prometheusRelabel or [ ]);
  relabelRegexes = lib.unique (map (r: r.regex) relabel);
  builderScript = pkgs.writeText "list-labels-build.py" ''
    import sys
    sys.path.insert(0, sys.argv[1])
    import blocklist as bl
    from pathlib import Path
    text = Path(sys.argv[2]).read_text()
    sc = bl.SourceCfg(name="oa", type="feed", format="oa_json", min_label_size=2)
    hosts = bl.parse_offensive_feed("oa", text, sc)
    sets = bl.build_label_sets(hosts, sc.min_label_size, "offensive-agency")
    want_oa = sorted([
      "bunker_list__offensive_agency__agent__artex__none",
      "bunker_list__offensive_agency__agent__artex__other",
      "bunker_list__offensive_agency__agent__other__none",
      "bunker_list__offensive_agency__agent__pentagi__none",
      "bunker_list__offensive_agency__agent__pentagi__other",
    ])
    got = sorted(sets)
    assert got == want_oa, (got, want_oa)
    # Fold destinations carry the folded IPs.
    def textsof(name):
      return {str(n) for n in sets[name]}
    assert textsof("bunker_list__offensive_agency__agent__artex__other") == {"203.0.113.0/24"}, sets
    assert textsof("bunker_list__offensive_agency__agent__pentagi__other") == {"2001:db8:1::2/128"}, sets
    assert textsof("bunker_list__offensive_agency__agent__other__none") == {"203.0.113.0/24"}, sets
    assert "2001:db8:1::1/128" in textsof("bunker_list__offensive_agency__agent__artex__none"), sets
    # Family parsing: the family column is the tool. Feodo families
    # never fold (the list sets them); viriback families fold under
    # min_label_size, measured in distinct addresses before widening.
    feodo = bl.parse_feed("feodo-recommended", "text",
        "1.2.3.4 Lokibot\n5.6.7.8 Lokibot\n9.9.9.9 TinyFam\n")
    fsets = bl.fold_family_nets(feodo, 2, "feodo-recommended", "c2", fold_small=False)
    assert sorted(fsets) == [
        "bunker_list__feodo_recommended__c2__lokibot__none",
        "bunker_list__feodo_recommended__c2__tinyfam__none",
    ], fsets
    viri = bl.parse_feed("viriback", "viriback",
        "Family,URL,IP,FirstSeen\n"
        "Lokibot,http://x/,1.2.3.4,01-12-2026\n"
        "Lokibot,http://x/,5.6.7.8,01-12-2026\n"
        "TinyFam,http://x/,9.9.9.9,01-12-2026\n")
    vsets = bl.fold_family_nets(viri, 2, "viriback", "c2")
    assert sorted(vsets) == [
        "bunker_list__viriback__c2__lokibot__none",
        "bunker_list__viriback__c2__other__none",
    ], vsets
    # A tool set by the list itself never folds, at any size.
    csets = bl.fold_family_nets([(bl.ip_network("5.6.7.8/32"), "")], 50,
        "threatview-cobaltstrike", "c2", "cobaltstrike", fold_small=False)
    assert sorted(csets) == [
        "bunker_list__threatview_cobaltstrike__c2__cobaltstrike__none",
    ], csets
    # Relabel regex (Prometheus RE2 shape, Python re is compatible
    # for this pattern): lists/types/tools/clusters recover exactly.
    import re
    pat = re.compile(r"^bunker_list__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+)$")
    want = want_oa + [
        "bunker_list__firehol_level1__mixed__none__none",
        "bunker_list__viriback__c2__lokibot__none",
        "bunker_list__feodo_recommended__c2__tinyfam__none",
    ]
    for name in want:
      m = pat.match(name)
      assert m, name
      assert "__".join(m.groups()) == name[len("bunker_list__"):], name
    assert pat.match("bunker_list__offensive_agency__agent__artex__pojun")
    assert not pat.match("bunker_list__offensive_agency__agent__artex")
    assert not pat.match("bunker_list_offensive_agency_agent_artex_none")
    assert pat.match("bunker_list__offensive_agency__agent__artex__pojun_4").groups() == ("offensive_agency", "agent", "artex", "pojun_4")
    # Specificity order: tool (tier 1) ahead of mixed (tier 3); a
    # folded __other__none bucket is tier 1 too.
    ordered = list(bl.order_label_nets({**sets, **fsets, **vsets,
        "bunker_list__firehol_level1__mixed__none__none": []}))
    tool_at = ordered.index("bunker_list__viriback__c2__lokibot__none")
    other_at = ordered.index("bunker_list__offensive_agency__agent__other__none")
    mixed_at = ordered.index("bunker_list__firehol_level1__mixed__none__none")
    assert tool_at < mixed_at, ordered
    assert other_at < mixed_at, ordered
    print("list labels builder ok:", ", ".join(want_oa))
  '';
  # Drop order proof from the ruleset text: the artex rule (tier 1)
  # must precede the mixed firehol rule and the aggregate blocklist
  # rule in both tables. The builder orders the published file the
  # same way, so an IP in both offensive-agency and firehol counts
  # under the offensive.agency counter only.
  pentagiRule = ''counter name "bunker_list__offensive_agency__agent__pentagi__other_4"'';
  fireholRule = ''counter name "bunker_list__firehol_level1__mixed__none__none_4"'';
  aggRule = ''counter name "bunker_list__blocklist__mixed__none__none_4"'';
  before = needle: haystack: lib.head (lib.splitString needle haystack);
in
{
  text = text;
  inherit labels builderScript relabelRegexes;
  orderOk =
    let
      inetText = tables.bunker-mode-inet.content;
      netdevText = tables.bunker-mode-netdev.content;
      inetHead = before pentagiRule inetText;
      netdevHead = before pentagiRule netdevText;
    in
    !lib.hasInfix fireholRule inetHead
    && !lib.hasInfix aggRule inetHead
    && !lib.hasInfix fireholRule netdevHead
    && !lib.hasInfix aggRule netdevHead
    && lib.hasInfix pentagiRule inetText
    && lib.hasInfix pentagiRule netdevText;
}

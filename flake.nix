{
  description = "bunker-mode: scheduled IP/UA blocklists and an optional NixOS module that enforces them";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    nixpkgs-unstable.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  
    # Every public keyless feed is a flake input, refreshed daily
    # by the "Update sources" workflow job. The builder reads
    # store paths from BUNKER_MODE_INPUT_* env vars and never
    # fetches these URLs itself. Only token-gated [external.*]
    # lists and RDAP lookups stay runtime. coreruleset is pinned
    # to the release the bundled Coraza WAF ships and is excluded
    # from the daily update; a check fails if the versions
    # diverge.
    #
    # No input may point at a live URL: a changed upstream body
    # breaks evaluation with a narHash mismatch, so a downstream
    # consumer cannot evaluate this flake at all. Git-hosted feeds
    # pin to a commit rev. Plain-HTTP feeds with no versioned URL
    # are committed snapshots under sources/ (path inputs), refreshed
    # daily by the workflow (fetch_source_snapshots in blocklist.py).
    # Attribution for every source stays in config.toml.
    feodo = {
      flake = false;
      url = "path:./sources/feodo.txt";
    };
    spamhaus-drop-v4 = {
      flake = false;
      url = "path:./sources/spamhaus-drop-v4.json";
    };
    spamhaus-drop-v6 = {
      flake = false;
      url = "path:./sources/spamhaus-drop-v6.json";
    };
    dshield = {
      flake = false;
      url = "path:./sources/dshield.txt";
    };
    cins = {
      flake = false;
      url = "path:./sources/cins.txt";
    };
    firehol-level1 = {
      flake = false;
      url = "path:./sources/firehol-level1.netset";
    };
    ipsum = {
      flake = false;
      url = "github:stamparm/ipsum/74561b62d292dfa57a2a420234d2bd17dd2d2931";
    };
    maltrail = {
      flake = false;
      url = "github:stamparm/maltrail/482e22b268fa5fdc0366b7ecf70e69aa9e25a0be";
    };
    c2intel = {
      flake = false;
      url = "github:drb-ra/C2IntelFeeds/72e81bb1bf7ddf276f72f5102a19848d1a136d04";
    };
    threatview-ip = {
      flake = false;
      url = "path:./sources/threatview-ip.txt";
    };
    threatview-cobaltstrike = {
      flake = false;
      url = "path:./sources/threatview-cobaltstrike.txt";
    };
    et-compromised = {
      flake = false;
      url = "path:./sources/et-compromised.txt";
    };
    viriback = {
      flake = false;
      url = "path:./sources/viriback.csv";
    };
    c2tracker = {
      flake = false;
      url = "github:montysecurity/C2-Tracker/4b64dadb23bd4fbf508d4bc1843d1c4dd6c85fe7";
    };
    offensive-agency = {
      flake = false;
      url = "path:./sources/offensive-agency.ndjson";
    };
    ua-awesome = {
      flake = false;
      url = "github:mthcht/awesome-lists/ddd78a53cb3bd79cc5d710c307152b8e0cf5c213";
    };
    coreruleset = {
      flake = false;
      # Ref form, not /<ref>?rev=<sha>: the ?rev= form parses as a
      # path input (see nftables-exporter below). The lock pins the
      # rev behind v4.30.0, and crsPin reads the version from the
      # locked ref, so this input has no rev in its URL.
      url = "github:coreruleset/coreruleset/v4.30.0";
    };
    ua-device = {
      flake = false;
      url = "github:matomo-org/device-detector/9652679d585beadb9dd0bd65f5b2e547e10dcd39";
    };
    ua-crowdsec = {
      flake = false;
      url = "path:./sources/ua-crowdsec.txt";
    };
    ua-fail2ban = {
      flake = false;
      url = "github:fail2ban/fail2ban/012ef88e69629642a2f98866a3aa1c5f8be3bec2";
    };
    ua-crawler-guard = {
      flake = false;
      url = "github:monperrus/crawler-user-agents/52c8bbfbbea704d8d6e68200e03275f4e9cb7cd5";
    };
    # offensive.agency per-agent UA traces, as a committed snapshot.
    # The API needs one GET per agent slug, which a single file
    # input cannot express, so the daily workflow refreshes this
    # file (ETag revalidation, see fetch_oa_agents_snapshot in
    # blocklist.py) and the path input pins the committed copy.
    ua-offensive-agency = {
      flake = false;
      url = "path:./oa-agents.json";
    };
    cloudflare-v4 = {
      flake = false;
      url = "path:./sources/cloudflare-v4.txt";
    };
    cloudflare-v6 = {
      flake = false;
      url = "path:./sources/cloudflare-v6.txt";
    };
    aws-ranges = {
      flake = false;
      url = "path:./sources/aws-ranges.json";
    };
    gcp-ranges = {
      flake = false;
      url = "path:./sources/gcp-ranges.json";
    };
    googlebot-ranges = {
      flake = false;
      url = "path:./sources/googlebot-ranges.json";
    };
    bingbot-ranges = {
      flake = false;
      url = "path:./sources/bingbot-ranges.json";
    };
    applebot-ranges = {
      flake = false;
      url = "path:./sources/applebot-ranges.json";
    };
    # False-positive corpus for the quality gate: one plain prefix
    # per line (Tranco top-10000 resolved A/AAAA records, major
    # CDN/cloud published ranges, public DNS resolvers). Kept as a
    # committed file so the input is a path input; regenerate it
    # when the cloud range inputs move (see DESIGN.md).
    fp-corpus = {
      flake = false;
      url = "path:./fp-corpus.txt";
    };
    # metal-stack/nftables-exporter source for the metrics exporter
    # package (GPL-3.0); built in packages below, not a feed input.
    nftables-exporter = {
      # Slash form pins the rev. The /v0.4.3?rev=<sha> form parses as
      # a path input, so `src` became a nonexistent relative path
      # under the flake source and buildGoModule could not unpack it.
      url = "github:metal-stack/nftables-exporter/a138821e84fe45927c1e572cb070123c63bfceab";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, nixpkgs-unstable, nftables-exporter, ... }@inputs:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems f;

      # flake input names the builder reads, mapped to their
      # BUNKER_MODE_INPUT_* env var. Keys are the input names;
      # values are the env var suffixes used in blocklist.py.
      inputEnv = {
        feodo = "FEODO";
        spamhaus-drop-v4 = "SPAMHAUS_DROP_V4";
        spamhaus-drop-v6 = "SPAMHAUS_DROP_V6";
        dshield = "DSHIELD";
        cins = "CINS";
        firehol-level1 = "FIREHOL_LEVEL1";
        ipsum = "IPSUM";
        maltrail = "MALTRAIL";
        c2intel = "C2INTEL";
        threatview-ip = "THREATVIEW_IP";
        threatview-cobaltstrike = "THREATVIEW_COBALTSTRIKE";
        et-compromised = "ET_COMPROMISED";
        viriback = "VIRIBACK";
        c2tracker = "C2TRACKER";
        offensive-agency = "OFFENSIVE_AGENCY";
        ua-awesome = "UA_AWESOME";
        coreruleset = "CORERULESET";
        ua-device = "UA_DEVICE";
        ua-crowdsec = "UA_CROWDSEC";
        ua-fail2ban = "UA_FAIL2BAN";
        ua-crawler-guard = "UA_CRAWLER_GUARD";
        ua-offensive-agency = "UA_OFFENSIVE_AGENCY";
        cloudflare-v4 = "CLOUDFLARE_V4";
        cloudflare-v6 = "CLOUDFLARE_V6";
        aws-ranges = "AWS_RANGES";
        gcp-ranges = "GCP_RANGES";
        googlebot-ranges = "GOOGLEBOT_RANGES";
        bingbot-ranges = "BINGBOT_RANGES";
        applebot-ranges = "APPLEBOT_RANGES";
        fp-corpus = "FP_CORPUS";
      };
      inputExports = pkgs: nixpkgs.lib.concatMapStringsSep "\n"
        (name: "export BUNKER_MODE_INPUT_${inputEnv.${name}}=${inputs.${name}}")
        (builtins.attrNames inputEnv);
    in
    {
      packages = forAll
        (system:
          let pkgs = nixpkgs.legacyPackages.${system};
          in
          {
            default = pkgs.writeShellApplication {
              name = "bunker-mode";
              runtimeInputs = [ pkgs.python3 ];
              text = ''
                ${inputExports pkgs}
                exec ${pkgs.python3}/bin/python3 ${./blocklist.py} "$@"
              '';
            };
            # Daily lists built from the pinned feed inputs in this
            # flake (sources credited in config.toml and repeated in
            # each output header). Consumers copy the .nft/.txt set
            # files into bunker-mode's state directory; the module's
            # boot unit loads them at every activation. The store
            # path pins one build of the lists, so a consumer gets
            # exactly the lists its flake.lock selects.
            lists = pkgs.runCommand "bunker-mode-lists"
              {
                nativeBuildInputs = [ pkgs.python3 ];
                src = nixpkgs.lib.cleanSource ./.;
              }
              ''
                cp -r $src/. ./
                chmod -R u+w .
                ${inputExports pkgs}
                python3 blocklist.py --skip rdap --skip crawlers
                mkdir -p $out
                for f in blocklist.nft blocklist.txt blocklist-expanded.nft blocklist-expanded.txt scanners.nft scanners.txt list-labels.nft list-labels.txt; do
                  test -s "$f"
                  cp "$f" "$out/"
                done
                # The attribution header rides in every published file.
                test "$(grep -c '^# - ' blocklist.nft)" -gt 0
              '';
            vmTest = import ./nix/nixos-vm-test.nix {
              inherit pkgs;
              lib = nixpkgs.lib;
              nftables-exporter = self.packages.${system}.nftables-exporter;
            };
            # metal-stack/nftables-exporter (GPL-3.0). v0.4.3 needs
            # go 1.25, which the pinned nixpkgs provides.
            # Provisioned Grafana dashboard (JSON). Drop its path into
            # services.grafana.provision.dashboards.settings.providers[].options.path.
            grafana-dashboard = pkgs.runCommand "bunker-mode-grafana-dashboard" { } ''
              mkdir -p $out
              cp ${./nix/grafana/bunker-mode.json} $out/bunker-mode.json
            '';
            nftables-exporter = pkgs.buildGoModule {
              pname = "nftables-exporter";
              version = "0.4.3";
              src = nftables-exporter;
              vendorHash = "sha256-8QooGMczKUN7DjJQe5/szEYE+p0qqKqPIrVyapg/sYE=";
              subPackages = [ "." ];
              ldflags = [ "-s" "-w" ];
              meta = {
                description = "Prometheus exporter for nftables counters";
                homepage = "https://github.com/metal-stack/nftables-exporter";
                license = pkgs.lib.licenses.gpl3Only;
                mainProgram = "nftables-exporter";
              };
            };
          });

      devShells = forAll
        (system:
          let
            pkgs = nixpkgs.legacyPackages.${system};
            pkgsUnstable = nixpkgs-unstable.legacyPackages.${system};
          in
          {
            default = pkgs.mkShell {
              packages = [
                # One environment with the packages, so the editor's
                # ty server and pytest resolve the same first-party
                # code and third-party imports as the flake checks.
                (pkgs.python3.withPackages (ps: [ ps.pytest ps.pytest-timeout ]))
                pkgs.ruff
                pkgsUnstable.ty
              ];
              # Project root for ty and pytest, so both resolve
              # modules from this repo and not from a parent-tree
              # checkout or the interpreter's site-packages.
              shellHook = "export PYTHONPATH=$PWD''${PYTHONPATH:+:$PYTHONPATH}";
            };
          });

      checks = forAll
        (system:
          let
            pkgs = nixpkgs.legacyPackages.${system};
            pkgsUnstable = nixpkgs-unstable.legacyPackages.${system};
            py = pkgs.python3.withPackages (ps: [ ps.pytest ps.pytest-timeout ps.pytest-cov ]);
            lib = nixpkgs.lib;
          in
          {
            grafanaDashboard = pkgs.runCommand "bunker-mode-grafana-dashboard-check"
              {
                nativeBuildInputs = [ pkgs.python3 ];
                src = lib.cleanSource ./.;
              }
              ''
                python3 -I - "$src" <<'PYEOF'
                import json, pathlib, re, sys
                root = pathlib.Path(sys.argv[1])
                dash = json.loads((root / "nix/grafana/bunker-mode.json").read_text())
                readme = (root / "README.md").read_text()
                module = (root / "nix/nixos-module.nix").read_text()
                allowed = {
                    "nftables_counter_packets", "nftables_counter_bytes",
                    "cs_active_decisions", "cs_alerts", "cs_bucket_overflowed_total",
                    "fw_bouncer_banned_ips",
                }
                for panel in dash["panels"]:
                    for tgt in panel.get("targets", []):
                        for m in re.findall(r"(?<![\w.])([a-z][a-z0-9_]*)", tgt.get("expr", "")):
                            if m in allowed:
                                continue
                            # rate/increase wrappers and function names are fine.
                            if m in {"sum", "rate", "increase", "topk", "by", "instance"}:
                                continue
                            # Label names inside {} are fine; metric names are the
                            # tokens immediately before { or (.
                            if re.search(rf"\b{re.escape(m)}\s*[\{{(]", tgt.get("expr", "")):
                                raise AssertionError(f"panel {panel.get('id')} unknown metric {m}")
                # cs_*/fw_* names come from the upstream exporters, documented in
                # the README Grafana section by endpoint; the nftables names must
                # appear verbatim.
                for name in ("nftables_counter_packets", "nftables_counter_bytes"):
                    assert name in readme or name in module, f"{name} not documented"
                for needle in ("9630", "6060", "60601", "bunker_hardening_null", "bunker_honeypot_dnat", "bunker_fp_"):
                    assert needle in readme or needle in module, needle
                titles = [p["title"] for p in dash["panels"]]
                assert len(titles) == len(set(titles)), "duplicate panel titles"
                print(f"grafana dashboard ok: {len(titles)} panels")
                PYEOF
                touch $out
              '';
            # Existing suite, extended with a hard coverage floor on
            # first-party blocklist.py (pytest-cov 7.1.0 from nixpkgs).
            # Measured 2026-12-14: 1958/2544 statements, 76.97%.
            # Floor set 2pp below measured; raise it as coverage grows.
            pytest = pkgs.runCommand "bunker-mode-pytest"
              {
                nativeBuildInputs = [ py ];
                src = lib.cleanSource ./.;
              }
              ''
                cp -r $src/. ./
                chmod -R u+w .
                export PYTHONPATH=$PWD
                python3 -m pytest tests -q -p no:cacheprovider --timeout=60 \
                  --cov=blocklist --cov-report=term-missing --cov-fail-under=98
                touch $out
              '';
            # Diff-scoped mutation gate (mutmut 3.8.1 from nixpkgs).
            # blocklist.py is unchanged vs public master a83b2d5
            # (git diff a83b2d5 -- blocklist.py is empty), and mutmut
            # 3.8.1 has no changed-lines mode, so the whole first-party
            # module is mutated. Survivor ratchet: baseline 935 measured at 0c144b9 (6326 mutants, 5387 killed). Lower it as tests kill survivors; never raise it.
            # Hermetic: no network, fresh temp dir, no .git, so no
            # baseline comparison depends on a mutable remote.
            mutation = pkgs.runCommand "bunker-mode-mutation"
              {
                nativeBuildInputs = [ py pkgs.mutmut ];
                src = lib.cleanSource ./.;
              }
              ''
                cp -r $src/. ./
                chmod -R u+w .
                export PYTHONPATH=$PWD
                export HOME=$TMPDIR
                mutmut run --max-children 2
                python3 - <<'PYEOF'
                import json, pathlib, sys
                meta = json.loads(pathlib.Path("mutants/blocklist.py.meta").read_text())
                surv = [k for k, v in meta["exit_code_by_key"].items() if v == 0]
                total = len(meta["exit_code_by_key"])
                killed = sum(1 for v in meta["exit_code_by_key"].values() if v in (1, 3))
                print(f"mutation: {total} mutants, {killed} killed, {len(surv)} survived")
                for name in sorted(surv):
                    print(f"  SURVIVED {name}")
                if len(surv) > 935:
                    print("mutation: survivors above ratchet 935 (test gaps): see names above", file=sys.stderr)
                    sys.exit(1)
                PYEOF
                touch $out
              '';
            # Advisory duplicate-code scan (similarity-py 0.5.0).
            # No --fail-on-duplicates: matches are reported, never
            # fail. blocklist.py has no diff vs a83b2d5, so the
            # first-party source itself is the baseline.
            similarity = pkgs.runCommand "bunker-mode-similarity"
              {
                nativeBuildInputs = [ pkgs.similarity ];
                src = lib.cleanSource ./.;
              }
              ''
                cp -r $src/. ./
                similarity-py --threshold 0.9 --min-tokens 50 blocklist.py
                echo "similarity advisory scan done (non-failing by design)" > $out
              '';
            ruff = pkgs.runCommand "bunker-mode-ruff"
              {
                nativeBuildInputs = [ pkgs.ruff ];
                src = lib.cleanSource ./.;
              }
              ''
                cp -r $src/. ./
                ruff check .
                ruff format --check .
                touch $out
              '';
            # A downstream host imports nixosModules.default with typical
            # options (22/80/443 open, Caddy edge on) and must evaluate
            # its toplevel drvPath. Context is discarded so the check
            # proves evaluation only and never builds the system.
            consumerEval =
              let
                r = import ./nix/tests/consumer-eval.nix {
                  inherit nixpkgs system;
                  bunkerMode = self;
                };
              in
              pkgs.runCommand "bunker-mode-consumer-eval"
                { drvPath = builtins.unsafeDiscardStringContext r.drvPath; }
                "echo \"$drvPath\" > $out";
            # Same consumer host with CrowdSec off: proves no
            # unguarded read of optional-service config breaks
            # evaluation when the feature is disabled.
            consumerEvalCrowdsecOff =
              let
                r = import ./nix/tests/consumer-eval.nix {
                  inherit nixpkgs system;
                  bunkerMode = self;
                  crowdsecOff = true;
                };
              in
              pkgs.runCommand "bunker-mode-consumer-eval-crowdsec-off"
                { drvPath = builtins.unsafeDiscardStringContext r.drvPath; }
                "echo \"$drvPath\" > $out";
            honeypotEval = import ./nix/honeypot-eval-check.nix { inherit nixpkgs lib pkgs; };
            # Regression check: a host with no `interfaces` value
            # renders the inet prerouting drops without any netdev
            # ingress chains. The inet table must declare the named
            # static-drop counters it references (nft named counters
            # are table-scoped), or the boot ruleset fails `nft -c`.
            # The file is written at eval time; the sandbox run only
            # parses it. `nft -c` needs netlink for device hooks, so
            # run it under `unshare -rn` (root in a private netns).
            # The rendered text already excludes the netdev table,
            # whose ingress chains name devices.
            inetCountersNoInterfaces =
              let
                evalResults = import ./nix/tests/eval-inet-counters.nix {
                  inherit pkgs nixpkgs;
                  lib = pkgs.lib;
                };
                ruleset = pkgs.writeText "bunker-mode-inet-counters.nft" evalResults.text;
              in
              pkgs.runCommand "bunker-mode-inet-counters"
                {
                  nativeBuildInputs = [ pkgs.nftables pkgs.util-linux ];
                  inherit ruleset;
                }
                ''
                  unshare -rn nft -c -f "$ruleset"
                  touch $out
                '';
            # Forward source proof: a host with directions input and
            # forward renders listed-source drops in the forward
            # chain (after the established accept and the destination
            # drops), and `nft -c` accepts the ruleset. DNAT'd guest
            # traffic comes from the internet, so a listed source
            # must not reach a forwarded guest.
            forwardSourceCheck =
              let
                evalResults = import ./nix/tests/eval-forward-source.nix {
                  inherit pkgs nixpkgs;
                  lib = pkgs.lib;
                };
                ruleset = pkgs.writeText "bunker-mode-forward-source.nft" evalResults.text;
                a = evalResults.assertions;
              in
              pkgs.runCommand "bunker-mode-forward-source"
                {
                  nativeBuildInputs = [ pkgs.nftables pkgs.util-linux ];
                  inherit ruleset;
                }
                ''
                  unshare -rn nft -c -f "$ruleset"
                  grep -q "ip saddr @blocklist_inet_4" "$ruleset"
                  grep -q "ip6 saddr @blocklist_inet_6" "$ruleset"
                  ${if a.sourceAfterDestination && a.sourceAfterEstablished && a.hasSourceDrops && a.hasForwardChain then "true" else "echo 'forward source order proof failed' >&2; exit 1"}
                  touch $out
                '';
            # Per-list label split proof: ruleset renders with split
            # on (netdev and inet tables, counters declared in the
            # table that uses them), `nft -c` accepts it, the builder
            # derives the fixture counter names (artex, pentagi,
            # cluster pojun, tiny label folding to other, feodo and
            # viriback families), and the drop order puts labeled
            # rules ahead of the mixed and aggregate rules.
            # The netdev table names eth0, so the check parses under
            # `unshare -rn` like inetCountersNoInterfaces.
            listLabels =
              let
                evalResults = import ./nix/tests/eval-list-labels.nix {
                  inherit pkgs nixpkgs;
                  lib = pkgs.lib;
                };
                ruleset = pkgs.writeText "bunker-mode-list-labels.nft" evalResults.text;
              in
              pkgs.runCommand "bunker-mode-list-labels"
                {
                  nativeBuildInputs = [ pkgs.nftables pkgs.util-linux py ];
                  inherit ruleset;
                }
                ''
                  unshare -rn nft -c -f "$ruleset"
                  if [ "${if evalResults.orderOk then "1" else "0"}" != 1 ]; then
                    echo "listLabels: drop order proof failed (labeled rule must precede mixed and aggregate rules)" >&2
                    exit 1
                  fi
                  python3 ${evalResults.builderScript} ${./.} ${./nix/tests/list-labels-fixture.ndjson}
                  for name in bunker_list__offensive_agency__agent__artex__none bunker_list__offensive_agency__agent__artex__other bunker_list__offensive_agency__agent__other__none bunker_list__offensive_agency__agent__pentagi__none bunker_list__offensive_agency__agent__pentagi__other bunker_list__firehol_level1__mixed__none__none; do
                    grep -q "counter ''${name}_4" "$ruleset"
                    grep -q "counter ''${name}_6" "$ruleset"
                    grep -q "set ''${name}_inet_4" "$ruleset"
                    grep -q "set ''${name}_inet_6" "$ruleset"
                  done
                  grep -q "bunker_list__offensive_agency__agent__pentagi__none_4" "$ruleset"
                  grep -q "bunker_list__blocklist__mixed__none__none_4" "$ruleset"
                  touch $out
                '';
            # Regression check: a host with `interfaces = [ "eth-absent0" ]`
            # builds the nftables ruleset script, whose checkPhase runs
            # `nft --check` in the sandbox. The netdev ingress chain names
            # a device the sandbox does not have, so the module's
            # preCheckRuleset rewrite must drop the device qualifier for
            # the check to pass. Building the rules script exercises the
            # real nixpkgs checkPhase, not a re-implementation.
            netdevInterfacesCheck =
              let
                evalResults = import ./nix/tests/eval-netdev-interfaces.nix {
                  inherit pkgs nixpkgs;
                };
              in
              if !evalResults.hasIngress then
                throw "netdevInterfacesCheck fixture lost its ingress chain"
              else if evalResults.preCheckRuleset == "" then
                throw "netdevInterfacesCheck fixture has no preCheckRuleset"
              else
                evalResults.rulesScript;
            firewallEval = pkgs.runCommand "bunker-mode-firewall-eval"
              {
                nativeBuildInputs = [ pkgs.jq pkgs.python3 ];
                src = ./nix/tests/eval-firewall.json;
              }
              ''
                python3 - "$src" <<'PYEOF'
                import json, pathlib, sys
                d = json.loads(pathlib.Path(sys.argv[1]).read_text())
                text = json.dumps(d)
                for needle in ["bunker_hardening_null", "synproxy", "never_ban4", "127.0.0.0/8"]:
                    assert needle in text, needle
                print("firewall eval fixture ok")
                PYEOF
                touch $out
              '';
            # Real evaluation assertions live in nix/tests/eval-firewall.nix;
            # the let binding forces evaluation at instantiation time.
            firewallEvalTest =
              let
                evalResults = import ./nix/tests/eval-firewall.nix {
                  inherit pkgs nixpkgs;
                  lib = pkgs.lib;
                  inherit (self.packages.${system}) nftables-exporter;
                };
              in
              pkgs.runCommand "bunker-mode-firewall-eval-test"
                { dummy = toString (pkgs.lib.length (pkgs.lib.attrNames evalResults)); }
                "touch $out";
            ty = pkgs.runCommand "bunker-mode-ty"
              {
                nativeBuildInputs = [ pkgsUnstable.ty py ];
                src = lib.cleanSource ./.;
              }
              ''
                cp -r $src/. ./
                ty check
                touch $out
              '';
            # Eval tests for the edge-services surface: SSH
            # keysOnly and its lockout guard, honeypot opt-in and
            # DNAT rendering, Caddy tripwire/handoff rendering,
            # CrowdSec LAPI peers and metrics, the v6 /64 exporter,
            # unban/why packaging, and external key-module
            # coexistence with stubbed options (not a flake input).
            # Builds the Coraza plus caddy-l4 Caddy package from
            # the module's rendered config, asserts the binary
            # carries both plugins, and adapts and validates a
            # rendered layer4 sample offline.
            caddyLayer4 = import ./nix/tests/caddy-layer4-check.nix {
              inherit pkgs;
              nixpkgsPath = nixpkgs;
              modulePath = ./nix/nixos-module.nix;
              uaRegexScript = ./ua_regex.py;
            };
            uaFetch = import ./nix/tests/ua-fetch-check.nix {
              inherit pkgs;
              nixpkgsPath = nixpkgs;
              modulePath = ./nix/nixos-module.nix;
            };
            evalEdgeServices = pkgs.runCommand "bunker-mode-eval-edge-services" { } ''
              HOME=$TMPDIR ${pkgs.nix}/bin/nix-instantiate --eval -E \
                'import ${./nix/tests/eval-edge-services.nix} { nixpkgs = import ${nixpkgs} { system = "${system}"; }; nixpkgsPath = ${nixpkgs}; modulePath = ${./nix/nixos-module.nix}; honeypotExamplePath = ${./nix/honeypot-example.nix}; }' \
                > /dev/null
              echo "evalEdgeServices passed" > $out
            '';
            # The coreruleset flake input must stay at the release
            # the bundled Coraza WAF ships. The module records that
            # version next to the plugin pin; this check compares
            # it with the input's resolved ref in flake.lock data
            # passed through the input path. A mismatch fails here
            # instead of silently drifting.
            crsPin = pkgs.runCommand "bunker-mode-crs-pin" { nativeBuildInputs = [ pkgs.python3 ]; } ''
              module_crs=$(grep -o 'CRS v[0-9.]*' ${./nix/nixos-module.nix} | head -1 | sed 's/CRS v//')
              test -n "$module_crs"
              input_crs=$(grep -o '"coreruleset"' ${self}/flake.lock >/dev/null && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); n=d["nodes"]["coreruleset"]; print(n["original"].get("ref","").lstrip("v"))' ${self}/flake.lock)
              echo "module CRS $module_crs, coreruleset input $input_crs"
              test "$module_crs" = "$input_crs"
              touch $out
            '';
            # Offline builder run: every input-backed source reads
            # from the store, external and RDAP skipped, no network
            # in the sandbox. Proves the one-code-path input wiring.
            offlineBuild = pkgs.runCommand "bunker-mode-offline-build"
              {
                nativeBuildInputs = [ pkgs.python3 ];
                src = lib.cleanSource ./.;
              }
              ''
                mkdir work
                cp -r $src/. work/
                chmod -R u+w work
                cd work
                export BUNKER_MODE_INPUT_FEODO=${inputs.feodo}
                export BUNKER_MODE_INPUT_SPAMHAUS_DROP_V4=${inputs.spamhaus-drop-v4}
                export BUNKER_MODE_INPUT_SPAMHAUS_DROP_V6=${inputs.spamhaus-drop-v6}
                export BUNKER_MODE_INPUT_DSHIELD=${inputs.dshield}
                export BUNKER_MODE_INPUT_CINS=${inputs.cins}
                export BUNKER_MODE_INPUT_FIREHOL_LEVEL1=${inputs.firehol-level1}
                export BUNKER_MODE_INPUT_IPSUM=${inputs.ipsum}
                export BUNKER_MODE_INPUT_MALTRAIL=${inputs.maltrail}
                export BUNKER_MODE_INPUT_C2INTEL=${inputs.c2intel}
                export BUNKER_MODE_INPUT_THREATVIEW_IP=${inputs.threatview-ip}
                export BUNKER_MODE_INPUT_THREATVIEW_COBALTSTRIKE=${inputs.threatview-cobaltstrike}
                export BUNKER_MODE_INPUT_ET_COMPROMISED=${inputs.et-compromised}
                export BUNKER_MODE_INPUT_VIRIBACK=${inputs.viriback}
                export BUNKER_MODE_INPUT_C2TRACKER=${inputs.c2tracker}
                export BUNKER_MODE_INPUT_OFFENSIVE_AGENCY=${inputs.offensive-agency}
                export BUNKER_MODE_INPUT_UA_AWESOME=${inputs.ua-awesome}
                export BUNKER_MODE_INPUT_CORERULESET=${inputs.coreruleset}
                export BUNKER_MODE_INPUT_UA_DEVICE=${inputs.ua-device}
                export BUNKER_MODE_INPUT_UA_CROWDSEC=${inputs.ua-crowdsec}
                export BUNKER_MODE_INPUT_UA_FAIL2BAN=${inputs.ua-fail2ban}
                export BUNKER_MODE_INPUT_UA_CRAWLER_GUARD=${inputs.ua-crawler-guard}
                export BUNKER_MODE_INPUT_UA_OFFENSIVE_AGENCY=${inputs.ua-offensive-agency}
                export BUNKER_MODE_INPUT_CLOUDFLARE_V4=${inputs.cloudflare-v4}
                export BUNKER_MODE_INPUT_CLOUDFLARE_V6=${inputs.cloudflare-v6}
                export BUNKER_MODE_INPUT_AWS_RANGES=${inputs.aws-ranges}
                export BUNKER_MODE_INPUT_GCP_RANGES=${inputs.gcp-ranges}
                export BUNKER_MODE_INPUT_GOOGLEBOT_RANGES=${inputs.googlebot-ranges}
                export BUNKER_MODE_INPUT_BINGBOT_RANGES=${inputs.bingbot-ranges}
                export BUNKER_MODE_INPUT_APPLEBOT_RANGES=${inputs.applebot-ranges}
                export BUNKER_MODE_INPUT_FP_CORPUS=${inputs.fp-corpus}
                python3 blocklist.py --skip rdap
                test -s blocklist.txt
                test -s ua-offensive.txt
                touch $out
              '';
          });

      nixosModules.default = import ./nix/nixos-module.nix;
      nixosModules.honeypotExample = import ./nix/honeypot-example.nix;

      # Dashboard JSON path for consumers that do not build the package
      # output: lib.grafanaDashboard points at the committed file.
      lib.grafanaDashboard = ./nix/grafana/bunker-mode.json;


      apps = forAll
        (system:
          let pkgs = nixpkgs.legacyPackages.${system};
          in
          {
            default = {
              type = "app";
              program = "${self.packages.${system}.default}/bin/bunker-mode";
            };
          });
    };
}

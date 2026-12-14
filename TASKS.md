# bunker-mode tasks

Checklist mapped to SPEC.md requirement ids. Done items cite the commit and the test that evidence them.

## Done

- [x] R1, R4; initial builder with IP and User-Agent lists. Commit 6727dfd. Tests: `test_main_end_to_end`, `test_ua_end_to_end`.
- [x] R4, R6; C2-Tracker source and lookup cache with budget. Commit 68f7425. Tests: `test_rdap_cache_hit_stale_and_budget`.
- [x] R6; RDAP registration grouping for the expanded list. Commit 1267c75. Tests: `test_grouping_branches`, `test_grouping_ipv6`, `test_rdap_registration_from_fixtures`.
- [x] R10, R11, R12; signing, empty-list, boot-order, allowlist and crawler review fixes. Commit df68e4f. Tests: `test_empty_list_refused`, `test_crawler_ranges_abort_on_failure`.
- [x] R10; minimal signed publishing, `/24` floor, signed publishing. Commit 5f9287f.
- [x] R7, R8; User-Agent and SSH lists. Tests: `test_ua_csv_and_tokens_parsing`, `test_ua_filters_and_allowlist`, `test_ssh_parsing_and_config`, `test_ssh_end_to_end`.
- [x] R13; local-only CrowdSec module wiring.
- [x] R21, R22, R23, R24, R13.5, R13.7, R13.8; edge services (honeypot opt-in with fail-closed health and no real keys, tripwire paths, first-hit SSH bans incl. keysOnly preauth surface and lockout guard, hostile-UA handoff/abort, LAPI roles, IPv6 /64 exporter, unban/why). Commits 84902d9, fcaa3e5, 34a4486, 69055df. Tests: `evalEdgeServices` (eval cases incl. default-no-honeypot, lockout refusal, conflict refusal, syna stub) and the VM test sections 7, 8, 10, 11, 12 (see Open for the sections still proving). Evidence: `nix/nixos-module.nix` assertions and forced-off sharing settings. Deployment proof pending the on-demand VM test (see Open).
- [x] R4.2; text-feed leading-zero octet normalisation, ported from the live-run branch. Tests: `test_parse_feed_text_leading_zero_octet`.
- [x] R1.6; empty User-Agent and SSH lists refuse to publish (an empty regex matched every User-Agent). Tests: `test_empty_ua_list_refused`, `test_empty_ssh_list_refused`.
- [x] R4.8; private-source local path resolves against the project directory, not the process working directory.
- [x] R11.4; workflow runs pytest, ruff and ty checks before building and publishing.
- [x] README conditional-fetch claim corrected to match the module (fetch, verify, validate).

## Open: implement next

- [x] R15.1; dead `raw` parameter on `crawler_ranges` and dead `data` initialisation in `RdapLookup.__call__` removed; unused-parameter warnings in the tests cleared by underscore renames.

## Open: needs a decision or external step

- [ ] R13; fill the Coraza plugin hash (`lib.fakeHash` at `nix/nixos-module.nix:1580`) from the first failing build. Blocker: a build with Coraza enabled; the module documents the step inline.
- [ ] R13.1; prove the bouncer decision lands in the netdev `crowdsec_v4` set. Blocker: run the on-demand VM test (`nix/nixos-vm-test.nix`); deployment-fidelity only, not part of the checks.
- [ ] R10.5; on a public repository, workflow artifacts are downloadable, so `entries.json` (per-entry sources and classifications) becomes public unless access is controlled. Options: keep the repository private, encrypt the artifact, or drop entries from the upload. Blocker: owner decision; no code-side fix short of one of those.
- [ ] R3 (dead surface); `expand_sources` is validated but gates nothing, and `asn_cache_days` / `asn_budget` settings parse but no ASN lookup uses them. Options: remove both, or wire them. Blocker: owner decision on whether an ASN lookup is still wanted.
- [ ] R12.3 (conditional fetch); the module fetches unconditionally each hour. An `If-None-Match` fetch would save bandwidth but adds state handling in the update script. Blocker: owner call; the README no longer claims it.

## Sources pipeline traceability (this lane)

| Requirement | Status | Evidence |
| --- | --- | --- |
| R23 inputs + daily update | proven | `flake.nix` inputs, `.github/workflows/blocklist.yml` update job, `offlineBuild` check |
| Remove keyed sources | proven | `SOURCE_TYPES` in `blocklist.py`; only `PRIVATE_READ_TOKEN`, `STATS_AGE_RECIPIENT`, minisign key remain in workflow |
| `[external.*]` lists | proven | `fetch_external`, config validation, fake-server tests |
| offensive.agency all levels | proven | `oa_levels`, `parse_offensive_feed`, regression tests |
| scanners on by default | proven | `maltrail-scanners` in both main lists plus `scanners` list in `config.toml` |
| blocklist-expanded guards | proven | `group_for` no-expand org, oversized fallback, cloud overlap branch |
| No seeds + extra data inputs | proven (builder) | no `seed.txt`, no `ua-builtin.txt`; module options `extraCidrs`/`extraUserAgents`/`extraSshBanners` |
| ua-offensive + crawler guard + ARTEX regression | proven | `_hits_crawler_guard`, `test_arttex_family_upstream_regression` |
| Quality gate + per-source table | proven | `FP_CORPUS_MAX_RATE`, `fp_rate`, `stats["sources"]` records, `test_fp_gate_excludes_top_site_source` |
| RDAP work | proven | IANA bootstrap, direct RIR, hop limit, wall-clock cap, fake-server tests |

Open proposal: no shipped SSH banner list until an upstream SSH banner input is pinned; operators use `extraSshBanners` meanwhile.

# bunker-mode specification

bunker-mode builds IP, User-Agent and SSH client-version blocklists on a schedule. It publishes lists for two consumers: an nftables firewall at the network device boundary, and web servers that match User-Agent strings. It also ships a NixOS module that loads the lists and drops listed traffic.

This document records the requirements as built. Each requirement carries a testable acceptance criterion. The implementation lives in `blocklist.py`, configuration in `config.toml`, publishing in `.github/workflows/blocklist.yml`, and host enforcement in `nix/nixos-module.nix`.

## Scope and outputs

The builder produces three IP lists rather than one. `blocklist` holds every entry from every shipped source, scanners included. `blocklist-expanded` holds the same entries plus RDAP group expansion under cloud guards. `scanners` holds the mass-scanner feed only, with no expansion. The builder also produces one User-Agent list, `ua-offensive`, holding hostile tool patterns only. It ships no SSH list: no upstream SSH banner input is pinned, so `ssh-offensive` and `ssh-broad` stay unpublished until one is pinned. Operators configure an `ssh_feed` source plus an `[ssh_lists.*]` entry, or use the module `extraSshBanners` option.

Each list renders in the formats its configuration names. IP lists render as plain text and as nftables set files. User-Agent lists render as text, nginx map fragments, and a single regular expression. SSH lists render as text only.

## Requirements

### R1. Low false positives

Listing an address or pattern must not hit legitimate traffic at a rate that makes the list unusable.

- R1.1 The local allowlist always wins. Acceptance: a listed address inside an allowlisted range appears in no published list; `test_main_end_to_end` covers the removal path.
- R1.2 Built-in special ranges are never published. Reserved, loopback, multicast, documentation and similar ranges never appear in output. Acceptance: `special_ranges()` is merged into the allow set on every run and output re-checks overlap before writing; `test_special_ranges_never_published`.
- R1.3 Official crawler ranges are fetched each run and merged into the allow set. Google, Bing and Apple crawler providers are queried; a failed provider or a provider returning zero prefixes aborts the run instead of publishing with a partial crawler allowlist. Acceptance: `test_crawler_ranges_abort_on_failure`.
- R1.4 Offensive.agency publishes at every level by default. An omitted or empty `levels` list means all levels the API exposes (`confirmed`, `probable`); an explicit list narrows the source. An unknown level in config or in the feed fails the run. IPsum rows count only at the configured minimum source count. Acceptance: `test_offensive_levels_default_all_and_explicit_filter`, `test_offensive_unknown_level_config_and_feed_fail`, `test_parse_feed_ipsum_threshold`.
- R1.9 Quality gate: a source whose /24-widened prefixes overlap more than 0.1% of the pinned false-positive corpus is excluded from that run's publish, with a warning and a `stats["sources"]` record; the run does not fail. The corpus holds Tranco top-10000 resolved records, major CDN/cloud ranges and public resolvers. Offensive.agency probable-only and expanded-group false-positive rates are measured into stats, never silently overridden. Acceptance: `test_fp_gate_excludes_top_site_source`; per-source rates in `stats.json` from the offline build run.
- R1.5 Shared-hosting ranges do not expand. A listed host that overlaps a published cloud range stays exact and is excluded from RDAP group expansion. Acceptance: the cloud overlap branch in the expansion pass of `main()`, exercised by `test_main_end_to_end`.
- R1.6 Empty and oversized lists refuse to publish. An IP, User-Agent or SSH list with zero entries, or more entries than the configured cap, fails the run with no output written. Acceptance: `test_empty_list_refused`, `test_empty_ua_list_refused`, `test_empty_ssh_list_refused`.
- R1.7 The single User-Agent list excludes generic clients. Built-in generic-client markers and the local User-Agent allowlist remove generic HTTP clients from `ua-offensive`. Bare ordinary words and candidates matching legitimate crawlers drop too. Acceptance: `test_main_end_to_end` asserts `curl` is absent from `ua-offensive`; `test_ua_corpus_benign_none_match_and_tools_match`.
- R1.8 No wholesale provider blocking. The builder blocks listed addresses only; it never blocks a whole provider range because some addresses in it are listed. Acceptance: cloud overlap handling at R1.5 and the published-prefix cap at R1.6.

### R2. Private per-entry records

The builder keeps per-entry source, classification, first-seen and last-seen privately for statistics and history. This record never reaches the public lists.

- R2.1 Each published entry records its sources and per-source classifications in the private entries file. Acceptance: `test_main_end_to_end` asserts `entries.json` carries `sources` and `classifications` for an offensive.agency host.
- R2.2 External lists contribute under one classification. `[external.*]` entries record their configured classification (`external` by default) and nothing about the fetching host. Acceptance: `test_external_token_header_cap_and_failure` asserts the private record carries the classification and the published text carries bare prefixes only.
- R2.3 History survives runs. First-seen dates persist across runs; entries absent this run stay in the private record with no lists until they age past the retention window, then prune. Acceptance: `test_history_retention_and_prune`.
- R2.4 User-Agent and SSH entries record pattern, sources, tool, classification, lists and dates privately. Acceptance: `test_main_end_to_end`, `test_ssh_end_to_end`.

### R3. Configurable outputs

Configuration drives sources, lists, formats and pacing. Invalid configuration fails before any fetch.

- R3.1 The configuration schema is strict. Unknown top-level keys, unknown source, list, User-Agent list and SSH list keys, unknown source types and unknown format names all fail validation. Acceptance: `test_config_ok`, `test_config_unknown_top_key`, `test_config_unknown_source_key`, `test_config_unknown_list_key_and_source_ref`.
- R3.2 List membership is configurable. Each list selects sources by name, type or wildcard, and by classification, with include and exclude sets and a minimum source count. Acceptance: `test_include_exclude_sources_and_classifications`, `test_min_sources_filter`.
- R3.3 Output formats are configurable per list. Acceptance: the format gate in `validate_config` and the writers in `main()` (`render_nft`, `render_nginx`, `render_regex`).
- R3.4 A run can skip named sources by name or type. Acceptance: `test_empty_list_refused` skips each feed by name.
- R3.5 Every keyless feed is input-backed. A feed with neither `input` nor `local = true` fails validation; `url` together with `input` fails validation; a keyed source type (`shodan`, `seed`, `private`, `offensive_agency`) fails validation as an unknown type. Acceptance: `test_keyless_feed_needs_input_and_url_rules`.

### R4. IP source collection

Each configured source type collects entries with its own parser and failure mode. A feed that returns zero entries, or a token it cannot parse, fails the run; silently publishing a smaller list is worse than failing.

- R4.1 Text, JSON-lines CIDR, DShield, IPsum, CSV IP, CSV IP-column and ViriBack feed formats parse as built. Acceptance: `test_parse_feed_text_and_jsonl`, `test_parse_feed_dshield`, `test_parse_feed_bare_ip_lists_and_firehol`, `test_new_feed_parsers`.
- R4.2 A text-feed token with leading-zero octets parses after stripping the pad; any other invalid token stays fatal. Acceptance: `test_parse_feed_text_leading_zero_octet`.
- R4.3 Removed. ThreatFox, URLhaus and AbuseIPDB clients were deleted with the other keyed sources. The `[external.*]` mechanism (R4.8) covers operator-supplied lists.
- R4.4 Removed. The URLhaus recent URL went with its client at R4.3.
- R4.5 The C2-Tracker source reads pinned per-tool files from its flake input and derives classification from the file name. Acceptance: `test_c2tracker_classification`; `c2tracker_root()` fails without an input.
- R4.6 The offensive.agency source parses the pinned ndjson pull (one host per line, no pagination, no credentials), honours `agents` and `levels`, and yields per-host `slug:level` classifications with network kind and domains. CDN-kind hosts contribute domains to the private record only. Acceptance: `test_offensive_levels_default_all_and_explicit_filter`, `test_offensive_classification_and_kind_from_fixtures`, `test_main_end_to_end`.
- R4.7 Removed. The Shodan source and its credit pacing were deleted. See R5.
- R4.8 `[external.<name>]` entries fetch a bare-prefix list at run time. `url` is required; `token_env` names an environment variable sent as a bearer token (value never in config); a failed fetch fails the run; `max_entries` caps accepted entries. Acceptance: `test_external_token_header_cap_and_failure` (fake HTTP server: token header, cap, failure).

### R5. Shodan credit budget

Removed. The Shodan source, its pacing, its state files and its raw archive were deleted with the other keyed sources. The criteria R5.1 to R5.6 no longer apply; their IDs stay so traceability keeps its shape.

### R6. RDAP grouping and expansion

`blocklist-expanded` blocks whole RDAP registrations only when a group holds more than one listed address.

- R6.1 A group blocks whole only when it holds at least `expand_min_hosts` distinct listed addresses; the configured value is 2. A single-host group stays exact. Acceptance: the `n_hosts >= lc.expand_min_hosts` branch in the expansion pass of `main()`, `test_grouping_branches`, `test_grouping_ipv6`.
- R6.2 Registrations larger than the configured maximum prefix fall back to an implicit `/24` (IPv4) or `/48` (IPv6) group, as does a missing registration. Registrations whose org or netname matches the no-expand denylist (major cloud and CDN providers) also fall back to the implicit group with kind `noexpand-org`. Acceptance: `group_for`, `test_rdap_lookup_failure_falls_back`, `test_cloud_org_group_not_expanded`.
- R6.3 Addresses already published as CIDRs never count as group hosts. Acceptance: the expansion pass comment and branch ("Entries already published as CIDRs are not hosts") in `main()`.
- R6.4 RDAP answers cache privately with a fetched date, a staleness window, negative caching for misses, a per-run lookup budget, and backoff on HTTP 429. Acceptance: `test_rdap_registration_from_fixtures`, `test_rdap_cache_hit_stale_and_budget`, `test_rdap_429_backoff`. The cache file itself stays out of the public lists.

### R7. User-Agent lists

- R7.1 User-Agent feeds parse in CSV, tokens, CRS, CrowdSec-spec, device-detector, fail2ban and crawler formats. Acceptance: `test_ua_csv_and_tokens_parsing`.
- R7.2 The single `ua-offensive` list removes allowlisted patterns, generic clients, bare ordinary words, and candidates matching legitimate crawlers (the `ua-crawler-guard` input, scanner-tagged guard entries excluded). Acceptance: `test_ua_filters_and_allowlist`, `test_main_end_to_end`, `test_ua_corpus_benign_none_match_and_tools_match`.
- R7.3 Rendering produces text, nginx map, and one case-insensitive alternation regex. Acceptance: `render_regex`, `test_main_end_to_end`.

### R8. SSH lists

- R8.1 No SSH list ships. `parse_ssh_feed` (csv/tokens) still works and is tested; operators configure an `ssh_feed` source plus an `[ssh_lists.*]` entry, or set the module `extraSshBanners` option. Acceptance: `test_ssh_parsing_and_config`, `test_ssh_end_to_end`; the shipped `config.toml` carries no `[ssh_lists]` table.
- R8.2 SSH lists render as text only; the schema rejects an allowlist key on SSH lists. Acceptance: `test_ssh_parsing_and_config`.

### R9. Scanner list

- R9.1 The `scanners` list contains only the mass-scanner feed and never expands. The same feed also feeds the main lists by default. Acceptance: `test_main_end_to_end` includes the scanner source in `blocklist` via wildcard; the list definition in `config.toml`.

### R10. Minimal public output

The public surface is the list files and nothing else.

- R10.1 Only list files publish. Entries, stats and caches stay local or in the workflow artifact. Acceptance: the publish step copies only `PUBLISHED_LISTS` files (`.github/workflows/blocklist.yml`); generated files are gitignored on the main branch.
- R10.2 Published entries carry no source, classification, timestamp or comment. Order is sorted and mixes sources. Acceptance: the writers in `main()` emit bare lines; `test_main_end_to_end` asserts the sorted `/24`-floored shape.
- R10.3 Published IPv4 prefixes are `/24` or wider. Acceptance: `widen_ipv4` in `blocklist.py`, asserted in `test_main_end_to_end`.
- R10.4 The lists branch commit message is generic. Acceptance: the workflow commits `Update lists` (`.github/workflows/blocklist.yml`).
- R10.5 Statistics travel only as an encrypted workflow artifact. The upload step encrypts entries and stats with age to the recipient in the repository variable `STATS_AGE_RECIPIENT`; when that variable is unset the upload is skipped and plaintext is never uploaded. Acceptance: `test_workflow_encrypts_artifact_and_no_keyed_sources` asserts the workflow encrypts before upload and skips when the recipient is unset; 90-day retention on the encrypted artifact.
- R10.6 Nothing in a published file attributes an entry to its source. Acceptance: `test_external_token_header_cap_and_failure` asserts the published text for external entries is bare prefixes only.

### R11. Signing and publishing

- R11.1 Removed. User ruling 2026-12-14: lists trusted via HTTPS and the repo's push access.
- R11.2 Removed with R11.1. User ruling 2026-12-14: lists trusted via HTTPS and the repo's push access.
- R11.3 Lists publish to an orphan `lists` branch history-free, force-pushed only when the tree changed. Acceptance: the publish step in `.github/workflows/blocklist.yml`.
- R11.4 The workflow runs the test, lint, type, CRS-pin and offline-build checks before building, and refuses to publish on a red check. Acceptance: `test_workflow_encrypts_artifact_and_no_keyed_sources` plus the checks step in `.github/workflows/blocklist.yml`.
- R11.5 Removed. The raw Shodan archive and its workflow cache went with the Shodan source (R5).
- R11.6 Every keyless feed is a flake input, refreshed by a daily `Update sources` job. The job bumps every input except the pinned `coreruleset`, runs the checks and an offline build on the bumped lock, and commits `flake.lock` to master as `Update sources` only when green and changed; a failure publishes nothing and leaves the master lock unchanged. A concurrency group keeps two runs from racing on master. Acceptance: `test_workflow_encrypts_artifact_and_no_keyed_sources`; the `offlineBuild` check runs the builder against the real inputs with no network.

### R12. NixOS module enforcement

- R12.1 Static lists drop at netdev ingress, ahead of conntrack, per interface. Acceptance: `netdevTableContent` at `nix/nixos-module.nix:79`; the on-demand VM test in `nix/nixos-vm-test.nix` proves element placement.
- R12.2 Output and forward traffic drops on the destination sets in the inet table. Acceptance: `inetTableContent` at `nix/nixos-module.nix:171`.
- R12.3 The hourly update fetches each list over HTTPS from `listsUrl`, validates with `nft -c`, and refuses a list empty in both families. TLS is the trust boundary; no signature verification remains. List fetches send `If-None-Match` with the stored ETag when one exists and treat HTTP 304 as unchanged, keeping the last good copy. Acceptance: the fetch and check logic in the update script, the empty check, and the VM test section 1 (second refresh returns 304 and leaves the sets unchanged).
- R12.4 Loads apply in one atomic transaction across both families; the last good copy persists under `/var/lib/bunker-mode` and loads at boot before the network-online target. Acceptance: the update and boot scripts in `nix/nixos-module.nix`.
- R12.5 The allowlist exempts inbound source traffic only. It is evaluated first at ingress; outbound and forwarded destinations drop regardless. Evaluation refuses to proceed with both allowlists empty unless explicitly overridden. Acceptance: the allowlist rules at `nix/nixos-module.nix:81` and the assertion at `nix/nixos-module.nix:1242`.
- R12.6 Removed. The default `listsUrl` is the real repository URL (`https://raw.githubusercontent.com/jemilsson/bunker-mode/lists`); no placeholder assertions remain. User ruling 2026-12-14: the `minisignPublicKey` placeholder assertion went with the option.

### R13. Local-only CrowdSec

CrowdSec runs locally on the host. It pulls no community blocklists and shares no signals.

- R13.1 The bouncer owns its sets (`crowdsec_v4` in `bunker_mode_cs4`, `crowdsec_v6` in `bunker_mode_cs6`) in dedicated inet tables in set-only mode, consulted by the inet prerouting chain after the trusted and allowlist accepts. Acceptance: the bouncer wiring and table definitions in `nix/nixos-module.nix`, and the VM test asserting decisions land in `inet bunker_mode_cs4` (`nix/nixos-vm-test.nix`).
- R13.2 CAPI and console enrollment stay off, and all signal sharing stays off. Acceptance: the `mkForce null` settings at `nix/nixos-module.nix:1397` and the local-only assertion at `nix/nixos-module.nix:1313`.
- R13.3 Local scenarios cover SSH banners, bad User-Agents and Coraza block counts. Acceptance: `sshBannerParser` at `nix/nixos-module.nix:756` and the scenario definitions that follow it.
- R13.5 Local LAPI roles share bans across own hosts only. A server host listens on a private interface; agent hosts point at it. No CAPI, console enrollment or community blocklist pull. The LAPI peer addresses are exposed as `crowdsecLapi.peers` so the allowlist and whitelist cover them. Acceptance: the private-listen assertions and `evalEdgeServices`.
- R13.6 Prometheus stats read on loopback: CrowdSec on 127.0.0.1:6060 and the firewall bouncer on 127.0.0.1:60601, so `cscli metrics` shows drops by origin. In set-only mode the bouncer creates no named counters, so its dropped and processed metrics stay 0 while `active_decisions` counts set elements (source-proven in bouncer v0.0.38; the VM test section 9 prints both endpoints). Acceptance: the VM test section 9 prints.
- R13.7 IPv6 bans materialise as the source /64 range (`scanDetect.banPrefix6`, default 64) in the interval `crowdsec_v6` set of table `bunker_mode_cs6`, via the `bunker-mode-crowdsec6-export` timer. A profile cannot rewrite an Ip alert into a Range decision (profiles copy scope and value from the alert), and the bouncer strips prefixes, so the exporter maps each v6 Ip decision to its /64 element itself and skips any CIDR covering the allowlist, `neverBan`, or a LAPI peer. Acceptance: the VM test section 10b, where an SSH password attempt from one v6 address blocks a sibling in the same /64.
- R13.8 `bunker-mode-why <ip>` shows every set and list containing the address plus active CrowdSec decisions and reasons. `bunker-mode-unban <ip>` removes the address (or its /64 when that range is banned) from CrowdSec decisions and every dynamic nft ban set, and prints what it removed. An address in a static list is reported without change, naming the list and pointing at the allowlist fix. Acceptance: the VM test section 11 (ban, why shows the reason, unban, address reachable again).
- R13.4 ZMap and masscan SYN fingerprints drop at ingress. Acceptance: the scanner rules in `netdevTableContent`.

### R14. Secrets stay out of the Nix store

- R14.1 The only token enters through the process environment or a gitignored local `.env` loaded by name (`PRIVATE_READ_TOKEN`); values never print. Acceptance: `load_env_file`, `test_env_file_only_private_token`.
- R14.2 The NixOS module takes no secret options. List URLs are public values; fetched lists are public and trusted via HTTPS (TLS), with no signature verification. Acceptance: the module option set in `nix/nixos-module.nix` carries no secret-typed option.
- R14.3 Removed. User ruling 2026-12-14: no signing secret exists; the publish workflow runs without any signing secret.

### R15. Code health

- R15.1 The builder and tests carry no unused-parameter or dead-initialisation warnings under the project linters. Acceptance: the ruff check attr and the ty check attr pass over the tree.

### R16. Local port-scan detection

The host detects inbound port scans locally and bans the scanning source in nftables. Bans stay on the host and never publish.

- R16.1 Every TCP port not opened by the firewall is closed and acts as a tripwire, but the first attempt is free. A completed cookie handshake to a closed port adds the source (IPv6 masked per `banPrefix6`) to `proven4/proven6`, plus `saddr . dport` to `scan_seen4/6`, both with timeout `window` (default 48h) and size caps; no ban. Then an exact SYN from a proven source to a different closed port (`saddr . dport` not in `scan_seen`) bans for `banTimeout` (default 48h) and drops, in prerouting before notrack and synproxy. Retrying the same port never bans; neverBan and allowlisted sources are skipped. Sliding ban: a new exact SYN from a source already in `scan_ban` to a closed port refreshes the element timeout to the full `banTimeout` (`update`); other packets just drop. A forged SYN can only extend a ban that already exists. Acceptance: the VM test section 6 proves handshake-then-second-port bans, a single handshake plus open-port traffic stays unbanned, retrying the proven port stays unbanned, outbound connections and their replies never ban the peer, and the refresh resets the `nft list set` timeout.
- R16.2 A forged SYN or ACK from a source with no proven entry never bans. Acceptance: the VM test sections 6 and 6b send forged SYNs and ACKs from unproven sources and assert no ban-set entry.
- R16.3 Only exact, untracked TCP SYNs count (`tcp flags & (fin|syn|rst|ack) == syn`, then synproxy on `ct state invalid,untracked`). Replies to outbound traffic (tracked SYN-ACKs) and established or related traffic never count; a mid-stream ACK with no handshake creates no conntrack entry (`nf_conntrack_tcp_loose=0` whenever synproxy is active). Acceptance: the VM test section 6 proves several outbound connections leave the peer unbanned, and a mid-stream ACK leaves no conntrack entry.
- R16.4 UDP triggers are off by default (`services.bunker-mode.scanDetect.udp` defaults to false; UDP source addresses are spoofable). Acceptance: the module option default and the VM test section 6 (a UDP packet to a closed port causes no ban).
- R16.5 The allowlist is checked first and wins. An allowlisted source is never banned by scan detection. Acceptance: the VM test section 6 proves an allowlisted client SYNs tripwire and closed ports without a ban.
- R16.6 The rendered open set decides closed versus open: firewall grants (including per-interface), OpenSSH, nginx, Caddy, and `scanDetect.extraOpenPorts`. A port inside the set never counts as a closed probe. Acceptance: the eval test asserts the interface grants join the open set.
- R16.8 Stateless-scanner SYN fingerprints in `raw_trip`, ahead of recording, on closed ports only, exact SYN only. Clear tier (verified upstream; the evidence table lives in DESIGN.md): `nooptions` (`tcp doff 5`), `zmap_legacy` (`ip id 54321`), `masscan_naabu` (window 1024, doff 6, MSS 1460 only, no window-scale/SACK-permitted/timestamp options, DF clear, TTL > 128 as seen after routing decrements). A clear match drops and counts under `bunker_fp_<tool>_seen`; the same source (IPv6 masked) sending a clear match to a second distinct closed port within `window` gets a `banTimeout` ban into `scan_fp_<tool>_ban4/6` and counts under `bunker_fp_<tool>_ban`. A further exact SYN from a source already in a `scan_fp_<tool>_ban` set to a closed port refreshes it to the full `banTimeout` and counts under `bunker_fp_<tool>_refresh`. `bunker-mode-why` names that set, so the banning fingerprint is attributable. The per-tool candidate and seen sets hold the source and `saddr . dport` with timeout `window` and size caps, so a retry to the same port never counts. Clear rules render ahead of weak rules, so a packet counts once. Weak tier (drop and count under `bunker_fp_<tool>_seen`, never ban): `win1024_mss` (window 1024, doff 6, MSS 1460), `win512` (window 512), `sx` (window 64240, doff 8, MSS, SACK-permitted, no timestamp; doff 8 plus missing timestamp keeps a normal Linux SYN, which carries timestamps at doff 10, out of the match). neverBan and allowlisted sources are skipped. Every ban in `scan_ban4/6` and the `scan_fp_<tool>_ban4/6` sets propagates to the local LAPI (`bunker-mode-scan-export` timer, batched `cscli decisions import`, duration from the element timeout, reason `bunker-mode/scan-closed` or `bunker-mode/fp-<tool>`; a refresh re-pushes). Acceptance: the VM test section 6a proves a masscan_naabu-shaped and a doff-5 SYN (crafted with scapy) ban on the second distinct closed port with both counters rising, one clear SYN drops and counts without a ban, a `win1024_mss`-shaped SYN to 2 closed ports drops and counts without a ban, a normal Linux SYN matches no fingerprint, `bunker-mode-why` names the tool ban set, and `cscli decisions list` shows each ban with its reason.
- R16.7 Bans live in dynamic nft sets (`scan_ban`) on the host only and never publish. Acceptance: the sets are declared in the module inet table with `flags dynamic,timeout` and an explicit `size 65535` cap (proven and seen entries live for `window`, default 48h; on overflow the add fails and the packet drops), and are absent from every published list. Detection runs in inet prerouting at priority -100, after conntrack at -200, because the netdev ingress hook has no conntrack state; the allowlist accept is duplicated in that chain. The rendered open set includes per-interface firewall grants (`networking.firewall.interfaces.<name>.allowedTCPPorts` and ranges) as open on all interfaces; a warn-only `bunker-mode-openport-check` unit names any non-loopback TCP listener the set does not cover. Acceptance: the eval test asserts the interface grants join the open set; the VM test section 6 asserts a stray listener produces the warning.

### R17. HTTP rejection ban

A client whose requests are rejected repeatedly is banned at the IP level through the local CrowdSec bouncer.

- R17.1 A client rejected `threshold` times (default 3) within `window` (default 60s) is banned for `duration` (default 1h). Rejected means an nginx 444, a Caddy `abort` or `respond 444` from the User-Agent blocklist rules, a Caddy bad-User-Agent 403, or a Coraza block. Acceptance: the local scenario `bunker-mode/http-rejections` (leaky bucket, capacity 3, grouped by source IP).
- R17.2 The scenario is local only and ships with the module. Decisions go to the bouncer nft sets. The allowlist is exempt through the CrowdSec whitelist. Acceptance: the scenario definition and the whitelist in `nix/nixos-module.nix`.
- R17.3 In the VM test, a client sending a blocklisted User-Agent 3 times is banned at the IP level and 2 times is not banned. Acceptance: the VM test section 8. If CrowdSec scenario evaluation cannot run in the VM, the closest automated proxy is `cscli explain` plus a hub-style test feed against the shipped scenario.

### R18. Default-host 444

With Caddy enabled, the module ships a catch-all default site for any Host or SNI that matches no configured vhost, including bare-IP requests, on both :80 and :443.

- R18.1 An unknown Host gets no HTTP response: the connection closes with no body (`abort`, the Caddy equivalent of nginx 444). Acceptance: the VM test section 8 proves a tripwire path receives no real-site response.
- R18.2 For TLS with an unknown or absent SNI, the catch-all rejects the handshake when Caddy supports it; otherwise it uses `tls internal` with a self-signed certificate and then aborts. No public certificate is ever requested for it, and the request body is never logged. Acceptance: the catch-all vhost definition in `nix/nixos-module.nix` (on-demand or `tls internal`, `abort`, no body logging).
- R18.3 Each catch-all hit counts as a rejection toward R17. Three bare-IP requests within 60 seconds mean a ban. Acceptance: the VM test section 8 (or the named proxy when the VM cannot evaluate scenarios).
- R18.4 Configured vhosts are unaffected by the catch-all. Acceptance: the VM test section 8 proves a configured vhost still serves normally.

### R19. RDAP lookup time bound

RDAP lookups bootstrap from the IANA registry and query each RIR directly; one run finishes within `rdap_max_seconds` (default 600 s) of RDAP wall time, after which unfetched IPs use the implicit group.

- R19.1 Lookups never go through rdap.org: the IANA bootstrap (`data.iana.org/rdap/ipv4.json`, `ipv6.json`, cached in `rdap-bootstrap.json`) maps each range to its RIR base URL, and each IP is queried there directly. Acceptance: `test_rdap_bootstrap_direct_rir`, `test_rdap_no_bootstrap_entry_falls_back_to_rdap_org`.
- R19.2 A redirect loop (HTTP 303) stops at the hop limit, and each hop carries a per-lookup timeout. Acceptance: `test_rdap_redirect_loop_and_slow_server` (fake HTTP server).
- R19.3 Lookups run concurrently, at most 8 at once, spaced per RIR. Acceptance: `test_rdap_concurrency_bound`.
- R19.4 Total RDAP wall time per run is capped by `rdap_max_seconds` (default 600); past the cap, remaining IPs use the implicit group and count as `timed_out` in stats. Acceptance: `test_rdap_wall_clock_cap` and `test_rdap_redirect_loop_and_slow_server`; an end-to-end run against a fake slow RDAP server finishes inside the cap well under N=10 minutes.

### R20. Built-in User-Agent patterns and pentest tool seeds

There is no in-repo UA list and no seed of any kind. Every hostile tool token, the ARTEX family included, arrives via an upstream feed under a hostile classification; operators add their own patterns through the module `extraUserAgents` option. Generic browser User-Agents are never seeded.

- R20.1 No shipped UA source reads an in-repo file (`local = true`); all UA coverage comes from upstream feeds. Acceptance: `test_arttex_family_upstream_regression` asserts no shipped `ua_feed` source is local.
- R20.2 ARTEX-family tokens (artex, antifox, scopeweaver, norma, hexstrike) match upstream patterns under a hostile classification. Acceptance: `test_arttex_family_upstream_regression`.
- R20.3 A normal browser User-Agent (Linux Chrome 124) matches no kept pattern, and benign corpus User-Agents match none. Acceptance: `test_ua_corpus_benign_none_match_and_tools_match`.
- R20.4 The shipped `ua-pentest` `ua_seed` carries the product tokens `HexStrike-HTTP-Framework/`, `scopeweaver-enrich/`, `nuclei`, `Fuzz Faster U Fool`, `feroxbuster`, `dirsearch` and `zgrab`, matched by product token so any version matches. Acceptance: `test_pentest_ua_tokens_in_shipped_config`.

### R21. Honeypot forward

Banned hosts can be forwarded to a honeypot instead of dropped. The module forwards new connections from configured ban sets to `honeypot.address` on `honeypot.ports` (default 22, 80, 443) and drops everything else banned as before. The module does not configure the tunnel that reaches the honeypot. Forwarded sources default to the scan ban set (R16), the CrowdSec local decisions (R17) and the User-Agent ban set. Feed-list ban sets always drop. Allowlist entries always win over bans. Existing connections are not migrated. A health check probes the honeypot address over TCP every 30s; when probes fail the forward rules are removed and banned traffic drops, so banned traffic never reaches local services. The honeypot address must not be a local machine address, must not lie inside a configured allowlist or the host's own public /24, and must not be in the blocklist; enabling the option without an address fails evaluation.

- R21.1 A banned attacker's new connection to a honeypot port lands on the honeypot, not on the server. Acceptance: the VM test section 12 (honeypot example node starts, decoy answers, egress locked).
- R21.2 Non-honeypot ports still drop for banned hosts. Acceptance: the VM test section 12 (honeypot example node starts, decoy answers, egress locked).
- R21.3 Stopping the honeypot stub makes the server fall back to drop within the health interval. Acceptance: the VM test section 12 (honeypot example node starts, decoy answers, egress locked).
- R21.4 An unbanned client still reaches the server normally, and allowlisted hosts are never forwarded. Acceptance: the VM test section 12 and the allowlist-first rule order in `nix/nixos-module.nix`.
- R21.5 Honeypot mode is strictly opt-in: off by default and it needs an explicit `honeypot.address`. The default configuration contains no honeypot references. Acceptance: `evalEdgeServices` (default case asserts no `hp` references render).
- R21.6 The honeypot holds its own SSH host key and its own TLS certificate, never a copy of the server keys. The example module (`nix/honeypot-example.nix`) uses endlessh-go with no host key at all and a Caddy decoy with `tls internal`. Acceptance: the example module and the VM test honeypot node.

### R22. HTTP tripwire paths

A request to a tripwire path on any Caddy vhost aborts with no response (444) and bans the source IP on the first hit for 24h through the local CrowdSec decision path, without waiting for the R17 bucket. Matching uses the path only, case-insensitive, before any vhost route. With honeypot mode on, the ban forwards like the other bans (R21). The default list is `/.env`, `/.env.*`, `/.git/`, `/.svn/`, `/.aws/`, `/.ssh/`, `/.DS_Store`, `/wp-login.php`, `/wp-admin/`, `/xmlrpc.php`, `/phpinfo.php`, `/phpmyadmin/`, `/actuator/`, `/server-status`, `/config.json`, `/.vscode/`, `/backup.sql`, `/vendor/phpunit/`, `/cgi-bin/`, overridable via `tripwires.httpPaths`. Evaluation fails if a configured vhost would serve a tripwire path; `tripwires.httpPathsExempt` exempts paths, and the two lists must not overlap. `/.well-known/` is never a tripwire. Allowlisted IPs are never banned.

- R22.1 One GET `/.env` from an attacker returns 444 and bans the IP within the decision poll; a later normal request drops. Acceptance: the VM test section 8.
- R22.2 An allowlisted client hitting `/.env` gets 444 but is not banned. Acceptance: the VM test section 8.
- R22.3 `/.well-known/acme-challenge/x` is unaffected, and evaluation refuses `/.well-known/` as a tripwire and overlapping exempt/tripwire lists. Acceptance: the VM test section 8 and the module assertions.

### R23. SSH password attempts

With keys-only login, a password or keyboard-interactive attempt leaves no Failed line on OpenSSH 10.6, so no first-hit ban can fire from it. The `bunker-mode/ssh-password` and `ssh-password-try` scenarios match Failed lines only where sshd actually checks a password (a non-keys-only mode, or an older OpenSSH that logged them pre-auth); as configured under keys-only they are unreachable. Five failed public-key attempts in 10 minutes ban for 24h through `bunker-mode/ssh-pubkey-failures`. Allowlisted IPs are never banned. Enabling while `PasswordAuthentication` or `KbdInteractiveAuthentication` is true fails evaluation. A pubkey-failure ban is an R21 honeypot source: the banned IP's next connection to port 22 forwards to the honeypot. The handover happens on reconnect only; there is no SSH proxy.

- R23.1 A forced password packet to a keys-only sshd completes key exchange, gets USERAUTH_FAILURE, logs no Failed line, and creates no decision. Five wrong keys from one source ban it on the fifth failure, and its next connection to :22 drops (or reaches the honeypot stub with honeypot mode on). Acceptance: the VM test section 7 (Paramiko `auth_password` with `fallback=False` for the password case; five wrong-key attempts for the ban case).
- R23.2 A key login from a client succeeds. Acceptance: the VM test section 7.
- R23.3 A single wrong-key offer followed by the right key does not ban. Acceptance: the VM test section 7.
- R23.4 The honeypot uses its own SSH host key, never a copy of the real one: a compromised honeypot holding the real key could impersonate the server. The module cannot enforce this; it is an operator rule. Acceptance: this requirement, DESIGN.md, and the README operator note.
- R23.5 With `ssh.keysOnly` (default true) on OpenSSH 10.6, `authmethod_lookup` returns NULL for a password packet (`PasswordAuthentication no` and `AuthenticationMethods publickey` both disable it), so `userauth_passwd` never runs and sshd logs no `Failed password` line for a valid or invalid user; only the preauth close appears. Stock OpenSSH clients never send a password packet to a keys-only server (they follow the offered methods), so the VM test forces one with Paramiko `auth_password` (`fallback=False`) and catches the resulting `BadAuthenticationType`. The preauth-close line (`Connection closed by authenticating user ... [preauth]`) must never ban on its own: a failed publickey attempt logs the identical close line, and one wrong key must never ban. The `bunker-mode/ssh-password` and `ssh-password-try` scenarios therefore match only Failed-password lines, never the close line and never `method none`; under keys-only on OpenSSH 10.6 they cannot fire, and banning the close line would wrongly ban a single wrong key. Hub parsers must load for any SSH scenario to fire; the VM test copies the vendored hub parsers as local parsers because offline index registration alone does not make the loader pick them up. Acceptance: the VM test section 7.
- R23.6 `ssh.keysOnly` sets `PasswordAuthentication=false` and `KbdInteractiveAuthentication=false` at plain priority (a conflicting true fails evaluation), `PermitRootLogin "prohibit-password"` at `mkDefault`, and `AuthenticationMethods publickey`. A lockout guard refuses evaluation when no user has an authorized key or key file and no `AuthorizedKeysCommand` or external key-module lookup is set; the message names the fix and the opt-out. Acceptance: `evalEdgeServices` (lockout refusal, conflict refusal, rendered sshd settings) and the VM test section 7 (key login works).

### R24. Hostile User-Agent handling

A request with a `ua-offensive` match (including the AI pentest tool tokens, R20) is aborted with no response (Caddy `abort`, 444), and the IP is banned through CrowdSec, so later traffic drops at nftables. With honeypot mode on, the matching request itself goes through Caddy `reverse_proxy` to the honeypot's HTTP port: Caddy terminates TLS, so the client sees the normal certificate and the handover is seamless within that request, and the honeypot never receives the server's TLS key. The ban then also forwards later connections via R21 DNAT. If the honeypot is down (R21 health state or a `reverse_proxy` failure), the request aborts; it never reaches the real site. The proxied request carries `X-Forwarded-For` with the real client IP, and internal headers are stripped.

- R24.1 With honeypot off, a hostile-UA request aborts and the IP is banned. Acceptance: the VM test section 8.
- R24.2 With honeypot on, the request returns the honeypot stub's body over the server's TLS, and the stub sees the client IP. Acceptance: the VM test section 8.
- R24.3 With the honeypot stopped, the request aborts, not served by the real site. Acceptance: the VM test section 8.

### R25. SYNPROXY tripwire bans

Every TCP port outside the open set goes through nft `synproxy` with `notrack` in a raw-priority chain. The SYN source and port are recorded in the seen set. The proven-add inspection runs ahead of synproxy at input (synproxy returns NF_STOLEN on a valid cookie ACK, so a chain behind it never sees the ACK), so the ACK it sees is unvalidated: the source joins `proven4/6` only when an ACK matches a recorded SYN for the same source and port, and the packet drops without a ban. A blind forged ACK with no recorded SYN drops, never proves, and never bans. A forged SYN plus ACK pair from one source can still satisfy the gate; that residual is documented, not hidden. A later exact SYN from a proven source to a different closed port (not in `scan_seen`) bans for `banTimeout` in prerouting, before notrack and synproxy. Retrying the proven port never bans. The scan sets carry an explicit `size 65535` cap; on overflow the add fails and the packet drops.

- R25.1 A forged raw SYN to a closed port from an unproven source causes no ban. Acceptance: VM test section 6b sends a raw SYN and asserts no ban-set entry.
- R25.2 A real connect to a closed port, then a SYN to a different closed port, bans the source. Acceptance: VM test sections 6 and 6b complete a handshake, assert no ban, then send a second-port SYN and assert the ban entry.
- R25.3 A proven source retrying the same closed port never bans. Acceptance: the VM test section 6 repeats the proven port and asserts no ban.
- R25.4 A blind forged ACK to a closed port, with no prior SYN from that source, drops and never bans or proves. Acceptance: VM test sections 6 and 6b send raw ACK-only packets and assert no ban-set entry while the tripwire counter rises.

### R26. neverBan allowlist

`scanDetect.neverBan4/6` plus built-in defaults (loopback, configured resolvers, default gateways, CrowdSec LAPI peers when set) never take a dynamic ban from any path (scan, SSH, tripwire, Coraza via CrowdSec). Static list drops still apply.

- R26.1 Defaults include loopback, resolvers, gateways and the LAPI host. Acceptance: the eval test asserts each default in the rendered sets.
- R26.2 Netdev order keeps static drops ahead of the neverBan accept. Acceptance: the module rule order and the eval test.
- R26.3 A neverBan IPv6 address inside a banned /64 stays reachable. Acceptance: VM test section 10a.

### R27. Stealth-scan hardening

`scanDetect.hardening` (default true) drops impossible-flag probes (NULL, FIN-only, XMAS, SYN|FIN, SYN|RST), new TCP without SYN, invalid conntrack state, and silently drops closed TCP and UDP ports. Drop only, never ban. Every rule carries a named counter. IPv4 and IPv6. Netdev ingress where possible, inet otherwise.

- R27.1 Each probe type gets no reply and its counter rises; real services still work. Acceptance: VM test section 6c.

### R28. SYN rate limit

`scanDetect.synRateLimit` (default on, 50/second burst 100) drops excess SYNs to open ports per source. Drop only, never ban. neverBan sources are exempt.

- R28.1 A flood is cut, normal traffic passes, and no ban follows. Acceptance: VM test section 6d plus the eval meter assertion.

### R29. ICMP redirect sysctls

`hardening.icmpRedirects` (default true) sets accept_redirects and secure_redirects to 0 and accept_source_route to 0 by `mkDefault`, and send_redirects to 0 unless forwarding is on. accept_ra, PMTUD and NDP stay untouched.

- R29.1 The sysctls read 0 in the VM and a forged redirect does not change the route. Acceptance: VM test section 6d asserts the sysctl values.

### R30. Counters and exporter

`counters` defaults on with stable named counters per reason (each static list, zmap, masscan, each hardening rule, closed-port and SYN-rate drops, honeypot DNAT, crowdsec4/6). `metrics.enable` (default false) runs the nftables exporter on loopback only, with no firewall port.

- R30.1 Triggered reasons appear as rising exporter series. Acceptance: VM test section 6d scrapes the exporter and asserts the hardening counter series.
- R30.2 The exporter binds loopback only. Acceptance: the module assertion on `metrics.listen`.

### R31. IPv6 /64 dynamic bans

Dynamic IPv6 bans cover the source prefix at `scanDetect.banPrefix6` (default 64), not a single /128. IPv4 stays /32.

- R31.1 A tripwire hit from one IPv6 address blocks a sibling in the same /64. Acceptance: VM test section 10a.
- R31.2 The ban never covers a neverBan address in that prefix. A prefix holding a neverBan host is never banned at all: the ban-add guard tests the masked base against the neverBan bases set. Acceptance: VM test section 10a (no ban entry for the prefix, sibling and neverBan host both reach sshd) and the masked neverBan accept ahead of the ban drop.

## Out of scope

- Deploying lists to hosts other than the NixOS module path, and web-server configs beyond the User-Agent renders.
- Any change to what the private source is or how it is collected. This document describes bunker-mode only.

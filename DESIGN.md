# bunker-mode design

Bottom line: one Python builder collects addresses and patterns from open sources pinned as flake inputs, filters them against allowlists, expands a subset by RDAP registration under cloud guards, renders minimal sorted lists, and a scheduled workflow publishes those lists to an orphan branch. One optional token-gated external list may join at run time. A NixOS module on each host fetches and loads the lists at the network device boundary. Lists are fetched over HTTPS; TLS is the trust boundary.

## Components

### Builder (`blocklist.py`)

`main()` runs these phases.

1. Load environment and configuration. `load_env_file` reads a gitignored `.env` by name only (`PRIVATE_READ_TOKEN`). `load_config` and `validate_config` parse `config.toml` strictly: unknown keys, unknown source types, unknown formats and bad references fail before any fetch. Keyless feeds must name a flake `input` (or `local = true` for an in-repo file); a feed with both `url` and `input`, or with neither, fails validation.
2. Collect. Every keyless source reads its body from the Nix store path named by `BUNKER_MODE_INPUT_*` (`source_text`, `input_path`); input-backed sources never fall back to the network. Feed formats: text, JSON-lines CIDR, DShield, IPsum, CSV IP, CSV IP-column, ViriBack and offensive.agency ndjson (`parse_feed`, `parse_offensive_feed`). The C2-Tracker source reads per-tool files under its input root. User-Agent sources parse CSV, tokens, CRS, CrowdSec-spec, device-detector, fail2ban and crawler formats (`parse_ua_feed`). `[external.*]` entries fetch bare-prefix lists at run time with an optional bearer token (`fetch_external`); a failed fetch fails the run.
3. Quality gate. Each source's /24-widened prefixes are measured against the pinned false-positive corpus (`fp_corpus_nets`, `fp_rate`). A source over `FP_CORPUS_MAX_RATE` (0.1% of corpus prefixes overlapped) is excluded from that run's publish with a warning and a `stats["sources"]` record. The run does not fail on the gate.
4. Filter. The allow set is the local allowlist file, built-in special ranges (`special_ranges`), and official crawler ranges fetched each run (`crawler_ranges`). A crawler provider failure aborts the run. Overlapping entries drop before list picking.
5. Pick, expand, render. `list_includes` selects entries per list by source, classification and minimum source count. For the expanded list, bare host addresses group by RDAP registration (`group_for`); a group blocks whole only at or above `expand_min_hosts`. CIDR entries never count as hosts. Registrations matching the no-expand org denylist, oversized registrations, and cloud-overlapping hosts stay at their own prefix. Output collapses, widens IPv4 to `/24`, and removes allowlist overlap again before writing.
6. Record. Private records (`entries.json` and `ua-entries.json`) keep sources, classifications and first/last seen per entry. `stats.json` aggregates counts, per-source false-positive rates, the offensive.agency probable-only rate, and per-list expansion false-positive rates. These files never publish.

Supporting pieces: `Throttle` paces requests. `RdapLookup` caches registrations with staleness, negative caching, a per-run budget, 429 backoff, a wall-clock cap (`rdap_max_seconds`, default 600) and bounded concurrency (8 workers, per-RIR spacing). RDAP lookups bootstrap from the IANA registry (`rdap-bootstrap.json`) and query each RIR directly, never rdap.org.

### Configuration (`config.toml`)

One file declares settings, sources, IP lists, User-Agent lists and external lists. Settings carry retention, prefix caps and RDAP budgets. Sources declare type (`feed`, `ua_feed`, `c2tracker`) plus type-specific fields. Lists declare membership filters, formats and, for the expanded list, `expand_min_hosts` and `expand_max_prefix`. There are no seeds and no keyed sources.

### Publishing workflow (`.github/workflows/blocklist.yml`)

Daily cron plus manual dispatch, two jobs under one concurrency group.

1. `Update sources`: bump every flake input except the pinned `coreruleset` (`nix flake update` per input), then run the pytest, ruff, ty, CRS-pin and offline-build checks and a `--skip rdap` build on the bumped lock. Only when green and changed, commit `flake.lock` to master as `Update sources`. A failure publishes nothing and leaves the master lock unchanged.
2. `build`: run the same checks; append one `[external.operator]` entry when the `EXTERNAL_LIST_URL` repository variable is set (token from the `PRIVATE_READ_TOKEN` secret); run the builder; upload build state as a 90-day age-encrypted artifact (skipped when `STATS_AGE_RECIPIENT` is unset); copy only the published files to a scratch directory; check out the orphan `lists` branch; commit `Update lists` and force-push only when the tree changed.

### Host module (`nix/nixos-module.nix`)

Owned by a parallel workstream; see SPEC R12 and R13.

Data inputs: `extraCidrs` and `extraUserAgents` merge operator-supplied prefixes and patterns into the enforced sets and snippets. Extra CIDRs follow the same allowlist semantics as the published lists (every chain accepts allowlisted and neverBan sources first); extra entries never publish.

### Checks (`flake.nix`)

The flake exposes `checks.<system>.pytest`, `.ruff`, `.ty`, `.crsPin` and `.offlineBuild`. The pytest check runs the hermetic test suite in `tests/test_blocklist.py` (all HTTP mocked except loopback fake servers). The ruff check runs `ruff check .` plus format checking. The ty check runs `ty check` with no path arguments. `crsPin` fails when the module CRS version and the coreruleset input ref diverge. `offlineBuild` runs the builder against the real inputs with no network (`--skip rdap`, external skipped by absence of config) and asserts `blocklist.txt` and `ua-offensive.txt` are non-empty. A VM test package exists for deployment fidelity on demand; it is not a flake check.

## Design decisions
- Default-host 444s ban on the second hit (`bunker-mode/default-host`, capacity 2, window 48h, ban 48h). Two hits are needed because the source cannot be forged (completed handshake) and real visitors never request the bare IP; the second hit absorbs stale DNS after a vhost is removed. On by default with `defaultHost444` plus CrowdSec; `httpRejectBan` stays opt-in.

- No `Server` header on generated Caddy sites (`header -Server`). Caddy sends no version number anyway; removing the header hides only which product runs. We skip the OpenSSH banner because hiding it needs a patched sshd.


- Honeypot opt-in, no real keys. Honeypot mode stays off unless an operator sets `honeypot.address`. Banned hosts DNAT to the honeypot behind a fail-closed health singleton: down means drop. The honeypot never holds the real SSH host key or the server TLS certificate. The example uses endlessh-go (no host key at all) and a Caddy decoy on `tls internal` (its own self-signed certificate). Caddy terminates TLS for the same-request handoff, so the honeypot receives plain HTTP and no key material crosses.
- keysOnly, its guard, and SSH bans. `ssh.keysOnly` (default true) forces password authentication off at plain priority so a conflicting setting fails evaluation instead of silently reopening it. A lockout guard refuses evaluation when no user could log in with a key. On OpenSSH 10.6 with `AuthenticationMethods publickey`, a password packet is rejected before any auth method runs and leaves no `Failed password` line at any LogLevel, so the `ssh-password` scenarios (which key on Failed lines only) cannot fire under keys-only and are retained only for a future non-keys-only mode. The preauth-close line (`Connection closed by authenticating user ... [preauth]`) is logged identically by a failed publickey attempt, so it must never ban on its own: one wrong key never bans. Five failed publickeys in 10 minutes ban through `ssh-pubkey-failures`, which can fire because publickey is enabled and allowed. Stock OpenSSH clients never send a password packet to a keys-only sshd, since they follow the server-offered methods. `LogLevel` lives in `services.openssh.settings`, not `extraConfig`: sshd keeps the first value, and the generated settings block already carries INFO first (VM-proven).
- Local-only CrowdSec. One local LAPI shares bans across own hosts (server role on a private interface, agent roles pointing at it). CAPI, console enrollment and community blocklists stay off, asserted at evaluation. The `crowdsecLapi.peers` option exposes peer addresses so the allowlist, the CrowdSec whitelist and the /64 exporter skip logic all cover them.
- CrowdSec stats coverage. CrowdSec publishes Prometheus metrics on 127.0.0.1:6060 and the firewall bouncer on 127.0.0.1:60601. In set-only mode the bouncer creates no named counters, so its dropped and processed metrics stay 0 and `active_decisions` counts set elements instead. Caddy first-hit blocks (hostile UA 444, tripwire paths, Coraza) reach CrowdSec as alerts through log acquisition; the Caddy access log writer uses mode 0644 so the CrowdSec tail can read it (group membership alone fails against the default 0600 file, VM-proven).
- IPv6 /64 bans. A CrowdSec profile cannot rewrite an Ip alert into a Range decision, and the bouncer strips prefixes. The `bunker-mode-crowdsec6-export` timer therefore maps each v6 Ip ban decision to its `scanDetect.banPrefix6` CIDR (default /64) and loads that element into the interval `crowdsec_v6` set, skipping any CIDR that covers the allowlist, `neverBan`, or a LAPI peer.
- Bouncer table name. The netdev table is named `bunker_mode_netdev`, distinct from the inet table `bunker_mode`, because the bouncer resolves its table by bare name across families. With both tables named `bunker_mode` the bouncer logged "1 decision added" while the element never landed in the netdev set (VM-proven).
- External key modules kept separate. A separate key-installation module may install SSH keys through its own module surface. bunker-mode does not set that module's options and does not force `authorizedKeysFiles`. The eval test stubs the external module's sshd options rather than adding a flake input, and says so in the test.
- No synproxy on open ports. Kernel SYN cookies already cover local services; synproxy would add conntrack state handling for no gain. A volumetric flood fills the uplink before conntrack matters. Fixed MSS and window-scale options hurt throughput and break TCP Fast Open, so the module never rewrites them. Revisit only if the host forwards to backends, or logs show `nf_conntrack: table full`. synproxy runs only on ports outside the open set, where it gates the scan ban; open ports stay on kernel SYN cookies.
- Generic DoS and robustness hardening is out of scope. bunker-mode does not tune conntrack timeouts, add PMTU probing, handle rfc1337 TIME_WAIT assassination, cap connections per source, or take similar generic measures. The target is offensive security agents and scanners: kernel SYN cookies and the upstream path absorb a volumetric flood before host-side tuning matters, and every control here exists to attribute and ban the hosts behind probes. Revisit only if a host logs `nf_conntrack: table full` outside a flood.

## Data flow

```
flake inputs (bumped daily) ──► collectors ──► collected entries ──► quality gate
[external.*] (runtime, optional) ────────────────┘                        │
user-agent/ssh patterns ──────────────────────────────────────────────────┤
                                                                            ▼
                                                              allowlist filter ──► list picking
                                                                            │
                                                                            ▼
                                          RDAP expansion (expanded list only, cloud-guarded)
                                                                            │
                                                                            ▼
                                    widen IPv4 to /24, collapse, sort ──► list files
                                                                            │
private entries/stats (never published)                                     ▼
                                              publish ──► orphan lists branch
                                                                            │
                                                                            ▼
                                          host fetch (HTTPS) ──► netdev/inet sets ──► drop
```

Entry identity is the published prefix string (host addresses key bare, CIDRs key as prefix). Expansion decides per entry at pick time; the private record keeps the group, kind, host count and members for the expanded list.

## Sources

| Source | Input | Maintenance signal | Licence posture | False-positive posture |
|---|---|---|---|---|
| Feodo Tracker | file input | abuse.ch feed, daily | public feed | C2 IPs only; gated by corpus |
| Spamhaus DROP | file inputs v4/v6 | Spamhaus, daily | public feed | hijack and spam ranges; gated |
| DShield | file input | SANS, daily | public feed | highly active block list; gated |
| CINS ci-badguys | file input | cinsscore.com | public list | gated |
| FireHOL level1 | file input | FireHOL, maintained | public list | includes bogons, stripped by special ranges |
| IPsum | github input | stamparm, maintained | public list | min_count=3 threshold |
| maltrail mass scanner | github input | stamparm/maltrail, maintained | public list | scanner IPs; also feeds main lists |
| C2IntelFeeds | github input | maintained | public list | C2 IPs; gated |
| ThreatView IP and CobaltStrike | file inputs | threatview.io | public feeds | high-confidence feeds; gated |
| Emerging Threats compromised | file input | ET Open | public list | gated |
| ViriBack | file input | tracker.viriback.com | public dump | Cloudflare rows skipped; gated |
| C2-Tracker | pinned github input | montysecurity | public list | per-tool files; gated per file |
| offensive.agency | ndjson file input, scope=all | ONYPHE data, daily | free with credit (see feed meta) | all levels by default; probable-only rate measured |
| ua-awesome | github input | mthcht/awesome-lists | public | hostile classifications only; crawler guard |
| OWASP CRS scanners-user-agents | pinned input via coreruleset | Coreruleset project | public | scanner tokens; crawler guard |
| device-detector bots | github input | Matomo | public | Security Checker classes only |
| CrowdSec bad-user-agent spec | file input | CrowdSec hub | public | scanner tokens; crawler guard |
| fail2ban apache-badbots | github input | fail2ban | public | badbot tokens; crawler guard |
| crawler-user-agents | github input | monperrus | public | legitimate-crawler guard only, never a list source |
| offensive.agency agents | committed snapshot (daily ETag refresh) | ONYPHE data via offensive.agency, CC BY 4.0 | public | per-agent User-Agent tokens; bare tokens only |
| ua-pentest seeds | in config | named upstream projects | public | stable tool-default tokens not covered upstream |
| Cloudflare, AWS, GCP ranges | file inputs | official endpoints | public | expansion guard and corpus only |
| Google, Bing, Apple crawler ranges | file inputs | official endpoints | public | allowlist; provider failure aborts |

No feed exceeds the builder's in-memory handling at current sizes; the largest input (offensive.agency ndjson, about 9 MB) parses in one pass. If a feed grows past roughly 50 MB the input path stays the same; parse time, not memory, becomes the constraint.

## Design decisions

- Open lists only, pinned as flake inputs. Keyed sources (Shodan, ThreatFox, URLhaus, AbuseIPDB) and every seed were removed. The daily `Update sources` job bumps inputs, proves them with checks and an offline build, and commits only green locks. `coreruleset` stays pinned to the shipped WAF release and is excluded from the bump; the `crsPin` check fails on drift.
- Operator lists go through `[external.*]`. One mechanism: required URL, optional bearer token named by `token_env`, optional entry cap, failed fetch fails the run. No signature check on any list download; for the operator list the token and TLS are the boundary. Own published lists are trusted via HTTPS from `listsUrl` and the repository push access that writes the orphan branch.
- One UA seed source, no in-repo UA feed file. `extraCidrs` and `extraUserAgents` remain the operator data inputs on the host module. The `ua-pentest` ua_seed in config pins stable tool-default tokens verified from source that no upstream feed covers under the publish gates (measured against each pinned upstream, substring coverage of a representative UA); a regression test pins every token routed into `ua-offensive`, non-generic and unmatched by the generic allowlist. Tokens already covered upstream (for example gobuster, sqlmap, WPScan) are not seeded.
- Aggressive defaults, measured. offensive.agency publishes at all levels (an explicit `levels` list narrows), the mass-scanner feed feeds the main lists as well as `scanners`, and `blocklist-expanded` expands groups under guards: no-expand org denylist, oversized-registration fallback, published-cloud-range exclusion, allowlist wins. The quality gate measures each choice instead of silently overriding it.
- Quality gate threshold 0.1%. A source overlapping more than 0.1% of the false-positive corpus is excluded from that run with a warning and a stats record. The corpus is Tranco top-10000 resolved A/AAAA records plus major CDN/cloud ranges and public resolvers, committed as `fp-corpus.txt` and wired as the `fp-corpus` path input.
- One User-Agent list. `ua-offensive` carries hostile tool patterns only: hostile classifications from upstream feeds, generic clients gated out, bare ordinary words dropped, and candidates matching legitimate crawlers dropped by the crawler guard (scanner-tagged guard entries excluded). The former broader list is gone.
- RDAP expansion bounds its own cost. IANA bootstrap, direct RIR queries, 8 workers, per-RIR spacing, a 600 s wall-clock cap and a hop-capped manual redirect follower. Past the cap, hosts use the implicit group and count as `timed_out`.


- Every port outside the open set is a tripwire, but the first attempt is free. SYNs to every closed port go through synproxy; a completed cookie handshake marks the source proven for `window` (default 48h) and records the port, with no ban. A later exact SYN from a proven source to a different closed port bans for `banTimeout` (default 48h) in prerouting, before notrack and synproxy. Retrying the proven port never bans. Cost: a single stray connection to a closed port stays free, the second distinct port gets a 48h ban, and every closed port answers so scanners see the host as fully open; `bunker-mode-unban` reverses a ban. neverBan and allowlisted sources never become proven. Reason: a SYN alone proves nothing, because a forged SYN carries a spoofed source; the ban path needs a completed handshake first. nft `synproxy` answers the SYN with a cookie SYN-ACK, the client must return the cookie ACK, and only then does the host mark the source proven. Probe-validated kernel constraint: `synproxy` loads only at the `input` hook (LOCAL_IN/FORWARD); at `prerouting` it fails with EOPNOTSUPP. Closed-port SYNs are untracked (`notrack` at raw priority -300, exact match `tcp flags & (fin|syn|rst|ack) == syn`, because `tcp flags syn` is a bit test that also matches SYN-ACKs) so conntrack does not allocate state for spoofed sources, and synproxy handles them at input -150 on `ct state invalid,untracked`. `nf_conntrack_tcp_loose=0` whenever scanDetect is on, so a mid-stream ACK is marked INVALID instead of picked up as a new connection, which would bypass cookie validation. The proven-add chain must run ahead of synproxy (input `mangle - 10` beats -150), because synproxy validates the cookie ACK and returns NF_STOLEN from inside its own rule, so a chain behind it never sees the ACK (VM-proven). That placement means the ACK the proven-add chain sees is unvalidated, so the proven-add is gated on the seen-SYN record: raw_trip records each closed-port SYN (source and port) in `scan_seen`, and scan_input marks proven only an ACK whose source and port were recorded. Blind forged ACKs drop and count, never prove, and never ban. A forged SYN plus ACK pair from one source can still satisfy the gate; that residual needs an off-path sender that forges both packets from the victim source, and the VM probes measure it. The cookie ACK is tracked `ct state new` with no SYN, so hardening_in carries a dport exclusion for synproxy ports on its no-SYN rule (probe-proven), letting the ACK reach scan_input. The scan sets hold entries for `window` (48h default) and carry an explicit `size 65535` cap; on overflow the add fails and the packet drops. The rendered open set includes per-interface firewall grants as open on all interfaces (ceiling noted in code); a warn-only `bunker-mode-openport-check` unit names any non-loopback TCP listener the set does not cover.
- Sliding bans. Any new exact SYN from a source already in `scan_ban` (or a `scan_fp_<tool>_ban` set) to a closed port refreshes the element timeout to the full `banTimeout` (`update`, since `add` does not refresh). A forged SYN can only extend a ban that already exists, never create one. `bunker-mode-unban` removes the ban outright. Cost: a scanner that keeps trying stays banned indefinitely, which is the point. Evidence: VM section 6 (timeout reset in `nft list set`) and section 6a (`bunker_fp_<tool>_refresh` rising).
- Scan bans propagate to the LAPI. `bunker-mode-scan-export` (30s timer, every role) polls `scan_ban4/6` and every `scan_fp_<tool>_ban4/6`, and pushes new or later-expiring entries to the local LAPI in one batched `cscli decisions import` per reason (`bunker-mode/scan-closed`, `bunker-mode/fp-<tool>`), duration from the element timeout. Bouncer elements live in the bouncer's own sets, so a decision returning through the bouncer never re-triggers an export. Failures exit nonzero and show in the journal. Cost: one import batch per reason per pass where something changed, and nothing when nothing changed.
- Stateless-scanner fingerprints: clear tier bans on the second distinct closed port, weak tier drops and counts only. The netdev ingress rules (zmap id 54321, masscan window 1024 with ip id 0) drop every match before conntrack whatever the port. The inet `raw_trip` rules add the ban path on closed ports only: a clear match drops and counts under the per-tool counter `bunker_fp_<tool>_seen` and records the source and port; a second distinct closed port bans for `banTimeout` into the per-tool set `scan_fp_<tool>_ban4/6` (counted under `bunker_fp_<tool>_ban`). `scan_detect` drops on `scan_ban` plus every `scan_fp_<tool>_ban` set. `bunker-mode-why <ip>` scans every inet set and names the fingerprint set that holds the source, so the banning tool is attributable; `bunker-mode-unban` clears the per-tool ban sets too. A weak match drops and counts under `bunker_fp_<tool>_seen` and never bans. Data-driven lists in the module (`scanFingerprintsClear`, `scanFingerprintsWeak`); one rule per entry, one set and two counters per clear entry. Cost: a crafted SYN with a victim source and a clear fingerprint, sent to two closed ports, bans the victim for 48h. neverBan protects infrastructure sources, and `bunker-mode-unban` reverses a ban. Evidence against upstream source:

  Clear tier:
  - `nooptions`: `tcp doff 5`. Catches ZMap before v3, hping3 `-S`, scapy defaults and unicornscan mode 3. No p0f request signature lacks options (p0f `p0f.fp:89`). Real stacks never send it: Linux sends MSS, SACK-permitted, timestamps, NOPs and window scale (the VM kernel proves it: a normal `connect()` SYN completes via synproxy and matches no fingerprint); Windows sends MSS, NOPs, window scale and SACK-permitted; macOS, iOS and BSD send MSS, window scale, SACK-permitted, timestamps and EOL; Android (Linux kernel) matches Linux. Caveat: a middlebox that strips TCP options could create false positives.
  - `zmap_legacy`: `ip id 54321`. ZMap v3.0.0 and earlier only; current ZMap overwrites the IP ID per packet (zmap `send.c:420`). Legacy source: `src/probe_modules/packet.c` `make_ip_header`, `iph->ip_id = htons(54321)` (line 91), reached by the tcp-synscan module (`src/probe_modules/module_tcp_synscan.c` line 310) and left per packet by `synscan_make_packet` (lines 344-356). Real stacks never hardcode an id: Linux uses a per-flow counter or zero without DF, Windows increments, macOS and BSD use a counter.
  - `masscan_naabu`: `tcp flags == syn tcp window 1024 tcp doff 6 tcp option maxseg size 1460 tcp option window missing tcp option sack-perm missing tcp option timestamp missing ip frag-off & 0x4000 == 0 ip ttl > 128`. nft sees TTL after routing decrements it, so the match uses `ttl > 128`, not an exact 255. Masscan source: `templ-pkt.c:37-53` (identification `0x0000` line 37, header length `0x60` line 49, window `0x0401` commented window fixed to 1024 line 50, MSS option bytes `\x02\x04\x05\xb4` line 55; TTL and DF default in the template, `src/templ-tcp-hdr.c` repeats the template). Naabu in SYN mode sends the same fields (`pkg/scan/scan_raw.go:359`). Nmap escapes this because its TTL is 37 to 59 and it varies options. No OS in p0f.fp sends an initial TTL of 255 with MSS as the only option.

  Weak tier (drop and count only, never ban):
  - `win1024_mss`: `tcp window 1024 tcp doff 6 tcp option maxseg size 1460`. Matches nmap `-sS` and naabu (p0f `p0f.fp:295` labels it an nmap SYN scan). A crafted client can emit the same shape, so it stays weak.
  - `win512`: `tcp window 512`. hping3 default window (`hping2.h:116`, DEFAULT_SRCWINSIZE 512; `sendtcp.c` window assignment).
  - `sx`: `tcp window 64240 tcp doff 8 tcp option mss exists tcp option sack-permitted exists tcp option timestamp missing`. sx (`pkg/scan/tcp/tcp.go` PacketFiller.Fill): window 64240 fixed, options MSS 1460, SACK-permitted, window scale 7 in that order, no timestamp. Weak because Windows 10 and 11 signatures are missing from p0f; a real stack could plausibly emit the same shape.
- Fragmented SYNs drop at netdev ingress (`bunker_fragsyn`), with no ban. The ingress hook (priority -500) runs ahead of conntrack defrag at prerouting -400, so it sees raw fragments; `raw_trip` at -300 sees only reassembled packets and cannot tell a fragmented SYN from a normal one. Only the first fragment matches (MF set, offset 0), since later fragments carry no TCP header. No real client fragments a SYN. Revisit a ban only if a hook ahead of defrag can record the source and port.
- No BPF/XDP fingerprinting. nft matches the fixed header fields, raw option bytes at fixed offsets (`@th`) and `osf`; floods that would justify XDP fill the uplink first, and BPF adds a toolchain, a kernel dependency and a second drop point. Revisit only if a clear fingerprint needs variable-offset option parsing.
- Allowlist and neverBan exempt a source from every block. Netdev order is allowlist accept, neverBan accept, then every drop (labelled lists, lists, scanner rules, `extraCidrs`). The same accepts lead the inet input, forward, prerouting, raw, hardening, SYN-rate, scan and synproxy chains and the CrowdSec tables (own `never_ban4_cs`/`never_ban6_cs` copies, since sets are table-scoped), so a decision, ban or list entry never drops an exempt source. Limits by design: `hardening_closed` still drops closed ports (the allowlist opens nothing), output destination drops stay, and `lapi_sync.py` skips only decisions wholly inside an exempt network. The per-request HTTP 403s skip exempt clients by client IP (Caddy `client_ip`, nginx `geo $remote_addr`); behind a proxy the operator sets `trusted_proxies` or `set_real_ip_from`. Defaults cover loopback, resolvers, gateways and the CrowdSec LAPI listen host, so local infrastructure cannot self-ban.
- IPv6 bans cover the /64. Attackers rotate inside the /64 they are given; a /128 ban invites instant rotation. Bans store `ip6 saddr & mask` for `banPrefix6` (default 64) in a `dynamic,timeout` set and look up the masked source. The `interval,timeout` set form rejects runtime `add` with a timeout (probe-validated: EOPNOTSUPP on any add into an interval set), so the masked-base idiom on a dynamic set is the working form. The neverBan accept tests the unmasked source against the /128 entries of `never_ban6_inet` and runs before the ban drop. Ban-adds skip any prefix that overlaps neverBan: the guard tests the masked base against `never_ban6_bases`, the ban-prefix bases of the neverBan entries, because a /64 base can never equal a bare /128 host in `never_ban6_inet`, so testing that set directly never blocked a ban (VM-proven: a sibling banned the base over a neverBan host, and the masked accept then exempted the host alone, splitting the prefix). A prefix holding a neverBan host is never banned at all.
- SYN rate limit: 50/second burst 100 per source on open ports, drop only. Normal clients burst a handful of SYNs (parallel connections, retries); 50/s is two orders above that and still cuts a flood early. neverBan sources are exempt.
- Stats split: CrowdSec records ban origin (which scenario banned whom); the nftables exporter records every nft drop by named counter reason. Both are needed; neither replaces the other. The exporter (`metrics.enable`, default off) binds loopback only and opens no firewall port.


## Traceability

| Requirement | Implementation | Check |
|---|---|---|
| R25 synproxy tripwire | `nix/nixos-module.nix` raw_trip, synproxy_trip, scan_input | VM test section 6b |
| R26 neverBan | never_ban sets, netdev order, CrowdSec whitelist | eval test, VM section 10a |
| R27 hardening | hardening chains, silent closed | VM section 6c |
| R28 SYN rate limit | syn_rate chain | eval test, VM section 6d |
| R29 ICMP redirects | `hardening.icmpRedirects` sysctls | VM section 6d, eval test |
| R30 counters/exporter | named counters, metrics service | VM section 6d (nftables exporter), section 9 (CrowdSec, bouncer) |
| R31 IPv6 /64 bans | mask6 on scan_ban6 lookup/add | VM section 10a, eval test |

## Trust boundaries

- The only token (`PRIVATE_READ_TOKEN`) lives in the environment or a gitignored `.env`; the builder loads it by name and never prints values. The NixOS module takes no secret options; list URLs are public.
- Published lists are public by design and carry attribution headers. Every source and external entry must declare a non-empty `attribution` (who to credit, licence or terms, URL) or the build fails; each published file header repeats the attribution of every source that contributed entries to it. Own lists are trusted via HTTPS and the repository push access that writes the orphan `lists` branch; hosts fetch over TLS and check each file with `nft -c` before loading. External lists are trusted by TLS plus token.
- The private records (entries, stats, caches) reveal sources and classifications. They stay local or in the age-encrypted workflow artifact and never reach the lists branch or the main branch history.

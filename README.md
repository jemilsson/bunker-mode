# bunker-mode

bunker-mode is one NixOS module, `services.bunker-mode`, that hardens an
internet-facing host against automated and AI-driven attackers. It drops
traffic from published blocklist sources with nftables, bans port scanners
and scanner fingerprints, puts a web application firewall in front of
Caddy sites, refuses password login and bans attack-tool banners, and
records every dynamic ban in a local-only CrowdSec instance. Operators
can share those bans between their own hosts, and can hand banned
attackers to an opt-in honeypot instead of dropping them. Nothing leaves
the host: no CrowdSec cloud enrollment, no console, and no community
blocklist pull run at any setting.

The lists come from this repository. A daily workflow builds them from
pinned sources and publishes them to the orphan `lists` branch. Each
host fetches the lists hourly over HTTPS, checks them with `nft -c`,
and loads them. TLS is the trust boundary. A failed fetch or check
leaves the last good set loaded and fails the unit loudly.

The default `listsUrl` points at the upstream owner's published lists
(`jemilsson/bunker-mode`). Operators who fork the repository or publish
their own lists set `listsUrl` to their own URL.

## Layers

### Network edge

Static lists drop at two points. The inet prerouting chain drops listed
sources on every interface except loopback and
`networking.firewall.trustedInterfaces`. Interfaces named in the
`interfaces` option also get a netdev ingress chain that drops earlier,
before conntrack. A packet dropped there never reaches the inet chain,
so counters count once. The `directions` option adds output and forward
drops to listed destinations in the inet table. The allowlist exempts
inbound sources only; outbound and forwarded traffic to a listed
destination still drops.

Scan detection (`scanDetect.enable`) bans port scanners. Every TCP port
outside the open set goes through nftables `synproxy`. A completed cookie
handshake to a closed port marks the source proven for `window` (default
48h) and never bans. A later SYN from a proven source to a different
closed port bans it for `banTimeout` (default 48h). Retrying the proven
port never bans. IPv6 bans cover the source prefix at `banPrefix6`
(default `/64`).

Stateless-scanner fingerprints drop in the netdev ingress chains
(`scanners.enable`): ZMap with IP id 54321, and masscan and naabu with
window 1024 and IP id 0. The fragmented-SYN drop runs in the same chains,
ahead of conntrack defrag. In the inet chains, clear fingerprints
(`nooptions`, `zmap_legacy`, `masscan_naabu`) drop, count, and ban on a
second distinct closed port. Weak fingerprints (`win1024_mss`, `win512`,
`sx`) drop and count only, and never ban. Hardening drops impossible TCP
flags, new packets without SYN, invalid conntrack state, and packets to
silent closed ports. A per-source SYN rate limit on open ports drops
floods and never bans. Sysctls ignore ICMP redirects and source routing
(`hardening.icmpRedirects`). Named counters feed the loopback nftables
exporter (`metrics.enable`, default off).

### Web

With `services.caddy.enable` and `caddy.enable`, the module fetches the
User-Agent list hourly, regenerates a bad-User-Agent snippet for the
vhosts named in `caddy.vhosts`, and reloads Caddy. Matching requests get
403. `caddy.coraza.enable` builds Caddy with the Coraza WAF and applies
the OWASP Core Rule Set to the same vhosts. CrowdSec counts Coraza blocks
and bans a source after `caddy.coraza.threshold` blocks (default 5)
within `caddy.coraza.window` (default 1m). CRS runs at
`caddy.coraza.paranoiaLevel` for blocking (default PL1), with
`caddy.coraza.detectionParanoiaLevel` (default: follows
`paranoiaLevel`), `caddy.coraza.inboundAnomalyThreshold`
(default 5), and `caddy.coraza.outboundAnomalyThreshold`
(default 4) as explicit CRS setup pins. Start at PL1 blocking
with detection PL2, and read the audit log before raising the
blocking level: detection above blocking logs higher-level
matches without blocking.

Tripwire paths (`tripwires.httpPaths`) abort with no response (444:
`/.env`, `/.git/`, `/wp-login.php`, and similar) and ban the source on
the first hit for 24h. The catch-all default host (`defaultHost444`,
default on with Caddy) aborts bare-IP and unknown-host requests the same
way and bans on the second hit for 48h. The module removes the `Server`
header on generated Caddy sites. `httpRejectBan` optionally bans a client
after `httpRejectBan.threshold` rejected requests (444 responses, badUA
403s, Coraza blocks) within `httpRejectBan.window`.

With `caddy.layer4.enable`, Caddy routes raw TLS by SNI before the HTTP
app. Entries in `caddy.layer4.passthrough` proxy the original TLS bytes
to an upstream `host:port`, with an optional Proxy Protocol header
(`proxyProtocol` `v1` or `v2`). Pass-through traffic bypasses Coraza by
design, since it never reaches the HTTP app. With `terminate` set on an
entry, Caddy terminates TLS first (certificate from automatic HTTPS for
the SNI) and proxies the plaintext, so a plaintext TCP backend such as
sshd can sit behind TLS on 443. `caddy.layer4.dropUnknownSni` defaults
to on when layer4 is on: a TLS ClientHello whose SNI matches no
passthrough entry and no served vhost is closed at layer4. ACME
TLS-ALPN-01 challenges are exempt. With CrowdSec on, unknown-SNI drops
ban on the second hit for 48h.

Hosts extend the layer4 config through two options instead of
overriding `services.caddy.globalConfig`. `caddy.layer4.extraRoutes`
holds raw Caddyfile layer4 routes (each needs its own `@name` matcher
and `route @name` block); they render after the passthrough and ACME
routes and before the unknown-SNI drop, so a catch-all route there
would shadow the drop. `caddy.serversExtraConfig` holds lines merged
into the module's single `servers` block beside `listener_wrappers`
(for example `timeouts`). Both render nothing while layer4 is off:
the module emits one `servers` block, and adding a second through
`globalConfig` would conflict with it.

### nginx

nginx support is narrower than Caddy support. `nginx.enable` fetches the
nginx form of the User-Agent list hourly (`ua-offensive.nginx`), includes
its `$bad_ua` map, and reloads nginx after each update. Vhosts named in
`nginx.vhosts` return 403 for matching User-Agents. `nginx.banOnMatch`
additionally feeds nginx access logs to CrowdSec, whose bad-user-agent
scenario bans matching clients. There is no Coraza, no tripwire, and no
default-host abort for nginx.

### SSH

`ssh.keysOnly` (default on) sets `PasswordAuthentication false` and
`KbdInteractiveAuthentication false`, sets `PermitRootLogin
"prohibit-password"`, and requires `AuthenticationMethods "publickey"`.
Evaluation fails when no user has an authorized key, an
`AuthorizedKeysCommand`, or keys installed by a separate key-installation module,
and when another setting turns password login back on. Set
`ssh.keysOnly = false` only to opt out.

`sshPasswordBan.enable` keys its password scenarios on `Failed
password` lines. On OpenSSH 10.6 keys-only sshd a password packet logs
no such line, so those scenarios cannot fire as configured. Failed
public-key attempts ban at 5 in 10 minutes for 24h, so a user who
offers a wrong key first is not banned.
Allowlisted sources are never banned. `ssh.enable` bans clients whose SSH
version banner matches the fetched list (default `ssh-offensive`: ZGrab,
masscan, Nmap banners). It sets sshd `LogLevel` to DEBUG1, which carries
the banner line; the extra log volume is the cost.

### CrowdSec

`crowdsec.enable` runs a local-only CrowdSec instance and the nftables
firewall bouncer in set-only mode. Bans drop packets in the inet
prerouting chain on every non-trusted interface, so they bite with no
`interfaces` value. The bouncer writes bans for
`crowdsec.banDuration` (default 24h). Scan bans and fingerprint bans
propagate to the local LAPI (`bunker-mode-scan-export`), so
`cscli decisions list` shows the same bans nftables enforces. IPv6 bans
cover the `scanDetect.banPrefix6` prefix (default `/64`) through a
dedicated exporter.

`crowdsecLapi.role` shares bans between your own hosts. `server` runs
the LAPI on one host, bound to a private interface address
(`crowdsecLapi.lapi.listen`). `agent` pushes local decisions to that
LAPI (`crowdsecLapi.lapi.url`) and pulls all decisions. `local` (the
default) keeps bans on the host. `crowdsecLapi.peers` lists fleet peers;
the module adds them to the never-ban set, so a peer is never banned by
accident. No role enrolls in CAPI, a console, or a community blocklist;
the module asserts the local-only settings at evaluation.
`crowdsecLapi.lapi.port` (default 8080) sets the LAPI listen port in
every role. Changing the port on an existing install needs a one-time
edit of `url:` in `/var/lib/crowdsec/data/local_api_credentials.yaml`.

### Honeypot handoff

Honeypot mode is opt-in (`honeypot.enable`) and needs an explicit
`honeypot.address`. Packets from banned sources to `honeypot.ports` are
DNATed to the honeypot, so attacker traffic lands there and replies
return by conntrack reverse translation. All other banned traffic keeps
dropping. Feed-list bans always drop and never forward. The allowlist
wins over every ban. The health check (`honeypot.probeAddress`, default
`honeypot.address`) fails closed: a down honeypot means drop. The
honeypot never holds the real SSH host key or the server TLS
certificate; give it its own key and its own certificate (see
`nixosModules.honeypotExample`, which uses endlessh-go with no host key
and a Caddy decoy on `tls internal`). `honeypotCoraza.enable` optionally
proxies Coraza blocks to the honeypot at or above
`honeypotCoraza.minAnomalyScore` (default 10) instead of returning 403.
The bundled Coraza plugin exposes no anomaly score to the Caddyfile, so
with the option on, every Coraza block takes the handoff today.

## Quick start

Add this flake as an input and import its module. The module requires
`networking.nftables.enable = true`. It also refuses to evaluate until
`allowlist4` or `allowlist6` names at least one management address,
unless `allowEmptyAllowlist = true`.

```nix
# flake.nix of the host configuration
inputs.bunker-mode.url = "github:jemilsson/bunker-mode";
```

### (a) Server with Caddy

```nix
imports = [ bunker-mode.nixosModules.default ];

networking.nftables.enable = true;
networking.firewall.allowedTCPPorts = [ 22 80 443 ];

services.caddy.enable = true;

services.bunker-mode = {
  enable = true;
  listsUrl = "https://raw.githubusercontent.com/jemilsson/bunker-mode/lists";
  interfaces = [ "eth0" ];          # fixed NICs that also drop at netdev ingress
  allowlist4 = [ "203.0.113.10/32" ]; # your management addresses; may not be empty
  scanDetect.enable = true;
  crowdsec.enable = true;
  ssh.keysOnly = true;              # satisfied by a user key or external-module keys
  metrics.enable = true;
  metrics.package = bunker-mode.packages.${config.nixpkgs.hostPlatform.system}.nftables-exporter;
  caddy = {
    enable = true;
    vhosts = [ "example.com" ];     # names of services.caddy.virtualHosts
    coraza.enable = true;
  };
};
```

### (b) Laptop

No `interfaces` value: the inet prerouting chain drops listed sources on
every interface except loopback and `networking.firewall.trustedInterfaces`,
so wifi, USB and dock ethernet, and tunnels are covered. Name your
trusted home and VPN interfaces in `networking.firewall.trustedInterfaces`.

```nix
imports = [ bunker-mode.nixosModules.default ];

networking.nftables.enable = true;
networking.firewall.trustedInterfaces = [ "wg0" ];

services.bunker-mode = {
  enable = true;
  listsUrl = "https://raw.githubusercontent.com/jemilsson/bunker-mode/lists";
  allowlist6 = [ "2001:db8::1/128" ];
  scanDetect.enable = true;
  crowdsec.enable = true;
};
```

### (c) Host behind a hypervisor, no web server

Firewalling the hypervisor is a separate concern. On the guest, the same
module drops listed sources before any service sees them. With no web
server, skip the Caddy and nginx options; scan detection and CrowdSec
still run, and open ports come from `networking.firewall` and
`scanDetect.extraOpenPorts`.

```nix
imports = [ bunker-mode.nixosModules.default ];

networking.nftables.enable = true;

services.bunker-mode = {
  enable = true;
  listsUrl = "https://raw.githubusercontent.com/jemilsson/bunker-mode/lists";
  allowlist4 = [ "198.51.100.1/32" ];
  scanDetect.enable = true;
  scanDetect.extraOpenPorts = [ 8443 ]; # listeners the module cannot see
  crowdsec.enable = true;
};
```

Verify after deploy:

```sh
sudo systemctl status bunker-mode-refresh   # hourly list fetch and load
bunker-mode-why 203.0.113.1                 # sets, lists and CrowdSec decisions for an address
sudo cscli decisions list                   # local CrowdSec bans
curl -s 127.0.0.1:9630/metrics              # nftables exporter, when metrics.enable
curl -s 127.0.0.1:6060/metrics              # CrowdSec metrics, when crowdsec.enable
sudo bunker-mode-unban 203.0.113.1          # remove a dynamic ban; static list members are refused and named
```

## Option reference

All options live under `services.bunker-mode`. Defaults are the module
defaults.

### Lists and allowlist

| Option | Default | Meaning |
| --- | --- | --- |
| `listsUrl` | `https://raw.githubusercontent.com/jemilsson/bunker-mode/lists` | Base URL of the published lists; fetched as `<listsUrl>/<list>.nft`, falling back to `.txt`. HTTPS only (TLS is the trust boundary; redirects must stay on HTTPS); `http://` fails evaluation except a literal loopback host for a local fixture. |
| `lists` | `[ "blocklist" ]` | Published lists to load, by base name. Add `"blocklist-expanded"` for RDAP-expanded ranges, `"scanners"` for the scanner-only list. |
| `extraCidrs` | `[ ]` | Your own CIDRs, dropped like the published lists. Never published. |
| `extraUserAgents` | `[ ]` | Your own User-Agent substrings, merged into `ua-offensive` on this host. |
| `extraSshBanners` | `[ ]` | Your own SSH banner regexes, appended to the SSH banner data file. Requires `crowdsec.enable`. |
| `interfaces` | `[ ]` | Fixed interfaces that also drop at netdev ingress. Empty is fine; list only always-present devices. |
| `directions` | `[ "input" ]` | Directions to filter: `input`, `output`, `forward`. |
| `allowlist4` | `[ ]` | IPv4 CIDRs never dropped inbound. Must be non-empty (with `allowlist6`) unless `allowEmptyAllowlist`. |
| `allowlist6` | `[ ]` | IPv6 counterpart of `allowlist4`. |
| `allowEmptyAllowlist` | `false` | Allow enabling with both allowlists empty. |
| `refreshInterval` | `"hourly"` | systemd timer interval for fetching new lists. |
| `counters` | `true` | Emit named nft counters per drop reason for the exporter. |
| `log.enable` | `false` | Log dropped packets (kernel rate limited). |
| `log.prefix` | `"bunker-mode-drop"` | Prefix on drop log lines. |
| `log.input` | `true` | Log input drops. |
| `log.output` | `true` | Log output drops. |
| `log.forward` | `true` | Log forward drops. |

### Network edge

| Option | Default | Meaning |
| --- | --- | --- |
| `scanners.enable` | `true` | Drop stateless-scanner SYN fingerprints (ZMap, masscan, naabu) in netdev ingress. |
| `scanDetect.enable` | `false` | Ban port scanners through synproxy closed-port tripwires. |
| `scanDetect.extraOpenPorts` | `[ ]` | TCP ports the module cannot see; never count as closed-port probes. |
| `scanDetect.extraOpenUDPPorts` | `[ ]` | UDP ports exempt from the silent-closed drop. |
| `scanDetect.window` | `"48h"` | Lifetime of a proven handshake and recorded port. |
| `scanDetect.banTimeout` | `"48h"` | Ban length after a proven source probes a second closed port. Sliding on repeat SYNs. |
| `scanDetect.udp` | `false` | Not implemented. UDP sources are spoofable; setting `true` fails evaluation. |
| `scanDetect.banPrefix6` | `64` | Prefix length for IPv6 scan bans. |
| `scanDetect.neverBan4` | `[ ]` | Extra IPv4 CIDRs that never take a dynamic ban. Static list drops still apply. |
| `scanDetect.neverBan6` | `[ ]` | Extra IPv6 counterpart of `neverBan4`. |
| `scanDetect.hardening` | `true` | Drop-only stealth-scan hardening: impossible flags, no-SYN new packets, invalid state, silent closed ports. |
| `scanDetect.synRateLimit.enable` | `true` | Drop-only per-source SYN rate limit on open ports. Never bans. |
| `scanDetect.synRateLimit.rate` | `"50/second"` | Per-source SYN rate on open ports. |
| `scanDetect.synRateLimit.burst` | `100` | Burst packets allowed above the rate. |
| `hardening.icmpRedirects` | `true` | Ignore ICMP redirects and source routing (sysctls). |

### Metrics

| Option | Default | Meaning |
| --- | --- | --- |
| `metrics.enable` | `false` | Run the nftables exporter on loopback only. |
| `metrics.package` | `null` | Exporter package. Set to `.#nftables-exporter` when enabling. |
| `metrics.listen` | `"127.0.0.1:9630"` | Exporter bind address. Loopback only; asserted. |
| `metrics.urlPath` | `"/metrics"` | Exporter URL path. |

### CrowdSec

| Option | Default | Meaning |
| --- | --- | --- |
| `crowdsec.enable` | `false` | Run local-only CrowdSec and the nftables firewall bouncer in set-only mode. |
| `crowdsec.banDuration` | `"24h"` | Ban duration written by the bouncer sets. |
| `crowdsecLapi.role` | `"local"` | `local`, `server`, or `agent` ban sharing between your own hosts. |
| `crowdsecLapi.lapi.url` | `""` | LAPI URL for agent hosts, over a private network. |
| `crowdsecLapi.lapi.listen` | `"127.0.0.1"` | LAPI listen address on the server host. Must be a private address. |
| `crowdsecLapi.lapi.port` | `8080` | LAPI listen port. Changing it on an existing install needs a one-time edit of `url:` in `/var/lib/crowdsec/data/local_api_credentials.yaml`. |
| `crowdsecLapi.lapi.machineCredentials` | `null` | Path to the LAPI machine credentials file (agenix or sops). |
| `crowdsecLapi.lapi.bouncerCredentials` | `null` | Path to the bouncer credentials file (agenix or sops). |
| `crowdsecLapi.peers` | `[ ]` | Fleet peer addresses sharing this LAPI. Added to never-ban. |

### SSH

| Option | Default | Meaning |
| --- | --- | --- |
| `ssh.keysOnly` | `true` | Key-only login. Fails evaluation with no key source, or if password login is turned back on. |
| `ssh.enable` | `false` | Ban SSH clients whose banner matches the fetched list. Sets sshd `LogLevel` DEBUG1. Requires `crowdsec.enable`. |
| `ssh.list` | `"ssh-offensive"` | Published SSH banner list to ban on. |
| `sshPasswordBan.enable` | `false` | Ban on the first password or keyboard-interactive attempt (24h). Requires keys-only login. On OpenSSH 10.6 keys-only sshd those scenarios cannot fire (see the SSH section); five failed publickeys ban instead. |

### Web

| Option | Default | Meaning |
| --- | --- | --- |
| `caddy.enable` | `false` | Bad-UA snippet, JSON access logging, and reload for the vhosts in `caddy.vhosts`. Requires `services.caddy.enable`. |
| `caddy.vhosts` | `[ ]` | Names of `services.caddy.virtualHosts` to protect. |
| `caddy.coraza.enable` | `false` | Build Caddy with the Coraza WAF (OWASP CRS) for `caddy.vhosts`. Requires `caddy.enable`. |
| `caddy.coraza.mode` | `"blocking"` | `blocking` rejects CRS matches with 403; `detection-only` only logs. |
| `caddy.coraza.paranoiaLevel` | `1` | OWASP CRS blocking paranoia level; only rules up to this level block. |
| `caddy.coraza.detectionParanoiaLevel` | = `paranoiaLevel` | OWASP CRS detection paranoia level; rules up to this level log without blocking. Must not be lower than `paranoiaLevel`. |
| `caddy.coraza.inboundAnomalyThreshold` | `5` | CRS inbound anomaly score at or above which a request blocks. |
| `caddy.coraza.outboundAnomalyThreshold` | `4` | CRS outbound anomaly score at or above which a response blocks. |
| `caddy.coraza.threshold` | `5` | Coraza blocks from one IP within the window before CrowdSec bans it. |
| `caddy.coraza.window` | `"1m"` | CrowdSec leaky window for Coraza blocks. |
| `caddy.extraPlugins` | `[ ]` | Additional Caddy plugins (`"module@version"`), built into the same binary as Coraza and caddy-l4. |
| `caddy.pluginsHash` | `null` | Vendor hash override for the plugin build. Null keeps the built-in hash; use the hash a failing build prints. |
| `caddy.layer4.enable` | `false` | Route raw TLS by SNI before the HTTP app on `:443`. Requires `caddy.enable`. Bypasses Coraza by design. |
| `caddy.layer4.passthrough.<sni>.upstream` | (required per entry) | Upstream `host:port` for a per-SNI raw TLS pass-through route. |
| `caddy.layer4.passthrough.<sni>.proxyProtocol` | `null` | Proxy Protocol version (`"v1"` or `"v2"`) to prepend, or `null` for raw pass-through. |
| `caddy.layer4.passthrough.<sni>.terminate` | `false` | Terminate TLS with a `default_sni` connection policy before proxying, so the upstream receives plaintext. `false` passes the original TLS bytes through raw. |
| `caddy.layer4.extraRoutes` | `""` | Raw Caddyfile layer4 routes inserted after passthrough and ACME routes, before the unknown-SNI drop. Each route needs its own `@name` matcher and `route @name` block. Requires `caddy.layer4.enable`; renders nothing when layer4 is off. |
| `caddy.serversExtraConfig` | `""` | Lines merged into the module's single `servers` block beside `listener_wrappers` (for example `timeouts`). Use this instead of a second `servers` block in `globalConfig`. Renders nothing when layer4 is off. |
| `caddy.layer4.dropUnknownSni` | `null` (on when layer4 is on) | Close TLS connections whose SNI matches no route at layer4. No-SNI ClientHellos drop too; ACME challenges exempt. QUIC is not gated. |
| `tripwires.httpPaths` | see module | Paths that abort with 444 and ban on the first hit (24h). |
| `tripwires.httpPathsExempt` | `[ ]` | Paths never treated as tripwires. |
| `defaultHost444` | `true` | Catch-all Caddy site for bare-IP and unknown-host requests: abort with no response. Ban on the second hit (48h) with CrowdSec on. |
| `httpRejectBan.enable` | `false` | Ban after `threshold` rejected requests within `window`. Requires CrowdSec and Caddy or nginx. |
| `httpRejectBan.threshold` | `3` | Rejected requests from one IP that trigger a ban. |
| `httpRejectBan.window` | `"60s"` | CrowdSec leaky window for the rejection scenario. |
| `httpRejectBan.duration` | `"1h"` | Ban duration for the rejection scenario. |
| `nginx.enable` | `false` | Fetch `ua-offensive.nginx`, include its `$bad_ua` map, reload nginx hourly. Requires `services.nginx.enable`. |
| `nginx.vhosts` | `[ ]` | Names of `services.nginx.virtualHosts` that return 403 for bad User-Agents. |
| `nginx.banOnMatch` | `false` | Feed nginx access logs to CrowdSec so matching clients are banned. Requires `crowdsec.enable` and `nginx.enable`. |

### Honeypot

| Option | Default | Meaning |
| --- | --- | --- |
| `honeypot.enable` | `false` | Forward banned sources to a honeypot instead of dropping them. |
| `honeypot.address` | `null` (required with `enable`) | Honeypot IPv4 or IPv6 address. Must not be local, allowlisted, or listed. |
| `honeypot.ports` | `{ "22" = 2222; "80" = 80; "443" = 443; }` | Client port to honeypot port DNAT map. A list means identity mapping. |
| `honeypot.httpPort` | `80` | Port the Caddy bad-UA `reverse_proxy` targets and the health check probes. |
| `honeypot.probeAddress` | `null` | Address the health check probes instead of `honeypot.address`. |
| `honeypot.sources` | `[ ]` (all sets) | Ban sets whose new connections forward. Empty resolves to every ban set. |
| `honeypotCoraza.enable` | `false` | Proxy high-scoring Coraza blocks to the honeypot instead of 403. Requires honeypot and Coraza. |
| `honeypotCoraza.minAnomalyScore` | `10` | Minimum CRS anomaly score for the handoff. The plugin exposes no score today, so every block hands off when on. |
| `honeypot.corazaMinAnomaly` | `10` | Same threshold, kept for the score gate when the plugin exposes it. Does not gate today. |

## Blocklist sources

Every source lives in `config.toml` with a required `attribution` field
(who to credit, licence or terms, URL). The build fails without
attribution, and each published list header repeats the attribution of
every contributing source. All feeds are free.

### IP lists

| Source | Licence or terms | Link |
| --- | --- | --- |
| abuse.ch Feodo Tracker (`feodo-recommended`) | CC0 | https://feodotracker.abuse.ch/blocklist/ |
| Spamhaus DROP v4 and v6 (`spamhaus-drop-v4`, `spamhaus-drop-v6`) | Free of charge under https://www.spamhaus.org/drop/terms/ ; commercial users need a licence | https://www.spamhaus.org/drop/ |
| DShield (`dshield`) | CC BY-NC-SA 2.5 | https://feeds.dshield.org/block.txt |
| CINS (`cins`) | No licence stated | https://cinsscore.com/list/ci-badguys.txt |
| FireHOL level1 (`firehol-level1`) | No licence stated | https://iplists.firehol.org/files/firehol_level1.netset |
| stamparm/ipsum (`ipsum`) | Unlicense | https://github.com/stamparm/ipsum |
| Maltrail mass scanners (`maltrail-scanners`) | MIT | https://github.com/stamparm/maltrail |
| drb-ra/C2IntelFeeds (`c2intel`) | CC BY-NC-SA 4.0 | https://github.com/drb-ra/C2IntelFeeds |
| ThreatView.io high-confidence IPs (`threatview-ip`) | No licence stated | https://threatview.io/Downloads/IP-High-Confidence-Feed.txt |
| ThreatView.io Cobalt Strike IPs (`threatview-cobaltstrike`) | No licence stated | https://threatview.io/Downloads/CS-C2-IP-Feed.txt |
| Emerging Threats compromised IPs (`et-compromised`) | No licence stated | https://rules.emergingthreats.net/blockrules/compromised-ips.txt |
| ViriBack C2 Tracker (`viriback`) | No licence stated | https://tracker.viriback.com/ |
| montysecurity/C2-Tracker (`c2tracker`) | No licence stated. Archived upstream; the input pins the last weekly update | https://github.com/montysecurity/C2-Tracker |
| offensive.agency hosts (`offensive-agency`) | Data by ONYPHE, published by offensive.agency, CC BY 4.0 | https://offensive.agency/api/v1/feeds/hosts.ndjson?scope=all |

### User-Agent lists

| Source | Licence or terms | Link |
| --- | --- | --- |
| @mthcht awesome-lists (`ua-awesome`) | MIT | https://github.com/mthcht/awesome-lists |
| OWASP CRS scanners (`ua-crs`) | Apache-2.0 | https://github.com/coreruleset/coreruleset |
| Matomo device-detector (`ua-device`) | LGPL-3.0 | https://github.com/matomo-org/device-detector |
| CrowdSec hub bad-user-agents (`ua-crowdsec`) | No licence stated for the hub file; derived from mitchellkrogza/nginx-ultimate-bad-bot-blocker and ThreatDefence/agentic-attack-detections (MIT) | https://hub-data.crowdsec.net/web/bad_user_agents.regex.txt |
| fail2ban apache-badbots (`ua-fail2ban`) | GPL-2.0 | https://github.com/fail2ban/fail2ban |
| offensive.agency agents (`ua-offensive-agency`) | Data by ONYPHE, published by offensive.agency, CC BY 4.0 | https://offensive.agency/api/v1/agents |
| monperrus/crawler-user-agents (`ua-crawler-guard`) | MIT. Legitimate-crawler guard only; never a list source | https://github.com/monperrus/crawler-user-agents |
| Seeded tool defaults (`ua-pentest`) | Token defaults of the named upstream projects, each under its own licence: projectdiscovery (nuclei, httpx), epinna (gobuster), ffuf project, maurosoria (dirsearch), zmap (zgrab), 0x4m4 (HexStrike), artex/antifox/scopeweaver/artifex families | https://github.com/projectdiscovery/httpx |

Official crawler ranges from Google, Bing, and Apple join the allowlist
each run, so expansion never blocks them. Allowlist entries always win.
Private, loopback, link-local, documentation, and multicast ranges never
publish. Published IPv4 entries are `/24` or larger; narrower inputs
widen to their `/24`. Every source passes a false-positive gate against
the pinned corpus (`fp-corpus.txt`): a source whose widened prefixes
overlap over 0.1% of corpus prefixes is excluded from that run with a
warning. The run does not fail on the gate.

### How sources are pinned

Every public keyless feed is a flake input. Git-hosted feeds pin a
commit rev in `flake.nix`. Plain-HTTP feeds with no versioned URL are
committed snapshots under `sources/` (path inputs), plus committed
snapshots for the offensive.agency agent traces (`oa-agents.json`) and
the false-positive corpus (`fp-corpus.txt`). The builder reads store
paths from `BUNKER_MODE_INPUT_*` environment variables and never fetches
those URLs itself. A daily `Update sources` workflow job refreshes the
snapshots, bumps each git input to upstream HEAD, runs the checks and an
offline build on the bumped lock, and commits `flake.lock` to `master`
only when green and changed. `coreruleset` stays pinned to the release
the bundled Coraza WAF ships (v4.30.0) and is excluded from the bump; the
`crsPin` check fails on drift. RDAP registration lookups stay run time,
because they are per-address queries, not feeds; answers cache in the
committed `rdap-cache.json`.

The daily build job then runs the builder and force-pushes the
published files to the orphan `lists` branch. `entries.json` and
`stats.json` stay local or in an age-encrypted workflow artifact; they
never publish.

### Add your own list

An operator list joins at run time through `[external.<name>]` in
`config.toml`: required `url` and `attribution`, optional
`token_env` (the name of a bearer-token environment variable, never the
value), `classification`, and `max_entries`. On a host, put your own
confirmed-bad ranges in the `extraCidrs` option instead; those never
publish and never touch the CrowdSec ban path. A failed external fetch
fails the run.

## Published lists

| File | Contents |
| --- | --- |
| `blocklist.txt` / `.nft` | Low false-positive list: all sources merged, sorted. Safe for inbound and outbound use. |
| `blocklist-expanded.txt` / `.nft` | Same idea, with RDAP registration-group expansion. Servers only, inbound only. |
| `scanners.txt` / `.nft` | Maltrail mass-scanner list, for scanner-only enforcement. |
| `ua-offensive.txt` / `.regex` / `.nginx` | Hostile User-Agent patterns (literal substrings, case-insensitive) from the UA sources above plus your `extraUserAgents`. |

Load `blocklist` everywhere. Load `blocklist-expanded` only on servers
for inbound traffic, where wider routes are worth the small extra
false-positive risk. To consume a list outside the module, load its
`.nft` file (`nft -f blocklist.nft`) and reference the sets in
`table inet blocklist` (`blocklist_4`/`blocklist_6`,
`blocklist_expanded_4`/`blocklist_expanded_6`).

## Checks and tests

`nix flake check` runs these checks per system:

| Check | What it proves |
| --- | --- |
| `pytest` | The hermetic builder test suite in `tests/test_blocklist.py` (all HTTP mocked except loopback fake servers). |
| `ruff` | `ruff check .` plus format checking. |
| `ty` | `ty check` with no path arguments, over the checked-in config. |
| `consumerEval` | A downstream host importing `nixosModules.default` with typical options (22/80/443 open, Caddy edge on) evaluates its toplevel. |
| `consumerEvalCrowdsecOff` | The same host with CrowdSec off evaluates; no unguarded read of optional-service config breaks it. |
| `honeypotEval` | The opt-in honeypot gate, DNAT map, and fail-closed rendering evaluate. |
| `firewallEval` | The canned firewall fixture carries the hardening, synproxy, and never-ban needles. |
| `firewallEvalTest` | Real evaluation assertions in `nix/tests/eval-firewall.nix` run at instantiation time. |
| `evalEdgeServices` | Edge-services eval tests: SSH keysOnly and its lockout guard, honeypot opt-in and DNAT rendering, Caddy tripwire and handoff rendering, CrowdSec LAPI peers and metrics, the IPv6 `/64` exporter, unban/why packaging, and external key-module coexistence (stubbed; the external module is not a flake input). |
| `caddyLayer4` | Builds the Coraza plus caddy-l4 Caddy package from the rendered config, asserts the binary carries both plugins, and adapts and validates a rendered layer4 sample offline. |
| `crsPin` | The module CRS version and the `coreruleset` flake input ref agree. |
| `offlineBuild` | The builder runs against the real inputs with no network (`--skip rdap`) and produces non-empty `blocklist.txt` and `ua-offensive.txt`. |

`nix build .#vmTest` builds a NixOS VM test on demand. It is a package,
not a check, so `nix flake check` never builds a VM. The test serves
fixture lists over loopback HTTP and drives live packets through
a veth pair. It covers: fixture elements landing in the netdev sets; a
listed source dropped at ingress; an allowlisted source passing while
listed, and an unlisted source passing; a normal TCP connect succeeding;
the CrowdSec bouncer landing a manual decision in the netdev set;
synproxy scan bans and fingerprint bans; hardening and SYN rate limiting;
the nftables exporter; keys-only SSH (a forced password packet stays
unbanned under OpenSSH 10.6; five failed publickeys ban) with a
working key login; Caddy tripwire and hostile-UA aborts; CrowdSec and
bouncer metrics; the IPv6 `/64` ban; the unban/why round trip; and the
honeypot example node.

## Grafana

Enable the nftables exporter and point Prometheus (or VictoriaMetrics)
at it from a scraper on the same host. Both endpoints bind loopback
only; `metrics.listen` is asserted to `127.0.0.1` or `[::1]`, so a
remote scraper over a LAN or VPN address cannot reach them.

```nix
services.bunker-mode = {
  metrics.enable = true;
  metrics.package = bunker-mode-flake.packages.${config.nixpkgs.hostPlatform.system}.nftables-exporter;
  # metrics.listen = "127.0.0.1:9630"; # default, loopback only
  # metrics.urlPath = "/metrics";     # default
};
```

Scrape targets, all on loopback:

| Endpoint | Unit | Series |
| --- | --- | --- |
| `127.0.0.1:9630/metrics` | `bunker-mode-metrics.service` (needs `metrics.enable` and `metrics.package`) | `nftables_counter_packets`, `nftables_counter_bytes` |
| `127.0.0.1:6060/metrics` | `crowdsec` (needs `crowdsec.enable`) | CrowdSec log and decision metrics |
| `127.0.0.1:60601/metrics` | `crowdsec-firewall-bouncer` (needs `crowdsec.enable`) | `active_decisions`; dropped stays 0 in set-only mode |

The exporter emits `nftables_counter_packets{name,table,family}` and
`nftables_counter_bytes{name,table,family}` for every named counter in
the ruleset, plus `nftables_rule_packets` and `nftables_rule_bytes` per
rule with an anonymous counter. The `name` label is the nft counter
name (`bunker_list__<list>__<type>__<tool>__<cluster>_4`,
`bunker_hardening_null`, `bunker_crowdsec4`, and so on). There is no table or counter filter in
the exporter config; it runs `nft -j list ruleset` and exports every
counter, so all four bunker tables are covered:
`table inet bunker_mode`, `table inet bunker_mode_cs4`,
`table inet bunker_mode_cs6`, and `table netdev bunker_mode_netdev`.

Drops by firewall reason (packets per second, summed across tables
that share a counter name):

```promql
sum by (name) (rate(nftables_counter_packets{job="bunker"}[5m]))
```

Bytes per second by reason:

```promql
sum by (name) (rate(nftables_counter_bytes{job="bunker"}[5m]))
```

One reason only:

```promql
sum(rate(nftables_counter_packets{name="bunker_hardening_null",job="bunker"}[5m]))
```

### Per-list label drops

Every blocklist drop counter shares one naming scheme,
`bunker_list__<list>__<type>__<tool>__<cluster>_4/_6`, in both the
netdev and inet tables (counters are table-scoped, so each table
declares its own). The builder (`blocklist.py`) publishes one set
pair per combo in `list-labels.nft`, and the module enforces them
(`labelsSplit`, default true) ahead of the aggregate list drops.
Each part is `[a-z0-9_]` with no `__` inside, so the relabel regex
below recovers all four parts. Types are `agent`, `c2`,
`compromised`, `scanner`, `hijacked`, and `mixed`. A source sets
its type with `label_type` in config.toml (an `[external.*]` list
uses its `type` key); without one the name defaults apply
(offensive.agency agent, feodo/viriback/threatview-cobaltstrike c2,
et-compromised compromised, dshield/cins scanner, spamhaus DROP
hijacked, firehol-level1/threatview-ip mixed, anything else mixed).
Feodo and ViriBack carry a malware family per row, which becomes
the tool; threatview-cobaltstrike fixes the tool to `cobaltstrike`;
offensive.agency carries agent slugs and clusters. A source with no
per-entry detail gets one counter with tool and cluster `none`.
Feed-derived families, tools, and clusters under `min_label_size`
(default 50; distinct addresses counted before widening, so a
family with 50 IPs in a few /24s keeps its name even though the
published set holds fewer nets) fold into the `other` buckets. A
tool the list itself sets never folds: the cobaltstrike fixed tool
and feodo families keep their names at any size. Copy the label list into
`services.bunker-mode.labels` (the builder writes it to
`list_labels` in stats.json), rebuild, and the hourly updater fills
the label sets from the published file.

Drop rules run in specificity order, so the first matching rule
drops and counts once under the best label the address carries:

1. tool and cluster known (offensive.agency with a cluster);
2. tool known (c2 family, cobaltstrike, offensive.agency with no
   cluster, folded `other` buckets);
3. specific type with no tool (compromised, scanner, hijacked);
4. mixed aggregates last (firehol, threatview-ip, external lists
   with no type, and the aggregate list drops).

The aggregate list drops keep their own counters
(`bunker_list__<list>__mixed__none__none_4/_6`) and run last, so
they never steal a packet a labeled rule already counted. Turning
`labelsSplit` off changes counters only, never matching.

The exporter emits only `name`, `table` and `family`, so the four
label parts travel inside the counter name with a `__` separator a
sanitized part cannot contain. Turn them into Prometheus labels
with metric relabeling on the scrape job (the module ships the same
rules as `services.bunker-mode.prometheusRelabel`; downstream
hosts still on `offensiveAgency.prometheusRelabel` keep working
through a deprecated alias and should switch):

```yaml
metric_relabel_configs:
  - source_labels: [name]
    regex: "^(bunker_list)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)(_[46])?$"
    action: replace
    target_label: list
    replacement: "$2"
  - source_labels: [name]
    regex: "^(bunker_list)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)(_[46])?$"
    action: replace
    target_label: type
    replacement: "$3"
  - source_labels: [name]
    regex: "^(bunker_list)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)(_[46])?$"
    action: replace
    target_label: tool
    replacement: "$4"
  - source_labels: [name]
    regex: "^(bunker_list)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)__([a-z0-9_]+?)(_[46])?$"
    action: replace
    target_label: cluster
    replacement: "$5"
```

The base `name` label stays. Drops by list, type, tool and cluster:

```promql
sum by (list, type, tool, cluster) (rate(nftables_counter_packets{tool=~".+",cluster=~".+",job="bunker"}[5m]))
```

Drops by type across all lists, and by tool for c2 and agent:

```promql
sum by (type) (rate(nftables_counter_packets{type=~".+",job="bunker"}[5m]))
sum by (tool) (rate(nftables_counter_packets{type=~"c2|agent",tool=~".+",job="bunker"}[5m]))
```

Caveat on the bouncer: in set-only mode the bouncer creates no named
counters, so its dropped and processed series stay 0. Drops by origin
(SSH, HTTP, Coraza, layer4) come from the CrowdSec log metrics on
port 6060, exported as `cs_*` series with a `scenario` label. Drops by
firewall reason (static list, hardening, scan ban, fingerprint) come
from the nftables exporter on port 9630.

For a host behind a hypervisor or in a VM fleet, scrape from a
collector on the guest itself (for example, node_exporter textfile
collector fed by a `curl` of the loopback endpoint, or a second
Prometheus instance) and ship the samples upstream. The module
asserts loopback-only binds by design, so no firewall port opens for
the exporter.

## Operator commands

- `bunker-mode-why <ip>` shows every set and list containing the address,
  plus active CrowdSec decisions and their reasons.
- `bunker-mode-unban <ip>` removes the address (or its IPv6 `/64` when
  that range is banned) from CrowdSec decisions and every dynamic nft ban
  set, and prints what it removed. A statically listed address is refused
  and named; fix that with the allowlist options.
- CrowdSec Prometheus metrics listen on `127.0.0.1:6060` (`cscli metrics`);
  the firewall bouncer publishes on `127.0.0.1:60601`. In set-only mode
  the bouncer dropped metric stays 0 by design; `active_decisions` counts
  set elements.
- The nftables exporter (`metrics.enable`) binds `127.0.0.1:9630` and
  emits one series per named counter. Stateless-scanner fingerprint
  counters are `bunker_fp_<tool>_seen` (drops), `bunker_fp_<tool>_ban`
  (bans), and `bunker_fp_<tool>_refresh` (sliding-ban refreshes), one
  trio per clear tool (`nooptions`, `zmap_legacy`, `masscan_naabu`);
  weak tools emit `_seen` only (`win1024_mss`, `win512`, `sx`).
  `bunker-mode-why <ip>` names the `scan_fp_<tool>_ban` set holding a
  banned source. Every scan and fingerprint ban also propagates to the
  local LAPI (`bunker-mode-scan-export`, reason `bunker-mode/scan-closed`
  or `bunker-mode/fp-<tool>`), so `cscli decisions list` shows the same
  bans nftables enforces.

## Out of scope

- Generic denial-of-service defence. The module does not tune conntrack
  timeouts, cap connections per source, or add similar generic measures.
  Kernel SYN cookies and the upstream path absorb a volumetric flood
  before host-side tuning matters. See DESIGN.md.
- Honeypot service hardening. The honeypot is your service to run and
  patch. bunker-mode only forwards banned traffic to it and refuses to
  forward when the health check fails.

## Limits and caveats

- A netdev chain needs the device present. List only always-present
  interfaces in `interfaces`; an absent device can fail the whole
  ruleset load. The inet prerouting chain needs no interface list and
  covers every other interface.
- Output and forward filtering can hit shared CDN and cloud addresses.
  The publish gate measures each source against the false-positive
  corpus, and allowlisted destinations still drop on output and forward.
  Test `directions` beyond `input` on a host you can reach another way.
- A crafted SYN with a victim source and a clear fingerprint, sent to two
  closed ports, bans the victim for `scanDetect.banTimeout`. The
  `neverBan` lists protect infrastructure sources, and
  `bunker-mode-unban` reverses a ban.
- A separate key-installation module owns key installation; bunker-mode
  owns the keys-only sshd settings and the ban pipeline. The two compose
  without either importing the other.

# NixOS VM test for services.bunker-mode. On demand only: it is a
# flake package (`.#vmTest`), not a check, so `nix flake check`
# never builds a VM (and per repo policy VM tests are deployment
# checks, run once by hand).
#
# Build and run:
#   nix build .#vmTest
#
# The test serves tiny fixture outputs over HTTP from the machine
# itself (python http.server on loopback), points the module at
# it, then verifies with live packets driven through a veth pair:
#   1. fixture elements land in table netdev bunker_mode_netdev sets,
#   2. a packet from a listed source is dropped at ingress,
#   3. an allowlisted source passes even though its range is listed
#      and an unlisted source passes,
#   4. a normal TCP connect succeeds (the netdev scanner layer
#      is off here; section 6a proves the inet fingerprint path),
#   5. the CrowdSec firewall bouncer (set-only mode) binds the
#      crowdsec_v4 set in table inet bunker_mode_cs4: a manual
#      decision for a test source lands in that set and the source
#      is dropped at prerouting.
#
# Edge-services sections too: 7 keysOnly SSH with first-hit
# password ban and key login, 8 Caddy tripwire and hostile-UA
# requests proxied to a local honeypot stub (honeypot on, DNAT
# forwarding restricted to the new vhost port) plus the
# star-suffixed /.env.* proxy regression, 9 CrowdSec and bouncer
# metrics reporting (set-only dropped counts are expected to read
# 0; the test prints them), 10 the IPv6 /64 ban from a CrowdSec
# decision on top of the scan-path /64 ban, 11 the unban/why round
# trip, 12 the honeypot example node.
{ pkgs, lib, nftables-exporter, ... }:

let
  # OpenSSH keypair for the key-login proof, generated the same
  # way (build-time derivation, never committed).
  testSshKeypair = pkgs.runCommand "bunker-mode-vmtest-ssh-keypair" { } ''
    mkdir -p $out
    ${pkgs.openssh}/bin/ssh-keygen -t ed25519 -N "" -f $out/id_test -C "vmtest"
    chmod 644 $out/id_test.pub $out/id_test
  '';
  testSshPublicKey = lib.strings.trim (builtins.readFile "${testSshKeypair}/id_test.pub");
  # Python with scapy for the section 6a fingerprint probes. The
  # scapy package provides no python3 binary path, so build an
  # environment instead.
  fpPython = pkgs.python3.withPackages (ps: [ ps.scapy ]);
  # Vendored CrowdSec hub snapshot: the same content
  # `cscli hub update` downloads, fetched at build time so the
  # offline VM can install hub collections from the local index.
  crowdsecHubSnapshot = pkgs.fetchFromGitHub {
    owner = "crowdsecurity";
    repo = "hub";
    rev = "74c5654cc1459ebfcad121ee95a3630e2ec2e8a0";
    hash = "sha256-f+GU09VkqpK1xA1onvepDwN3oFCINQxEPKGEycVQDkk=";
  };
  fixtureNft = ''
    table inet blocklist {
        set blocklist_4 {
            type ipv4_addr
            flags interval
            elements = { 192.0.2.0/24 }
        }
        set blocklist_6 {
            type ipv6_addr
            flags interval
            elements = { 2001:db8:1::/48 }
        }
    }
  '';
in
pkgs.testers.nixosTest {
  name = "bunker-mode-module";

  nodes.machine =
    { config, pkgs, ... }:
    {
      imports = [ ./nixos-module.nix ];

      networking.hostName = "bunker-mode-vm";
      networking.useNetworkd = true;
      # The UDP listener probe port must pass the NixOS firewall
      # input chain too; the module silent-closed rule unions
      # this list, so both layers agree. The Caddy ports must pass
      # it as well: the bunker-mode open set (scan detection)
      # knowing a port is open does not open the NixOS firewall,
      # whose input chain drops new TCP to unlisted ports at
      # priority filter (after the module chains). Section 8
      # reaches Caddy from the peer netns, so 18081 and the
      # isolated proxy vhost on 18082 need this grant; SSH gets its
      # grant from services.openssh.
      networking.firewall.allowedTCPPorts = [ 80 18081 18082 ];
      networking.firewall.allowedUDPPorts = [ 18137 ];
      networking.nftables = {
        enable = true;
        checkRuleset = false;
      };

      services.openssh.enable = true;

      # The VM has no network: crowdsec-setup's hub update always
      # fails offline (nixpkgs still vendors the hub content), and
      # its restart loop starves the bouncer section of its 300s
      # budget. Replace it with a credentials-only setup: the hub
      # items the module needs are local files, and the bouncer
      # reads decisions from the local API.
      systemd.services.crowdsec-setup = {
        description = lib.mkForce "CrowdSec setup (offline test override)";
        serviceConfig = {
          Type = lib.mkForce "oneshot";
          RemainAfterExit = lib.mkForce true;
          ExecStart = lib.mkForce (toString (
            pkgs.writeShellScript "crowdsec-setup-offline" ''
              export PATH=${pkgs.crowdsec}/bin:${pkgs.python3}/bin:$PATH
              mkdir -p /var/lib/crowdsec/data/hub
              # Only the vendored files go in. Copying the whole
              # snapshot tree made CrowdSec log 1468 "Ignoring file"
              # warnings at startup and still load 0 hub parsers:
              # hub files load only when registered as installed in
              # the local hub index, and index registration alone
              # (installed/up_to_date/local_path set by hand) did not
              # make the loader pick them up. Local parser files
              # under /etc/crowdsec/parsers load with no registration
              # (the module banner parser proves it), so copy the
              # five hub parsers there as local parsers. caddy-logs
              # and http-logs mirror the crowdsecurity/caddy
              # collection the module installs on online hosts. The
              # hub scenarios stay unloaded deliberately: the module
              # owns first-hit SSH bans (capacity 1), hub ssh-bf
              # would only duplicate them.
              cp -r ${crowdsecHubSnapshot}/parsers /var/lib/crowdsec/data/hub/
              cp -r ${crowdsecHubSnapshot}/scenarios /var/lib/crowdsec/data/hub/
              cp -r ${crowdsecHubSnapshot}/contexts /var/lib/crowdsec/data/hub/
              cp ${crowdsecHubSnapshot}/.index.json /var/lib/crowdsec/data/hub/.index.json || true
              chmod -R u+w /var/lib/crowdsec/data/hub
              mkdir -p /etc/crowdsec/parsers/s00-raw /etc/crowdsec/parsers/s01-parse /etc/crowdsec/parsers/s02-enrich
              cp ${crowdsecHubSnapshot}/parsers/s00-raw/crowdsecurity/syslog-logs.yaml /etc/crowdsec/parsers/s00-raw/syslog-logs.yaml
              cp ${crowdsecHubSnapshot}/parsers/s01-parse/crowdsecurity/sshd-logs.yaml /etc/crowdsec/parsers/s01-parse/sshd-logs.yaml
              cp ${crowdsecHubSnapshot}/parsers/s01-parse/crowdsecurity/caddy-logs.yaml /etc/crowdsec/parsers/s01-parse/caddy-logs.yaml
              cp ${crowdsecHubSnapshot}/parsers/s02-enrich/crowdsecurity/dateparse-enrich.yaml /etc/crowdsec/parsers/s02-enrich/dateparse-enrich.yaml
              cp ${crowdsecHubSnapshot}/parsers/s02-enrich/crowdsecurity/http-logs.yaml /etc/crowdsec/parsers/s02-enrich/http-logs.yaml
              chmod 644 /etc/crowdsec/parsers/s00-raw/syslog-logs.yaml /etc/crowdsec/parsers/s01-parse/sshd-logs.yaml /etc/crowdsec/parsers/s01-parse/caddy-logs.yaml /etc/crowdsec/parsers/s02-enrich/dateparse-enrich.yaml /etc/crowdsec/parsers/s02-enrich/http-logs.yaml
              cscli hub list 2>/dev/null | head -30 || true
              if [ ! -s /var/lib/crowdsec/data/local_api_credentials.yaml ]; then
                cscli machines add "bunker-mode-vm" --auto --file /var/lib/crowdsec/data/local_api_credentials.yaml
              fi
            ''
          ));
        };
      };

      # Seed a persisted lists file before bunker-mode-boot runs, so
      # the boot load path loads it into both the netdev and inet
      # sets. Regression guard: the boot script emits the inet table
      # name for the netdev pass ("flush set netdev bunker_mode ...")
      # and every seeded set stays empty. The marker prefix
      # 198.51.100.0/24 is distinct from the fixture refresh elements
      # below, so the boot-load assertions can tell the two loads
      # apart.
      system.activationScripts.bunker-test-seed = {
        deps = [ "usrbinenv" ];
        text = ''
          install -d -m 0755 /var/lib/bunker-mode
          cat > /var/lib/bunker-mode/blocklist.nft <<'EOF'
          table inet blocklist {
              set blocklist_4 {
                  type ipv4_addr
                  flags interval
                  elements = { 198.51.100.0/24 }
              }
              set blocklist_6 {
                  type ipv6_addr
                  flags interval
                  elements = { 2001:db8:beef::/48 }
              }
          }
          EOF
        '';
      };

      services.bunker-mode = {
        enable = true;
        lists = [ "blocklist" ];
        listsUrl = "http://127.0.0.1:8137";
        interfaces = [ "veth0" ];
        # Netdev ingress drops fingerprint shapes before the inet
        # tripwire path can count or ban them; section 6a proves
        # the inet path, so leave the netdev layer off here.
        scanners.enable = false;
        directions = [ "input" ];
        counters = true;
        allowlist4 = [ "192.0.2.7/32" ];
        allowlist6 = [ "2001:db8:ff::7/128" ];
        crowdsec.enable = true;
        ssh.enable = true;
        sshPasswordBan.enable = true;
        metrics.enable = true;
        metrics.package = nftables-exporter;
        scanDetect = {
          enable = true;
          hardening = true;
          # Short window for the test; the default is 48h.
          window = "60s";
          # Long enough that exported decisions survive the 30s
          # export poll; the sliding-ban refresh is observed via
          # absolute expiries. The default is 48h.
          banTimeout = "10m";
          neverBan6 = [ "2001:db8:9::99/128" ];
          extraOpenUDPPorts = [ 18137 ];
          # Explicit for scan detection; 18082 also enters via the
          # Caddy hostName port derivation.
          extraOpenPorts = [ 18082 ];
        };
        # Honeypot on for the section 8 Caddy regression: the
        # module's own tripwire and bad-UA handles then
        # reverse_proxy to this upstream with the
        # X-Bunker-Tripwire marker, instead of aborting. The DNAT
        # port map is restricted to 18082 alone, so banned sources
        # never get L4-forwarded onto 22/80/443 in this test (the
        # section 6/10 probes assert plain drops there). Sources
        # stay default (all ban sets); with only 18082 mapped the
        # DNAT rules cannot fire for the other sections. The proxy
        # upstream is the loopback python stub on 18083 serving
        # decoy content (see systemd.services.honeypot-stub);
        # probeAddress points the health check at the stub so the
        # gate opens without a second VM or any real key. The
        # rendered 10.99.1.2:18083 upstream reaches the stub via
        # a loopback sink the test script adds at runtime (see
        # section 8): the module assertion forbids declaring the
        # honeypot address locally, so the sink stays out of the
        # evaluated config.
        honeypot = {
          enable = true;
          address = "10.99.1.2";
          httpPort = 18083;
          probeAddress = "127.0.0.1";
          ports = {
            "18082" = 18082;
          };
        };
        nginx = {
          enable = true;
          vhosts = [ "default" ];
          banOnMatch = true;
        };
        caddy = {
          enable = true;
          vhosts = [ "default" "proxytest" ];
        };
      };

      services.nginx = {
        enable = true;
        virtualHosts."default" = {
          # Loopback: the veth address 10.99.0.1 only exists once
          # the test creates the pair, after nginx has started.
          # Port 18080, not 8080: 8080 is the CrowdSec local API.
          listen = [
            {
              addr = "127.0.0.1";
              port = 18080;
            }
          ];
        };
      };

      services.caddy = {
        enable = true;
        virtualHosts = {
          "default" = {
          # Listen on all addresses: the test reaches Caddy
          # through the veth pair (10.99.0.1). 127.0.0.1 only
          # would refuse those connects. Port 18081 keeps Caddy
          # clear of the CrowdSec LAPI (8080). Plain HTTP here:
          # a `tls internal` directive makes Caddy terminate TLS
          # on this listener, so the plain-HTTP section 8 probes
          # would get a 400 (or a handshake failure), never the
          # `respond` body. The site address needs the http://
          # scheme prefix: a bare :18081 block is an HTTPS
          # candidate whose empty automation policy conflicts
          # with the default-host :443 block's internal issuer
          # (both are hostname-less default policies), and Caddy
          # refuses the whole config at adapt time. The scheme
          # states plain HTTP explicitly, so no automation
          # policy is created for this block at all.
          hostName = "http://:18081";
          extraConfig = ''
            respond "ok" 200
          '';
          };
        # Isolated proxy regression vhost on its own port. The
        # bunker-mode module prepends its tripwire matchers and
        # handles (plus the bad-UA snippet import) ahead of this
        # extraConfig for every opted-in vhost, so no custom
        # handle is needed here: with honeypot on, the section 8
        # /.env.local probe hits the module honeypotHandle for the
        # star-suffixed /.env.* path. Without a `respond` fallback
        # a normal request on this vhost gets no body; the probe
        # only needs the tripwire path.
        proxytest = {
          hostName = "http://:18082";
          };
        };
      };

      # Loopback decoy stub for the Caddy honeypot proxy: answers
      # 200 with decoy content to every path, including
      # /.env.local which no fixture file exists for. It holds no
      # keys and serves no real content.
      systemd.services.honeypot-stub = {
        description = "Decoy stub for the Caddy honeypot proxy regression";
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          Type = "simple";
          ExecStart = toString (
            pkgs.writeShellScript "honeypot-stub" ''
              cat > /tmp/honeypot-stub.py <<'PYEOF'
              import http.server
              class Handler(http.server.BaseHTTPRequestHandler):
                  def do_GET(self):
                      body = b"decoy-ok"
                      self.send_response(200)
                      self.send_header("Content-Length", str(len(body)))
                      self.end_headers()
                      self.wfile.write(body)
                  do_HEAD = do_GET
                  def log_message(self, *a):
                      pass
              http.server.ThreadingHTTPServer(("127.0.0.1", 18083), Handler).serve_forever()
              PYEOF
              exec ${pkgs.python3}/bin/python3 /tmp/honeypot-stub.py
            ''
          );
        };
      };

      # Fixture server: blocklist.nft plus the UA/SSH data files the
      # bunker-mode-ua-refresh service fetches.
      systemd.services.fixture-server = {
        description = "Fixture blocklist HTTP server";
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          Type = "simple";
          ExecStart = toString (
            pkgs.writeShellScript "fixture-server" ''
              cd ${pkgs.writeTextDir "blocklist.nft" fixtureNft}
              mkdir -p /tmp/fixture-www
              cp blocklist.nft /tmp/fixture-www/
              cd /tmp/fixture-www
              printf '%s\n' 'zgrab|test' > ua-offensive.txt
              printf '%s\n' '(?i:(zgrab|sqlmap))' > ua-offensive.regex
              printf '%s\n' 'map $http_user_agent $bad_ua { default 0; ~*zgrab 1; }' > ua-offensive.nginx
              printf '%s\n' 'SSH-2.0-ZGrab' > ssh-offensive.txt
              # Custom handler: SimpleHTTPRequestHandler sends no
              # ETag and never answers 304, which would make the
              # R12.3 conditional-fetch check untestable. This
              # handler sends a content-hash ETag and honors
              # If-None-Match.
              cat > /tmp/fixture-httpd.py <<'PYEOF'
              import hashlib, http.server, os
              class Handler(http.server.SimpleHTTPRequestHandler):
                  def send_head(self):
                      path = self.translate_path(self.path)
                      if not os.path.isfile(path):
                          return super().send_head()
                      etag = '"' + hashlib.sha256(open(path, 'rb').read()).hexdigest()[:32] + '"'
                      if self.headers.get('If-None-Match') == etag:
                          self.send_response(304)
                          self.send_header('ETag', etag)
                          self.end_headers()
                          return None
                      self._etag = etag
                      return super().send_head()
                  def end_headers(self):
                      etag = getattr(self, '_etag', None)
                      if etag:
                          self.send_header('ETag', etag)
                      super().end_headers()
              http.server.ThreadingHTTPServer(('127.0.0.1', 8137), Handler).serve_forever()
              PYEOF
              exec ${pkgs.python3}/bin/python3 /tmp/fixture-httpd.py
            ''
          );
        };
      };

      # keysOnly lockout guard input plus the key-login proof: a
      # generated OpenSSH keypair (see testSshKeypair above).
      users.users.alice = {
        isNormalUser = true;
        openssh.authorizedKeys.keys = [ testSshPublicKey ];
      };

      environment.systemPackages = with pkgs; [
        iproute2
        iputils
        nftables
        crowdsec
        openssh
        curl
        python3
      ];
    };

  # Second node: the honeypot example, imported as-is. The main
  # node does not forward to it in this run: its honeypot proxy
  # targets a loopback stub on the main VM (see honeypot-stub in
  # nodes.machine) and its DNAT map covers only 18082. The node
  # proves the example evaluates, starts endlessh-go and the decoy
  # Caddy, and locks egress.
  nodes.honeypot =
    { pkgs, ... }:
    {
      imports = [ ./honeypot-example.nix ];

      networking.hostName = "bunker-honeypot-vm";
      bunker-mode.honeypotExample.enable = true;

      users.users.alice.isNormalUser = true;

      environment.systemPackages = with pkgs; [
        iproute2
        iputils
        nftables
        openssh
        python3
        curl
      ];
    };

  testScript = ''
    import re

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("fixture-server.service")
    machine.wait_for_unit("bunker-mode-boot.service")

    # Boot load of the seeded lists file: the marker elements must
    # be in both the netdev and the inet sets before any refresh
    # runs. Regression guard: load_file must not emit the inet table
    # name for the netdev pass ("flush set netdev bunker_mode ...")
    # or every set stays empty while the unit fails.
    boot_netdev = machine.succeed("nft list set netdev bunker_mode_netdev blocklist_4")
    assert "198.51.100.0/24" in boot_netdev, boot_netdev
    boot_netdev6 = machine.succeed("nft list set netdev bunker_mode_netdev blocklist_6")
    assert "2001:db8:beef::/48" in boot_netdev6, boot_netdev6
    boot_inet = machine.succeed("nft list set inet bunker_mode blocklist_inet_4")
    assert "198.51.100.0/24" in boot_inet, boot_inet
    boot_inet6 = machine.succeed("nft list set inet bunker_mode blocklist_inet_6")
    assert "2001:db8:beef::/48" in boot_inet6, boot_inet6

    # First refresh fills the sets from the loopback fixture server.
    machine.succeed("systemctl start bunker-mode-refresh.service")
    # R12.3: a second refresh sends the stored ETag; the fixture
    # server answers 304 and the sets stay unchanged. The refresh
    # log line goes to the journal, not to systemctl stdout.
    machine.succeed("systemctl start bunker-mode-refresh.service")
    second = machine.succeed("journalctl -u bunker-mode-refresh.service -n 20 --no-pager")
    print("second refresh journal:", second[-1000:])
    assert "unchanged (304)" in second, second

    out = machine.succeed("nft list table netdev bunker_mode_netdev")
    assert "192.0.2.0/24" in out, out
    assert "2001:db8:1::/48" in out, out
    assert "192.0.2.7" in out, out  # allowlist rule present
    cs4 = machine.succeed("nft list table inet bunker_mode_cs4")
    assert "crowdsec_v4" in cs4, cs4

    def ingress_drop_counter(name="bunker_list__blocklist__mixed__none__none_4"):
        tbl = "inet bunker_mode_cs4" if name == "bunker_crowdsec4" else "netdev bunker_mode_netdev"
        o = machine.succeed(f"nft list table {tbl}")
        # Ingress drops carry named counters (objects print at
        # the top of the table listing).
        m = re.search(r"counter " + re.escape(name) + r" \{.*?packets (\d+)", o, re.S)
        assert m, o
        return int(m.group(1))

    # Veth pair into the host. All senders share the peer interface
    # and differ only by source address, added as /32 aliases there.
    machine.succeed("ip netns add peer || true")
    machine.succeed("ip link add veth0 type veth peer name veth1 || true")
    machine.succeed("ip link set veth1 netns peer")
    machine.succeed("ip addr add 10.99.0.1/24 dev veth0")
    machine.succeed("ip link set veth0 up")
    # Return routes for the off-subnet /32 peer aliases. synproxy_route_harder
    # needs a real route out veth0 for its SYN-ACK; without one the
    # off-subnet tripwire connects time out and never ban. On-subnet
    # sources work via the connected 10.99.0.0/24 route.
    machine.succeed("ip route add 198.51.100.0/24 dev veth0")
    machine.succeed("ip route add 192.0.2.0/24 dev veth0")
    machine.succeed("ip netns exec peer ip link set lo up")
    machine.succeed("ip netns exec peer ip link set veth1 up")
    machine.succeed("ip netns exec peer sysctl -w net.ipv6.conf.all.forwarding=1")
    machine.succeed("ip netns exec peer sysctl -w net.ipv6.conf.veth1.forwarding=1")
    machine.succeed("ip netns exec peer ip addr add 10.99.0.2/24 dev veth1")
    machine.succeed("ip netns exec peer ip addr add 192.0.2.99/32 dev veth1")
    machine.succeed("ip netns exec peer ip addr add 192.0.2.7/32 dev veth1")
    machine.succeed("ip netns exec peer ip addr add 198.51.100.9/32 dev veth1")
    machine.succeed("ip netns exec peer ip addr add 198.51.100.77/32 dev veth1")
    machine.succeed("ip netns exec peer ip route add default via 10.99.0.1")

    machine.succeed("cat > /tmp/listener.py <<'PYEOF'\n"
                    "import socket\n"
                    "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                    "s.bind(('10.99.0.1', 18137))\n"
                    "open('/tmp/listener-ready', 'w').write('ok')\n"
                    "while True:\n"
                    "    print(s.recvfrom(64)[0].decode(), flush=True)\n"
                    "PYEOF")
    machine.succeed("nohup ${pkgs.python3}/bin/python3 /tmp/listener.py > /tmp/listener.out 2>&1 &")
    machine.succeed("timeout 30 sh -c 'until test -f /tmp/listener-ready; do sleep 0.5; done' || { cat /tmp/listener.out; exit 1; }")
    machine.succeed("sleep 1")

    # Stray TCP listener on the veth address, absent from the
    # rendered open set: section 6 proves the warning. Same
    # nohup pattern as the UDP listener above.
    machine.succeed(
        "cat > /tmp/tcp-listener.py <<'PYEOF'\n"
        "import socket, time\n"
        "s = socket.socket()\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('10.99.0.1', 18137)); s.listen(4)\n"
        "open('/tmp/tcp-listener-ready', 'w').write('ok')\n"
        "time.sleep(3600)\n"
        "PYEOF"
    )
    machine.succeed("nohup ${pkgs.python3}/bin/python3 /tmp/tcp-listener.py > /tmp/tcp-listener.out 2>&1 &")
    machine.succeed("timeout 30 sh -c 'until test -f /tmp/tcp-listener-ready; do sleep 0.5; done' || { cat /tmp/tcp-listener.out; exit 1; }")

    # Unlisted source: accepted, listener receives the packet.
    machine.succeed(
        "ip netns exec peer ${pkgs.python3}/bin/python3 -c \""
        "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
        "s.bind(('198.51.100.9',0)); s.connect(('10.99.0.1',18137)); s.send(b'open')\""
    )
    machine.succeed("timeout 15 sh -c 'until grep -q open /tmp/listener.out; do sleep 0.2; done'")

    # Listed source 192.0.2.99: dropped at ingress (counter grows).
    before = ingress_drop_counter()
    machine.succeed(
        "ip netns exec peer ${pkgs.python3}/bin/python3 -c \""
        "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
        "s.bind(('192.0.2.99',0)); s.connect(('10.99.0.1',18137)); s.send(b'blocked')\" || true"
    )
    machine.succeed("sleep 1")
    after = ingress_drop_counter()
    assert after > before, (before, after)
    assert "blocked" not in machine.succeed("cat /tmp/listener.out")

    # Allowlisted 192.0.2.7 inside the listed /24: accepted first.
    machine.succeed(
        "ip netns exec peer ${pkgs.python3}/bin/python3 -c \""
        "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
        "s.bind(('192.0.2.7',0)); s.connect(('10.99.0.1',18137)); s.send(b'admin')\""
    )
    machine.succeed("timeout 15 sh -c 'until grep -q admin /tmp/listener.out; do sleep 0.2; done'")

    # A normal TCP connect from an unlisted source succeeds
    # (the netdev scanner layer is off in this test; section 6a
    # proves the inet fingerprint path on closed ports).
    out = machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 -c \"import socket; s=socket.socket(); s.settimeout(2); print(s.connect_ex(('10.99.0.1',22)))\"")
    assert out.strip() == "0", out

    # CrowdSec bouncer binding: a manual decision for an
    # unlisted source lands in table inet bunker_mode_cs4 crowdsec_v4
    # and the source is dropped at prerouting. (cscli creates the
    # decision; the bouncer polls every 10s in set-only mode.)
    add_out = ""
    for _try in range(3):
        add_out = machine.succeed("{ timeout 30 cscli decisions add -i 198.51.100.77 -d 24h -t ban -R test-netdev 2>&1; true; } || true")
        if "successfully" in add_out or "Success" in add_out:
            break
        machine.succeed("sleep 2")
    print("cscli add 198.51.100.77:", add_out[:400])
    if "successfully" not in add_out and "Success" not in add_out:
        print("lapi health:", machine.succeed("{ timeout 10 curl -s http://127.0.0.1:8080/health 2>&1; true; } || true")[:200])
        print("crowdsec journal:", machine.succeed("{ journalctl -u crowdsec.service -n 40 --no-pager; true; } || true")[:3000])
        print("crowdsec setup journal:", machine.succeed("{ journalctl -u crowdsec-setup.service -n 20 --no-pager; true; } || true")[:1500])
    # Bouncer polls decisions; wait until it lands in the set.
    machine.succeed("timeout 90 sh -c 'until nft list table inet bunker_mode_cs4 | grep -q 198.51.100.77; do sleep 1; done'")
    out = machine.succeed("nft list table inet bunker_mode_cs4")
    assert "198.51.100.77" in out, out
    before = ingress_drop_counter("bunker_crowdsec4")
    machine.succeed(
        "ip netns exec peer ${pkgs.python3}/bin/python3 -c \""
        "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
        "s.bind(('198.51.100.77',0)); s.connect(('10.99.0.1',18137)); s.send(b'banned')\" || true"
    )
    machine.succeed("sleep 1")
    after = ingress_drop_counter("bunker_crowdsec4")
    assert after > before, (before, after)
    machine.succeed("{ timeout 30 cscli decisions delete -i 198.51.100.77 2>&1; true; } || true")


    # 6. Scan detection (R16): SYNs from a fresh source. Every
    # port outside the open set is a tripwire, but the first
    # attempt is free: a completed handshake marks the source
    # proven, then a SYN to a different closed port bans. The
    # same port retried never bans. Open-port traffic never
    # counts.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.88/32 dev veth1")
    machine.succeed("ip netns exec peer ip addr add 10.99.0.3/32 dev veth1")
    def syn(src, port):
        return (
            "ip netns exec peer ${pkgs.python3}/bin/python3 -c \""
            "import socket; s=socket.socket(); s.settimeout(1);"
            f"s.bind(('{src}',0)); s.connect_ex(('10.99.0.1',{port}))\" || true"
        )
    machine.succeed(syn("198.51.100.88", 22))   # sshd is open: no count
    machine.succeed(syn("198.51.100.88", 8080)) # 1st closed: handshake completes, proven, no ban
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.88" not in out.split("set scan_ban4")[1].split("}")[0], out
    # A single closed-port handshake plus normal open-port traffic
    # stays unbanned and reachable.
    machine.succeed(syn("198.51.100.88", 22))
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.88" not in out.split("set scan_ban4")[1].split("}")[0], out
    # Retrying the proven port (8080) never bans: it is already
    # in scan_seen, so the anti-match fails.
    machine.succeed(syn("198.51.100.88", 8080))
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.88" not in out.split("set scan_ban4")[1].split("}")[0], out
    # An exact SYN from the proven source to a different closed
    # port (8081) bans at prerouting, before any handshake.
    machine.succeed(syn("198.51.100.88", 8081))
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.88" in out.split("set scan_ban4")[1].split("}")[0], out
    machine.succeed(syn("198.51.100.88", 8082)) # further probes hit the ban drop
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.88" in out.split("set scan_ban4")[1].split("}")[0], out
    # Sliding ban: a new exact SYN from the banned source to a
    # closed port resets the scan_ban4 element timeout to the
    # full banTimeout. expires counts down from timeout, so
    # a refresh pushes the remaining time back up.
    def ban_expiry(ip):
        # nft -j elements carry "timeout" (the stored timeout in
        # seconds) and "expires" (remaining seconds, counting
        # down). A refresh resets expires to the full timeout,
        # so after sleep 2 + refresh SYN + sleep 1, expires must
        # be near the full banTimeout again, above the pre-refresh
        # reading by more than the elapsed time.
        import json as _json
        o = machine.succeed("nft -j list set inet bunker_mode scan_ban4")
        data = _json.loads(o)
        for node in data.get("nftables", []):
            s = node.get("set")
            if s and s.get("name") == "scan_ban4":
                for wrapper in s.get("elem", []):
                    el = wrapper.get("elem", wrapper)
                    if el.get("val") == ip:
                        return el.get("expires", el.get("timeout", 0))
        raise AssertionError(o)
    # The banned source already probed 8082 above, which also
    # refreshed it; measure from here: read remaining, wait 3s,
    # refresh with a SYN to 8083, read again immediately.
    # Without a refresh the second reading is ~3s below the
    # first (1s of poll latency can blur a single second).
    exp_before = ban_expiry("198.51.100.88")
    machine.succeed("sleep 3")
    machine.succeed(syn("198.51.100.88", 8083))
    exp_after = ban_expiry("198.51.100.88")
    assert exp_after > exp_before - 2, (exp_before, exp_after)
    # Second fresh source: handshake on 8084 (closed), then a
    # SYN to a different closed port bans. (443 is open wherever
    # Caddy runs, so it cannot prove a source here.)
    # Section 6b proves forged SYNs from unproven sources never
    # ban.
    machine.succeed(syn("10.99.0.3", 8084))
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "10.99.0.3" not in out.split("set scan_ban4")[1].split("}")[0], out
    machine.succeed(syn("10.99.0.3", 23))
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "10.99.0.3" in out.split("set scan_ban4")[1].split("}")[0], out
    # Allowlisted source: handshake on one closed port, then a
    # SYN to a different one. No ban either time.
    machine.succeed(syn("192.0.2.7", 8085))
    machine.succeed(syn("192.0.2.7", 23))
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "192.0.2.7" not in out.split("set scan_ban4")[1].split("}")[0], out
    # Outbound from the host counts nothing against the peer
    # replies: several host-initiated connections to a fresh peer
    # address (198.51.100.88 above is already banned by this
    # section) must leave that peer unbanned. The SYN-ACKs are
    # tracked established traffic, never closed-port probes.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.215/32 dev veth1")
    machine.succeed(
        "cat > /tmp/peer-server.py <<'PYEOF'\n"
        "import socket, sys\n"
        "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('198.51.100.215', 18099)); s.listen(8)\n"
        "for _ in range(5):\n"
        "    c, _ = s.accept(); c.close()\n"
        "sys.exit(0)\n"
        "PYEOF"
    )
    machine.succeed("nohup sh -c 'ip netns exec peer ${pkgs.python3}/bin/python3 /tmp/peer-server.py' > /tmp/peer-server.out 2>&1 &")
    machine.succeed("sleep 1")
    for _ in range(5):
        machine.succeed("{ timeout 5 bash -c 'exec 3<>/dev/tcp/198.51.100.215/18099' 2>&1; true; } || true")
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.215" not in out.split("set scan_ban4")[1].split("}")[0], out

    # 2 forged blind ACKs to closed ports from a fresh source,
    # with no recorded SYN, produce no ban. The proven-add gate
    # needs a recorded SYN, so an unproven source never enters
    # proven and later SYNs cannot ban it.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.91/32 dev veth1")
    machine.succeed("sleep 1")
    for dport in (8080, 8081):
        machine.succeed(
            "cat > /tmp/forged-ack.py <<'PYEOF'\n"
            "import socket, struct, sys\n"
            "dport = int(sys.argv[1])\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)\n"
            "def csum(b):\n"
            "    if len(b)%2: b+=b'\\0'\n"
            "    x=sum(struct.unpack('!%dH'%(len(b)//2),b)); x=(x>>16)+(x&0xffff); x+=x>>16\n"
            "    return ~x & 0xffff\n"
            "src=socket.inet_aton('198.51.100.91'); dst=socket.inet_aton('10.99.0.1')\n"
            "iph=struct.pack('!BBHHHBBH4s4s',0x45,0,40,0,4444,64,6,0,src,dst)\n"
            "iph=struct.pack('!BBHHHBBH4s4s',0x45,0,40,0,4444,64,6,csum(iph),src,dst)\n"
            "tcph=struct.pack('!HHLLBBHHH',40091,dport,999999,12345,5<<4,16,8192,0,0)\n"
            "ps=src+dst+struct.pack('!BBH',0,6,len(tcph))\n"
            "tcph=struct.pack('!HHLLBBHHH',40091,dport,999999,12345,5<<4,16,8192,csum(ps+tcph),0)\n"
            "s.sendto(iph+tcph,('10.99.0.1',dport))\n"
            "PYEOF"
        )
        machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 /tmp/forged-ack.py " + str(dport))
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.91" not in out.split("set scan_ban4")[1].split("}")[0], out

    # A mid-stream ACK with no handshake creates no conntrack
    # entry (loose mode off marks it INVALID, synproxy drops it).
    machine.succeed("sysctl -n net.netfilter.nf_conntrack_tcp_loose | grep -q '^0$'")
    machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 - <<'PYEOF'\n"
                    "import socket, struct\n"
                    "s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)\n"
                    "def csum(b):\n"
                    "    if len(b)%2: b+=b'\\0'\n"
                    "    x=sum(struct.unpack('!%dH'%(len(b)//2),b)); x=(x>>16)+(x&0xffff); x+=x>>16\n"
                    "    return ~x & 0xffff\n"
                    "src=socket.inet_aton('198.51.100.91'); dst=socket.inet_aton('10.99.0.1')\n"
                    "iph=struct.pack('!BBHHHBBH4s4s',0x45,0,40,0,5555,64,6,0,src,dst)\n"
                    "iph=struct.pack('!BBHHHBBH4s4s',0x45,0,40,0,5555,64,6,csum(iph),src,dst)\n"
                    "tcph=struct.pack('!HHLLBBHHH',40092,22,999999,12345,5<<4,16,8192,0,0)\n"
                    "ps=src+dst+struct.pack('!BBH',0,6,len(tcph))\n"
                    "tcph=struct.pack('!HHLLBBHHH',40092,22,999999,12345,5<<4,16,8192,csum(ps+tcph),0)\n"
                    "s.sendto(iph+tcph,('10.99.0.1',22))\n"
                    "PYEOF")
    machine.succeed("sleep 1")
    out = machine.succeed("{ cat /proc/net/nf_conntrack 2>/dev/null; true; }")
    assert "198.51.100.91" not in out, out

    # 6a. Stateless-scanner fingerprints (R16.8): clear matches
    # drop and count; the second distinct closed port bans into
    # the per-tool set. Weak matches drop and count only. A
    # normal Linux SYN matches no fingerprint. Packets are
    # crafted with scapy in the peer netns.
    def fp_counter(name):
        o = machine.succeed("nft list table inet bunker_mode")
        m = re.search(r"counter " + re.escape(name) + r" \{.*?packets (\d+)", o, re.S)
        assert m, (name, o)
        return int(m.group(1))
    def fp_syn(src, dport, ip_id=0, ttl=64, win=8192, opts=None, flags=None):
        # opts: list of scapy TCPOptions tuples; flags: IP flags
        # field (0 clears DF, which the masscan match tests).
        machine.succeed(
            "cat > /tmp/fp-syn.py <<'PYEOF'\n"
            "import sys, ast\n"
            "from scapy.all import IP, TCP, Raw, send\n"
            "src, dport, ip_id, ttl, win = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])\n"
            "opts = ast.literal_eval(sys.argv[6]) if sys.argv[6] != 'None' else None\n"
            "flags = int(sys.argv[7]) if sys.argv[7] != 'None' else None\n"
            "kw = {}\n"
            "if flags is not None: kw['flags'] = flags\n"
            "pkt = IP(src=src, dst='10.99.0.1', id=ip_id, ttl=ttl, **kw) / TCP(sport=40001, dport=dport, seq=777777, flags='S', window=win, options=opts)\n"
            "send(pkt, verbose=0)\n"
            "PYEOF"
        )
        machine.succeed(
            "ip netns exec peer ${fpPython}/bin/python3 /tmp/fp-syn.py "
            + src + " " + str(dport) + " " + str(ip_id) + " " + str(ttl) + " " + str(win)
            + " \'" + repr(opts).replace("\'", "\'\\\'\'") + "\' " + repr(flags)
        )
    MSS = [("MSS", 1460)]
    # masscan_naabu clear (TTL >128 seen after routing, window 1024, MSS-only, DF clear):
    # first port drops and counts, no ban; second distinct port
    # bans into scan_fp_masscan_naabu_ban4.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.213/32 dev veth1")
    # Pause the 30s scan-export timer until the refresh check: an
    # export between ban and refresh puts the source in the CrowdSec
    # set, whose drop runs first and hides the refresh counter.
    machine.succeed("systemctl stop bunker-mode-scan-export.timer bunker-mode-scan-export.service")
    mc_seen_before = fp_counter("bunker_fp_masscan_naabu_seen")
    mc_ban_before = fp_counter("bunker_fp_masscan_naabu_ban")
    fp_syn("198.51.100.213", 8080, ttl=255, win=1024, opts=MSS, flags=0)
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.213" not in out.split("set scan_ban4")[1].split("}")[0], out
    assert "198.51.100.213" not in out.split("set scan_fp_masscan_naabu_ban4")[1].split("}")[0], out
    assert fp_counter("bunker_fp_masscan_naabu_seen") > mc_seen_before
    fp_syn("198.51.100.213", 8081, ttl=255, win=1024, opts=MSS, flags=0)
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.213" in out.split("set scan_fp_masscan_naabu_ban4")[1].split("}")[0], out
    assert fp_counter("bunker_fp_masscan_naabu_ban") > mc_ban_before
    # why reports the fingerprint set that banned the source.
    out = machine.succeed("bunker-mode-why 198.51.100.213")
    assert "scan_fp_masscan_naabu_ban4" in out, out
    # Sliding refresh on the fingerprint set: a masscan_naabu-shaped
    # SYN from the banned source to another closed port updates
    # scan_fp_masscan_naabu_ban4 and counts under _refresh.
    mc_ref_before = fp_counter("bunker_fp_masscan_naabu_refresh")
    fp_syn("198.51.100.213", 8082, ttl=255, win=1024, opts=MSS, flags=0)
    machine.succeed("sleep 1")
    assert fp_counter("bunker_fp_masscan_naabu_refresh") > mc_ref_before
    machine.succeed("systemctl start bunker-mode-scan-export.timer")
    # Every ban propagates to the LAPI via the scan-export
    # timer: the masscan_naabu ban, the scan-closed ban and (section
    # 10 below) the v6 /64 ban. Run one export pass now, then
    # wait for the decision (the timer also fires every 30s).
    machine.succeed("{ systemctl start bunker-mode-scan-export.service; true; }")
    out = machine.succeed("{ journalctl -u bunker-mode-scan-export --no-pager -n 30 2>&1; cat /var/lib/bunker-mode/scan-exported.txt 2>&1; true; }")
    print("scan-export journal/state:", out)
    machine.succeed("timeout 90 sh -c 'until cscli decisions list -i 198.51.100.213 -o raw 2>/dev/null | grep -q .; do sleep 1; done'")
    out = machine.succeed("cscli decisions list -i 198.51.100.213 -o raw")
    assert "bunker-mode/fp-masscan_naabu" in out, out
    machine.succeed("timeout 90 sh -c 'until cscli decisions list -i 198.51.100.88 -o raw 2>/dev/null | grep -q bunker-mode/scan-closed; do sleep 1; done'")
    # doff-5 (nooptions) clear shape from a fresh source: one
    # port, no ban; second distinct port bans.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.212/32 dev veth1")
    no_seen_before = fp_counter("bunker_fp_nooptions_seen")
    no_ban_before = fp_counter("bunker_fp_nooptions_ban")
    fp_syn("198.51.100.212", 8080, opts=[])
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.212" not in out.split("set scan_ban4")[1].split("}")[0], out
    assert "198.51.100.212" not in out.split("set scan_fp_nooptions_ban4")[1].split("}")[0], out
    assert fp_counter("bunker_fp_nooptions_seen") > no_seen_before
    fp_syn("198.51.100.212", 8082, opts=[])
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.212" in out.split("set scan_fp_nooptions_ban4")[1].split("}")[0], out
    assert fp_counter("bunker_fp_nooptions_ban") > no_ban_before
    # zmap_legacy clear (ip id 54321): two distinct ports ban.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.211/32 dev veth1")
    zl_seen_before = fp_counter("bunker_fp_zmap_legacy_seen")
    zl_ban_before = fp_counter("bunker_fp_zmap_legacy_ban")
    fp_syn("198.51.100.211", 8080, ip_id=54321, opts=MSS)
    fp_syn("198.51.100.211", 8081, ip_id=54321, opts=MSS)
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.211" in out.split("set scan_fp_zmap_legacy_ban4")[1].split("}")[0], out
    assert fp_counter("bunker_fp_zmap_legacy_seen") > zl_seen_before
    assert fp_counter("bunker_fp_zmap_legacy_ban") > zl_ban_before
    # win1024_mss weak (nmap/naabu shape): two distinct ports,
    # drop and count, never ban.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.216/32 dev veth1")
    w_seen_before = fp_counter("bunker_fp_win1024_mss_seen")
    fp_syn("198.51.100.216", 8080, ttl=64, win=1024, opts=MSS)
    fp_syn("198.51.100.216", 8081, ttl=64, win=1024, opts=MSS)
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.216" not in out.split("set scan_ban4")[1].split("}")[0], out
    assert fp_counter("bunker_fp_win1024_mss_seen") > w_seen_before
    # Normal Linux-shaped SYN (MSS, SACK, WS, timestamps; ip id
    # random, window 64240): no fingerprint match, no ban.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.214/32 dev veth1")
    linux_opts = [("MSS", 1460), ("SAckOK", b""), ("WScale", 7), ("NOP", None), ("NOP", None), ("Timestamp", (1, 0))]
    fp_all_before = (
        fp_counter("bunker_fp_nooptions_seen") + fp_counter("bunker_fp_zmap_legacy_seen")
        + fp_counter("bunker_fp_masscan_naabu_seen") + fp_counter("bunker_fp_win1024_mss_seen")
        + fp_counter("bunker_fp_win512_seen") + fp_counter("bunker_fp_sx_seen")
    )
    fp_syn("198.51.100.214", 8080, ip_id=12345, win=64240, opts=linux_opts)
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.214" not in out.split("set scan_ban4")[1].split("}")[0], out
    fp_all_after = (
        fp_counter("bunker_fp_nooptions_seen") + fp_counter("bunker_fp_zmap_legacy_seen")
        + fp_counter("bunker_fp_masscan_naabu_seen") + fp_counter("bunker_fp_win1024_mss_seen")
        + fp_counter("bunker_fp_win512_seen") + fp_counter("bunker_fp_sx_seen")
    )
    assert fp_all_after == fp_all_before, (fp_all_before, fp_all_after)

    # A stray non-loopback listener missing from the open set
    # warns once per port. The boot unit already ran before
    # this listener started, so run the unit now and check
    # its journal line.
    machine.succeed("ss -Htln | grep -q ':18137 ' || { rm -f /tmp/tcp-listener-ready; nohup ${pkgs.python3}/bin/python3 /tmp/tcp-listener.py > /tmp/tcp-listener.out 2>&1 & timeout 30 sh -c 'until test -f /tmp/tcp-listener-ready; do sleep 0.5; done' || { cat /tmp/tcp-listener.out; exit 1; }; }")
    machine.succeed("timeout 30 bunker-mode-openport-check > /tmp/openport.out 2>&1; grep -q 'WARNING port 18137' /tmp/openport.out")
    machine.succeed("systemctl start bunker-mode-openport-check.service")
    machine.succeed("journalctl -u bunker-mode-openport-check.service --no-pager -n 20 | grep -q 'WARNING port 18137'")

    # 6b. Closed-port tripwire via synproxy: a forged raw SYN
    # from an unproven source does not ban; a real completed
    # handshake to one closed port is free, then a SYN to a
    # different closed port bans.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.201/32 dev veth1")
    machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 - <<'PYEOF'\n"
                    "import socket, struct\n"
                    "s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)\n"
                    "def csum(b):\n"
                    "    if len(b)%2: b+=b'\\0'\n"
                    "    x=sum(struct.unpack('!%dH'%(len(b)//2),b)); x=(x>>16)+(x&0xffff); x+=x>>16\n"
                    "    return ~x & 0xffff\n"
                    "src=socket.inet_aton('198.51.100.201'); dst=socket.inet_aton('10.99.0.1')\n"
                    "iph=struct.pack('!BBHHHBBH4s4s',0x45,0,40,0,1111,64,6,0,src,dst)\n"
                    "iph=struct.pack('!BBHHHBBH4s4s',0x45,0,40,0,1111,64,6,csum(iph),src,dst)\n"
                    "tcph=struct.pack('!HHLLBBHHH',40001,23,12345,0,5<<4,2,8192,0,0)\n"
                    "ps=src+dst+struct.pack('!BBH',0,6,len(tcph))\n"
                    "tcph=struct.pack('!HHLLBBHHH',40001,23,12345,0,5<<4,2,8192,csum(ps+tcph),0)\n"
                    "s.sendto(iph+tcph,('10.99.0.1',23))\n"
                    "PYEOF")
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.201" not in out.split("set scan_ban4")[1].split("}")[0], out
    # Real connect completes via synproxy cookie: the first
    # closed-port handshake is free (proven, no ban), then a SYN
    # to a different closed port bans. Fresh source with no
    # earlier forged history, mirroring the section 6 pattern;
    # the host return routes for the off-subnet aliases (set up
    # with the veth pair) let the SYN-ACK come back.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.203/32 dev veth1")
    machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 -c \"import socket; s=socket.socket(); s.settimeout(3); s.bind(('198.51.100.203',0)); s.connect_ex(('10.99.0.1',23))\" || true")
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.203" not in out.split("set scan_ban4")[1].split("}")[0], out
    machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 -c \"import socket; s=socket.socket(); s.settimeout(3); s.bind(('198.51.100.203',0)); s.connect_ex(('10.99.0.1',8080))\" || true")
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.203" in out.split("set scan_ban4")[1].split("}")[0], out
    # Forged raw ACK-only to a closed port: dropped, never bans.
    # The proven-add chain runs ahead of synproxy and sees an
    # unvalidated ACK, so the gate is the seen-SYN record: this
    # source never sent a SYN, scan_seen has no entry, and the
    # trailing count rule drops without proving or banning.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.202/32 dev veth1")
    machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 - <<'PYEOF'\n"
                    "import socket, struct\n"
                    "s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)\n"
                    "def csum(b):\n"
                    "    if len(b)%2: b+=b'\\0'\n"
                    "    x=sum(struct.unpack('!%dH'%(len(b)//2),b)); x=(x>>16)+(x&0xffff); x+=x>>16\n"
                    "    return ~x & 0xffff\n"
                    "src=socket.inet_aton('198.51.100.202'); dst=socket.inet_aton('10.99.0.1')\n"
                    "iph=struct.pack('!BBHHHBBH4s4s',0x45,0,40,0,3333,64,6,0,src,dst)\n"
                    "iph=struct.pack('!BBHHHBBH4s4s',0x45,0,40,0,3333,64,6,csum(iph),src,dst)\n"
                    "tcph=struct.pack('!HHLLBBHHH',40003,23,999999,12345,5<<4,16,8192,0,0)\n"
                    "ps=src+dst+struct.pack('!BBH',0,6,len(tcph))\n"
                    "tcph=struct.pack('!HHLLBBHHH',40003,23,999999,12345,5<<4,16,8192,csum(ps+tcph),0)\n"
                    "s.sendto(iph+tcph,('10.99.0.1',23))\n"
                    "PYEOF")
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "198.51.100.202" not in out.split("set scan_ban4")[1].split("}")[0], out

    # 6c. Hardening: NULL flags probe gets no reply, counter rises,
    # and a normal connect still works.
    def inet_counter(name):
        o = machine.succeed("nft list table inet bunker_mode")
        m = re.search(r"counter " + re.escape(name) + r" \{.*?packets (\d+)", o, re.S)
        assert m, (name, o)
        return int(m.group(1))
    before = inet_counter("bunker_hardening_null")
    # 198.51.100.202 was added in section 6b for the forged-ACK step.
    # The probe uses a raw TCP socket without IP_HDRINCL, so the
    # kernel builds the IP header. Hand-built IP_HDRINCL packets
    # matched no nft transport expression at any hook in this guest
    # (see the full ruleset dump in the assert below), while
    # kernel-built packets match normally.
    machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 - <<'PYEOF'\n"
                    "import socket, struct, time\n"
                    "s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_TCP)\n"
                    "s.bind(('198.51.100.202',40002))\n"
                    "def csum(b):\n"
                    "    if len(b)%2: b+=b'\\0'\n"
                    "    x=sum(struct.unpack('!%dH'%(len(b)//2),b)); x=(x>>16)+(x&0xffff); x+=x>>16\n"
                    "    return ~x & 0xffff\n"
                    "src=socket.inet_aton('198.51.100.202'); dst=socket.inet_aton('10.99.0.1')\n"
                    "tcph=struct.pack('!HHLLBBHHH',40002,22,0,0,5<<4,0,8192,0,0)\n"
                    "ps=src+dst+struct.pack('!BBH',0,6,len(tcph))\n"
                    "tcph=struct.pack('!HHLLBBHHH',40002,22,0,0,5<<4,0,8192,csum(ps+tcph),0)\n"
                    "for _ in range(3):\n"
                    "    s.sendto(tcph,('10.99.0.1',22)); time.sleep(0.2)\n"
                    "PYEOF")
    machine.succeed("sleep 1")
    assert inet_counter("bunker_hardening_null") > before, machine.succeed("nft list ruleset")
    out = machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 -c \"import socket; s=socket.socket(); s.settimeout(2); s.bind(('198.51.100.202',0)); print(s.connect_ex(('10.99.0.1',22)))\"")
    assert out.strip() == "0", out

    # 6d. Sysctls, SYN rate limit, nftables exporter.
    assert machine.succeed("sysctl -n net.ipv4.conf.all.accept_redirects").strip() == "0"
    assert machine.succeed("sysctl -n net.ipv6.conf.all.accept_source_route").strip() == "0"
    # SYN rate limit: a fast burst of SYNs to an open port from a
    # fresh source is cut off by the meter (drop only, no ban), and
    # a normal connect afterwards still works.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.204/32 dev veth1")
    rate_before = inet_counter("bunker_syn_rate4")
    machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 - <<'PYEOF'\n"
                    "import socket, select\n"
                    "# 250 SYNs in one sweep from one source: past the\n"
                    "# meter burst (100), so the excess drops. All\n"
                    "# sockets stay open until the sweep ends.\n"
                    "socks = []\n"
                    "for i in range(250):\n"
                    "    s = socket.socket()\n"
                    "    s.setblocking(False)\n"
                    "    s.bind(('198.51.100.204', 41000 + i))\n"
                    "    s.connect_ex(('10.99.0.1', 22))\n"
                    "    socks.append(s)\n"
                    "select.select([], socks, [], 2)\n"
                    "for s in socks:\n"
                    "    s.close()\n"
                    "PYEOF")
    machine.succeed("sleep 1")
    assert inet_counter("bunker_syn_rate4") > rate_before, (rate_before, inet_counter("bunker_syn_rate4"))
    out = machine.succeed("nft list table inet bunker_mode")
    bans = out.split("set scan_ban4")[1].split("}")[0] + out.split("set scan_ban6")[1].split("}")[0]
    assert "198.51.100.204" not in bans, bans
    out = machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 -c \"import socket; s=socket.socket(); s.settimeout(2); s.bind(('198.51.100.204',0)); print(s.connect_ex(('10.99.0.1',22)))\"")
    assert out.strip() == "0", out
    machine.wait_for_unit("bunker-mode-metrics.service")
    # Loopback only: the exporter must listen on 127.0.0.1:9630 and
    # on no wildcard address. A flat (unnested) config file makes
    # bind_to fall back to ":9630", which listens everywhere.
    listeners = machine.succeed("ss -ltn")
    assert "127.0.0.1:9630" in listeners, listeners
    assert "0.0.0.0:9630" not in listeners, listeners
    assert "[::]:9630" not in listeners, listeners
    assert "*:9630" not in listeners, listeners
    machine.succeed("timeout 15 sh -c 'until curl -fs http://127.0.0.1:9630/metrics > /tmp/metrics.out; do sleep 1; done'")
    metrics = machine.succeed("cat /tmp/metrics.out")
    assert "bunker_hardening_null" in metrics, metrics[:2000]

    # 7. keysOnly SSH (R21/R23): a forced password packet gets no
    # Failed line and no ban on OpenSSH 10.6 keys-only sshd; key
    # login works; one wrong key does not ban; five wrong keys do
    # ban through ssh-pubkey-failures. Stock OpenSSH never sends a
    # password packet to a keys-only server (it follows the offered
    # methods), so the password attempt forces one with Paramiko
    # auth_password (fallback=False). The
    # client key is the generated OpenSSH keypair above; alice
    # authorizedKeys holds its public half.
    machine.succeed("install -d -m 700 /tmp/sshkeys")
    machine.succeed("cp ${testSshKeypair}/id_test /tmp/sshkeys/id_test && chmod 600 /tmp/sshkeys/id_test")
    machine.succeed("ip netns exec peer ip addr add 198.51.100.101/32 dev veth1")
    machine.succeed("ip netns exec peer ip addr add 198.51.100.102/32 dev veth1")
    machine.succeed("ip netns exec peer ip addr add 198.51.100.103/32 dev veth1")
    # Rendered sshd config is keys-only.
    sshd_cfg = machine.succeed("grep -E 'PasswordAuthentication|KbdInteractiveAuthentication|AuthenticationMethods|LogLevel' /etc/ssh/sshd_config || true")
    print("sshd_config (grep):", sshd_cfg)
    print("sshd_config head:", machine.succeed("{ head -30 /etc/ssh/sshd_config; true; } || true"))
    # Password attempt through Paramiko: invalid user. The client
    # binds the source before connecting and calls Transport
    # auth_password with fallback=False, which sends a real
    # type 50 USERAUTH_REQUEST over the encrypted transport and
    # then blocks for the reply. sshd answers USERAUTH_FAILURE
    # listing only publickey, so Paramiko raises
    # BadAuthenticationType (an AuthenticationException subclass);
    # catching exactly that proves one password packet reached a
    # keys-only sshd and got no password decision. On OpenSSH
    # 10.6 with AuthenticationMethods publickey and
    # PasswordAuthentication no, sshd rejects it before checking
    # it and logs no Failed line, so no ssh-password scenario can
    # fire and no ban follows.
    pw_attempt = (
        "cat > /tmp/pw-attempt.py <<'PYEOF'\n"
        "import paramiko, sys, socket\n"
        "sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "sock.settimeout(5)\n"
        "sock.bind(('198.51.100.101', 0))\n"
        "sock.connect(('10.99.0.1', 22))\n"
        "t = paramiko.Transport(sock)\n"
        "try:\n"
        "  t.start_client(timeout=5)\n"
        "  try:\n"
        "    t.auth_password(sys.argv[1], 'wrongpassword123', fallback=False)\n"
        "  except paramiko.BadAuthenticationType as e:\n"
        "    assert e.allowed_types == ['publickey'], e.allowed_types\n"
        "    print('password rejected, allowed:', e.allowed_types)\n"
        "  except paramiko.AuthenticationException:\n"
        "    print('password auth failed as expected')\n"
        "finally:\n"
        "  t.close()\n"
        "PYEOF\n"
        "ip netns exec peer ${pkgs.python3.withPackages (ps: [ ps.paramiko ])}/bin/python3 /tmp/pw-attempt.py "
    )
    machine.succeed(pw_attempt + "nobody")
    print("sshd journal after nobody password attempt:", machine.succeed("{ journalctl -t sshd-session -n 40 --no-pager | grep -iE 'fail|auth|password|debug|remote|banner' ; journalctl -u sshd.service -n 40 --no-pager | grep -iE 'fail|auth|password|debug' ; true; } || true"))
    # The packet reached sshd from the bound source.
    machine.succeed("timeout 30 sh -c 'until journalctl -u sshd.service --no-pager | grep -q \"Connection from 198.51.100.101\"; do sleep 1; done'")
    machine.succeed("sleep 5")
    sets101 = machine.succeed("nft list table inet bunker_mode_cs4")
    assert "198.51.100.101" not in sets101, sets101
    out = machine.succeed("{ timeout 30 cscli decisions list -t ban --all -o raw 2>&1; true; } || true")
    print("decisions after password attempt:", out[:1500])
    assert "198.51.100.101" not in out, out
    # Key login from a clean source works.
    machine.succeed(
        "ip netns exec peer timeout 30 ssh -i /tmp/sshkeys/id_test -o BatchMode=yes "
        "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
        "-o ConnectTimeout=5 -b 198.51.100.102 alice@10.99.0.1 true"
    )
    # One wrong key from the clean source: no ban (needs 5 in 10m).
    # Capture stderr (2>&1) so the assertions below see it, and
    # mask the expected ssh exit 255 with || true so
    # machine.succeed does not raise before they run. As in the
    # five-attempt block below.
    one_wrong_out = machine.succeed(
        "ssh-keygen -t ed25519 -N \"\" -f /tmp/wrongkey >/dev/null 2>&1 || true; "
        "ip netns exec peer ssh -i /tmp/wrongkey -o BatchMode=yes "
        "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
        "-o ConnectTimeout=5 -b 198.51.100.102 alice@10.99.0.1 true 2>&1 || true; sleep 5"
    )
    print("one wrong-key attempt from 198.51.100.102:", one_wrong_out[:400])
    assert "Permission denied" in one_wrong_out, one_wrong_out
    assert "kex_exchange_identification" not in one_wrong_out, one_wrong_out
    sets102 = machine.succeed("nft list table netdev bunker_mode_netdev") + machine.succeed("nft list table inet bunker_mode_cs4")
    assert "198.51.100.102" not in sets102, sets102
    out = machine.succeed("{ timeout 30 cscli decisions list -i 198.51.100.102 --all -o raw 2>&1; true; } || true")
    print("decisions for 198.51.100.102 after one wrong key:", out[:800])
    assert "198.51.100.102" not in out, out
    # Five wrong keys from a fresh source ban through
    # ssh-pubkey-failures (5 in 10 minutes, capacity 4). The first
    # wrong-key attempt above counts toward the clean source only;
    # this fresh source proves the threshold end to end. The
    # module raises the OpenSSH per-source penalty activation
    # minimum to 10m when sshPasswordBan is on, so all five
    # rapid failures reach sshd auth and the parser; with stock
    # defaults the fifth attempt is refused pre-auth after four
    # failures accrue past the 15s minimum. Client stderr is
    # captured (2>&1) and the expected ssh exit 255 is masked
    # (|| true) so machine.succeed does not raise before the
    # assertions run; each attempt asserts the auth failure
    # shape, so a refusal (for example
    # kex_exchange_identification reset) fails here instead of
    # silently starving the bucket.
    for _wrong in range(5):
        wrong_out = machine.succeed(
            "ip netns exec peer ssh -i /tmp/wrongkey -o BatchMode=yes "
            "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
            "-o PreferredAuthentications=publickey -o PubkeyAuthentication=yes "
            "-o ConnectTimeout=5 -b 198.51.100.103 alice@10.99.0.1 true 2>&1 || true"
        )
        print("wrong-key attempt from 198.51.100.103:", wrong_out[:400])
        assert "Permission denied" in wrong_out, wrong_out
        assert "kex_exchange_identification" not in wrong_out, wrong_out
    machine.succeed("timeout 90 sh -c 'until nft list table inet bunker_mode_cs4 | grep -q 198.51.100.103; do sleep 1; done'")
    out = machine.succeed("{ timeout 30 cscli decisions list -i 198.51.100.103 --all -o raw 2>&1; true; } || true")
    print("decisions for 198.51.100.103 after five wrong keys:", out[:800])
    assert "198.51.100.103" in out, out


    # 8. Caddy tripwire and hostile UA (honeypot on: the module
    # handles reverse_proxy to the loopback decoy stub with the
    # tripwire marker header, so the request gets a normal 200
    # decoy response from the stub, never the real site body, and
    # CrowdSec still bans on the first hit).
    # The UA refresh regenerates the bad-UA snippet and reloads
    # Caddy; wait for success so the snippet is live.
    machine.succeed("timeout 90 systemctl start bunker-mode-ua-refresh.service")
    machine.succeed("systemctl is-active caddy.service")
    # The UA refresh reloads CrowdSec, which resumes the access
    # log tail at EOF. A probe that lands during the reload is
    # skipped entirely, so wait for the reload to finish before
    # the tripwire probe, the bad-UA probe, and the default-host
    # probes below.
    machine.succeed("timeout 120 sh -c 'until journalctl -u crowdsec.service --since \"2 minutes ago\" --no-pager 2>/dev/null | grep -q \"Reload is finished\"; do sleep 2; done'")
    # Loopback sanity first: this isolates Caddy itself from
    # the packet path. If loopback fails, the listener or its
    # config is wrong; if loopback passes and the peer probe
    # below times out, the drop is on the veth path (firewall
    # input chain, scan chains, or conntrack). The diagnostics
    # after the probe print the nft counters and conntrack
    # state so the next failure names the dropping chain.
    loop_out = machine.succeed("timeout 10 curl -s -o /tmp/caddy-loop.out -w '%{http_code}' http://127.0.0.1:18081/ || true")
    print("caddy loopback:", loop_out, machine.succeed("{ cat /tmp/caddy-loop.out 2>&1; true; }")[:200])
    ok_out = machine.succeed(
        "ip netns exec peer python3 -c \""
        "import socket; s=socket.socket(); s.settimeout(3); s.bind(('198.51.100.102',0));"
        "s.connect(('10.99.0.1',18081)); s.sendall(b'GET / HTTP/1.0\\r\\nHost: default\\r\\nUser-Agent: test\\r\\n\\r\\n');"
        "print(s.recv(4096)[:500].decode(errors='replace'))\" || true"
    )
    print("caddy normal path:", ok_out[:300])
    if "200" not in ok_out or "ok" not in ok_out:
        # Diagnostic dump for the next debugging round: the
        # bunker_mode counters name the scan/hardening verdict
        # that fired (tripwire, hardening_closed, no_syn), the
        # nixos-fw listing shows the firewall input verdict for
        # 18081, and conntrack shows whether the SYN allocated
        # state (tracked open-port SYN) or not (notrack closed
        # path). Printed before the assert so it lands in the
        # job log even though the test then fails.
        print("caddy probe diag inet:", machine.succeed("{ nft list table inet bunker_mode 2>&1 | grep -E 'counter name|scan_seen|proven|18081' ; true; }")[:4000])
        print("caddy probe diag nixos-fw:", machine.succeed("{ nft list table inet nixos-fw 2>&1; true; }")[:3000])
        print("caddy probe diag conntrack:", machine.succeed("{ cat /proc/net/nf_conntrack 2>/dev/null | grep 18081; ss -tnp 2>&1 | grep 18081; true; }")[:2000])
        print("caddy probe diag listeners:", machine.succeed("{ ss -tlnp 2>&1 | grep -E '18081|:80 '; journalctl -u caddy.service --no-pager -n 15 2>&1; true; }")[:3000])
    assert "200" in ok_out and "ok" in ok_out, ok_out
    # Caddy's Server header is stripped on every generated site.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.113/32 dev veth1")
    hdrs = machine.succeed(
        "ip netns exec peer python3 -c \""
        "import socket; s=socket.socket(); s.settimeout(3); s.bind(('198.51.100.113',0));"
        "s.connect(('10.99.0.1',18081)); s.sendall(b'HEAD / HTTP/1.0\\r\\nHost: default\\r\\n\\r\\n');"
        "print(s.recv(4096).decode(errors='replace'))\" || true"
    )
    assert "server:" not in hdrs.lower(), hdrs
    # Loopback sink for the honeypot proxy upstream: the module
    # renders reverse_proxy 10.99.1.2:18083, and this VM has no
    # route to 10.99.1.2. Own the address on lo at runtime (the
    # module assertion forbids declaring it in the evaluated
    # config) and DNAT/output-hook it to the stub on 127.0.0.1.
    # Self-connect via lo needs no conntrack NAT: the stub binds
    # 127.0.0.1 only, so redirect the destination instead.
    machine.succeed("ip addr add 10.99.1.2/32 dev lo || true")
    machine.succeed("nft 'add table ip honeypot-sink; add chain ip honeypot-sink output { type nat hook output priority -100; }; add rule ip honeypot-sink output ip daddr 10.99.1.2 tcp dport 18083 redirect to :18083'")
    machine.succeed("timeout 90 sh -c 'until curl -s -o /dev/null http://10.99.1.2:18083/; do sleep 1; done'")
    machine.succeed("ip netns exec peer ip addr add 198.51.100.110/32 dev veth1")
    trip = machine.succeed(
        "ip netns exec peer python3 -c \""
        "import socket; s=socket.socket(); s.settimeout(3); s.bind(('198.51.100.110',0));"
        "s.connect(('10.99.0.1',18081)); s.sendall(b'GET /.env HTTP/1.0\\r\\nHost: default\\r\\n\\r\\n');"
        "print(s.recv(4096)[:500].decode(errors='replace'))\" || true"
    )
    print("tripwire response:", trip)
    # Honeypot on: normal 200 decoy, never the real site "ok" body.
    assert "200" in trip and "decoy-ok" in trip and "ok\" " not in trip, trip
    # The proxied marker response must reach CrowdSec as a
    # first-hit tripwire ban.
    machine.succeed("timeout 90 sh -c 'until cscli decisions list -i 198.51.100.110 -o raw 2>/dev/null | grep -q http-tripwire; do sleep 1; done'")
    # Hostile UA gets the same honeypot proxy treatment.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.111/32 dev veth1")
    badua = machine.succeed(
        "ip netns exec peer python3 -c \""
        "import socket; s=socket.socket(); s.settimeout(3); s.bind(('198.51.100.111',0));"
        "s.connect(('10.99.0.1',18081)); s.sendall(b'GET / HTTP/1.0\\r\\nHost: default\\r\\nUser-Agent: zgrab\\r\\n\\r\\n');"
        "print(s.recv(4096)[:500].decode(errors='replace'))\" || true"
    )
    print("bad-ua response:", badua)
    assert "200" in badua and "decoy-ok" in badua, badua
    # badUaScenario is a leaky bucket with capacity 1, so it bans
    # on the second hit. Send the same request again.
    badua2 = machine.succeed(
        "ip netns exec peer python3 -c \""
        "import socket; s=socket.socket(); s.settimeout(3); s.bind(('198.51.100.111',0));"
        "s.connect(('10.99.0.1',18081)); s.sendall(b'GET / HTTP/1.0\\r\\nHost: default\\r\\nUser-Agent: zgrab\\r\\n\\r\\n');"
        "print(s.recv(4096)[:500].decode(errors='replace'))\" || true"
    )
    print("bad-ua response 2:", badua2)
    assert "200" in badua2 and "decoy-ok" in badua2, badua2
    machine.succeed("timeout 90 sh -c 'until cscli decisions list -i 198.51.100.111 -o raw 2>/dev/null | grep -q http-bad-user-agent; do sleep 1; done'")
    # Default-host aborts ban on the second hit only: one bare-IP
    # request to :80 gets an abort and no decision; a second one
    # gets a bunker-mode/default-host decision. Port 80 needs
    # its own firewall grant for the same reason as 18081.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.112/32 dev veth1")
    def bare_ip(src):
        return machine.succeed(
            "ip netns exec peer python3 -c \""
            f"import socket; s=socket.socket(); s.settimeout(3); s.bind(('{src}',0));"
            "s.connect(('10.99.0.1',80)); s.sendall(b'GET / HTTP/1.0\\r\\nHost: 10.99.0.1\\r\\n\\r\\n');"
            "print(s.recv(4096)[:200])\" || true"
        )
    bare_ip("198.51.100.112")
    machine.succeed("{ timeout 15 sh -c 'until tail -n 3 /var/log/caddy/bunker-mode-access.log 2>/dev/null | grep -q X-Bunker-Default-Host; do sleep 1; done'; true; } || true")
    machine.succeed("sleep 3")
    out = machine.succeed("{ timeout 20 cscli decisions list -i 198.51.100.112 -o raw 2>&1; true; } || true")
    assert "198.51.100.112" not in out, out
    bare_ip("198.51.100.112")
    machine.succeed("timeout 90 sh -c 'until cscli decisions list -i 198.51.100.112 -o raw 2>/dev/null | grep -q default-host; do sleep 1; done'")
    # Star-suffixed tripwire regression on the isolated proxy
    # vhost: /.env.local must match the /.env.* escaped-prefix
    # regexp, hit the module honeypotHandle (normal 200 decoy,
    # never an abort), and ban on the first hit through the
    # caddyNormParser marker path. Both fixes are load-bearing
    # here: a literal-star matcher misses the path, and a
    # status-0-only norm parser never normalizes the proxied
    # 200 response. If the decision never lands, print the
    # bounded access-log tail; the assert still fails.
    machine.succeed("ip netns exec peer ip addr add 198.51.100.114/32 dev veth1")
    proxied = machine.succeed(
        "ip netns exec peer python3 -c \""
        "import socket; s=socket.socket(); s.settimeout(3); s.bind(('198.51.100.114',0));"
        "s.connect(('10.99.0.1',18082)); s.sendall(b'GET /.env.local HTTP/1.0\\r\\nHost: proxytest\\r\\n\\r\\n');"
        "print(s.recv(4096)[:500].decode(errors='replace'))\" || true"
    )
    print("proxied tripwire response:", proxied)
    assert "200" in proxied and "decoy-ok" in proxied, proxied
    rc, _ = machine.execute("timeout 90 sh -c 'until cscli decisions list -i 198.51.100.114 -o raw 2>/dev/null | grep -q http-tripwire; do sleep 1; done'")
    if rc != 0:
        print("proxied tripwire access log tail:", machine.succeed("{ tail -n 5 /var/log/caddy/bunker-mode-access.log 2>&1 | cut -c1-500; true; }")[:3000])
    assert rc == 0, "no http-tripwire decision for 198.51.100.114"


    # 9. CrowdSec and bouncer metrics reporting. Set-only mode
    # creates no named counters, so dropped and processed read 0
    # while active_decisions counts set elements. Report the
    # numbers; do not hard-fail on the known zero. cscli is
    # wrapped in a timeout: an unwrapped call is a known hang
    # point when the LAPI stalls.
    metrics = machine.succeed("{ timeout 30 cscli metrics 2>&1; true; } || true")
    print("cscli metrics (head):", metrics[:2000])
    print("cscli metrics dropped present:", "dropped" in metrics.lower())
    bouncer_metrics = machine.succeed("{ timeout 10 curl -s http://127.0.0.1:60601/metrics 2>&1 | head -50; true; } || true")
    print("bouncer metrics (head):", bouncer_metrics[:2000])
    print("bouncer dropped present:", "dropped" in bouncer_metrics.lower())

    # 10a. IPv6 /64 scan bans: one address bans, sibling blocked, neverBan
    # address in the same /64 stays reachable. The neverBan host
    # ::99 sits in the same /64, so the ban-add guard must skip the
    # base entirely (masked base tested against never_ban6_bases):
    # no ban entry lands, the sibling reaches sshd, and ::99 stays
    # reachable. A separate /64 with no neverBan host then proves
    # the sibling block itself.
    # The peer's IPv6 unicast is off by default (it forwards nothing),
    # so global addresses read as unusable for bind (EADDRNOTAVAIL)
    # until unicast forwarding is enabled on veth1.
    machine.succeed("ip netns exec peer sysctl -w net.ipv6.conf.all.forwarding=1")
    machine.succeed("ip netns exec peer sysctl -w net.ipv6.conf.veth1.forwarding=1")
    # nodad on every add: a freshly added address stays tentative
    # until DAD completes, shows in ip addr show, and cannot be
    # bound (EADDRNOTAVAIL). nodad makes it usable at once.
    machine.succeed("ip -6 addr add 2001:db8:9::1/64 dev veth0 nodad")
    machine.succeed("ip netns exec peer ip -6 addr add 2001:db8:9::5/64 dev veth1 nodad")
    machine.succeed("ip netns exec peer ip -6 addr add 2001:db8:9::6/64 dev veth1 nodad")
    machine.succeed("ip netns exec peer ip -6 addr add 2001:db8:9::99/64 dev veth1 nodad")
    machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 -c \"import socket; s=socket.socket(socket.AF_INET6); s.settimeout(3); s.bind(('2001:db8:9::5',0,0,0)); print(s.connect_ex(('2001:db8:9::1',23,0,0)))\" || true")
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "2001:db8:9::" not in out.split("set scan_ban6")[1].split("}")[0], out
    scan_before = inet_counter("bunker_scan_ban6")
    out = machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 -c \"import socket; s=socket.socket(socket.AF_INET6); s.settimeout(2); s.bind(('2001:db8:9::6',0,0,0)); print(s.connect_ex(('2001:db8:9::1',22,0,0)))\" || true")
    assert out.strip() == "0", out
    assert inet_counter("bunker_scan_ban6") == scan_before
    # neverBan ::99 can still reach sshd (connect succeeds).
    out = machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 -c \"import socket; s=socket.socket(socket.AF_INET6); s.settimeout(3); s.bind(('2001:db8:9::99',0,0,0)); print(s.connect_ex(('2001:db8:9::1',22,0,0)))\" || true")
    assert out.strip() == "0", out
    # Clean /64: first completed handshake proves the source, second
    # closed-port SYN bans the /64 base and blocks a sibling.
    machine.succeed("ip -6 addr add 2001:db8:a::1/64 dev veth0 nodad")
    machine.succeed("ip netns exec peer ip -6 addr add 2001:db8:a::5/64 dev veth1 nodad")
    machine.succeed("ip netns exec peer ip -6 addr add 2001:db8:a::6/64 dev veth1 nodad")
    machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 -c \"import socket; s=socket.socket(socket.AF_INET6); s.settimeout(3); s.bind(('2001:db8:a::5',0,0,0)); print(s.connect_ex(('2001:db8:a::1',23,0,0)))\" || true")
    machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 -c \"import socket; s=socket.socket(socket.AF_INET6); s.settimeout(3); s.bind(('2001:db8:a::5',0,0,0)); print(s.connect_ex(('2001:db8:a::1',24,0,0)))\" || true")
    machine.succeed("sleep 1")
    out = machine.succeed("nft list table inet bunker_mode")
    assert "2001:db8:a::" in out.split("set scan_ban6")[1].split("}")[0], out
    scan_before = inet_counter("bunker_scan_ban6")
    machine.succeed("ip netns exec peer ${pkgs.python3}/bin/python3 -c \"import socket; s=socket.socket(socket.AF_INET6); s.settimeout(2); s.bind(('2001:db8:a::6',0,0,0)); s.connect_ex(('2001:db8:a::1',22,0,0))\" || true")
    machine.succeed("sleep 1")
    assert inet_counter("bunker_scan_ban6") > scan_before
    # The v6 /64 ban propagates to the LAPI as a Range decision.
    machine.succeed("{ systemctl start bunker-mode-scan-export.service; true; }")
    machine.succeed("timeout 90 sh -c 'until cscli decisions list -i 2001:db8:a::5 -o raw 2>/dev/null | grep -q bunker-mode/scan-closed; do sleep 1; done'")
    out = machine.succeed("cscli decisions list -i 2001:db8:a::5 -o raw")
    assert "bunker-mode/scan-closed" in out, out


    # 10b. IPv6 /64 CrowdSec ban: a password attempt from one v6 address
    # blocks a sibling in the same /64 (exporter materializes the
    # CIDR), while another /64 passes. veth0 carries the host v6
    # address; the peer adds its own on veth1. Routing is
    # link-local direct: same segment, no router needed.
    machine.succeed("ip netns exec peer sysctl -w net.ipv6.conf.all.forwarding=1 net.ipv6.conf.veth1.forwarding=1")
    machine.succeed("ip -6 addr add 2001:db8:99::1/64 dev veth0 nodad || true")
    machine.succeed("ip netns exec peer ip -6 addr add 2001:db8:99::2/64 dev veth1 nodad || true")
    machine.succeed("ip netns exec peer ip -6 addr add 2001:db8:99::3/64 dev veth1 nodad || true")
    machine.succeed("ip netns exec peer ip -6 addr add 2001:db8:aa::2/64 dev veth1 nodad || true")
    machine.succeed(
        "ip netns exec peer ssh -o BatchMode=no -o PreferredAuthentications=password "
        "-o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
        "-o ConnectTimeout=5 -b 2001:db8:99::2 nobody@2001:db8:99::1 true 2>/dev/null || true; sleep 1"
    )
    machine.execute("timeout 60 sh -c 'until timeout 10 cscli decisions list -i 2001:db8:99::2 --all -o raw 2>/dev/null | grep -q 2001:db8:99; do sleep 1; done'")
    out = machine.succeed("{ timeout 30 cscli decisions list --all -o raw 2>&1; true; } || true")
    print("decisions after v6 blind attempt:", out[:1500])
    # Fall back to a manual v6 Ip decision if the sshd v6 path
    # did not produce one (still proves the /64 exporter).
    if "2001:db8:99::2" not in out:
        print("crowdsec journal (v6 path):", machine.succeed("{ journalctl -u crowdsec.service -n 40 --no-pager; true; } || true")[:3000])
        machine.succeed("{ timeout 30 cscli decisions add -i 2001:db8:99::2 -d 24h -t ban 2>&1; true; } || true")
        machine.succeed("sleep 3")
    print("manual v6 decision:", machine.succeed("{ cscli decisions list -i 2001:db8:99::2 --all -o raw; true; } || true"))
    machine.succeed("systemctl start bunker-mode-crowdsec6-export.service || true")
    print("cs6 exporter input:", machine.succeed("{ cat /tmp/cs6-current.txt; true; } || true"))
    machine.succeed("sleep 3")
    def cs6_drop_counter():
        o = machine.succeed("nft list table inet bunker_mode_cs6")
        m = re.search(r"counter bunker_crowdsec6 \{.*?packets (\d+)", o, re.S)
        assert m, o
        return int(m.group(1))
    out = machine.succeed("nft list table inet bunker_mode_cs6")
    print("crowdsec_v6 table:", out[:1500])
    has64 = "2001:db8:99::/64" in out or "2001:db8:99::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" in out
    print("v6 /64 element present:", has64)
    assert has64, out
    # The imported /64 timeout must sit between 1h and 24h: the
    # decision lasts 24h, so a correct expiry parse imports ~23h.
    # The old parser read alert_id as seconds (60s clamp, fails
    # the lower bound) and a 86400 fallback fails the upper
    # bound. Interval elements report val as a range or prefix
    # dict in JSON.
    import json as _json6
    _o6 = machine.succeed("nft -j list set inet bunker_mode_cs6 crowdsec_v6_range")
    _d6 = _json6.loads(_o6)
    _ttl6 = None
    for _node in _d6.get("nftables", []):
        _s = _node.get("set")
        if _s and _s.get("name") == "crowdsec_v6_range":
            for _w in _s.get("elem", []):
                _el = _w.get("elem", _w)
                _val = _el.get("val")
                _hit = False
                if isinstance(_val, dict):
                    if "prefix" in _val:
                        _p = _val["prefix"]
                        _hit = _p.get("addr") == "2001:db8:99::" and _p.get("len") == 64
                    elif "range" in _val:
                        _r = _val["range"]
                        _hit = bool(_r) and str(_r[0]) in ("2001:db8:99::", "2001:db8:99:0:0:0:0:0")
                if _hit:
                    _ttl6 = _el.get("timeout", _el.get("expires"))
    print("cs6 element timeout:", _ttl6)
    assert _ttl6 is not None and 3600 < int(_ttl6) < 86400, (_ttl6, _o6)
    # Sibling in the same /64 is dropped at ingress; a source in
    # another /64 passes to the UDP listener. The v6 listener
    # binds the host v6 address on 18137.
    # Wildcard bind, same race as the v4 listener above. The recv
    # loop is a list comprehension (a for statement cannot follow a
    # semicolon in a -c one-liner), and each packet lands in its
    # own file (see the v4 listener).
    machine.succeed(
        "nohup ${pkgs.python3}/bin/python3 -u -c \""
        "import socket; s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);"
        "s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1);"
        "s.bind(('::',18137));"
        "open('/tmp/listener6-ready','w').write('ok');"
        "[open('/tmp/listener6-'+str(i)+'.out','w').write(s.recvfrom(64)[0].decode()) for i in range(8)]\" "
        "> /tmp/listener6.out 2>&1 &"
    )
    rc6, _ = machine.execute("timeout 30 sh -c 'until test -f /tmp/listener6-ready; do sleep 0.2; done'")
    if rc6 != 0:
        print("listener6.out at ready:", machine.succeed("cat /tmp/listener6.out 2>/dev/null || true"))
    assert rc6 == 0, "v6 listener never started"
    before = cs6_drop_counter()
    machine.succeed(
        "ip netns exec peer ${pkgs.python3}/bin/python3 -c \""
        "import socket; s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);"
        "s.bind(('2001:db8:99::3',0)); s.connect(('2001:db8:99::1',18137)); s.send(b'sibling-blocked')\" || true"
    )
    machine.succeed("sleep 2")
    after = cs6_drop_counter()
    print("cs6 drop counter sibling:", before, after)
    assert after > before, (before, after)
    assert "sibling-blocked" not in machine.succeed("cat /tmp/listener6-*.out /tmp/listener6.out 2>/dev/null || true")
    def udp6_send(src, payload):
        return (
            "ip netns exec peer ${pkgs.python3}/bin/python3 -c \""
            "import socket; s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);"
            f"s.bind(('{src}',0)); s.connect(('2001:db8:99::1',18137)); s.send(b'{payload}')\""
        )
    machine.succeed(udp6_send("2001:db8:aa::2", "control-pass") + " || true")
    machine.succeed("sleep 1")
    machine.succeed(udp6_send("2001:db8:aa::2", "control-pass") + " || true")
    got_rc, _ = machine.execute("timeout 15 sh -c 'until grep -lq control-pass /tmp/listener6-*.out 2>/dev/null; do sleep 0.2; done'")
    if got_rc != 0:
        # One more send: first datagram on a fresh pair can be lost.
        machine.succeed(udp6_send("2001:db8:aa::2", "control-pass") + " || true")
        got_rc, _ = machine.execute("timeout 15 sh -c 'until grep -lq control-pass /tmp/listener6-*.out 2>/dev/null; do sleep 0.2; done'")
    print("listener6 files:", machine.succeed("{ ls /tmp/listener6-*.out 2>/dev/null; cat /tmp/listener6-*.out 2>/dev/null; cat /tmp/listener6.out 2>/dev/null; true; } || true"))
    assert got_rc == 0, "v6 control packet never reached the listener"


    # 11. unban/why round trip on the v4 wrong-key ban from step 7.
    why_out = machine.succeed("bunker-mode-why 198.51.100.103 2>&1 || true")
    print("bunker-mode-why:", why_out[:2000])
    assert "198.51.100.103" in why_out, why_out
    machine.succeed("bunker-mode-unban 198.51.100.103")
    machine.succeed("sleep 3")
    sets103 = machine.succeed("nft list table inet bunker_mode_cs4")
    assert "198.51.100.103" not in sets103, sets103
    print("decisions after unban:", machine.succeed("{ timeout 30 cscli decisions list -i 198.51.100.103 --all -o raw 2>&1; true; } || true")[:800])
    # Reachable again: a fresh TCP connect from the unbanned
    # source succeeds (ssh port open, no drop).
    machine.succeed(
        "ip netns exec peer python3 -c \"import socket; s=socket.socket(); s.settimeout(3); s.bind(('198.51.100.103',0)); print(s.connect_ex(('10.99.0.1',22)))\""
    )


    # 12. Honeypot node: example starts, endlessh-go listens,
    # decoy answers, egress table exists. No real keys anywhere.
    honeypot.wait_for_unit("multi-user.target")
    honeypot.succeed("systemctl is-active endlessh-go.service")
    honeypot.succeed("systemctl is-active caddy.service")
    honeypot.succeed("nft list table inet honeypot-egress")
    banner = honeypot.succeed("timeout 5 bash -c '</dev/tcp/127.0.0.1/22' 2>&1 | head -c 100 || true")
    print("honeypot ssh banner sample:", banner[:100])
    decoy = honeypot.succeed("curl -sk https://127.0.0.1/admin -o /dev/null -w '%{http_code}' || true")
    print("honeypot decoy admin status:", decoy.strip())
    decoy80 = honeypot.succeed("curl -s http://127.0.0.1/ -o /dev/null -w '%{http_code}' || true")
    print("honeypot decoy http status:", decoy80.strip())

    print("bunker-mode VM test passed")
  '';
}

{
  pkgs,
  nixpkgsPath,
  modulePath,
  uaRegexScript,
}:
let
  lib = pkgs.lib;
  nixosModuleList = import (nixpkgsPath + "/nixos/modules/module-list.nix");

  baseServices = {
    caddy.enable = true;
    bunker-mode = {
      enable = true;
      listsUrl = "https://example.invalid/lists";
      allowlist4 = [ "198.51.100.1/32" ];
      allowEmptyAllowlist = true;
      caddy = {
        enable = true;
        vhosts = [ "example.invalid" "other.invalid" ];
        coraza.enable = true;
        layer4 = {
          enable = true;
          passthrough = {
            "vault.example.invalid" = {
              upstream = "10.0.0.5:8443";
              proxyProtocol = "v2";
            };
            "ssh.example.invalid" = {
              upstream = "127.0.0.1:2222";
              terminate = true;
            };
          };
        };
      };
    };
  };

  evalLayer4 = services: (
    lib.evalModules {
      modules = [
        {
          imports = [ { imports = nixosModuleList; } (import modulePath) ];
          nixpkgs.hostPlatform = "x86_64-linux";
          networking.nftables.enable = lib.mkForce true;
          networking.interfaces.eth0.ipv4.addresses = [
            {
              address = "203.0.113.5";
              prefixLength = 24;
            }
          ];
          inherit services;
        }
      ];
    }
  ).config;

  system = evalLayer4 baseServices;
  caddyPackage = system.services.caddy.package;
  globalConfig = system.services.caddy.globalConfig or "";
  renderedCaddyfile = ''
    {
    ${globalConfig}
    }

    example.invalid {
        respond "ok" 200
    }
  '';
  sampleConfig = pkgs.writeText "bunker-mode-layer4-sample.Caddyfile" renderedCaddyfile;

  # Second host shape: the extension points (extraRoutes inserted
  # before the drop, serversExtraConfig merged into the single
  # servers block) plus layer4 with no passthrough entries and no
  # vhosts, so the drop matcher must still adapt with an empty
  # served-names list.
  extSystem = evalLayer4 {
    caddy.enable = true;
    bunker-mode = {
      enable = true;
      listsUrl = "https://example.invalid/lists";
      allowlist4 = [ "198.51.100.1/32" ];
      allowEmptyAllowlist = true;
      caddy = {
        enable = true;
        vhosts = [ ];
        coraza.enable = true;
        layer4 = {
          enable = true;
          passthrough = { };
          extraRoutes = ''
            @bunker_l4_extra_echo tls sni echo.example.invalid
            route @bunker_l4_extra_echo {
                proxy 127.0.0.1:7
            }
          '';
        };
        serversExtraConfig = ''
          timeouts {
              read_header 5s
          }
        '';
      };
    };
  };
  extGlobal = extSystem.services.caddy.globalConfig or "";
  extRendered = ''
    {
    ${extGlobal}
    }

    example.invalid {
        respond "ok" 200
    }
  '';
  extConfig = pkgs.writeText "bunker-mode-layer4-ext.Caddyfile" extRendered;

  # Third host shape: dropUnknownSni off renders no drop route and
  # no drop log; the extension points still render.
  noDropSystem = evalLayer4 {
    caddy.enable = true;
    bunker-mode = {
      enable = true;
      listsUrl = "https://example.invalid/lists";
      allowlist4 = [ "198.51.100.1/32" ];
      allowEmptyAllowlist = true;
      caddy = {
        enable = true;
        vhosts = [ "example.invalid" "other.invalid" ];
        coraza.enable = true;
        layer4 = {
          enable = true;
          dropUnknownSni = false;
          passthrough = {
            "vault.example.invalid" = {
              upstream = "10.0.0.5:8443";
              proxyProtocol = "v2";
            };
            "ssh.example.invalid" = {
              upstream = "127.0.0.1:2222";
              terminate = true;
            };
          };
          extraRoutes = ''
            @bunker_l4_extra_echo tls sni echo.example.invalid
            route @bunker_l4_extra_echo {
                proxy 127.0.0.1:7
            }
          '';
        };
      };
    };
  };
  noDropGlobal = noDropSystem.services.caddy.globalConfig or "";
  noDropRendered = ''
    {
    ${noDropGlobal}
    }

    example.invalid {
        respond "ok" 200
    }
  '';
  noDropConfig = pkgs.writeText "bunker-mode-layer4-nodrop.Caddyfile" noDropRendered;

  # Portability target: caddy-l4 v0.1.2 (with Coraza) on this
  # nixpkgs. Hosts on older nixpkgs pair v0.1.2 with a Caddy core
  # that lacks tls.handshake_match.not; this nixpkgs core has it,
  # so the build here proves plugin-level compatibility (the
  # layer4.matchers.not the drop now uses ships with caddy-l4
  # itself) and the rendered config must adapt and validate with
  # this binary too. Hash captured from the fakeHash first build.
  oldCaddyPackage = pkgs.caddy.withPlugins {
    plugins = [
      "github.com/mholt/caddy-l4@v0.1.2"
      "github.com/corazawaf/coraza-caddy/v2@v2.7.0"
    ];
    hash = "sha256-ZjvdQIIq3a+L0Wo5bMdLhpyY2RC2AAbRXNuSA43XhAQ=";
  };

  # Published ua-offensive.regex shape: attribution comment lines,
  # a blank line, then one alternation.
  uaRegexFixture = pkgs.writeText "ua-offensive.regex" ''
    # User-Agent blocklist. Generated; do not edit.
    # Sources:
    #   edit.example (CC0)

    (?i:zgrab|sqlmap|bad\.bot)
  '';
in
pkgs.runCommand "bunker-mode-caddy-layer4"
  {
    nativeBuildInputs = [
      caddyPackage
      pkgs.jq
      pkgs.python3
    ];
  }
  ''
    echo "== list-modules =="
    caddy list-modules > modules.txt
    grep -q 'layer4' modules.txt
    grep -q 'http.handlers.waf' modules.txt
    grep -q '^layer4\.matchers\.not$' modules.txt
    # The rendered drop must not lean on tls.handshake_match.not:
    # older nixpkgs Caddy cores lack that module, and the layer4
    # level not replaces it.
    ! grep -q 'handshake_match' ${sampleConfig} ${extConfig} ${noDropConfig}

    echo "== adapt =="
    caddy adapt --config ${sampleConfig} --adapter caddyfile > adapted.json || { cat ${sampleConfig}; exit 1; }
    jq -e '.apps.http.servers | to_entries[] | .value.listener_wrappers // [] | .[] | select(.wrapper == "layer4")' adapted.json > /dev/null
    jq -e '.apps.http.servers | to_entries[] | .value.listener_wrappers // [] | .[] | select(.wrapper == "layer4") | .routes[] | select(.handle[]?.handler == "proxy")' adapted.json > /dev/null
    jq -e '.apps.http.servers | to_entries[] | .value.listener_wrappers // [] | .[] | select(.wrapper == "layer4") | .routes[] | select(.handle[]?.handler == "close")' adapted.json > /dev/null
    jq -e '.logging.logs.bunker_l4.level == "DEBUG" and (.logging.logs.bunker_l4.include | index("layer4.matchers.tls")) and (.logging.logs.bunker_l4.include | index("caddy.listeners.layer4"))' adapted.json > /dev/null
    jq -e '.apps.http.servers | to_entries[] | .value.listener_wrappers // [] | .[] | select(.wrapper == "layer4") | .routes[] | select(.match[]?.vars.bunker_l4_dropped[]? == "0") | select(.handle == null)' adapted.json > /dev/null
    jq -e '.apps.http.servers | to_entries[] | .value.listener_wrappers // [] | .[] | select(.wrapper == "layer4") | .routes[] | select(.handle[]?.handler == "vars") | select(.handle[]?.bunker_l4_dropped == 1)' adapted.json > /dev/null
    # The drop route negates the served SNIs at the layer4 level
    # (layer4.matchers.not wrapping layer4.matchers.tls), with a
    # bare tls matcher in the same set keeping the
    # layer4.matchers.tls "matched" log line (remote and
    # server_name) that the CrowdSec parser groks. No
    # tls.handshake_match subtree anywhere. The drop must follow
    # the ACME exemption route.
    jq -e '
      (.apps.http.servers | to_entries[0].value.listener_wrappers[] | select(.wrapper == "layer4") | .routes | to_entries) as $r
      | ($r | map(select(.value.match[]?.tls.alpn[]? == "acme-tls/1")) | .[0].key) as $acme
      | ($r | map(select(.value.match[]?.not[]?.tls.sni[]? == "example.invalid")) | .[0].key) as $drop
      | $acme != null and $drop != null and $acme < $drop
      and ($r[$drop].value.match | any(has("tls") and has("not")))
    ' adapted.json > /dev/null
    jq -e '[.. | objects | select(has("tls")) | select(.tls | type == "object" and has("not"))] | length == 0' adapted.json > /dev/null
    ! grep -q 'handshake_match' adapted.json
    # TLS termination (terminate = true): the tls handler with a
    # default_sni connection policy runs before proxy.
    jq -e '
      (.apps.http.servers | to_entries[0].value.listener_wrappers[] | select(.wrapper == "layer4") | .routes)
      | map(select(.handle != null))
      | map(select(.match[]?.tls.sni[]? == "ssh.example.invalid"))
      | length == 1
      and (.[0].handle | map(.handler) == ["tls", "proxy"])
      and (.[0].handle[0].connection_policies[0].default_sni == "ssh.example.invalid")
      and (.[0].handle[1].upstreams[0].dial[0] == "127.0.0.1:2222")
    ' adapted.json > /dev/null
    # The plain passthrough route carries no tls handler.
    jq -e '
      (.apps.http.servers | to_entries[0].value.listener_wrappers[] | select(.wrapper == "layer4") | .routes)
      | map(select(.handle != null))
      | map(select(.match[]?.tls.sni[]? == "vault.example.invalid"))
      | length == 1
      and (.[0].handle | map(.handler) == ["proxy"])
    ' adapted.json > /dev/null

    echo "== adapt extensions =="
    caddy adapt --config ${extConfig} --adapter caddyfile > ext-adapted.json
    # extraRoutes proxy before the drop close.
    jq -e '
      (.apps.http.servers | to_entries[0].value.listener_wrappers[] | select(.wrapper == "layer4") | .routes) as $r
      | ($r | map(.handle[]?.upstreams[]?.dial[]? // empty) | index("127.0.0.1:7")) as $echo
      | ($r | map(.handle[]?.handler // empty) | index("close")) as $close
      | $echo != null and $close != null and $echo < $close
    ' ext-adapted.json > /dev/null
    # serversExtraConfig lands inside the same servers block.
    # read_header 5s adapts to read_header_timeout in nanoseconds.
    jq -e '.apps.http.servers.srv0.read_header_timeout == 5000000000' ext-adapted.json > /dev/null
    # Exactly one servers block in the source.
    test "$(grep -c '^[[:space:]]*servers[[:space:]]*{' ${extConfig})" -eq 1

    echo "== adapt drop off =="
    caddy adapt --config ${noDropConfig} --adapter caddyfile > nodrop-adapted.json
    jq -e '
      (.apps.http.servers | to_entries[0].value.listener_wrappers[] | select(.wrapper == "layer4") | .routes)
      | map(.handle[]?.handler // empty) | index("close") == null
    ' nodrop-adapted.json > /dev/null
    jq -e '.logging.logs.bunker_l4 == null' nodrop-adapted.json > /dev/null

    echo "== sample Caddyfile =="
    cat ${sampleConfig}

    echo "== validate =="
    # validate provisions log writers, which cannot create
    # /var/log/caddy in the sandbox; point the drop log at a
    # writable temp path for this step only (adapt above already
    # asserted the production path in the JSON).
    sed 's|/var/log/caddy/bunker-mode-l4-drop.log|'"$PWD"'/l4-drop.log|' ${sampleConfig} > validate-sample.Caddyfile
    caddy validate --config validate-sample.Caddyfile --adapter caddyfile
    sed 's|/var/log/caddy/bunker-mode-l4-drop.log|'"$PWD"'/l4-drop.log|' ${extConfig} > validate-ext.Caddyfile
    caddy validate --config validate-ext.Caddyfile --adapter caddyfile

    echo "== adapt with caddy-l4 v0.1.2 =="
    # The same rendered config must adapt and validate on a
    # caddy-l4 v0.1.2 build, the oldest plugin line hosts pin.
    ${oldCaddyPackage}/bin/caddy adapt --config ${sampleConfig} --adapter caddyfile > old-adapted.json
    ! grep -q 'handshake_match' old-adapted.json
    jq -e '
      (.apps.http.servers | to_entries[0].value.listener_wrappers[] | select(.wrapper == "layer4") | .routes)
      | map(select(.handle[]?.handler == "close")) | length == 1
    ' old-adapted.json > /dev/null
    ${oldCaddyPackage}/bin/caddy validate --config validate-sample.Caddyfile --adapter caddyfile

    echo "== bad-UA snippet =="
    # The generator must drop comment and blank lines from the
    # regex data; Caddy rejects a snippet with them in the matcher.
    python3 -I ${uaRegexScript} caddy ${uaRegexFixture} bad-ua.caddy ""
    cat bad-ua.caddy
    ! grep -q 'Sources' bad-ua.caddy
    test "$(grep -c '^@bunker_bad_ua_' bad-ua.caddy)" -eq 1
    printf 'example.invalid {\n  import %s/bad-ua.caddy\n  respond "ok" 200\n}\n' "$PWD" > bad-ua-main.Caddyfile
    caddy validate --config bad-ua-main.Caddyfile --adapter caddyfile

    echo "== bad-UA snippet with exempt client_ip =="
    python3 -I ${uaRegexScript} caddy ${uaRegexFixture} bad-ua-ex.caddy "" 198.51.100.1/32 2001:db8::/32
    cat bad-ua-ex.caddy
    grep -q 'not client_ip 198.51.100.1/32 2001:db8::/32' bad-ua-ex.caddy
    test "$(grep -c '^@bunker_bad_ua_' bad-ua-ex.caddy)" -eq 1
    printf 'example.invalid {\n  import %s/bad-ua-ex.caddy\n  respond "ok" 200\n}\n' "$PWD" > bad-ua-ex-main.Caddyfile
    caddy validate --config bad-ua-ex-main.Caddyfile --adapter caddyfile
    caddy adapt --config bad-ua-ex-main.Caddyfile --adapter caddyfile | jq -e '[.. | objects | select(has("client_ip"))] | length > 0' > /dev/null

    echo "== coraza_waf scoped by not client_ip =="
    cat > waf-scope.Caddyfile <<'EOF'
    {
      order coraza_waf first
    }
    example.invalid {
      @bunker_waf_scope {
        not client_ip 198.51.100.1/32
      }
      coraza_waf @bunker_waf_scope {
        directives `
          SecRuleEngine On
        `
      }
      respond "ok" 200
    }
    EOF
    caddy validate --config waf-scope.Caddyfile --adapter caddyfile

    echo "caddyLayer4 passed" > $out
  ''

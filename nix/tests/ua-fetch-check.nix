# Runs the real bunker-mode-ua-fetch script in the sandbox with a stub
# curl and asserts every file a web server or CrowdSec reads is mode
# 0644 (mktemp makes 0600, which nginx cannot open), that no temp
# files are left behind, and that the script does not fail when the
# crowdsec user does not exist yet (first switch).
{
  pkgs,
  nixpkgsPath,
  modulePath,
}:
let
  lib = pkgs.lib;
  config =
    (lib.evalModules {
      modules = [
        {
          imports = [
            { imports = import (nixpkgsPath + "/nixos/modules/module-list.nix"); }
            (import modulePath)
          ];
          nixpkgs.hostPlatform = "x86_64-linux";
          networking.nftables.enable = lib.mkForce true;
          services.nginx.enable = true;
          services.caddy.enable = true;
          services.bunker-mode = {
            enable = true;
            listsUrl = "https://example.invalid/lists";
            allowlist4 = [ "198.51.100.1/32" ];
            allowEmptyAllowlist = true;
            nginx.enable = true;
            caddy.enable = true;
            crowdsec.enable = true;
          };
        }
      ];
    }).config;
  script = config.systemd.services.bunker-mode-ua-refresh.serviceConfig.ExecStart;
in
pkgs.runCommand "bunker-mode-ua-fetch-check" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  mkdir -p bin work
  # Stub curl: write a fixed body to the -o target.
  cat > bin/curl <<'EOF'
  #!/bin/sh
  while [ $# -gt 0 ]; do
    if [ "$1" = -o ]; then out=$2; shift; fi
    shift
  done
  printf '(?i:zgrab|sqlmap)\n' > "$out"
  EOF
  chmod +x bin/curl
  # Point the state and CrowdSec dirs at the sandbox, and drop
  # systemctl reloads and the ownership install (no crowdsec user
  # here, which also exercises the first-switch path).
  sed -e "s|/var/lib/bunker-mode|$PWD/work/bunker|g" \
      -e "s|/var/lib/crowdsec|$PWD/work/crowdsec|g" \
      -e "s|${pkgs.curl}/bin|$PWD/bin|g" \
      ${script} > run.sh
  mkdir -p work/bunker
  grep -q 'getent passwd' run.sh
  bash run.sh
  for f in bunker/ua-offensive.nginx bunker/ua-offensive.txt bunker/crowdsec-data/ua-offensive.regex bunker/bunker-mode-bad-ua.caddy crowdsec/data/ua-offensive.regex; do
    mode=$(stat -c %a work/$f)
    if [ "$mode" != 644 ]; then echo "FAIL: $f mode $mode, want 644"; exit 1; fi
  done
  if find work -name '*.??????' -type f | grep -q .; then echo "FAIL: leftover temp file"; exit 1; fi
  echo ok > $out
''

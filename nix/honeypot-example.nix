# Example honeypot host for bunker-mode.
#
# Import explicitly on a separate host:
#   imports = [ inputs.bunker-mode.nixosModules.honeypotExample ];
#   bunker-mode.honeypotExample.enable = true;
#
# This module is NOT imported by the main bunker-mode module. It is a
# standalone example built from packaged software only: endlessh-go as an
# SSH tarpit and Caddy serving a static decoy site. Operators can point
# bunker-mode's honeypot.address at any honeypot, including this example.
#
# Key rule: the honeypot never holds the real SSH host key or the
# server TLS key. endlessh-go has no host key at all, which is
# stronger than a generated one. The Caddy decoy uses `tls internal`
# (its own self-signed certificate), never the production
# certificate. The VM test imports this module on a second node.
{ config, lib, ... }:
let
  cfg = config.bunker-mode.honeypotExample;
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    optionalString
    ;
in
{
  options.bunker-mode.honeypotExample = {
    enable = mkEnableOption "example honeypot host (endlessh tarpit plus decoy web site)";

    logShipDestination = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = ''
        Optional IP address allowed as outbound destination for log
        shipping (tcp/6514). Every other outbound connection is dropped.
      '';
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = !(config ? services.bunker-mode) || !config.services.bunker-mode.enable;
        message = "bunker-mode.honeypotExample must not run on the same host as the bunker-mode main role. Put the example honeypot on a separate host.";
      }
    ];

    services.endlessh-go = {
      enable = true;
      port = 22;
    };

    networking.firewall.allowedTCPPorts = [
      22
      80
      443
    ];

    # Egress lockdown: only replies to inbound connections (and an
    # optional log shipping destination) may leave this host.
    # Tables load only with networking.nftables.enable = true.
    networking.nftables.enable = true;
    networking.nftables.tables.honeypot-egress = {
      family = "inet";
      content = ''
        chain output {
          type filter hook output priority 100; policy drop;
          ct state established,related accept
          oif "lo" accept
          ${optionalString (cfg.logShipDestination != null) ''
            ip daddr ${cfg.logShipDestination} tcp dport 6514 accept
            ip6 daddr ${cfg.logShipDestination} tcp dport 6514 accept
          ''}
        }
      '';
    };

    services.caddy = {
      enable = true;
      virtualHosts = {
        honeypot-http = {
          hostName = ":80";
          extraConfig = ''
            log {
              output file /var/log/caddy/honeypot.log
              format json
            }
            handle /admin* {
              respond `<html><head><title>Sign in</title></head><body><h1>Admin sign in</h1><form method="post"><input name="user"><input name="pass" type="password"><button>Sign in</button></form></body></html>` 200
            }
            handle {
              respond "OK" 200
            }
          '';
        };
        honeypot-https = {
          hostName = ":443";
          extraConfig = ''
            tls internal
            log {
              output file /var/log/caddy/honeypot.log
              format json
            }
            handle /admin* {
              respond `<html><head><title>Sign in</title></head><body><h1>Admin sign in</h1><form method="post"><input name="user"><input name="pass" type="password"><button>Sign in</button></form></body></html>` 200
            }
            handle {
              respond "OK" 200
            }
          '';
        };
      };
    };
  };
}

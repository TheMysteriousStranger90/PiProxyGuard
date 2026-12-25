#!/usr/bin/env bash
# Runs inside the test container; see e2e-deb.sh. Each phase prints its checks and
# exits non-zero when one failed.
set -uo pipefail

LOCAL=/etc/piproxyguard/appsettings.local.json
API=http://localhost:5080
FAILED=0

is() { # <what> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "  ok    $1"; else echo "  FAIL  $1: expected '$2', got '$3'"; FAILED=1; fi
}
eventually() { # <what> <expected> <command>   (emulation is slow, so be patient)
  local got=
  for _ in $(seq 60); do got="$(eval "$3" 2>/dev/null)"; [ "$got" = "$2" ] && break; sleep 2; done
  is "$1" "$2" "$got"
}
key() { jq -r '.Api.ApiKey // empty' "$LOCAL" 2>/dev/null; }
status() { curl -s -m 60 -o /dev/null -w '%{http_code}' "$@"; }
api() { # <method> <path> [json]
  status -X "$1" -H "X-Api-Key: $(key)" -H 'Content-Type: application/json' ${3:+-d "$3"} "$API$2"
}
through_proxy() { curl -s -m 30 -x localhost:3128 "http://$1/"; }
proxy_status() { status -x localhost:3128 "http://$1/"; }
active() { systemctl is-active squid piproxyguard-api piproxyguard-worker | paste -sd' '; }
restart() { systemctl restart piproxyguard-api piproxyguard-worker; eventually "API answers after a restart" 200 "status $API/health"; }

case "$1" in
prepare)
  # Stand-ins for the internet: web sites on :80, a blocklist feed, a parent proxy.
  cat > /root/internet.py <<'PY'
import http.server, threading
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        port = self.server.server_port
        body = {80: "direct", 3199: "via-upstream", 8000: "0.0.0.0 feed.test\n"}[port].encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *args): pass
servers = [http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler) for port in (80, 3199, 8000)]
for server in servers[1:]: threading.Thread(target=server.serve_forever, daemon=True).start()
servers[0].serve_forever()
PY
  printf '[Service]\nExecStart=/usr/bin/python3 /root/internet.py\n' > /etc/systemd/system/internet.service
  for host in plain blocked sub.blocked feed tunnel kept; do echo "127.0.0.1 $host.test"; done >> /etc/hosts
  for service in api worker; do
    mkdir -p "/etc/systemd/system/piproxyguard-$service.service.d"
    printf '[Service]\nEnvironment=%s\nEnvironment=%s\nEnvironment=%s\nStandardOutput=append:/var/log/%s.log\nStandardError=inherit\n' \
      Blocklist__Feeds__0__Url=http://127.0.0.1:8000/hosts Blocklist__Feeds__1__Url= AccessLog__PollIntervalSeconds=1 \
      "ppg-$service" > "/etc/systemd/system/piproxyguard-$service.service.d/e2e.conf"
  done
  systemctl daemon-reload; systemctl start internet ;;

seed-old)
  eventually "old version runs" 200 "status $API/health"
  is "old version blocks a domain" 201 "$(api POST /api/blocklist '{"domain":"kept.test"}')"
  cd /opt/piproxyguard
  jq '.Api.ApiKey = "e2e-old-key"' api/appsettings.json > /root/t && cat /root/t > api/appsettings.json
  jq '.Detection.MaxRequestsPerWindow = 123' worker/appsettings.json > /root/t && cat /root/t > worker/appsettings.json
  piproxyguard-upstream enable 127.0.0.1 3199 >/dev/null ;;

upgraded)
  is "changed API key was moved" e2e-old-key "$(key)"
  is "changed threshold was moved" 123 "$(jq .Detection.MaxRequestsPerWindow "$LOCAL")"
  is "nothing else was moved" "Api Detection" "$(jq -r 'keys | join(" ")' "$LOCAL")"
  eventually "API answers" 200 "status $API/health"
  is "API is still closed without the key" 401 "$(status $API/api/alerts)"
  is "rules are still there" 1 "$(curl -s -H "X-Api-Key: $(key)" "$API/api/blocklist?search=kept" | jq length)"
  piproxyguard-upstream disable >/dev/null ;;

works)
  eventually "services are active" "active active active" active
  eventually "API answers" 200 "status $API/health"
  is "dashboard script is served" 200 "$(status $API/_framework/blazor.web.js)"
  is "dashboard renders" 200 "$(status $API/)"
  is "squid.conf has no errors" 0 "$(squid -k parse 2>&1 | grep -cE 'ERROR|FATAL')"
  is "database is private" "750 piproxyguard" "$(stat -c '%a %U' /var/lib/piproxyguard)"
  is "settings are private" "640 root piproxyguard" "$(stat -c '%a %U %G' "$LOCAL")"
  is "program files belong to root" 0 "$(find /opt/piproxyguard ! -user root | wc -l)"
  is "form keys are stored" 1 "$(ls /var/lib/piproxyguard/keys/*.xml | wc -l)"

  eventually "feed domain is blocked" 403 "proxy_status feed.test"
  is "other sites work" direct "$(through_proxy plain.test)"
  is "block a domain" 201 "$(api POST /api/blocklist '{"domain":"blocked.test"}')"
  eventually "it is blocked in Squid" 403 "proxy_status blocked.test"
  is "so is its subdomain" 403 "$(proxy_status sub.blocked.test)"
  is "allow it" 201 "$(api POST /api/allowlist '{"domain":"blocked.test"}')"
  eventually "it works again" 200 "proxy_status blocked.test"
  eventually "requests show up in the statistics" true \
    "curl -s -H 'X-Api-Key: $(key)' $API/api/stats/summary | jq '.totalRequests >= 5 and .deniedRequests >= 2'"

  piproxyguard-upstream enable 127.0.0.1 3199 >/dev/null
  is "tunnel a domain" 201 "$(api POST /api/tunnel '{"domain":"tunnel.test"}')"
  eventually "it goes through the parent proxy" via-upstream "through_proxy tunnel.test"
  is "other sites stay direct" direct "$(through_proxy plain.test)" ;;

change-settings)
  jq '.Api.ApiKey = "e2e-new-key" | .Api.RateLimitPerMinute = 1000' "$LOCAL" > /root/t && cat /root/t > "$LOCAL"
  restart
  is "API key is active" 401 "$(status $API/api/alerts)"
  is "the key opens the API" 200 "$(api GET /api/alerts)" ;;

settings-kept)
  is "settings survived" e2e-new-key "$(key)"
  eventually "services are active" "active active active" active
  eventually "API is still closed without the key" 401 "status $API/api/alerts"
  is "form keys survived" 1 "$(ls /var/lib/piproxyguard/keys/*.xml | wc -l)"

  # Left on, so that removing the package has something to undo. The firewall rules
  # themselves cannot be set under emulation, only the Squid side is checked.
  piproxyguard-transparent enable >/dev/null 2>&1
  is "transparent mode configures Squid" 1 "$(grep -c '^http_port 3129 intercept' /etc/squid/squid.conf)" ;;

removed)
  is "services are gone" "active inactive inactive" "$(active)"
  is "sudo rule is gone" no "$([ -e /etc/sudoers.d/piproxyguard ] && echo yes || echo no)"
  is "parent proxy is gone from squid.conf" 0 "$(grep -c "^cache_peer" /etc/squid/squid.conf)"
  is "transparent mode is gone from squid.conf" 0 "$(grep -c 'intercept' /etc/squid/squid.conf)"
  eventually "proxy still works" direct "through_proxy plain.test" ;;

purged)
  is "program and settings are gone" "" "$(ls -d /opt/piproxyguard /etc/piproxyguard 2>/dev/null)"
  is "database is kept" yes "$([ -e /var/lib/piproxyguard/piproxyguard.db ] && echo yes || echo no)" ;;
esac
exit "$FAILED"

#!/usr/bin/env bash
# Initial installation only. Build and review the checked-out revision before running.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $(id -u) == 0 ]] || { echo "Run install via your existing administrator" >&2; exit 1; }
iface=${1:-}
[[ "$iface" =~ ^[a-zA-Z0-9_.-]{1,15}$ && -e "/sys/class/net/$iface" ]] || { echo "Specify an existing interface (lo recommended for first validation)" >&2; exit 1; }
for path in /opt/traffic-guard /var/lib/traffic-guard /etc/traffic-guard /etc/systemd/system/traffic-guard@.service /etc/systemd/system/traffic-guard@.service.d /etc/systemd/system/traffic-guard-capture.service; do
    [[ ! -e "$path" && ! -L "$path" ]] || { echo "Existing installation: $path; aborting" >&2; exit 1; }
done
command -v systemctl >/dev/null
command -v curl >/dev/null
command -v ss >/dev/null
[[ -z "$(ss -H -ltn 'sport = :8765')" ]] || { echo "Port 8765 in use" >&2; exit 1; }
[[ -x build-lite/traffic-guard && -f build-lite/libtg_policy.so ]] || { echo "Run deploy/lite/build.sh first" >&2; exit 1; }
getent passwd trafficguard >/dev/null && { echo "Existing trafficguard account; aborting" >&2; exit 1; }
getent group trafficguard >/dev/null && { echo "Existing trafficguard group; aborting" >&2; exit 1; }
useradd --system --user-group --home-dir /var/lib/traffic-guard --shell /usr/sbin/nologin trafficguard
install -d -m 0755 /opt/traffic-guard/{build,web}
install -d -m 0750 /etc/traffic-guard
install -d -m 0700 -o trafficguard -g trafficguard /var/lib/traffic-guard
install -m 0755 build-lite/traffic-guard /opt/traffic-guard/build/
install -m 0644 build-lite/libtg_policy.so /opt/traffic-guard/build/
install -m 0644 web/*.{py,sql,js,html,css} /opt/traffic-guard/web/
python3 -m venv /opt/traffic-guard/.venv
printf 'TG_CAPTURE_INTERFACE=%s\n' "$iface" > /etc/traffic-guard/lite.env
chmod 0640 /etc/traffic-guard/lite.env
# No DB URL means SQLite. No credentials are printed or passed on the command line.
runuser -u trafficguard -- env -u TG_DATABASE_URL TG_HOME=/var/lib/traffic-guard /opt/traffic-guard/.venv/bin/python /opt/traffic-guard/web/server.py init
install -m 0644 deploy/traffic-guard@.service /etc/systemd/system/
install -m 0644 deploy/lite/traffic-guard-capture.service /etc/systemd/system/
install -d -m 0755 /etc/systemd/system/traffic-guard@.service.d
install -m 0644 deploy/lite/limits.conf /etc/systemd/system/traffic-guard@.service.d/lite.conf
systemctl daemon-reload
units=(traffic-guard@control.service traffic-guard@collector.service traffic-guard@web.service traffic-guard-capture.service)
trap 'systemctl stop "${units[@]}" || true; echo "Installation incomplete; state preserved for diagnosis" >&2' ERR
for unit in "${units[@]}"; do systemctl start "$unit"; done
for i in {1..20}; do
    if [[ -S /var/lib/traffic-guard/metrics.sock ]] && curl -fsS --max-time 2 http://127.0.0.1:8765/ >/dev/null; then break; fi
    sleep 1
done
[[ -S /var/lib/traffic-guard/metrics.sock ]]
curl -fsS --max-time 2 http://127.0.0.1:8765/ >/dev/null
for unit in "${units[@]}"; do systemctl is-active --quiet "$unit"; done
systemctl enable "${units[@]}"
trap - ERR
echo "TrafficGuard management: http://127.0.0.1:8765 (local only)"

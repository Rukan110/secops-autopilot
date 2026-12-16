#!/usr/bin/env bash
set -e
umask 077
mkdir -p /shared/logs /var/run/secops /var/lib/secops_agent /run/sshd
touch /shared/logs/auth.log /shared/logs/nginx_access.log
chmod 0644 /shared/logs/auth.log /shared/logs/nginx_access.log
chown syslog:adm /shared/logs/auth.log 2>/dev/null || true
chmod 0755 /var/run/secops

python3 /opt/secops/apply_agent.py --recover || exit 1

service rsyslog start || echo "WARN: rsyslog start failed" >&2
service ssh start
service redis-server start
nginx

(
  while true; do
    python3 /opt/secops/apply_agent.py --watchdog || true
    sleep 1
  done
) &

exec python3 /opt/secops/apply_agent.py

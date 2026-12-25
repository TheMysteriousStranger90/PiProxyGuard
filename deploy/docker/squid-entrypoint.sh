#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Entry point of the Squid container in docker-compose.yml.
#
# The Worker and the API run in other containers, so they cannot call
# "squid -k reconfigure". They only write the ACL files into the shared volume;
# this script watches those files and squid.conf, and reloads Squid when one of
# them changes. That needs neither the Docker socket nor extra packages.
#
# It also rotates Squid's logs, because no cron runs in the container.
# ---------------------------------------------------------------------------
CONF=/etc/squid/squid.conf
ACLS=(/etc/squid/blocked_domains.acl /etc/squid/tunnel_domains.acl)
INTERVAL="${RELOAD_CHECK_SECONDS:-2}"
LOG_DIR=/var/log/squid
LOG_MAX_BYTES=$(( ${LOG_MAX_MB:-20} * 1024 * 1024 ))

signature() { stat -c '%n %s %y' "$CONF" "${ACLS[@]}" 2>/dev/null; }

# Keeps two older files. "squid -k rotate" only reopens the logs, so rename them first; the
# Worker reads the rest of access.log.1 before it goes on with the new file.
rotate_logs() {
  local file rotated=""
  for file in "$LOG_DIR/access.log" "$LOG_DIR/cache.log"; do
    [ "$(stat -c %s "$file" 2>/dev/null || echo 0)" -ge "$LOG_MAX_BYTES" ] || continue
    squid -k check >/dev/null 2>&1 || return   # not running, so nobody would reopen the file
    [ ! -e "$file.1" ] || mv -f "$file.1" "$file.2"
    mv "$file" "$file.1"
    rotated=1
  done
  if [ -n "$rotated" ] && squid -k rotate >/dev/null 2>&1; then
    echo "piproxyguard: logs rotated"
  fi
}

watch_files() {
  local applied="$1" previous="$1" rejected="" current
  while sleep "$INTERVAL"; do
    rotate_logs
    current="$(signature)"
    # Files are rewritten in place, so wait until one stayed the same for a whole interval.
    if [ "$current" = "$previous" ] && [ "$current" != "$applied" ] && [ "$current" != "$rejected" ]; then
      # A running Squid exits on a configuration it cannot parse, so check it first.
      if ! squid -k parse >/tmp/parse.log 2>&1; then
        echo "piproxyguard: Squid rejects the new configuration, keeping the old one:"
        grep -E 'FATAL|ERROR|Bungled' /tmp/parse.log
        rejected="$current"
      elif squid -k reconfigure >/dev/null 2>&1; then
        echo "piproxyguard: lists changed, Squid reloaded"
        applied="$current"
      fi   # otherwise Squid is still starting: try again
    fi
    previous="$current"
  done
}

# squid.conf refers to these files, and on the first start the Worker has not written them yet.
for acl in "${ACLS[@]}"; do
  [ -e "$acl" ] || : > "$acl"
done

watch_files "$(signature)" &
exec entrypoint.sh -f "$CONF" -NYC

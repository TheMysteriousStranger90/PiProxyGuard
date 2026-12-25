#!/bin/sh
# Prints the settings a user changed in the appsettings.json files of version 2.0.0 or
# older, ready to be used as appsettings.local.json. Those versions kept user changes in
# the files the package replaces.
#
#   migrate-settings.sh <dir with old api.json + worker.json> <dir with their defaults>
set -e

OLD="${1:?}"
DEFAULTS="${2:?}"
RETIRED_FEED=https://urlhaus.abuse.ch/downloads/hostfile/
FEED_MIRROR=https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# .NET accepts // comments in settings files, jq does not. A quote after the slashes
# means that they belong to a value such as a URL.
for f in api worker; do
    sed -e 's#^[[:space:]]*//.*$##' -e 's#[[:space:]]//[^"]*$##' "$OLD/$f.json" > "$WORK/$f.json"
done

jq -n \
   --slurpfile api "$WORK/api.json"       --slurpfile api_default "$DEFAULTS/api.json" \
   --slurpfile worker "$WORK/worker.json" --slurpfile worker_default "$DEFAULTS/worker.json" \
   --arg retired "$RETIRED_FEED" --arg mirror "$FEED_MIRROR" '
  # Values that differ from the default; a list counts as one value.
  def changed($old; $default):
    reduce ($old | paths(type != "object") | select(all(.[]; type == "string"))) as $path ({};
      ($old | getpath($path)) as $value
      | if $value == ($default | getpath($path)) then . else setpath($path; $value) end);

  (changed($api[0]; $api_default[0]) * changed($worker[0]; $worker_default[0]))

  # Managed by the package itself.
  | del(.ConnectionStrings, .AccessLog.Path, .Blocklist.ReloadCommand, .Blocklist.AclFilePath, .Tunnel)

  # Lists are merged by position with the shipped ones, so blank out the feeds the user
  # had removed, and replace the feed that no longer exists.
  | if .Blocklist.Feeds then
      .Blocklist.Feeds |= (map(if .Url == $retired then .Url = $mirror else . end)
                           | . + [range(length; 2) | { Url: "" }])
    else . end
  | with_entries(select(.value != {}))'

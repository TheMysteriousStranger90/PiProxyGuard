#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# PiProxyGuard one-command installer for the self-contained linux-arm64 release.
#
# Usage (from the extracted release directory):
#     tar -xzf PiProxyGuard-*-linux-arm64.tar.gz
#     sudo bash deploy/install.sh
#
# What it does (idempotent — safe to re-run):
#   1. installs Squid (and jq) via apt
#   2. copies the api/ and worker/ binaries to /opt/piproxyguard
#   3. runs deploy/configure.sh: service user, data dir, ACL files, a working
#      squid.conf (backs up any existing one), the sudo rule for reloading Squid
#      and /etc/piproxyguard/appsettings.local.json for your own settings
#   4. installs + starts the systemd units (worker + api)
#
# No .NET runtime is required — the binaries are self-contained.
# ---------------------------------------------------------------------------
set -euo pipefail

# ----------------------------- settings ------------------------------------
INSTALL_DIR="/opt/piproxyguard"
CONF_DIR="/etc/piproxyguard"

# ------------------------- locate release root -----------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

log()  { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

# ------------------------------ pre-checks ---------------------------------
[ "$(id -u)" -eq 0 ] || die "Please run as root:  sudo bash deploy/install.sh"
command -v apt-get >/dev/null 2>&1 || die "apt-get not found. This installer targets Raspberry Pi OS / Debian / Ubuntu."
[ -f "$ROOT/api/PiProxyGuard.Api" ]       || die "api/PiProxyGuard.Api not found next to deploy/. Run from the extracted release folder."
[ -f "$ROOT/worker/PiProxyGuard.Worker" ] || die "worker/PiProxyGuard.Worker not found next to deploy/."

# --------------------------- 1. packages -----------------------------------
log "Installing Squid + jq ..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y squid jq sudo openssl ca-certificates

# ----------------------- 2. copy binaries ----------------------------------
log "Installing binaries to $INSTALL_DIR"
# A running program cannot be overwritten ("Text file busy").
systemctl stop piproxyguard-api piproxyguard-worker 2>/dev/null || true
if [ ! -f "$CONF_DIR/appsettings.local.json" ] && [ -f "$INSTALL_DIR/api/appsettings.json" ] \
   && [ -f "$INSTALL_DIR/worker/appsettings.json" ]; then
    # Up to 2.0.0 user changes lived in the files that are replaced below.
    install -d -m 0700 "$CONF_DIR/pre-upgrade"
    cp "$INSTALL_DIR/api/appsettings.json"    "$CONF_DIR/pre-upgrade/api.json"
    cp "$INSTALL_DIR/worker/appsettings.json" "$CONF_DIR/pre-upgrade/worker.json"
fi
mkdir -p "$INSTALL_DIR/api" "$INSTALL_DIR/worker"
cp -a "$ROOT/api/."    "$INSTALL_DIR/api/"
cp -a "$ROOT/worker/." "$INSTALL_DIR/worker/"

# ----------------- 3. user, ACLs, squid.conf, settings ---------------------
log "Configuring the service user, Squid and the settings"
sh "$SCRIPT_DIR/configure.sh" "$SCRIPT_DIR"

# ------------------------- 4. systemd units --------------------------------
log "Installing + starting systemd units"
cp "$ROOT/deploy/piproxyguard-api.service"    /etc/systemd/system/
cp "$ROOT/deploy/piproxyguard-worker.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable squid >/dev/null 2>&1 || true
systemctl restart squid
systemctl enable --now piproxyguard-worker piproxyguard-api

# ----------------------------- 5. summary ----------------------------------
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
IP="${IP:-<pi-ip>}"
echo
log "Done! PiProxyGuard is up."
echo
echo "  Dashboard : http://$IP:5080/"
echo "  Swagger   : http://$IP:5080/swagger"
echo "  Proxy     : $IP:3128    <- set this as the HTTP/HTTPS proxy on your devices"
echo
echo "  Settings: /etc/piproxyguard/appsettings.local.json (kept on upgrades)"
echo "  Status : systemctl status piproxyguard-worker piproxyguard-api"
echo "  Logs   : journalctl -u piproxyguard-worker -f"
echo
echo "  Uninstall: sudo bash deploy/uninstall.sh"

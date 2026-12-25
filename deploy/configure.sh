#!/bin/sh
# Provisions a machine for PiProxyGuard: service user, directories, Squid ACL files,
# squid.conf, the sudo rule for reloading Squid, and the settings. Idempotent.
#
# Shared by the .deb (called from postinst) and deploy/install.sh, so both kinds of
# installation behave the same. Starting services is left to the caller.
#
#   configure.sh <resource-dir>     # holds squid.conf.sample, migrate-settings.sh
#                                   # and defaults-2.0.0/
set -e

RES="${1:?usage: configure.sh <resource-dir>}"
APP_USER=piproxyguard
INSTALL_DIR=/opt/piproxyguard
DATA_DIR=/var/lib/piproxyguard
CONF_DIR=/etc/piproxyguard
LOCAL="$CONF_DIR/appsettings.local.json"
PRE_UPGRADE="$CONF_DIR/pre-upgrade"
SQUID_CONF=/etc/squid/squid.conf

# --- service user; the "proxy" group may read Squid's access.log ---
if ! getent passwd "$APP_USER" >/dev/null 2>&1; then
    adduser --system --group --no-create-home --shell /usr/sbin/nologin "$APP_USER" >/dev/null 2>&1 \
        || useradd -r -U -s /usr/sbin/nologin "$APP_USER"
fi
if getent group proxy >/dev/null 2>&1; then
    usermod -aG proxy "$APP_USER"
fi

# --- program files: the service only reads them ---
chown -R root:root "$INSTALL_DIR"
chmod +x "$INSTALL_DIR/api/PiProxyGuard.Api" "$INSTALL_DIR/worker/PiProxyGuard.Worker"

# --- data: the database holds API keys and passwords, so nobody else may read it ---
mkdir -p "$DATA_DIR" /var/log/squid
chown -R "$APP_USER:$APP_USER" "$DATA_DIR"
chmod 750 "$DATA_DIR"

# --- ACL files: rewritten in place by the service, read by Squid ---
mkdir -p /etc/squid
for acl in /etc/squid/blocked_domains.acl /etc/squid/tunnel_domains.acl; do
    [ -f "$acl" ] || : > "$acl"
    chown "$APP_USER:$APP_USER" "$acl"
    chmod 644 "$acl"
done

# --- squid.conf: keep one that is already set up for us ---
if ! grep -q "blocked_domains.acl" "$SQUID_CONF" 2>/dev/null; then
    if [ -f "$SQUID_CONF" ]; then
        backup="$SQUID_CONF.bak.$(date +%Y%m%d%H%M%S)"
        cp -a "$SQUID_CONF" "$backup"
        echo "Existing squid.conf saved as $backup"
    fi
    cp "$RES/squid.conf.sample" "$SQUID_CONF"
else
    # Two lines of the sample shipped up to 2.0.0 that current Squid versions ignore and
    # report as errors on every start. Nothing else in the file is touched.
    tmp="$(mktemp)"
    sed -e '/^dns_v4_first on[[:space:]]*$/d' \
        -e '/^logformat squid %ts\.%03tu %6tr %>a %Ss\/%03>Hs %<st %rm %ru %\[un %Sh\/%<a %mt[[:space:]]*$/d' \
        "$SQUID_CONF" > "$tmp"
    if ! cmp -s "$tmp" "$SQUID_CONF"; then
        cp -a "$SQUID_CONF" "$SQUID_CONF.bak.$(date +%Y%m%d%H%M%S)"
        cat "$tmp" > "$SQUID_CONF"     # keeps owner and mode
        echo "Removed obsolete lines from squid.conf (a backup was saved next to it)"
    fi
    rm -f "$tmp"
fi

# --- let the service reload Squid, and nothing else, without a password ---
SQUID_BIN="$(command -v squid 2>/dev/null || echo /usr/sbin/squid)"
echo "$APP_USER ALL=(root) NOPASSWD: $SQUID_BIN -k reconfigure" > /etc/sudoers.d/piproxyguard
chmod 440 /etc/sudoers.d/piproxyguard

# --- shipped settings: both services rewrite ACLs, so both need the sudo command ---
for service in api worker; do
    cfg="$INSTALL_DIR/$service/appsettings.json"
    tmp="$(mktemp)"
    jq --arg reload "sudo $SQUID_BIN -k reconfigure" \
       '.Blocklist.ReloadCommand = $reload | .Tunnel.ReloadCommand = $reload' "$cfg" > "$tmp"
    cat "$tmp" > "$cfg"     # keeps owner and mode
    rm -f "$tmp"
    chmod 644 "$cfg"
done

# --- the user's settings survive upgrades in their own file ---
mkdir -p "$CONF_DIR"
if [ ! -f "$LOCAL" ]; then
    umask 077
    if [ -d "$PRE_UPGRADE" ]; then
        if sh "$RES/migrate-settings.sh" "$PRE_UPGRADE" "$RES/defaults-2.0.0" > "$LOCAL.new"; then
            echo "Settings you had changed in appsettings.json were moved to $LOCAL"
        else
            echo '{}' > "$LOCAL.new"
            echo "WARNING: your old settings could not be read and are NOT active, including an API key." >&2
            echo "WARNING: copy what you need from $PRE_UPGRADE to $LOCAL and restart the services." >&2
        fi
    else
        echo '{}' > "$LOCAL.new"
    fi
    mv "$LOCAL.new" "$LOCAL"
    umask 022
fi
# May contain the API key.
chown root:"$APP_USER" "$LOCAL"
chmod 640 "$LOCAL"

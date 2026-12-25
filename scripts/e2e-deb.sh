#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# End-to-end test of the .deb: builds it, installs it into an arm64 Debian
# container with systemd and a real Squid, and checks that it works.
#
#   scripts/e2e-deb.sh                               # build, then test on Debian 13
#   BASE=bookworm scripts/e2e-deb.sh                 # Debian 12 (Raspberry Pi OS Bookworm)
#   DEB=./piproxyguard_2.1.0_arm64.deb scripts/e2e-deb.sh       # test an existing package
#   FROM=./piproxyguard_2.0.0_arm64.deb scripts/e2e-deb.sh      # test an upgrade from FROM
#
# VERSION overrides the version of the package that is built; an upgrade test needs one
# that is newer than FROM.
#
# Needs only Docker with linux/arm64 support (Docker Desktop has it; on Linux run
# "docker run --privileged --rm tonistiigi/binfmt --install arm64" once). Under
# emulation a run takes several minutes and says nothing about speed on a real Pi.
# ---------------------------------------------------------------------------
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1   # Git Bash on Windows must not rewrite container paths

BASE="${BASE:-trixie}"
IMAGE="piproxyguard-e2e:$BASE"
NAME="piproxyguard-e2e-$$"
OUT="${OUT:-./publish}"
trap 'docker rm -f "$NAME" "$NAME-build" >/dev/null 2>&1 || true' EXIT

if [ -z "${DEB:-}" ]; then
  echo "==> Building the package"
  VERSION="${VERSION:-$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' Directory.Build.props)}"
  docker run -d --name "$NAME-build" mcr.microsoft.com/dotnet/sdk:10.0 sleep infinity >/dev/null
  tar cf - --exclude=.git --exclude=bin --exclude=obj --exclude=publish --exclude=screenshots . \
    | docker exec -i "$NAME-build" sh -c 'mkdir /src && tar xf - -C /src'
  docker exec -w /src "$NAME-build" sh -c \
    "bash deploy/publish.sh >/tmp/publish.log 2>&1 || { tail -20 /tmp/publish.log; exit 1; }
     bash deploy/build-deb.sh publish $VERSION arm64"
  mkdir -p "$OUT"
  DEB="$OUT/piproxyguard_${VERSION}_arm64.deb"
  docker cp "$NAME-build:/src/piproxyguard_${VERSION}_arm64.deb" "$DEB" >/dev/null
  docker rm -f "$NAME-build" >/dev/null
fi

echo "==> Preparing Debian $BASE (arm64) with systemd"
docker build -q --platform linux/arm64 -t "$IMAGE" - >/dev/null <<DOCKERFILE
FROM debian:$BASE-slim
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      systemd systemd-sysv dbus curl python3 iproute2 iptables procps squid-openssl jq sudo openssl ca-certificates >/dev/null
CMD ["/lib/systemd/systemd"]
DOCKERFILE

docker run -d --name "$NAME" --platform linux/arm64 --privileged --tmpfs /run --tmpfs /tmp "$IMAGE" >/dev/null
for _ in $(seq 60); do
  # Some units cannot run under emulation, so "degraded" is expected.
  case "$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)" in running|degraded) break ;; esac
  sleep 1
done

docker cp scripts/e2e-deb-checks.sh "$NAME:/root/checks.sh" >/dev/null
docker cp "$DEB" "$NAME:/root/new.deb" >/dev/null
check() { docker exec "$NAME" bash /root/checks.sh "$1"; }
install() {
  docker exec -e DEBIAN_FRONTEND=noninteractive "$NAME" \
    sh -c "apt-get install -y /root/$1.deb >/root/apt.log 2>&1 || { tail -30 /root/apt.log; exit 1; }; grep -E 'WARNING|moved to' /root/apt.log || true"
}

check prepare
if [ -n "${FROM:-}" ]; then
  docker cp "$FROM" "$NAME:/root/old.deb" >/dev/null
  echo "==> Installing the old version and changing its settings"; install old; check seed-old
  echo "==> Upgrading";                                            install new; check upgraded
else
  echo "==> Installing";                                           install new
fi
check works
echo "==> Reinstalling over changed settings"
check change-settings
docker exec "$NAME" sh -c 'dpkg -i /root/new.deb >/dev/null 2>&1'
check settings-kept
echo "==> Removing";  docker exec "$NAME" sh -c 'apt-get remove -y piproxyguard >/dev/null 2>&1'; check removed
echo "==> Purging";   docker exec "$NAME" sh -c 'apt-get purge -y piproxyguard >/dev/null 2>&1';  check purged
echo "==> All checks passed ($DEB on Debian $BASE)"

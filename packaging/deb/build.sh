#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Builds the LinTune Debian packages reproducibly: the same commit gives
# byte-identical packages wherever and whenever it is built, so that anyone
# can confirm that a published package was built from the published source.
#
#   packaging/deb/build.sh [output directory] [architecture]
#
# Packages:
#   lintune-agent     the agent (fetcher, applier, first-boot enrolment)  Apache-2.0
#   lintune-companion the desktop companion for workstations              Apache-2.0
#   lintune-server    the control plane (console, agent API, worker)      AGPL-3.0-or-later
#   lintune-signer    the signing service                                 AGPL-3.0-or-later
#   lintune-keytools  the offline key ceremony tool                       AGPL-3.0-or-later
#   lintune-relay     the support relay                                   AGPL-3.0-or-later
#   lintune-recorder  the session recorder (sudo's log server)            AGPL-3.0-or-later

set -euo pipefail
REPO=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$(mkdir -p "${1:-$REPO/dist}" && cd "${1:-$REPO/dist}" && pwd)
ARCH=${2:-$(dpkg --print-architecture)}
VERSION=$(cat "$REPO/VERSION")
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$REPO" log -1 --format=%ct 2>/dev/null || date +%s)}
export TZ=UTC LC_ALL=C.UTF-8
umask 022
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
case "$ARCH" in amd64) GOARCH=amd64 ;; arm64) GOARCH=arm64 ;; *) echo "unsupported architecture $ARCH"; exit 2 ;; esac

echo "Building LinTune $VERSION for $ARCH (SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)"
(cd "$REPO/core" && CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH GOFLAGS=-mod=readonly \
    go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X github.com/pbassill/lintune/core/agent.Version=$VERSION" \
    -o "$WORK/bin/" ./cmd/...)

# stage PACKAGE ARCH DESCRIPTION DEPENDS
stage() {
    local pkg=$1 arch=$2 desc=$3 depends=$4 root="$WORK/$1"
    mkdir -p "$root/DEBIAN" "$root/usr/share/doc/$pkg"
    cat > "$root/DEBIAN/control" <<CONTROL
Package: $pkg
Version: $VERSION
Architecture: $arch
Maintainer: Peter Bassill <2863815+pbassill@users.noreply.github.com>
Section: admin
Priority: optional
Depends: $depends
Homepage: https://github.com/pbassill/LinTune
Description: $desc
CONTROL
    for f in postinst prerm postrm conffiles; do
        [ -f "$REPO/packaging/deb/$pkg/$f" ] && install -m $([ "$f" = conffiles ] && echo 0644 || echo 0755) "$REPO/packaging/deb/$pkg/$f" "$root/DEBIAN/$f"
    done
    cp "$REPO/LICENSE" "$root/usr/share/doc/$pkg/copyright"
}

finish() {
    local pkg=$1 root="$WORK/$1"
    # Installed size, then clamp every timestamp to the commit time.
    local size; size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
    echo "Installed-Size: $size" >> "$root/DEBIAN/control"
    (cd "$root" && find . -type f ! -path './DEBIAN/*' -print0 | sort -z | xargs -0 md5sum | sed 's# \./# #' > DEBIAN/md5sums)
    find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    dpkg-deb --root-owner-group -Zxz --build "$root" "$OUT/${pkg}_${VERSION}_$(grep '^Architecture:' "$root/DEBIAN/control" | cut -d' ' -f2).deb" >/dev/null
}

# lintune-agent
stage lintune-agent "$ARCH" "LinTune agent: managed configuration for Ubuntu systems
 The LinTune agent enrols a system with a LinTune server, reports its
 inventory, and applies the signed manifests it is given. Its network-facing
 half runs without privilege; its privileged half has no network access." "adduser, openssl, ca-certificates"
echo "Recommends: nftables, needrestart, fwupd" >> "$WORK/lintune-agent/DEBIAN/control"
R=$WORK/lintune-agent
install -D -m 0755 "$WORK/bin/lintune-agent" "$R/usr/sbin/lintune-agent"
install -D -m 0755 "$WORK/bin/lintune" "$R/usr/bin/lintune"
for u in lintune-fetcher lintune-applier lintune-enrol lintune-firewall; do install -D -m 0644 "$REPO/packaging/systemd/$u.service" "$R/usr/lib/systemd/system/$u.service"; done
install -D -m 0755 "$REPO/server/resources/lintune-bootstrap" "$R/usr/sbin/lintune-bootstrap"
cp "$REPO/LICENSES/Apache-2.0.txt" "$R/usr/share/doc/lintune-agent/"
finish lintune-agent

# lintune-companion: the application in the tray, and the units of the
# agent's service that answers it. For workstations only.
stage lintune-companion all "LinTune desktop companion
 Shows people that their computer is managed and healthy, says when it
 needs a restart and lets them choose the moment within the limit, and
 offers the applications their organisation makes available on it. It
 holds no privilege and speaks only to the LinTune agent on the computer." \
    "lintune-agent (= $VERSION), adduser, python3 (>= 3.10), python3-gi, gir1.2-gtk-4.0, gir1.2-adw-1 (>= 1.5)"
echo "Recommends: gnome-shell-extension-appindicator, pamu2fcfg, gnome-remote-desktop, openssl" >> "$WORK/lintune-companion/DEBIAN/control"
R=$WORK/lintune-companion
C=$REPO/desktop/companion
install -D -m 0755 "$C/lintune-companion" "$R/usr/bin/lintune-companion"
for f in "$C"/lintune_companion/*.py; do install -D -m 0644 "$f" "$R/usr/lib/lintune-companion/lintune_companion/$(basename "$f")"; done
sed -i "s/^VERSION = .*/VERSION = \"$VERSION\"/" "$R/usr/lib/lintune-companion/lintune_companion/__init__.py"
install -D -m 0644 "$C/data/io.lintune.Companion.desktop" "$R/usr/share/applications/io.lintune.Companion.desktop"
install -D -m 0644 "$C/data/io.lintune.Companion-autostart.desktop" "$R/etc/xdg/autostart/io.lintune.Companion-autostart.desktop"
install -D -m 0644 "$C/data/io.lintune.Companion.svg" "$R/usr/share/icons/hicolor/scalable/apps/io.lintune.Companion.svg"
for i in io.lintune.Companion-symbolic io.lintune.Companion-attention-symbolic; do
    install -D -m 0644 "$C/data/$i.svg" "$R/usr/share/icons/hicolor/symbolic/apps/$i.svg"
done
for u in lintune-companion.socket lintune-companion.service; do install -D -m 0644 "$REPO/packaging/systemd/$u" "$R/usr/lib/systemd/system/$u"; done
install -D -m 0644 "$REPO/packaging/systemd/user/lintune-session.service" "$R/usr/lib/systemd/user/lintune-session.service"
cp "$REPO/LICENSES/Apache-2.0.txt" "$R/usr/share/doc/lintune-companion/"
finish lintune-companion

# lintune-signer
stage lintune-signer "$ARCH" "LinTune signing service
 Holds the tenants' online signing keys and the transport certificate
 authority key, and signs manifests and certificates for the LinTune server." "adduser"
R=$WORK/lintune-signer
install -D -m 0755 "$WORK/bin/lintune-signer" "$R/usr/sbin/lintune-signer"
install -D -m 0644 "$REPO/packaging/systemd/lintune-signer.service" "$R/usr/lib/systemd/system/lintune-signer.service"
finish lintune-signer

# lintune-relay
stage lintune-relay "$ARCH" "LinTune support relay
 Joins a managed system's outbound connection to a sysadmin's for a remote
 support session the signing service has granted. It holds no credential
 that can open a session, and cannot read what passes." "adduser"
R=$WORK/lintune-relay
install -D -m 0755 "$WORK/bin/lintune-relay" "$R/usr/sbin/lintune-relay"
install -D -m 0644 "$REPO/packaging/systemd/lintune-relay.service" "$R/usr/lib/systemd/system/lintune-relay.service"
install -D -m 0644 "$REPO/packaging/config/relay.json.example" "$R/usr/share/doc/lintune-relay/relay.json.example"
finish lintune-relay

# lintune-recorder
stage lintune-recorder "$ARCH" "LinTune session recorder
 Receives what is done through sudo on the systems whose group is recorded,
 as it happens: sudo's own log server, on the loopback address, behind a gate
 that admits only systems with a certificate from LinTune's authority.
 Install it beside the LinTune server, whose worker takes finished sessions
 in." "adduser, sudo (>= 1.9)"
R=$WORK/lintune-recorder
install -D -m 0755 "$WORK/bin/lintune-recorder" "$R/usr/sbin/lintune-recorder"
install -D -m 0644 "$REPO/packaging/systemd/lintune-recorder.service" "$R/usr/lib/systemd/system/lintune-recorder.service"
install -D -m 0644 "$REPO/packaging/systemd/lintune-recorder-logsrvd.service" "$R/usr/lib/systemd/system/lintune-recorder-logsrvd.service"
install -D -m 0644 "$REPO/packaging/config/sudo_logsrvd.conf.example" "$R/usr/share/lintune-recorder/sudo_logsrvd.conf.example"
install -D -m 0644 "$REPO/packaging/config/recorder-gate.json.example" "$R/usr/share/lintune-recorder/gate.json.example"
finish lintune-recorder

# lintune-keytools
stage lintune-keytools "$ARCH" "LinTune offline key ceremony tool
 Creates and splits the LinTune root keys, endorses online keys, and issues
 the transport certificate authority and trust statement. For use on a
 machine that is never connected to a network." ""
sed -i '/^Depends: $/d' "$WORK/lintune-keytools/DEBIAN/control"
install -D -m 0755 "$WORK/bin/lintune-rootkey" "$WORK/lintune-keytools/usr/bin/lintune-rootkey"
finish lintune-keytools

# lintune-server
stage lintune-server all "LinTune server: console, agent API and worker
 The LinTune control plane, written in PHP for Apache with MySQL and
 Valkey. Each part runs under its own account with its own database
 credentials." "adduser, apache2, libapache2-mod-php, php-cli, php-mysql, php-curl, php-mbstring, xz-utils"
echo "Recommends: mysql-server, valkey-server, lintune-signer, gnupg, mysql-client" >> "$WORK/lintune-server/DEBIAN/control"
R=$WORK/lintune-server
mkdir -p "$R/usr/share/lintune"
# Only files under version control (or new and not ignored), never local caches.
(cd "$REPO" && git ls-files -z --cached --others --exclude-standard server \
    | grep -zv -e '^server/tests/' -e '^server/phpunit.xml$' -e '^server/composer\.' -e '^server/.gitignore$' \
    | sort -z | xargs -0 -I{} install -D -m 0644 {} "$R/usr/share/lintune/{}")
chmod 0755 "$R"/usr/share/lintune/server/bin/* "$R/usr/share/lintune/server/resources/lintune-bootstrap"
# The settings catalogue the agent and signer are built with, for the console's forms.
install -D -m 0644 "$REPO/core/catalogue/settings.json" "$R/usr/share/lintune/server/data/settings.json"
install -D -m 0644 "$REPO/core/catalogue/standards.json" "$R/usr/share/lintune/server/data/standards.json"
install -D -m 0644 "$REPO/core/catalogue/applications.json" "$R/usr/share/lintune/server/data/applications.json"
install -D -m 0644 "$REPO/core/catalogue/roles.json" "$R/usr/share/lintune/server/data/roles.json"
for f in lintune-common.conf lintune-agent.conf lintune-console.conf lintune-portal.conf setup-instances.sh; do install -D -m 0644 "$REPO/packaging/apache/$f" "$R/usr/share/lintune/apache/$f"; done
chmod 0755 "$R/usr/share/lintune/apache/setup-instances.sh"
for f in grants.sql.in grants-app.sql; do install -D -m 0644 "$REPO/packaging/mysql/$f" "$R/usr/share/lintune/mysql/$f"; done
for f in "$REPO"/packaging/config/*.php; do install -D -m 0644 "$f" "$R/usr/share/lintune/config/$(basename "$f")"; done
for u in lintune-worker.service lintune-backup.service lintune-backup.timer lintune-restore-drill.service lintune-restore-drill.timer lintune-advisories.service lintune-advisories.timer; do
    install -D -m 0644 "$REPO/packaging/systemd/$u" "$R/usr/lib/systemd/system/$u"
done
install -D -m 0755 "$REPO/packaging/nagios/check_lintune" "$R/usr/lib/nagios/plugins/check_lintune"
cp "$REPO/NOTICE" "$R/usr/share/doc/lintune-server/"
finish lintune-server

(cd "$OUT" && sha256sum lintune-*_"$VERSION"_*.deb | tee SHA256SUMS)

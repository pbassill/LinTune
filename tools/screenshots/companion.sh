#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Screenshots of the desktop companion. It runs the real companion service
# from the agent over a made-up computer's state, and the real application
# against it, drawn by GTK's Broadway backend into a browser.
#
#   tools/screenshots/companion.sh AGENT_BINARY OUTPUT_DIR [USER]
#
# USER is an existing account with a UID of 1000 or more (default: the
# account with UID 1000), as the service answers only people. PYTHON names
# the interpreter with PyGObject, if not /usr/bin/python3.
set -euo pipefail
AGENT=$(realpath "$1"); OUT=$(realpath "$2"); WHO=${3:-$(getent passwd 1000 | cut -d: -f1)}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
ROOT=$(mktemp -d); chmod 0755 "$ROOT"; trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$ROOT"' EXIT
S=$ROOT/var/lib/lintune
mkdir -p "$S/status" "$S/companion" "$S/companion-in" "$ROOT/home" "$ROOT/run"
NOW=$(date -u +%s)
iso() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ; }
cat > "$S/status/fetcher.json" <<JSON
{"system_id":"x","tenant":"Acme Engineering","server_status":"active","last_heartbeat":"$(iso $((NOW-40)))","agent_version":"0.20.0"}
JSON
cat > "$S/status/restart.json" <<JSON
{"needed":true,"since":"$(iso $((NOW-20*3600)))","due":"$(iso $((NOW+52*3600)))","class":"workstation"}
JSON
cat > "$S/companion-in/offers.json" <<JSON
{"fetched_at":"$(iso $((NOW-60)))","offers":{"$WHO":[
 {"id":"6f1c2a10-0000-4000-8000-000000000001","name":"GIMP","publisher":"The GIMP Team","description":"Edit photographs and images","kind":"deb"},
 {"id":"6f1c2a10-0000-4000-8000-000000000002","name":"Inkscape","publisher":"Inkscape Project","description":"Vector drawing and diagrams","kind":"deb","state":"installed"},
 {"id":"6f1c2a10-0000-4000-8000-000000000003","name":"Krita","publisher":"KDE","description":"Painting and illustration","kind":"deb"},
 {"id":"6f1c2a10-0000-4000-8000-000000000004","name":"Shotwell","publisher":"The GNOME Project","description":"Organise and share photographs","kind":"deb"}]}}
JSON
cat > "$S/companion-in/people.json" <<JSON
{"fetched_at":"$(iso $((NOW-60)))","portal":"https://portal.acme.example","help":{"$WHO":[
 {"id":"bbbbbbbbbbbbbbbbbbbbbbbb","topic":"device","message":"My new USB headset is not recognised. It works on my laptop at home.","status":"answered","reply":"Thanks for asking. Plug it into one of the ports on the left: the right-hand one is for charging only. If it still is not found, reply here and we will look with you.","replied_by":"Sam Okafor","created_at":"$(iso $((NOW-5400)))","replied_at":"$(iso $((NOW-1500)))"},
 {"id":"cccccccccccccccccccccccc","topic":"software","message":"Could I have the newer version of the statistics package for the quarterly report?","status":"open","created_at":"$(iso $((NOW-600)))"}]},
 "keys":{"$WHO":[{"id":"dddddddddddddddddddddddd","code":"KT7PMC","state":"pending","created_at":"$(iso $((NOW-300)))","expires_at":"$(iso $((NOW+6900)))"}]}}
JSON
cat > "$S/companion/outbox.json" <<JSON
[{"id":"aaaaaaaaaaaaaaaaaaaaaaaa","user":"$WHO","kind":"install","application_id":"6f1c2a10-0000-4000-8000-000000000003","at":"$(iso $((NOW-20)))"}]
JSON

chown -R "$WHO" "$ROOT"
H=$ROOT/home; SOCK=$ROOT/c.sock
# A host name of its own, as a managed workstation would have.
unshare --uts sh -c "hostname ws-dux-014 && exec runuser -u '$WHO' -- env LINTUNE_ROOT='$ROOT' '$AGENT' companion -socket '$SOCK'" & sleep 1
chmod 0700 "$ROOT/run"
runuser -u "$WHO" -- env XDG_RUNTIME_DIR="$ROOT/run" gtk4-broadwayd :7 & sleep 1
shot() { # NAME STYLE PAGE
    runuser -u "$WHO" -- mkdir -p "$H/.config/lintune-companion"
    echo "{\"style\": \"$2\"}" | runuser -u "$WHO" -- tee "$H/.config/lintune-companion/settings.json" >/dev/null
    runuser -u "$WHO" -- env HOME="$H" XDG_RUNTIME_DIR="$ROOT/run" XDG_CONFIG_HOME="$H/.config" GDK_BACKEND=broadway BROADWAY_DISPLAY=:7 \
        LINTUNE_COMPANION_SOCKET="$SOCK" TZ=Europe/London \
        dbus-run-session -- ${PYTHON:-/usr/bin/python3} -c "
import sys; sys.path.insert(0, '$REPO/desktop/companion')
from gi.repository import GLib
from lintune_companion import app
c = app.Companion()
# Broadway leaves the font resolution unset, which a desktop never does.
from gi.repository import Gtk
c.connect('startup', lambda *_: Gtk.Settings.get_default().set_property('gtk-xft-dpi', 96 * 1024))
def go():
    if c.window is None: return True
    c.window.maximize(); c.window.stack.set_visible_child_name('$3'); return False
GLib.timeout_add(300, go)
GLib.timeout_add_seconds(9, c.quit)
c.run(['lintune-companion'])" & sleep 4
    python3 - "$OUT/$1.png" <<'PY'
import sys
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(viewport={'width': 760, 'height': 700}); pg.goto('http://127.0.0.1:8087/')
    pg.wait_for_timeout(2500); pg.screenshot(path=sys.argv[1]); b.close()
PY
    wait $! 2>/dev/null || true
    echo "captured $1"
}
shot companion-computer system overview
shot companion-applications system apps
shot companion-computer-terminal terminal overview
shot companion-help system help
# Someone from IT asks to see the person's screen.
cat > "$S/companion-in/support-0190f1a2-3b4c-7d5e-8f60-0000000000d1.json" <<JSON
{"session":"0190f1a2-3b4c-7d5e-8f60-0000000000d1","admin":"sam.okafor","reason":"Your USB headset: checking the sound settings with you","user":"$WHO","asked_at":"$(iso $((NOW-20)))","not_after":"$(iso $((NOW+3600)))"}
JSON
shot companion-support system overview

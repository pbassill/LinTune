#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Smoke test of the website: serves it with PHP's built-in server against a
# scratch database, and goes through joining, confirming and leaving the
# mailing list, and the refusals on the way.
# Needs: php-cli php-mysql curl, and a local MySQL that `sudo mysql` reaches,
# or the command in LINTUNE_SQL.
# Usage: website/tests/smoke.sh   (it drops and recreates lintune_site and its account)

set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'kill $SRV 2>/dev/null || true; [ -n "${KEEP:-}" ] || rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok() { echo "PASS $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL+1)); }
expect() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

SQL=${LINTUNE_SQL:-sudo mysql}; [ -z "${LINTUNE_SQL:-}" ] && [ "$(id -u)" = 0 ] && SQL=mysql
$SQL -e "DROP DATABASE IF EXISTS lintune_site; DROP USER IF EXISTS 'lintune_site'@'localhost'"
$SQL < "$HERE/sql/schema.sql"
sed 's/CHANGE-ME/smoke-test-pw-1/' "$HERE/sql/grants.sql" | $SQL
mkdir "$T/mail"
sed -e "s/'password' => 'CHANGE-ME'/'password' => 'smoke-test-pw-1'/" -e "s/CHANGE-ME-TO-64-HEX-CHARACTERS/$(openssl rand -hex 32)/" \
    -e "s#'transport' => 'sendmail'#'transport' => 'file:$T/mail'#" -e "s#https://www.lintune.com#http://localhost:8098#" \
    "$HERE/config/config.example.php" > "$T/config.php"
cat > "$T/router.php" <<PHP
<?php
\$p = parse_url(\$_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (\$p !== '/' && is_file('$HERE/public' . \$p)) { return false; }
require '$HERE/public/index.php';
PHP
LINTUNE_SITE_CONFIG="$T/config.php" php -S 127.0.0.1:8098 -t "$HERE/public" "$T/router.php" > "$T/server.log" 2>&1 & SRV=$!
for i in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:8098/ && break; sleep 0.2; done
B=http://localhost:8098
J="$T/jar"
q() { $SQL -N lintune_site -e "$1"; }

expect "the home page is served with a strict content security policy" "curl -sfi $B/ | grep -qi \"^content-security-policy: default-src 'none'\""
expect "an unknown page is a 404" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' $B/nothing-here)\" = 404 ]"
TOKEN=$(curl -s -c "$J" $B/ | grep -o 'name="token" value="[^"]*"' | cut -d'"' -f4)
expect "a form posted at once is refused" "[ \"\$(curl -s -b $J -o /dev/null -w '%{http_code}' -d \"token=$TOKEN&email=a@example.org&interest=both&consent=yes\" $B/join)\" = 400 ]"
sleep 3.2
expect "a form without the cookie is refused" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -d \"token=$TOKEN&email=a@example.org&interest=both&consent=yes\" $B/join)\" = 400 ]"
expect "a form a script filled in is refused" "[ \"\$(curl -s -b $J -o /dev/null -w '%{http_code}' -d \"token=$TOKEN&website=x&email=a@example.org&interest=both&consent=yes\" $B/join)\" = 400 ]"
expect "an address that is not one is refused" "curl -s -b $J -d \"token=$TOKEN&email=not-an-address&interest=both&consent=yes\" $B/join | grep -q 'Enter an email address'"
expect "joining without agreeing is refused" "curl -s -b $J -d \"token=$TOKEN&email=a@example.org&interest=both\" $B/join | grep -q 'Tick the box'"
expect "joining sends the visitor to check their inbox" "[ \"\$(curl -s -b $J -o /dev/null -w '%{redirect_url}' -d \"token=$TOKEN&email=Reader@Example.ORG&interest=cloud&consent=yes\" $B/join)\" = $B/joined ]"
expect "the address is held as pending, with only a hash of the link" "[ \"\$(q \"select concat(email,' ',state,' ',length(confirm_hash)) from subscribers\")\" = 'Reader@example.org pending 64' ]"
CONFIRM=$(grep -ho 'confirm?t=[A-Za-z0-9_-]*' "$T"/mail/*.eml | head -1 | cut -d= -f2)
expect "following the link shows a button and changes nothing" "curl -s \"$B/confirm?t=$CONFIRM\" | grep -q 'Confirm my address' && [ \"\$(q 'select state from subscribers')\" = pending ]"
expect "confirming puts the address on the list" "curl -s -d \"t=$CONFIRM\" $B/confirm | grep -q 'You are on the list' && [ \"\$(q 'select state from subscribers')\" = confirmed ]"
expect "a link works once" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -d \"t=$CONFIRM\" $B/confirm)\" = 410 ]"
N=$(ls "$T/mail" | wc -l)
expect "joining again with a confirmed address sends nothing" "curl -s -b $J -o /dev/null -d \"token=$TOKEN&email=reader@example.org&interest=both&consent=yes\" $B/join && [ \"\$(ls $T/mail | wc -l)\" = $N ]"
LEAVE=$(grep -h '^List-Unsubscribe: <' "$T"/mail/*.eml | head -1 | sed 's/^List-Unsubscribe: <\(.*\)>.*/\1/' | tr -d '\r')
expect "the welcome offers one-click leaving" "[ -n \"$LEAVE\" ] && grep -q 'List-Unsubscribe-Post: List-Unsubscribe=One-Click' $T/mail/*.eml"
expect "a forged link to leave is refused" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -d 't=1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' $B/leave)\" = 404 ]"
expect "leaving in one click deletes the address" "curl -s -d 'List-Unsubscribe=One-Click' \"$LEAVE\" | grep -q 'You have left the list' && [ \"\$(q 'select count(*) from subscribers')\" = 0 ]"
for i in 1 2 3 4 5 6; do curl -s -b $J -o /dev/null -d "token=$TOKEN&email=r$i@example.org&interest=self&consent=yes" $B/join; done
expect "a sixth request in an hour from one address is limited" "[ \"\$(curl -s -b $J -o /dev/null -w '%{http_code}' -d \"token=$TOKEN&email=r9@example.org&interest=self&consent=yes\" $B/join)\" = 429 ]"
expect "the daily tidy runs" "LINTUNE_SITE_CONFIG=$T/config.php php $HERE/bin/prune.php | grep -q '^deleted'"
expect "nothing went wrong in the server" "! grep -qi 'fatal\|warning\|lintune-website:' $T/server.log"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]

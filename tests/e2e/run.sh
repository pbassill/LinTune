#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end test of LinTune: key ceremony, signing service, server, console
# and a real agent, on one throwaway Ubuntu machine or container. It needs
# root, and it replaces any existing "lintune" database and LinTune Apache
# configuration, so never run it on a machine that matters.
#
# Requires: apache2 libapache2-mod-php php-mysql php-curl php-mbstring mysql-server
#           valkey-server golang-go python3 jq curl openssl
# Usage:    sudo tests/e2e/run.sh

set -euo pipefail
REPO=$(cd "$(dirname "$0")/../.." && pwd)
W=${LINTUNE_E2E_DIR:-/tmp/lintune-e2e}
BIN=$W/bin
PASS=0; FAIL=0
ok()   { echo "PASS $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL $1"; FAIL=$((FAIL+1)); }
expect() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
rm -rf "$W"; mkdir -p "$W/run" "$BIN"; chmod 755 "$W"

echo "== build"
(cd "$REPO/core" && go vet ./... && go test ./... >/dev/null && go build -trimpath -o "$BIN/" ./cmd/...)

echo "== services"
mkdir -p /run/mysqld && chown mysql:mysql /run/mysqld && chmod 755 /run/mysqld
pgrep -x mysqld >/dev/null || { mysqld_safe >/dev/null 2>&1 & for i in $(seq 30); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done; }
valkey-cli -s "$W/valkey.sock" shutdown nosave >/dev/null 2>&1 || true
valkey-server --port 0 --unixsocket "$W/valkey.sock" --unixsocketperm 770 --daemonize yes --save '' --appendonly no >/dev/null
sleep 0.5; chgrp www-data "$W/valkey.sock"
pkill -f "lintune-signer -config $W" 2>/dev/null || true

echo "== key ceremony"
cd "$W"; RK=$BIN/lintune-rootkey
$RK init -out ceremony -custodians 3 -threshold 2 -name alice -name bob -name carol >/dev/null
mkdir signer tls
PUB=$($RK online-key -out signer/online-acme.key | awk '/public key/ {print $NF}')
$RK endorse -roots ceremony/roots.json -root active -online-pub "$PUB" -tenant acme -days 90 \
    -share ceremony/shares/active-alice.share -share ceremony/shares/active-carol.share -out signer/keycert-acme.json >/dev/null
expect "endorsement refused with too few shares" \
    "! $RK endorse -roots ceremony/roots.json -root active -online-pub $PUB -tenant acme -days 90 -share ceremony/shares/active-bob.share -out signer/x.json >/dev/null 2>&1"
$RK ca-init -out signer >/dev/null
$RK server-cert -ca-cert signer/ca.pem -ca-key signer/ca.key -name localhost -out tls >/dev/null
$RK trust-statement -roots ceremony/roots.json -ca-cert signer/ca.pem -name localhost \
    -share ceremony/shares/active-bob.share -share ceremony/shares/active-alice.share -out signer/trust.json >/dev/null
FP=$(jq -r 'if type=="array" then . else .roots end | .[] | select(.role=="active") | .fingerprint' ceremony/roots.json)

echo "== signing service"
cat > signer/signer.json <<JSON
{"socket": "$W/run/signer.sock", "socket_group": "www-data", "roots": "$W/ceremony/roots.json",
 "trust_statement": "$W/signer/trust.json", "ca_cert": "$W/signer/ca.pem", "ca_key": "$W/signer/ca.key",
 "log": "$W/signer/signing.log", "client_cert_days": 30,
 "tenants": {"acme": {"online_key": "$W/signer/online-acme.key", "keycert": "$W/signer/keycert-acme.json"}}}
JSON
nohup "$BIN/lintune-signer" -config signer/signer.json > signer.out 2>&1 &
sleep 1; expect "signer listening" "[ -S $W/run/signer.sock ]"

echo "== database and server"
mysql -uroot -e "DROP DATABASE IF EXISTS lintune; DROP USER IF EXISTS 'lintune_migrate'@'localhost', 'lintune_console'@'localhost', 'lintune_agent'@'localhost', 'lintune_worker'@'localhost';"
PM=$(openssl rand -hex 24); PC=$(openssl rand -hex 24); PA=$(openssl rand -hex 24); PW=$(openssl rand -hex 24)
sed -e "s/@MIGRATE_PASSWORD@/$PM/" -e "s/@CONSOLE_PASSWORD@/$PC/" -e "s/@AGENT_PASSWORD@/$PA/" -e "s/@WORKER_PASSWORD@/$PW/" \
    "$REPO/packaging/mysql/grants.sql.in" | mysql -uroot
rm -rf /usr/share/lintune/server; mkdir -p /usr/share/lintune /etc/lintune/apache /etc/lintune/tls
cp -a "$REPO/server" /usr/share/lintune/server; rm -rf /usr/share/lintune/server/vendor
cp "$REPO/packaging/apache/lintune-common.conf" /etc/lintune/apache/
cp tls/server.pem /etc/lintune/tls/agent.pem; cp tls/server.key /etc/lintune/tls/agent.key; cp signer/ca.pem /etc/lintune/ca.pem
DSN='mysql:unix_socket=/run/mysqld/mysqld.sock;dbname=lintune;charset=utf8mb4'
cat > /etc/lintune/server.php <<PHP
<?php
return [
    'console_url' => 'https://localhost:8444', 'agent_url' => 'https://localhost:8443', 'default_tenant' => 'acme',
    'db' => [
        'console' => ['dsn' => '$DSN', 'user' => 'lintune_console', 'password' => '$PC'],
        'agent'   => ['dsn' => '$DSN', 'user' => 'lintune_agent',   'password' => '$PA'],
        'worker'  => ['dsn' => '$DSN', 'user' => 'lintune_worker',  'password' => '$PW'],
        'migrate' => ['dsn' => '$DSN', 'user' => 'lintune_migrate', 'password' => '$PM'],
    ],
    'valkey' => ['socket' => '$W/valkey.sock', 'prefix' => 'lt:'],
    'signer_socket' => '$W/run/signer.sock',
    'secret_box_key' => '$(php -r 'echo base64_encode(random_bytes(32));')',
    'root_fingerprint' => '$FP',
    'session_idle' => 1800, 'session_absolute' => 28800, 'trusted_proxies' => [],
];
PHP
chown root:www-data /etc/lintune/server.php; chmod 0640 /etc/lintune/server.php
sed -i "s#\"/usr/share/lintune/server:/etc/lintune:/run/lintune:/run/valkey:/tmp\"#\"/usr/share/lintune/server:/etc/lintune:$W:/tmp\"#" /etc/lintune/apache/lintune-common.conf
sed -e 's/\*:443/*:8443/' -e 's/ServerName agent.lintune.example.org/ServerName localhost/' "$REPO/packaging/apache/lintune-agent.conf" > /etc/apache2/sites-available/lintune-agent.conf
sed -e 's/\*:443/*:8444/' -e 's/ServerName lintune.example.org/ServerName localhost/' -e 's#tls/console#tls/agent#g' "$REPO/packaging/apache/lintune-console.conf" > /etc/apache2/sites-available/lintune-console.conf
grep -q "Listen 8443" /etc/apache2/ports.conf || printf 'Listen 8443\nListen 8444\n' >> /etc/apache2/ports.conf
a2dismod -q mpm_event >/dev/null 2>&1 || true; a2enmod -q mpm_prefork php8.3 ssl headers >/dev/null; a2ensite -q lintune-agent lintune-console >/dev/null
export LINTUNE_CONFIG=/etc/lintune/server.php
SRV=/usr/share/lintune/server
php $SRV/bin/lintune-migrate >/dev/null
mysql -uroot < "$REPO/packaging/mysql/grants-app.sql"
for f in /var/log/apache2/lintune-*error.log; do [ -f "$f" ] && : > "$f"; done
apache2ctl -k restart 2>/dev/null || apache2ctl start 2>/dev/null; sleep 1
expect "health check reports every dependency" "curl -sk https://localhost:8444/api/v1/health | jq -e '.status==\"ok\"' >/dev/null"
expect "audit record is append-only for the console account" \
    "! mysql -ulintune_console -p$PC lintune -e 'DELETE FROM audit_log' 2>/dev/null"
php $SRV/bin/lintune-admin create-tenant acme "Acme Test Ltd" >/dev/null
LINTUNE_ADMIN_PASSWORD='correct horse battery staple' php $SRV/bin/lintune-admin create-admin acme peter peter@example.org global_admin "Peter Bassill" >/dev/null

echo "== console"
python3 -I "$REPO/tests/e2e/drive.py" setup "$W" && PASS=$((PASS+1)) || FAIL=$((FAIL+1))
TOKEN=$(jq -r .token state.json)

echo "== enrolment"
A=$W/agent; mkdir -p "$A"; export LINTUNE_ROOT=$A
BADFP=$(python3 -c "import base64,json,sys;t=sys.argv[1][4:];d=json.loads(base64.urlsafe_b64decode(t+'='*(-len(t)%4)));d['f']='00'*32;print('lt1.'+base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip('='))" "$TOKEN")
expect "agent refuses a server that does not hold the token's root" "! $BIN/lintune-agent enrol -token '$BADFP' >/dev/null 2>&1"
expect "agent refuses a plain-HTTP token" "! $BIN/lintune-agent enrol -token 'lt1.eyJ1IjoiaHR0cDovL2xvY2FsaG9zdCIsImYiOiIwMCIsInMiOiJ4In0' >/dev/null 2>&1"
expect "agent enrols" "$BIN/lintune-agent enrol -token '$TOKEN' >/dev/null"
SID=$(jq -r .system_id "$A/etc/lintune/agent.json")
expect "system waits for approval" "[ \"\$(mysql -uroot -N lintune -e \"select status from systems where id='$SID'\")\" = pending ]"
expect "fetcher runs while pending" "$BIN/lintune-agent fetcher-once"
CERT="--cacert $W/signer/ca.pem --cert $A/var/lib/lintune/fetcher/cert.pem --key $A/var/lib/lintune/fetcher/key.pem"
expect "pending system is not given a manifest" "curl -s $CERT https://localhost:8443/agent/v1/manifest | grep -q 'not been approved'"

echo "== approval and first manifest"
python3 -I "$REPO/tests/e2e/drive.py" approve "$SID" "$W" && PASS=$((PASS+1)) || FAIL=$((FAIL+1))
php $SRV/bin/lintune-worker --once >/dev/null
expect "fetcher downloads and verifies the manifest" "$BIN/lintune-agent fetcher-once && [ -f $A/var/lib/lintune/spool/manifest.json ]"
expect "applier verifies and applies it" "$BIN/lintune-agent applier-once && jq -e '.status==\"applied\"' $A/var/lib/lintune/results/result-00000000000000000001.json >/dev/null"
$BIN/lintune-agent fetcher-once
expect "result and inventory reach the server" \
    "[ \"\$(mysql -uroot -N lintune -e \"select concat(reported_generation, last_inventory_at is not null, (select count(*)>100 from system_packages where system_id='$SID')) from systems where id='$SID'\")\" = 111 ]"

echo "== attacks on the agent"
expect "no client certificate is refused" "curl -s --cacert $W/signer/ca.pem https://localhost:8443/agent/v1/heartbeat | grep -q 'certificate is required'"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout rogue.key -out rogue.pem -subj "/CN=$SID" -days 1 2>/dev/null
expect "certificate from another authority is refused" "! curl -sf --cacert $W/signer/ca.pem --cert rogue.pem --key rogue.key https://localhost:8443/agent/v1/heartbeat >/dev/null 2>&1"
cp "$A/var/lib/lintune/spool/manifest.json" good.json
python3 - "$A/var/lib/lintune/spool/manifest.json" <<'PY'
import base64, json, sys
sm = json.load(open(sys.argv[1])); m = json.loads(base64.b64decode(sm['manifest']['payload']))
m['generation'] = 2; m['resources'] = [{'kind': 'package', 'id': 'evil', 'spec': {'name': 'netcat-openbsd'}}]
sm['manifest']['payload'] = base64.b64encode(json.dumps(m).encode()).decode()
json.dump(sm, open(sys.argv[1], 'w'))
PY
$BIN/lintune-agent applier-once 2>/dev/null || true
expect "applier refuses a tampered manifest and says so" \
    "[ ! -f $A/var/lib/lintune/results/result-00000000000000000002.json ] && jq -e '.last_rejection | test(\"signature\")' $A/var/lib/lintune/results/applier-status.json >/dev/null"
cp good.json "$A/var/lib/lintune/spool/manifest.json"
expect "signer refuses a manifest carrying resources" \
    "curl -s --unix-socket $W/run/signer.sock -X POST http://s/v1/manifest -d '{\"manifest\":{\"type\":\"lintune.manifest.v1\",\"tenant\":\"acme\",\"system_id\":\"$SID\",\"generation\":9,\"issued_at\":\"$(date -u +%FT%TZ)\",\"not_after\":\"$(date -u -d '+1 day' +%FT%TZ)\",\"resources\":[{\"kind\":\"package\",\"id\":\"x\",\"spec\":{}}]}}' | grep -qi resource"
mkdir -p "$W/agent2" "$W/agent3"
expect "spent token is refused" "LINTUNE_ROOT=$W/agent2 $BIN/lintune-agent enrol -token '$TOKEN' >/dev/null && ! LINTUNE_ROOT=$W/agent3 $BIN/lintune-agent enrol -token '$TOKEN' >/dev/null 2>&1"

echo "== console pages, retirement and the audit record"
python3 -I "$REPO/tests/e2e/drive.py" pages "$SID" "$W" && PASS=$((PASS+1)) || FAIL=$((FAIL+1))
python3 -I "$REPO/tests/e2e/drive.py" retire "$SID" "$W" && PASS=$((PASS+1)) || FAIL=$((FAIL+1))
expect "retired system is refused" "! $BIN/lintune-agent fetcher-once 2>/dev/null"
expect "audit chain verifies" "php $SRV/bin/lintune-admin verify-audit >/dev/null"
mysql -uroot lintune -e "UPDATE audit_log SET actor_name='someone else' WHERE seq=3"
expect "altered audit record is detected" "! php $SRV/bin/lintune-admin verify-audit >/dev/null"
expect "no PHP warnings were logged" "! grep -hiE 'PHP (Warning|Notice|Deprecated|Fatal)' /var/log/apache2/lintune-*error.log"

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]

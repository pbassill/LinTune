#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end test of LinTune, from source to an enrolled, managed system, on
# one throwaway Ubuntu machine or container. It builds the Debian packages,
# publishes a signed repository, installs the server and signing service from
# the packages, runs the key ceremony, runs the agent API and console as two
# Apache instances under separate accounts, drives the console as a browser
# would, installs the agent from the repository with lintune-bootstrap, and
# then attacks what it has built.
#
# It needs root, and it removes any existing LinTune installation, database
# and configuration, so never run it on a machine that matters.
#
# Requires: apache2 libapache2-mod-php php-cli php-mysql php-curl php-mbstring
#           mysql-server valkey-server golang-go apt-utils gnupg python3-yaml
#           jq curl openssl git
# Usage:    sudo tests/e2e/run.sh

set -euo pipefail
REPO=$(cd "$(dirname "$0")/../.." && pwd)
W=${LINTUNE_E2E_DIR:-/tmp/lintune-e2e}
PASS=0; FAIL=0
ok()   { echo "PASS $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL $1"; FAIL=$((FAIL+1)); }
expect() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
drive() { if python3 -I "$REPO/tests/e2e/drive.py" "$@"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); fi; }
q() { mysql -uroot -N lintune -e "$1"; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }

echo "== clean slate"
for i in lintune-agent lintune-console; do APACHE_CONFDIR=/etc/apache2-$i apache2ctl stop >/dev/null 2>&1 || true; done
apache2ctl stop >/dev/null 2>&1 || true
pkill -f lintune-signer 2>/dev/null || true; pkill -f smtp_sink.py 2>/dev/null || true
valkey-cli -s /run/valkey/valkey-server.sock shutdown nosave >/dev/null 2>&1 || true
dpkg --purge lintune-agent lintune-server lintune-signer lintune-keytools >/dev/null 2>&1 || true
rm -rf "$W" /etc/lintune /var/lib/lintune /var/lib/lintune-signer /etc/apache2-lintune-* /var/log/apache2-lintune-* \
       /etc/apt/sources.list.d/lintune.sources /etc/apt/apt.conf.d/60lintune /usr/share/keyrings/lintune-archive-keyring.gpg
rm -f /etc/apache2/sites-enabled/lintune-* /etc/apache2/sites-available/lintune-*; sed -i '/^Listen 844[34]$/d' /etc/apache2/ports.conf
mkdir -p "$W"; chmod 755 "$W"

echo "== build packages"
(cd "$REPO/core" && go vet ./... && go test ./... >/dev/null)
"$REPO/packaging/deb/build.sh" "$W/dist" >/dev/null
"$REPO/packaging/deb/build.sh" "$W/dist2" >/dev/null
expect "packages are reproducible" "diff -q $W/dist/SHA256SUMS $W/dist2/SHA256SUMS >/dev/null"

echo "== signed repository"
export GNUPGHOME=$W/gnupg; install -d -m 0700 "$GNUPGHOME"
gpg --batch --quiet --no-tty --passphrase '' --quick-gen-key "LinTune Test Archive Key <e2e@example.org>" ed25519 sign 1d 2>/dev/null
KEYID=$(gpg --list-keys 2>/dev/null --with-colons | awk -F: '/^fpr/ {print $10; exit}')
"$REPO/packaging/deb/publish-repo.sh" "$W/dist" /var/lib/lintune/repo "$KEYID" >/dev/null
expect "repository release is signed" "gpgv --keyring /var/lib/lintune/repo/lintune-archive-keyring.gpg /var/lib/lintune/repo/dists/stable/InRelease 2>/dev/null"

echo "== install server packages"
dpkg -i "$W"/dist/lintune-server_*.deb "$W"/dist/lintune-signer_*.deb "$W"/dist/lintune-keytools_*.deb >/dev/null
expect "accounts created for each part" "id lintune-console && id lintune-agentapi && id lintune-worker && id lintune-signer"
expect "console cannot ask the signer for anything" "! id -nG lintune-console | grep -qw lintune-signclients"
expect "agent API and worker can" "id -nG lintune-agentapi | grep -qw lintune-signclients && id -nG lintune-worker | grep -qw lintune-signclients"

echo "== services"
mkdir -p /run/mysqld && chown mysql:mysql /run/mysqld && chmod 755 /run/mysqld
pgrep -x mysqld >/dev/null || { mysqld_safe >/dev/null 2>&1 & for i in $(seq 30); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done; }
install -d -m 0755 -o valkey -g valkey /run/valkey
valkey-server --port 0 --unixsocket /run/valkey/valkey-server.sock --unixsocketperm 770 --daemonize yes --save '' --appendonly no >/dev/null
sleep 0.5; chgrp valkey /run/valkey/valkey-server.sock

echo "== key ceremony"
cd "$W"; RK=/usr/bin/lintune-rootkey
$RK init -out ceremony -custodians 3 -threshold 2 -name alice -name bob -name carol >/dev/null
mkdir tls
S=/etc/lintune/signer
PUB=$($RK online-key -out $S/online-acme.key | awk '/public key/ {print $NF}')
$RK endorse -roots ceremony/roots.json -root active -online-pub "$PUB" -tenant acme -days 90 \
    -share ceremony/shares/active-alice.share -share ceremony/shares/active-carol.share -out $S/keycert-acme.json >/dev/null
expect "endorsement refused with too few shares" \
    "! $RK endorse -roots ceremony/roots.json -root active -online-pub $PUB -tenant acme -days 90 -share ceremony/shares/active-bob.share -out $W/x.json >/dev/null 2>&1"
$RK ca-init -out $S >/dev/null
$RK server-cert -ca-cert $S/ca.pem -ca-key $S/ca.key -name localhost -out tls >/dev/null
$RK trust-statement -roots ceremony/roots.json -ca-cert $S/ca.pem -name localhost \
    -share ceremony/shares/active-bob.share -share ceremony/shares/active-alice.share -out $S/trust.json >/dev/null
cp ceremony/roots.json $S/roots.json
FP=$(jq -r 'if type=="array" then . else .roots end | .[] | select(.role=="active") | .fingerprint' ceremony/roots.json)

echo "== signing service"
cat > $S/signer.json <<JSON
{"socket": "/run/lintune/signer.sock", "socket_group": "lintune-signclients", "roots": "$S/roots.json",
 "trust_statement": "$S/trust.json", "ca_cert": "$S/ca.pem", "ca_key": "$S/ca.key",
 "log": "/var/lib/lintune-signer/signing.log", "client_cert_days": 30,
 "tenants": {"acme": {"online_key": "$S/online-acme.key", "keycert": "$S/keycert-acme.json"}}}
JSON
chown -R lintune-signer:lintune-signclients $S; chmod 0600 $S/*.key
install -d -m 0750 -o lintune-signer -g lintune-signclients /run/lintune
runuser -u lintune-signer -g lintune-signclients -- /usr/sbin/lintune-signer -config $S/signer.json > signer.out 2>&1 &
sleep 1; expect "signer listening, socket only for its clients" "[ \"\$(stat -c '%a %G' /run/lintune/signer.sock)\" = '660 lintune-signclients' ]"
expect "console account cannot reach the signer" "! runuser -u lintune-console -- curl -s --unix-socket /run/lintune/signer.sock http://s/v1/log/head >/dev/null 2>&1"

echo "== database and configuration"
mysql -uroot -e "DROP DATABASE IF EXISTS lintune; DROP USER IF EXISTS 'lintune_migrate'@'localhost', 'lintune_console'@'localhost', 'lintune_agent'@'localhost', 'lintune_worker'@'localhost';"
declare -A PW; for f in migrate console agent worker; do PW[$f]=$(openssl rand -hex 24); done
sed -e "s/@MIGRATE_PASSWORD@/${PW[migrate]}/" -e "s/@CONSOLE_PASSWORD@/${PW[console]}/" -e "s/@AGENT_PASSWORD@/${PW[agent]}/" -e "s/@WORKER_PASSWORD@/${PW[worker]}/" \
    /usr/share/lintune/mysql/grants.sql.in | mysql -uroot
cp /usr/share/lintune/config/*.php /etc/lintune/
sed -i -e "s#'https://lintune.example.org:8443'#'https://localhost:8444'#" -e "s#'https://agent.lintune.example.org'#'https://localhost:8443'#" \
       -e "s#'default_tenant' => ''#'default_tenant' => 'acme'#" -e "s#'root_fingerprint' => ''#'root_fingerprint' => '$FP'#" /etc/lintune/common.php
for f in console agent worker admin; do
    db=$f; [ $f = admin ] && db=migrate
    sed -i "s#'password' => ''#'password' => '${PW[$db]}'#" /etc/lintune/$f.php
done
sed -i "s#'secret_box_key' => ''#'secret_box_key' => '$(php -r 'echo base64_encode(random_bytes(32));')'#" /etc/lintune/console.php
NK=$(php -r 'echo base64_encode(random_bytes(32));')
sed -i "s#'notify_key' => ''#'notify_key' => '$NK'#" /etc/lintune/console.php /etc/lintune/worker.php
METRICS_TOKEN=$(openssl rand -hex 32); printf %s "$METRICS_TOKEN" > $W/metrics.token
sed -i "s#'metrics_token_sha256' => ''#'metrics_token_sha256' => '$(printf %s "$METRICS_TOKEN" | sha256sum | cut -d' ' -f1)'#" /etc/lintune/console.php
sed -i "s#'notifications' => \['from' => '', 'smtp_host' => '127.0.0.1', 'smtp_port' => 25\]#'notifications' => ['from' => 'lintune@example.org', 'smtp_host' => '127.0.0.1', 'smtp_port' => 2525]#" /etc/lintune/common.php
chown root:lintune-console /etc/lintune/console.php; chown root:lintune-agentapi /etc/lintune/agent.php; chown root:lintune-worker /etc/lintune/worker.php
chmod 0640 /etc/lintune/console.php /etc/lintune/agent.php /etc/lintune/worker.php; chmod 0600 /etc/lintune/admin.php
expect "the agent API account cannot read the console's credentials" "! runuser -u lintune-agentapi -- cat /etc/lintune/console.php >/dev/null 2>&1"
expect "the console account cannot read the agent API's credentials" "! runuser -u lintune-console -- cat /etc/lintune/agent.php >/dev/null 2>&1"
SRV=/usr/share/lintune/server
php $SRV/bin/lintune-migrate >/dev/null
mysql -uroot < /usr/share/lintune/mysql/grants-app.sql
expect "audit record is append-only for the console account" "! mysql -ulintune_console -p${PW[console]} lintune -e 'DELETE FROM audit_log' 2>/dev/null"

echo "== Apache instances"
install -d -m 0755 /etc/lintune/tls
cp tls/server.pem /etc/lintune/tls/agent.pem; cp tls/server.pem /etc/lintune/tls/console.pem
cp tls/server.key /etc/lintune/tls/agent.key; cp tls/server.key /etc/lintune/tls/console.key; chmod 0600 /etc/lintune/tls/*.key
cp $S/ca.pem /etc/lintune/ca.pem
LINTUNE_AGENT_PORT=8443 LINTUNE_CONSOLE_PORT=8444 /usr/share/lintune/apache/setup-instances.sh >/dev/null
sed -i 's/ServerName agent.lintune.example.org/ServerName localhost/' /etc/apache2-lintune-agent/sites-available/lintune-agent.conf
sed -i 's/ServerName lintune.example.org/ServerName localhost/' /etc/apache2-lintune-console/sites-available/lintune-console.conf
for i in lintune-agent lintune-console; do APACHE_CONFDIR=/etc/apache2-$i apache2ctl start; done; sleep 1
expect "agent API runs as its own account" "ps -o user:32= -C apache2 | sort -u | grep -qx lintune-agentapi"
expect "console runs as its own account" "ps -o user:32= -C apache2 | sort -u | grep -qx lintune-console"
expect "repository is served" "curl -sf --cacert /etc/lintune/ca.pem https://localhost:8443/repo/dists/stable/InRelease | grep -q 'Origin: LinTune'"
expect "PHP is not executed in the repository" "echo '<?php echo 1+1;' > /var/lib/lintune/repo/x.php && ! curl -sf --cacert /etc/lintune/ca.pem https://localhost:8443/repo/x.php | grep -qx 2; rm -f /var/lib/lintune/repo/x.php"
worker() { runuser -u lintune-worker -- env LINTUNE_CONFIG=/etc/lintune/worker.php php $SRV/bin/lintune-worker --once >/dev/null; }
worker
expect "health check reports every dependency, the signer through the worker" "curl -sk https://localhost:8444/api/v1/health | jq -e '.status==\"ok\" and .checks.signer' >/dev/null"
php $SRV/bin/lintune-admin create-tenant acme "Acme Test Ltd" >/dev/null
LINTUNE_ADMIN_PASSWORD='correct horse battery staple' php $SRV/bin/lintune-admin create-admin acme peter peter@example.org global_admin "Peter Bassill" >/dev/null

echo "== console"
drive setup "$W"
TOKEN=$(jq -r .token state.json)

echo "== install and enrol the agent from the repository"
BADFP=$(python3 -c "import base64,json,sys;t=sys.argv[1][4:];d=json.loads(base64.urlsafe_b64decode(t+'='*(-len(t)%4)));d['f']='00'*32;print('lt1.'+base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip('='))" "$TOKEN")
expect "bootstrap refuses a server that does not hold the token's root" "! $REPO/server/resources/lintune-bootstrap --token '$BADFP' >/dev/null 2>&1"
expect "bootstrap refuses a plain-HTTP token" "! $REPO/server/resources/lintune-bootstrap --token 'lt1.eyJ1IjoiaHR0cDovL2xvY2FsaG9zdCIsImYiOiIwMCIsInMiOiJ4In0' >/dev/null 2>&1"
expect "bootstrap verifies the server, installs the agent with apt and enrols" "$REPO/server/resources/lintune-bootstrap --token '$TOKEN' >$W/bootstrap.out 2>&1"
expect "the agent came from the signed repository" "dpkg -s lintune-agent | grep -q 'Status: install ok installed' && apt-cache policy lintune-agent | grep -q localhost:8443/repo"
SID=$(jq -r .system_id /etc/lintune/agent.json)
expect "system waits for approval" "[ \"\$(q \"select status from systems where id='$SID'\")\" = pending ]"
F() { runuser -u lintune -- /usr/sbin/lintune-agent fetcher-once; }
expect "the fetcher runs as the unprivileged lintune account" "F"
expect "the fetcher refuses to run as root" "! /usr/sbin/lintune-agent fetcher-once 2>/dev/null"
CERT="--cacert /etc/lintune/ca.pem --cert /var/lib/lintune/fetcher/cert.pem --key /var/lib/lintune/fetcher/key.pem"
expect "pending system is not given a manifest" "curl -s $CERT https://localhost:8443/agent/v1/manifest | grep -q 'not been approved'"

echo "== approval and first manifest"
drive approve "$SID" "$W"
worker
expect "fetcher downloads and verifies the manifest" "F && [ -f /var/lib/lintune/spool/manifest.json ]"
expect "applier verifies and applies it" "/usr/sbin/lintune-agent applier-once && jq -e '.status==\"applied\"' /var/lib/lintune/results/result-00000000000000000001.json >/dev/null"
expect "the fetcher reports the result" "F"
expect "the applier left the facts only root can read, without secrets" \
    "jq -e '(.sudo | length) > 0 and (.passwords | length) > 0' /var/lib/lintune/results/privileged-facts.json >/dev/null && ! grep -qE '[$](6|y)[$]' /var/lib/lintune/results/privileged-facts.json"
q "UPDATE systems SET inventory_requested = 1 WHERE id = '$SID'"; F
expect "result and inventory reach the server" \
    "[ \"\$(q \"select concat(reported_generation, last_inventory_at is not null, (select count(*)>100 from system_packages where system_id='$SID')) from systems where id='$SID'\")\" = 111 ]"

echo "== administrators, assets, labels and builds"
drive admins "$SID" "$W"
drive assets "$SID" "$W"
drive build "$SID" "$W" "$REPO/server/resources/lintune-bootstrap"
BT=$(jq -r .build_token state.json)
expect "a build token enrols without approval and lands in its role" \
    "mkdir -p $W/built && LINTUNE_ROOT=$W/built LINTUNE_TOKEN='$BT' /usr/sbin/lintune-agent enrol >/dev/null && \
     [ \"\$(q \"select concat(s.status, ':', (select count(*) from group_members m where m.system_id=s.id)) from systems s where s.id='\$(jq -r .system_id $W/built/etc/lintune/agent.json)'\")\" = active:1 ]"
cat > $W/link.php <<'PHP'
<?php
require '/usr/share/lintune/server/bootstrap.php';
$db = LinTune\Core\Db::connect('migrate');
$t = $db->query("SELECT id FROM tenants WHERE slug = 'acme'")->fetchColumn();
$s = LinTune\Core\Util::uuid();
$db->prepare("INSERT INTO systems (id, tenant_id, status, enrolled_at) VALUES (?, ?, 'pending', UTC_TIMESTAMP(6))")->execute([$s, $t]);
$db->beginTransaction();
$none = LinTune\Domain\Assets::linkAtEnrolment($db, $t, $s, 'To Be Filled By O.E.M.');
$a = LinTune\Domain\Assets::linkAtEnrolment($db, $t, $s, 'PF3XK2LM');
$again = LinTune\Domain\Assets::linkAtEnrolment($db, $t, LinTune\Core\Util::uuid(), 'PF3XK2LM');
$db->commit();
$groups = $db->prepare('SELECT COUNT(*) FROM group_members WHERE system_id = ?'); $groups->execute([$s]);
exit($none === null && $a !== null && $again === null && (int) $groups->fetchColumn() === 1 ? 0 : 1);
PHP
expect "a registered serial links the system to its asset record and role, once" "php $W/link.php"

echo "== adopting an existing system in observe mode"
drive observe "$SID" "$W"
OT=$(jq -r .observe_token state.json)
OBS=$W/observed; mkdir -p $OBS
expect "an observe-mode token enrols" "LINTUNE_ROOT=$OBS LINTUNE_TOKEN='$OT' /usr/sbin/lintune-agent enrol >/dev/null"
OSID=$(jq -r .system_id $OBS/etc/lintune/agent.json)
worker
expect "the manifest it receives is in observe mode" \
    "LINTUNE_ROOT=$OBS /usr/sbin/lintune-agent fetcher-once && jq -r .manifest.payload $OBS/var/lib/lintune/spool/manifest.json | base64 -d | jq -e '.mode==\"observe\"' >/dev/null"
expect "the agent observes and changes nothing" "LINTUNE_ROOT=$OBS /usr/sbin/lintune-agent applier-once && jq -e '.status==\"observed\"' $OBS/var/lib/lintune/results/result-00000000000000000001.json >/dev/null"
LINTUNE_ROOT=$OBS /usr/sbin/lintune-agent fetcher-once
expect "the server records the observation" "[ \"\$(q \"select status from reports where system_id='$OSID' order by id desc limit 1\")\" = observed ]"
drive takeover "$OSID" "$W"
worker
expect "after takeover the agent enforces" "LINTUNE_ROOT=$OBS /usr/sbin/lintune-agent fetcher-once && LINTUNE_ROOT=$OBS /usr/sbin/lintune-agent applier-once && jq -e '.status==\"applied\"' $OBS/var/lib/lintune/results/result-00000000000000000002.json >/dev/null"
drive discovery "$SID" "$W"

echo "== alerts and notifications"
mkdir -p "$W/agent2" "$W/agent3"
LINTUNE_ROOT=$W/agent2 LINTUNE_TOKEN="$TOKEN" /usr/sbin/lintune-agent enrol >/dev/null
worker
python3 -I "$REPO/tests/e2e/smtp_sink.py" $W/mail 2525 & SINK=$!
sleep 0.5
drive alerts "$SID" "$W"
worker
expect "alerts are emailed, merged by type" "sleep 1; grep -l 'Subject: LinTune' $W/mail/*.eml >/dev/null 2>&1 && grep -q 'X-Rcpt: <soc@example.org>' $W/mail/*.eml"
q "UPDATE event_notifications SET at = DATE_SUB(at, INTERVAL 10 MINUTE)"
worker
expect "an unacknowledged alert escalates once" "sleep 1; grep -l 'Unacknowledged after 5 minutes' $W/mail/*.eml | xargs grep -l 'X-Rcpt: <duty-manager@example.org>' >/dev/null"
N=$(ls $W/mail | wc -l); worker; sleep 1
expect "nothing is sent twice" "[ \"\$(ls $W/mail | wc -l)\" = $N ]"
drive acknowledge "$SID" "$W"
kill $SINK 2>/dev/null || true

echo "== metrics, backup and restore drill"
expect "metrics are refused without the token" "[ \"\$(curl -sk -o /dev/null -w '%{http_code}' https://localhost:8444/api/v1/metrics)\" = 404 ]"
expect "metrics are published to the scraper" "curl -sfk -H \"Authorization: Bearer \$(cat $W/metrics.token)\" https://localhost:8444/api/v1/metrics | grep -q '^lintune_keycert_expiry_timestamp_seconds{tenant=\"acme\"}'"
expect "Nagios check warns while there is no backup" "/usr/lib/nagios/plugins/check_lintune -u https://localhost:8444 -t $W/metrics.token --ca /etc/lintune/ca.pem | grep -q 'no backup'; [ \${PIPESTATUS[0]} -ge 1 ]"
export GNUPGHOME=$W/drill-gnupg; install -d -m 0700 $GNUPGHOME
gpg --batch --quiet --no-tty --passphrase '' --quick-gen-key "LinTune backup <backup@example.org>" ed25519 sign 1d 2>/dev/null
BFP=$(gpg --list-keys --with-colons 2>/dev/null | awk -F: '/^fpr/ {print $10; exit}')
gpg --batch --quiet --passphrase '' --quick-add-key "$BFP" cv25519 encr 1d 2>/dev/null
gpg --batch --armor --export "$BFP" > /etc/lintune/backup-recipient.asc
printf 'DEST=%s\n' "$W/backups" > /etc/lintune/backup.conf
expect "backup is made, encrypted, and recorded" "BK=\$(env -u GNUPGHOME $SRV/bin/lintune-backup) && [ -s \"\$BK\" ] && ! tar -tf \"\$BK\" >/dev/null 2>&1 && [ \"\$(q 'select count(*) from backups')\" = 1 ]"
BK=$(ls $W/backups/*.tar.gpg | tail -1)
expect "the backup holds no private key" "! gpg --batch --quiet --decrypt $BK 2>/dev/null | tar -xOf - --wildcards '*/etc-lintune.tar' | tar -tf - | grep -q '\.key\$'"
expect "restore drill restores and verifies the backup" "php $SRV/bin/lintune-restore-drill --record $BK > $W/drill.out"
expect "the drill verified the audit record and manifests" "grep -q 'PASS audit record hash chain verifies' $W/drill.out && grep -q 'PASS manifest signatures verify' $W/drill.out"
# A backup whose audit record was altered, with its checksums recomputed to hide it.
mkdir $W/tamper && gpg --batch --quiet --decrypt $BK 2>/dev/null | tar -C $W/tamper -xf -
TB=$(ls -d $W/tamper/lintune-backup-*); sed -i "0,/'auth.password_failed'/s//'auth.signed_in'/" $TB/database.sql
(cd $TB && sha256sum -- database.sql etc-lintune.tar signer-records.tar repository.tar > SHA256SUMS)
tar -C $W/tamper -cf - $(basename $TB) | gpg --batch --quiet --trust-model always --recipient-file /etc/lintune/backup-recipient.asc --encrypt -o $W/tampered.tar.gpg
expect "restore drill detects an altered audit record" "! php $SRV/bin/lintune-restore-drill $W/tampered.tar.gpg > $W/drill2.out && grep -q 'FAIL audit record hash chain verifies' $W/drill2.out"
unset GNUPGHOME
worker
expect "health shows the backup and the drill" "curl -sfk -H \"Authorization: Bearer \$(cat $W/metrics.token)\" https://localhost:8444/api/v1/metrics | grep -q '^lintune_restore_drill_success 1'"

echo "== attacks"
expect "no client certificate is refused" "curl -s --cacert /etc/lintune/ca.pem https://localhost:8443/agent/v1/heartbeat | grep -q 'certificate is required'"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout rogue.key -out rogue.pem -subj "/CN=$SID" -days 1 2>/dev/null
expect "certificate from another authority is refused" "! curl -sf --cacert /etc/lintune/ca.pem --cert rogue.pem --key rogue.key https://localhost:8443/agent/v1/heartbeat >/dev/null 2>&1"
cp /var/lib/lintune/spool/manifest.json good.json
python3 - /var/lib/lintune/spool/manifest.json <<'PY'
import base64, json, sys
sm = json.load(open(sys.argv[1])); m = json.loads(base64.b64decode(sm['manifest']['payload']))
m['generation'] = 2; m['resources'] = [{'kind': 'package', 'id': 'evil', 'spec': {'name': 'netcat-openbsd'}}]
sm['manifest']['payload'] = base64.b64encode(json.dumps(m).encode()).decode()
json.dump(sm, open(sys.argv[1], 'w'))
PY
/usr/sbin/lintune-agent applier-once 2>/dev/null || true
expect "applier refuses a tampered manifest and says so" \
    "[ ! -f /var/lib/lintune/results/result-00000000000000000002.json ] && jq -e '.last_rejection | test(\"signature\")' /var/lib/lintune/results/applier-status.json >/dev/null"
cp good.json /var/lib/lintune/spool/manifest.json
expect "signer refuses a manifest carrying resources" \
    "runuser -u lintune-worker -- curl -s --unix-socket /run/lintune/signer.sock -X POST http://s/v1/manifest -d '{\"manifest\":{\"type\":\"lintune.manifest.v1\",\"tenant\":\"acme\",\"system_id\":\"$SID\",\"generation\":9,\"issued_at\":\"$(date -u +%FT%TZ)\",\"not_after\":\"$(date -u -d '+1 day' +%FT%TZ)\",\"resources\":[{\"kind\":\"package\",\"id\":\"x\",\"spec\":{}}]}}' | grep -qi resource"
expect "spent token is refused" "! LINTUNE_ROOT=$W/agent3 LINTUNE_TOKEN='$TOKEN' /usr/sbin/lintune-agent enrol >/dev/null 2>&1"
echo "$TOKEN" > $W/loose.token; chmod 0644 $W/loose.token
expect "a token file readable by others is refused" "! LINTUNE_ROOT=$W/agent3 /usr/sbin/lintune-agent enrol -token-file $W/loose.token >/dev/null 2>&1"

echo "== console pages, retirement and the audit record"
drive pages "$SID" "$W"
drive retire "$SID" "$W"
expect "retired system is refused" "! F 2>/dev/null"
expect "audit chain verifies" "php $SRV/bin/lintune-admin verify-audit >/dev/null"
q "UPDATE audit_log SET actor_name='someone else' WHERE seq=3"
expect "altered audit record is detected" "! php $SRV/bin/lintune-admin verify-audit >/dev/null"
expect "no PHP warnings were logged" "! grep -hiE 'PHP (Warning|Notice|Deprecated|Fatal)' /var/log/apache2-lintune-*/error.log"

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]

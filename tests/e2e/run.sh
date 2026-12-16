#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end test of LinTune, from source to an enrolled, managed system, on
# one throwaway Ubuntu machine or container. It builds the Debian packages,
# publishes a signed repository, installs the server and signing service from
# the packages, runs the key ceremony, runs the agent API, console and
# self-service portal as three Apache instances under separate accounts,
# drives the console and the portal as a browser would, installs the agent
# from the repository with lintune-bootstrap, gives the machine managed
# accounts, sudo and SSH, security keys at sign-in and a break-glass account,
# applications from a repository it configures, and then attacks what it has
# built.
#
# It needs root, and it removes any existing LinTune installation, database
# and configuration, so never run it on a machine that matters.
#
# Requires: apache2 libapache2-mod-php php-cli php-mysql php-curl php-mbstring
#           mysql-server valkey-server golang-go apt-utils gnupg python3-yaml
#           jq curl openssl git openssh-client openssh-server sudo libpam-u2f libpam-pwquality cryptsetup-bin
#           python3-cryptography perl cups python3-gi gir1.2-gtk-4.0 gir1.2-adw-1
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
# This test signs Peter in far more often than a person would, and the console allows ten second-factor attempts in five minutes.
unlimit() { valkey-cli -s /run/valkey/valkey-server.sock --scan --pattern '*rl:mfa:*' | xargs -r valkey-cli -s /run/valkey/valkey-server.sock del >/dev/null; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }

echo "== clean slate"
for i in lintune-agent lintune-console lintune-portal; do APACHE_CONFDIR=/etc/apache2-$i apache2ctl stop >/dev/null 2>&1 || true; done
apache2ctl stop >/dev/null 2>&1 || true
pkill -f lintune-signer 2>/dev/null || true; pkill -f smtp_sink.py 2>/dev/null || true
pkill -f lintune-relay 2>/dev/null || true; pkill -f 'lintune-agent support-tunnel' 2>/dev/null || true
pkill -u lintune-recorder 2>/dev/null || true; pkill -u lintune-recorder-gate 2>/dev/null || true; rm -f /etc/sudoers.d/zz-lintune-recording
[ -f "$W/sshd.pid" ] && kill "$(cat "$W/sshd.pid")" 2>/dev/null || true
valkey-cli -s /run/valkey/valkey-server.sock shutdown nosave >/dev/null 2>&1 || true
dpkg --purge lintune-companion lintune-agent lintune-server lintune-signer lintune-keytools lintune-relay lintune-recorder >/dev/null 2>&1 || true
# What the companion's installation recommended, which would otherwise make
# this machine a desktop, and so a workstation, in the next run.
apt-get -y -q purge gnome-shell-extension-appindicator pamu2fcfg gnome-remote-desktop >/dev/null 2>&1 || true
apt-get -y -q autoremove --purge >/dev/null 2>&1 || true
rm -rf "$W" /etc/lintune /var/lib/lintune /var/lib/lintune-signer /var/lib/lintune-recorder /run/lintune-recorder /run/lintune-companion-e2e /etc/apache2-lintune-* /var/log/apache2-lintune-* \
       /etc/apt/sources.list.d/lintune.sources /etc/apt/apt.conf.d/60lintune /usr/share/keyrings/lintune-archive-keyring.gpg
rm -f /etc/apache2/sites-enabled/lintune-* /etc/apache2/sites-available/lintune-*; sed -i '/^Listen 844[345]$/d' /etc/apache2/ports.conf
# Accounts and privilege a previous run gave this machine.
for u in alice bob bob-adm breakglass; do userdel -r "$u" >/dev/null 2>&1 || true; done
for g in engineers sysadmin breakglass lintune-u2f-bypass; do groupdel "$g" >/dev/null 2>&1 || true; done
rm -f /etc/sudoers.d/lintune-* /etc/ssh/sshd_config.d/10-lintune.conf /etc/ssh/lintune_user_ca.pub /etc/polkit-1/rules.d/49-lintune-admin.rules /etc/ssh/lintune_revoked_keys
rm -rf /etc/ssh/lintune_principals /home/alice; rm -f /etc/pam.d/lintune-u2f
for f in su sudo login gdm-password polkit-1 passwd; do [ -f /etc/pam.d/$f ] && sed -i '/# LinTune$/d' /etc/pam.d/$f; done
# Software a previous run installed, and the repositories LinTune configured.
for p in e2e-hello e2e-goodbye e2e-audit e2e-extra; do apt-mark unhold $p >/dev/null 2>&1 || true; dpkg --purge $p >/dev/null 2>&1 || true; done
rm -f /etc/apt/sources.list.d/lintune-*.sources /etc/apt/keyrings/lintune-*.gpg /etc/apt/preferences.d/lintune-*.pref
# Policies a previous run left for the browsers, the mail client and the office suite.
rm -rf /etc/firefox /etc/chromium-browser /etc/opt/chrome /etc/thunderbird /etc/libreoffice/registry/lintune.xcd /etc/xdg/mimeapps.list /usr/local/share/ca-certificates/e2e-root.crt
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
expect "accounts created for each part" "id lintune-console && id lintune-agentapi && id lintune-worker && id lintune-signer && id lintune-portal"
expect "console cannot ask the signer for anything" "! id -nG lintune-console | grep -qw lintune-signclients"
expect "nor can the portal" "! id -nG lintune-portal | grep -qw lintune-signclients"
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
expect "the SSH user authority is created" "$RK ssh-ca-init -out $S/ssh-user-ca-acme.key | grep -q 'SSH user certificate authority: ssh-ed25519 '"
expect "the break-glass escrow key is created" "$RK escrow-init -out $S/escrow-acme.key | grep -q '^Escrow key: '"
expect "the secrets key is created" "$RK secrets-init -out $S/secrets-acme.key | grep -q '^Secrets key: '"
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
 "tenants": {"acme": {"online_key": "$S/online-acme.key", "keycert": "$S/keycert-acme.json", "ssh_user_ca": "$S/ssh-user-ca-acme.key", "escrow_key": "$S/escrow-acme.key",
            "secrets_key": "$S/secrets-acme.key", "repository_keys": ["$KEYID"]}}}
JSON
chown -R lintune-signer:lintune-signclients $S; chmod 0600 $S/*.key
install -d -m 0750 -o lintune-signer -g lintune-signclients /run/lintune
runuser -u lintune-signer -g lintune-signclients -- /usr/sbin/lintune-signer -config $S/signer.json > signer.out 2>&1 &
sleep 1; expect "signer listening, socket only for its clients" "[ \"\$(stat -c '%a %G' /run/lintune/signer.sock)\" = '660 lintune-signclients' ]"
expect "console account cannot reach the signer" "! runuser -u lintune-console -- curl -s --unix-socket /run/lintune/signer.sock http://s/v1/log/head >/dev/null 2>&1"
expect "portal account cannot reach the signer" "! runuser -u lintune-portal -- curl -s --unix-socket /run/lintune/signer.sock http://s/v1/log/head >/dev/null 2>&1"
expect "the signer publishes the escrow key's public half" "runuser -u lintune-worker -- curl -s --unix-socket /run/lintune/signer.sock http://s/v1/trust | jq -e '.escrow_keys.acme | length == 44' >/dev/null"
expect "the signer publishes the secrets key's public half, apart from the escrow key" "runuser -u lintune-worker -- curl -s --unix-socket /run/lintune/signer.sock http://s/v1/trust | jq -e '(.secrets_keys.acme | length == 44) and .secrets_keys.acme != .escrow_keys.acme' >/dev/null"
expect "the signer publishes the SSH user authority" "runuser -u lintune-worker -- curl -s --unix-socket /run/lintune/signer.sock http://s/v1/trust | jq -e '.ssh_user_cas.acme | startswith(\"ssh-ed25519 \")' >/dev/null"

echo "== database and configuration"
mysql -uroot -e "DROP DATABASE IF EXISTS lintune; DROP USER IF EXISTS 'lintune_migrate'@'localhost', 'lintune_console'@'localhost', 'lintune_agent'@'localhost', 'lintune_worker'@'localhost', 'lintune_portal'@'localhost';"
declare -A PW; for f in migrate console agent worker portal; do PW[$f]=$(openssl rand -hex 24); done
sed -e "s/@MIGRATE_PASSWORD@/${PW[migrate]}/" -e "s/@CONSOLE_PASSWORD@/${PW[console]}/" -e "s/@AGENT_PASSWORD@/${PW[agent]}/" -e "s/@WORKER_PASSWORD@/${PW[worker]}/" -e "s/@PORTAL_PASSWORD@/${PW[portal]}/" \
    /usr/share/lintune/mysql/grants.sql.in | mysql -uroot
cp /usr/share/lintune/config/*.php /etc/lintune/
sed -i -e "s#'https://lintune.example.org:8443'#'https://localhost:8444'#" -e "s#'https://agent.lintune.example.org'#'https://localhost:8443'#" \
       -e "s#'default_tenant' => ''#'default_tenant' => 'acme'#" -e "s#'root_fingerprint' => ''#'root_fingerprint' => '$FP'#" /etc/lintune/common.php
for f in console agent worker portal admin; do
    db=$f; [ $f = admin ] && db=migrate
    sed -i "s#'password' => ''#'password' => '${PW[$db]}'#" /etc/lintune/$f.php
done
sed -i "s#'secret_box_key' => ''#'secret_box_key' => '$(php -r 'echo base64_encode(random_bytes(32));')'#" /etc/lintune/console.php
sed -i "s#'secret_box_key' => ''#'secret_box_key' => '$(php -r 'echo base64_encode(random_bytes(32));')'#" /etc/lintune/portal.php
NK=$(php -r 'echo base64_encode(random_bytes(32));')
sed -i "s#'notify_key' => ''#'notify_key' => '$NK'#" /etc/lintune/console.php /etc/lintune/worker.php
METRICS_TOKEN=$(openssl rand -hex 32); printf %s "$METRICS_TOKEN" > $W/metrics.token
sed -i "s#'metrics_token_sha256' => ''#'metrics_token_sha256' => '$(printf %s "$METRICS_TOKEN" | sha256sum | cut -d' ' -f1)'#" /etc/lintune/console.php
sed -i "s#'notifications' => \['from' => '', 'smtp_host' => '127.0.0.1', 'smtp_port' => 25\]#'notifications' => ['from' => 'lintune@example.org', 'smtp_host' => '127.0.0.1', 'smtp_port' => 2525]#" /etc/lintune/common.php
# Security keys: WebAuthn at this test's addresses, and a test attestation
# authority standing in for Yubico's.
sed -i -e "s#'rp_id' => 'lintune.example.org'#'rp_id' => 'localhost'#" -e "s#'origins' => \['https://lintune.example.org:8443'\]#'origins' => ['https://localhost:8444']#" /etc/lintune/console.php
sed -i -e "s#'rp_id' => 'portal.example.org'#'rp_id' => 'localhost'#" -e "s#'origins' => \['https://portal.example.org'\]#'origins' => ['https://localhost:8445']#" /etc/lintune/portal.php
openssl ecparam -name prime256v1 -genkey -noout -out $W/att-root.key
openssl req -x509 -new -key $W/att-root.key -subj '/O=LinTune tests/CN=LinTune Test Attestation Root' -days 2 \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -out /etc/lintune/attestation-roots.pem 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out $W/att-leaf.key
openssl req -new -key $W/att-leaf.key -subj '/C=GB/O=LinTune tests/OU=Authenticator Attestation/CN=LinTune Test Key EE' -out $W/att-leaf.csr
openssl x509 -req -in $W/att-leaf.csr -CA /etc/lintune/attestation-roots.pem -CAkey $W/att-root.key -set_serial 2 -days 2 \
    -extfile <(printf 'basicConstraints=critical,CA:FALSE\n') -out $W/att-leaf.pem 2>/dev/null
chmod 0644 /etc/lintune/attestation-roots.pem
OTPK=$(php /usr/share/lintune/server/bin/lintune-admin otp-keypair)
sed -i "s#'portal_otp_public_key' => ''#'portal_otp_public_key' => '$(echo "$OTPK" | sed -n "s/.*'portal_otp_public_key' => '\(.*\)',/\1/p")'#" /etc/lintune/console.php
sed -i "s#'otp_secret_key' => ''#'otp_secret_key' => '$(echo "$OTPK" | sed -n "s/.*'otp_secret_key' => '\(.*\)',/\1/p")'#" /etc/lintune/portal.php
expect "the one-time password key is split between console and portal" "! grep -q \"otp_secret_key' => ''\" /etc/lintune/portal.php && ! grep -q 'otp_secret_key' /etc/lintune/console.php && ! grep -q \"portal_otp_public_key' => ''\" /etc/lintune/console.php"
chown root:lintune-console /etc/lintune/console.php; chown root:lintune-agentapi /etc/lintune/agent.php; chown root:lintune-worker /etc/lintune/worker.php
chown root:lintune-portal /etc/lintune/portal.php
chmod 0640 /etc/lintune/console.php /etc/lintune/agent.php /etc/lintune/worker.php /etc/lintune/portal.php; chmod 0600 /etc/lintune/admin.php
expect "the agent API account cannot read the console's credentials" "! runuser -u lintune-agentapi -- cat /etc/lintune/console.php >/dev/null 2>&1"
expect "the console account cannot read the agent API's credentials" "! runuser -u lintune-console -- cat /etc/lintune/agent.php >/dev/null 2>&1"
expect "the portal account cannot read the console's credentials" "! runuser -u lintune-portal -- cat /etc/lintune/console.php >/dev/null 2>&1"
SRV=/usr/share/lintune/server
php $SRV/bin/lintune-migrate >/dev/null
mysql -uroot < /usr/share/lintune/mysql/grants-app.sql
expect "audit record is append-only for the console account" "! mysql -ulintune_console -p${PW[console]} lintune -e 'DELETE FROM audit_log' 2>/dev/null"
expect "the portal account cannot read administrators" "! mysql -ulintune_portal -p${PW[portal]} lintune -e 'SELECT * FROM admins' 2>/dev/null"
expect "the portal account cannot change grants" "! mysql -ulintune_portal -p${PW[portal]} lintune -e 'DELETE FROM grants' 2>/dev/null"
expect "the portal account cannot read the systems' facts" "! mysql -ulintune_portal -p${PW[portal]} lintune -e 'SELECT hostname FROM systems' 2>/dev/null"

echo "== Apache instances"
install -d -m 0755 /etc/lintune/tls
cp tls/server.pem /etc/lintune/tls/agent.pem; cp tls/server.pem /etc/lintune/tls/console.pem
cp tls/server.key /etc/lintune/tls/agent.key; cp tls/server.key /etc/lintune/tls/console.key; chmod 0600 /etc/lintune/tls/*.key
cp tls/server.pem /etc/lintune/tls/portal.pem; cp tls/server.key /etc/lintune/tls/portal.key; chmod 0600 /etc/lintune/tls/portal.key
cp $S/ca.pem /etc/lintune/ca.pem
LINTUNE_AGENT_PORT=8443 LINTUNE_CONSOLE_PORT=8444 LINTUNE_PORTAL_PORT=8445 /usr/share/lintune/apache/setup-instances.sh >/dev/null
sed -i 's/ServerName agent.lintune.example.org/ServerName localhost/' /etc/apache2-lintune-agent/sites-available/lintune-agent.conf
sed -i 's/ServerName lintune.example.org/ServerName localhost/' /etc/apache2-lintune-console/sites-available/lintune-console.conf
sed -i 's/ServerName portal.lintune.example.org/ServerName localhost/' /etc/apache2-lintune-portal/sites-available/lintune-portal.conf
for i in lintune-agent lintune-console lintune-portal; do APACHE_CONFDIR=/etc/apache2-$i apache2ctl start; done; sleep 1
expect "agent API runs as its own account" "ps -o user:32= -C apache2 | sort -u | grep -qx lintune-agentapi"
expect "the console serves its own Bootstrap and Font Awesome, from the package" "curl -sfk -o /dev/null https://localhost:8444/assets/vendor/bootstrap/css/bootstrap.min.css && curl -sfk -o /dev/null https://localhost:8444/assets/vendor/fontawesome/webfonts/fa-solid-900.woff2"
expect "console runs as its own account" "ps -o user:32= -C apache2 | sort -u | grep -qx lintune-console"
expect "portal runs as its own account" "ps -o user:32= -C apache2 | sort -u | grep -qx lintune-portal"
expect "repository is served" "curl -sf --cacert /etc/lintune/ca.pem https://localhost:8443/repo/dists/stable/InRelease | grep -q 'Origin: LinTune'"
expect "PHP is not executed in the repository" "echo '<?php echo 1+1;' > /var/lib/lintune/repo/x.php && ! curl -sf --cacert /etc/lintune/ca.pem https://localhost:8443/repo/x.php | grep -qx 2; rm -f /var/lib/lintune/repo/x.php"
worker() { runuser -u lintune-worker -- env LINTUNE_CONFIG=/etc/lintune/worker.php php $SRV/bin/lintune-worker --once >/dev/null; }
worker
expect "health check reports every dependency, the signer through the worker" "curl -sk https://localhost:8444/api/v1/health | jq -e '.status==\"ok\" and .checks.signer' >/dev/null"
php $SRV/bin/lintune-admin create-tenant acme "Acme Test Ltd" >/dev/null
LINTUNE_ADMIN_PASSWORD='correct horse battery staple' php $SRV/bin/lintune-admin create-admin acme peter peter@example.org global_admin "Peter Bassill" >/dev/null
LINTUNE_ADMIN_PASSWORD='correct horse battery staple' php $SRV/bin/lintune-admin create-admin acme dana dana@example.org global_admin "Dana Reid" >/dev/null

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

echo "== people, grants and privilege"
drive people "$SID" "$W"
drive portal "$SID" "$W"
drive approvals "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once
GEN=$(ls /var/lib/lintune/results/result-*.json | sort | tail -1)
expect "the signed manifest carries the identity, and the agent applies it" \
    "jq -e '.status==\"applied\"' $GEN >/dev/null || { jq -c '.resources[] | select(.outcome != \"unchanged\" and .outcome != \"changed\")' $GEN; getent group sysadmin 64999 bob-adm 60000; getent passwd bob-adm 60000; false; }"
expect "people's accounts are made with their own IDs" "[ \"\$(getent passwd alice | cut -d: -f3,7)\" = 20001:/bin/bash ] && [ \"\$(getent passwd bob-adm | cut -d: -f3)\" = 60000 ]"
expect "an everyday account is in its user group and never in sysadmin" "id -nG alice | grep -qw engineers && ! id -nG alice | grep -qw sysadmin"
expect "the administrative account is in sysadmin, ID 64999" "id -nG bob-adm | grep -qw sysadmin && [ \"\$(getent group sysadmin | cut -d: -f3)\" = 64999 ]"
expect "the password set in the portal reached the system, as SHA-512 crypt" "getent shadow alice | cut -d: -f2 | grep -q '^\\\$6\\\$rounds='"
expect "the sudo role is installed and passes visudo" "visudo -cf /etc/sudoers.d/lintune-full >/dev/null && grep -q '^%sysadmin ALL=(ALL:ALL) ALL' /etc/sudoers.d/lintune-full && ! grep -q NOPASSWD /etc/sudoers.d/lintune-full"
expect "sudo is granted to bob-adm and not to alice" "sudo -l -U bob-adm | grep -q '(ALL : ALL) ALL' && ! sudo -l -U alice 2>/dev/null | grep -q '(ALL'"
expect "root's password is locked" "passwd -S root | awk '{print \$2}' | grep -qx L"
expect "su is limited to sysadmin" "grep -Eq '^auth +required +pam_wheel.so group=sysadmin # LinTune$' /etc/pam.d/su"
expect "nobody else is left in the root-equivalent groups" "[ -z \"\$(getent group sudo | cut -d: -f4)\" ]"
if [ -f /etc/ssh/sshd_config ]; then
expect "sshd accepts only certificates for security keys, for sysadmin" "sshd -T 2>/dev/null | grep -qx 'authorizedkeysfile none' && sshd -T | grep -qx 'passwordauthentication no' && sshd -T | grep -qx 'allowgroups sysadmin' && grep -q '^TrustedUserCAKeys /etc/ssh/lintune_user_ca.pub' /etc/ssh/sshd_config.d/10-lintune.conf"
fi
drive sshcert "$SID" "$W"
worker
drive collect "$SID" "$W"
expect "the certificate names only bob-adm and requires the key's PIN and touch" \
    "ssh-keygen -L -f $W/bob-adm-cert.pub | grep -A1 'Principals:' | grep -qx '[[:space:]]*bob-adm' && ssh-keygen -L -f $W/bob-adm-cert.pub | grep -q verify-required && ! ssh-keygen -L -f $W/bob-adm-cert.pub | grep -q port-forwarding"
expect "the certificate is signed by the authority the systems trust" \
    "[ \"\$(ssh-keygen -L -f $W/bob-adm-cert.pub | awk '/Signing CA/ {print \$4}')\" = \"\$(runuser -u lintune-worker -- curl -s --unix-socket /run/lintune/signer.sock http://s/v1/trust | jq -r .ssh_user_cas.acme | ssh-keygen -lf - | awk '{print \$2}')\" ]"
expect "the certificate lasts at most sixteen hours" \
    "python3 -I -c \"import re,subprocess,datetime as d;o=subprocess.check_output(['ssh-keygen','-L','-f','$W/bob-adm-cert.pub']).decode();a,b=re.search(r'Valid: from (\S+) to (\S+)',o).groups();f=d.datetime.fromisoformat;raise SystemExit(0 if (f(b)-f(a)).total_seconds()<=16*3600+300 else 1)\""

echo "== security keys, sign-in and the break-glass account"
drive keys "$SID" "$W"
drive keyapprove "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F
GEN=$(ls /var/lib/lintune/results/result-*.json | sort | tail -1)
expect "the workstation's manifest is applied" "jq -e '.status==\"applied\"' $GEN >/dev/null || { jq -c '.resources[] | select(.outcome != \"unchanged\" and .outcome != \"changed\")' $GEN; false; }"
expect "sign-in asks for a security key, from one shared stack" \
    "grep -qx 'auth include lintune-u2f # LinTune' /etc/pam.d/sudo && grep -qx 'auth include lintune-u2f # LinTune' /etc/pam.d/su && grep -q '^auth required pam_u2f.so authfile=/etc/lintune/u2f_keys origin=pam://lintune appid=pam://lintune cue nouserok$' /etc/pam.d/lintune-u2f"
expect "the key comes after the password" "awk '/common-auth/ {c=NR} /lintune-u2f/ {u=NR} END {exit !(c && u > c)}' /etc/pam.d/sudo"
expect "people's credentials reach the system, an administrative account using its person's" \
    "grep -q '^alice:' /etc/lintune/u2f_keys && grep -q '^bob:' /etc/lintune/u2f_keys && [ \"\$(grep '^bob:' /etc/lintune/u2f_keys | cut -d: -f2-)\" = \"\$(grep '^bob-adm:' /etc/lintune/u2f_keys | cut -d: -f2-)\" ]"
expect "the approved bypass is in force, for bob alone" "[ \"\$(getent group lintune-u2f-bypass | cut -d: -f4)\" = bob ]"
expect "passwd sends people to the portal" "grep -q 'pam_echo.so Change your password in the LinTune self-service portal' /etc/pam.d/passwd"
expect "the lease limits how long accounts work out of contact" "chage -l alice | grep 'Account expires' | grep -qv never"
# The adopted system later in this test lives in a directory without a shadow file, where no account can carry an expiry date.
q "UPDATE system_groups SET lease_days = NULL"
expect "the break-glass account exists outside the people's ranges, with sudo of its own" \
    "[ \"\$(getent passwd breakglass | cut -d: -f3)\" = 19999 ] && visudo -cf /etc/sudoers.d/lintune-breakglass >/dev/null && ! id -nG breakglass | grep -qw sysadmin"
expect "its password was sealed on the system and deposited" "[ \"\$(q \"select count(*) from breakglass_escrow where system_id='$SID'\")\" = 1 ] && ! grep -rqs \"\$(getent shadow breakglass | cut -d: -f2)\" /var/lib/lintune/results"
unlimit; drive breakglass "$SID" "$W"
drive keyapprove "$SID" "$W"
worker
unlimit; drive bgcollect "$SID" "$W"
bgok() { H=$(getent shadow breakglass | cut -d: -f2); [ -s $W/bg.pw ] && [ "$(perl -e 'print crypt($ARGV[0], $ARGV[1])' "$(cat $W/bg.pw)" "$H")" = "$H" ]; }
expect "the password collected is the one the system holds" "bgok"
expect "collecting it raised a critical alert" "[ \"\$(q \"select count(*) from events where type='breakglass.retrieved' and severity='critical'\")\" -ge 1 ]"
q "UPDATE breakglass_retrievals SET rotate_at = UTC_TIMESTAMP(6) - INTERVAL 1 MINUTE WHERE system_id='$SID'"
worker; worker; F; /usr/sbin/lintune-agent applier-once; F
expect "after it is collected the password is changed, and the new one deposited" "! bgok && [ \"\$(q \"select count(*) from breakglass_escrow where system_id='$SID'\")\" = 2 ]"
drive lost "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once
expect "a lost key's sign-in credential is withdrawn from every system" "! grep -q '^bob' /etc/lintune/u2f_keys && grep -q '^alice:' /etc/lintune/u2f_keys"
expect "and servers refuse the SSH key it held" "grep -qF \"\$(jq -r .bob_linked_ssh $W/state.json | cut -d' ' -f2)\" /etc/ssh/lintune_revoked_keys && grep -q '^RevokedKeys /etc/ssh/lintune_revoked_keys' /etc/ssh/sshd_config.d/10-lintune.conf"
if [ -f /etc/ssh/sshd_config ]; then
expect "sshd accepts the revocation list" "mkdir -p /run/sshd && sshd -t"
fi

echo "== applications"
# Test packages, in a repository of their own beside the agent's, signed by the archive key the signing service names.
ARCH=$(dpkg --print-architecture); mkdir -p $W/e2e-debs
for p in e2e-hello e2e-goodbye e2e-audit e2e-extra; do
    d=$W/debroot/$p; mkdir -p $d/DEBIAN $d/usr/share/doc/$p
    printf 'Package: %s\nVersion: 1.0-1\nArchitecture: %s\nMaintainer: LinTune tests <e2e@example.org>\nDescription: LinTune end-to-end test package\n' $p $ARCH > $d/DEBIAN/control
    echo "$p" > $d/usr/share/doc/$p/README
    dpkg-deb --root-owner-group --build $d $W/e2e-debs/ >/dev/null
done
"$REPO/packaging/deb/publish-repo.sh" "$W/e2e-debs" /var/lib/lintune/repo/e2e "$KEYID" >/dev/null
gpg --armor --export "$KEYID" > $W/e2e-key.asc
dpkg -i $W/e2e-debs/e2e-goodbye_*.deb >/dev/null
worker
unlimit; drive apps "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once
expect "the repository is configured with its own key and pin" \
    "grep -q '^Signed-By: /etc/apt/keyrings/lintune-e2e.gpg' /etc/apt/sources.list.d/lintune-e2e.sources && grep -q 'Pin-Priority: 600' /etc/apt/preferences.d/lintune-e2e.pref"
expect "a required application is installed from it, and held" "dpkg -s e2e-hello 2>/dev/null | grep -q 'Status: hold ok installed' && apt-mark showhold | grep -x e2e-hello >/dev/null"
expect "a prohibited application is removed" "! dpkg -s e2e-goodbye >/dev/null 2>&1"
expect "an assignment in audit mode changes nothing" "! dpkg -s e2e-audit >/dev/null 2>&1 && ! dpkg -s e2e-extra >/dev/null 2>&1"
expect "the component policy keeps out a universe package" "! dpkg -s cowsay >/dev/null 2>&1"
F
q "UPDATE systems SET inventory_requested = 1 WHERE id = '$SID'"; F
unlimit; drive appcheck "$SID" "$W"
drive selfservice "$SID" "$W" install
worker; F; /usr/sbin/lintune-agent applier-once
expect "an application a person chose in the portal is installed" "dpkg -s e2e-extra 2>/dev/null | grep -q 'Status: install ok installed'"
drive selfservice "$SID" "$W" remove
worker; F; /usr/sbin/lintune-agent applier-once
expect "and removed when they take it away" "! dpkg -s e2e-extra >/dev/null 2>&1"
unlimit; drive appwithdraw "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once
expect "withdrawing the assignments withdraws the repository and LinTune's hold, and leaves the package" \
    "[ ! -e /etc/apt/sources.list.d/lintune-e2e.sources ] && ! apt-mark showhold | grep -x e2e-hello >/dev/null && dpkg -s e2e-hello 2>/dev/null | grep -q 'Status: install ok installed'"
F

echo "== daily patching"
# A newer e2e-hello in the LinTune repository, which daily runs take alongside security updates.
newdeb() { d=$W/debroot/e2e-hello; sed -i "s/^Version: .*/Version: $1/" $d/DEBIAN/control; mkdir -p $W/debs-$1; dpkg-deb --root-owner-group --build $d $W/debs-$1/ >/dev/null
           "$REPO/packaging/deb/publish-repo.sh" "$W/debs-$1" /var/lib/lintune/repo "$KEYID" >/dev/null; }
newdeb 1.0-2
unlimit; drive patching "$SID" "$W"
worker
expect "the day's snapshot is taken" "[ \"\$(q \"select count(*) from patch_snapshots where state='pilot'\")\" = 1 ]"
# An early snapshot of the archive, older than everything installed here, so that the run takes no updates from Ubuntu
# and does not disturb this machine; the LinTune repository has no snapshots and is read as it is.
q "UPDATE patch_snapshots SET snapshot = '20240501T000000Z'"; q "UPDATE systems SET desired_generation = desired_generation + 1 WHERE id = '$SID'"
worker; F; /usr/sbin/lintune-agent applier-once
expect "the manifest carries the patch policy, signed" "jq -r .manifest.payload /var/lib/lintune/spool/manifest.json | base64 -d | jq -e '.resources[] | select(.kind==\"patch_policy\") | .spec.snapshot==\"20240501T000000Z\"' >/dev/null"
expect "the pilot patches in its window, from the snapshot it was given" "dpkg -s e2e-hello | grep -qx 'Version: 1.0-2' && jq -e '.[-1].status==\"succeeded\" and .[-1].snapshot==\"20240501T000000Z\"' /var/lib/lintune/results/patch-reports.json >/dev/null"
expect "a second pass the same day changes nothing" "/usr/sbin/lintune-agent applier-once && [ \"\$(jq length /var/lib/lintune/results/patch-reports.json)\" = 1 ]"
F; worker
expect "the run reaches the server" "[ \"\$(q \"select status = 'succeeded' and upgraded >= 1 from patch_runs where system_id='$SID' order by id desc limit 1\")\" = 1 ]"
unlimit; drive patchcheck "$SID" "$W"
newdeb 1.0-3
unlimit; drive expedite "$SID" "$W"
drive keyapprove "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once
expect "an approved expedited update is applied at once, outside the daily run" "dpkg -s e2e-hello | grep -qx 'Version: 1.0-3' && jq -e '.[-1].kind==\"expedite\"' /var/lib/lintune/results/patch-reports.json >/dev/null"
F

q "UPDATE users SET status='deleted', deleted_at = UTC_TIMESTAMP() - INTERVAL 40 DAY WHERE username='alice'"
# The first run removes her from the directory, the second signs the manifest that says so.
worker; worker; F; /usr/sbin/lintune-agent applier-once
expect "after the retention period a deleted person's account is removed from the system" "! getent passwd alice >/dev/null && [ \"\$(q \"select status from users where username='alice'\")\" = removed ]"
expect "their home directory is kept, owned by root" "[ \"\$(stat -c '%U %a' /home/alice)\" = 'root 700' ]"

echo "== vulnerabilities, end of support and staged rollout"
# Advisory data from local files, as for an installation without internet access.
FEEDS=/var/lib/lintune/feeds-e2e; . /etc/os-release; REL=$VERSION_ID
python3 -I "$REPO/tests/e2e/feeds.py" $FEEDS $REL one
sed -i "s#'dir' => '/var/lib/lintune/advisories',#'dir' => '/var/lib/lintune/advisories', 'osv' => '$FEEDS/osv.tar.xz', 'kev' => '$FEEDS/kev.json', 'epss' => '$FEEDS/epss.csv.gz', 'lifecycle' => '$FEEDS/lifecycle.json',#" /etc/lintune/worker.php
adv() { runuser -u lintune-worker -- env LINTUNE_CONFIG=/etc/lintune/worker.php php $SRV/bin/lintune-advisories >/dev/null; }
expect "advisory data is imported from local files" "adv && [ \"\$(q \"select concat(count(*), ':', sum(kev), ':', count(epss)) from advisories\")\" = 1:1:1 ]"
expect "the fix is dated by the notice that published it" "[ \"\$(q \"select notices from advisory_packages where advisory_id='CVE-2099-0001' and release_id='$REL'\")\" = USN-9990-1 ]"
# Fresh privileged facts and inventory from the 0.8 agent: source packages, listeners, software outside the package database.
install -m 0755 /dev/null /usr/local/bin/e2e-unpackaged
rm -f /var/lib/lintune/results/privileged-facts.json; /usr/sbin/lintune-agent applier-once
q "UPDATE systems SET inventory_requested = 1 WHERE id = '$SID'"; F; worker
# Raw output: the client otherwise escapes the JSON.
FACTS="mysql -uroot -N -r lintune -e \"select facts from system_facts where system_id='$SID'\""
expect "the inventory names source packages" "[ \"\$(q \"select source from system_packages where system_id='$SID' and name='libc6'\")\" = glibc ]"
expect "the system is matched: e2e-hello has a flaw known to be exploited, fixed in a later version" \
    "[ \"\$(q \"select concat(fix, ':', fixed) from system_vulnerabilities where system_id='$SID' and advisory_id='CVE-2099-0001' and resolved_at is null\")\" = available:1.0-4 ]"
expect "listening services are traced to their packages" "$FACTS | jq -e '.privileged.listening[] | select(.package==\"apache2-bin\")' >/dev/null"
expect "software outside the package database is found" "$FACTS | jq -e '.privileged.software[] | select(.type==\"unknown\" and .name==\"e2e-unpackaged\")' >/dev/null"
expect "firmware is inventoried, or reported as not known" "$FACTS | jq -e '.privileged.firmware | has(\"available\")' >/dev/null"
# The first import only marks where announcements start; an advisory arriving afterwards is announced.
python3 -I "$REPO/tests/e2e/feeds.py" $FEEDS $REL two; touch -d '+1 minute' $FEEDS/osv.tar.xz
expect "a later archive is imported for what changed in it" "adv && [ \"\$(q \"select count(*) from advisories\")\" = 2 ]"
worker
expect "the advisory present at the first import is not announced" "[ \"\$(q \"select count(*) from events where type='vulnerability.advisory' and subject_id='CVE-2099-0001'\")\" = 0 ]"
unlimit; drive vulncheck "$SID" "$W"
# The fix, by the expedited lane: once the fixed version runs, the flaw is resolved.
newdeb 1.0-4
unlimit; drive expedite "$SID" "$W"
drive keyapprove "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once
q "UPDATE systems SET inventory_requested = 1 WHERE id = '$SID'"; F; worker
expect "once the fixed version is installed the flaw is resolved, and the time to fix measured" \
    "[ \"\$(q \"select resolved_at is not null and fix_since is not null from system_vulnerabilities where system_id='$SID' and advisory_id='CVE-2099-0001'\")\" = 1 ]"
expect "the flaw with no fix stays open" "[ \"\$(q \"select fix from system_vulnerabilities where system_id='$SID' and advisory_id='CVE-2099-0002' and resolved_at is null\")\" = none ]"
# A staged rollout: the system patches under the pilot policy, so it receives the application first.
unlimit; drive staged "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once
expect "a staged rollout reaches the pilot ring first" "dpkg -s e2e-extra 2>/dev/null | grep -q 'Status: install ok installed'"
q "UPDATE systems SET inventory_requested = 1 WHERE id = '$SID'"; F; worker
expect "once every pilot system has it, the rollout is released" "[ \"\$(q \"select rollout_state from app_assignments where rollout='staged'\")\" = released ]"
unlimit; drive stagedcheck "$SID" "$W"
unlimit; drive appwithdraw "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F

echo "== operating system configuration"
cp /etc/issue.net /tmp/issue.net.orig 2>/dev/null || true
unlimit; drive config "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F; worker
expect "audit mode reports and changes nothing" "[ ! -e /etc/sysctl.d/zz-lintune.conf ] && [ \"\$(q \"select count(*) from system_settings where system_id='$SID' and mode='audit'\")\" = 6 ]"
unlimit; drive configenforce "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F; worker
expect "a kernel parameter is set by a drop-in and takes effect" "grep -qx 'kernel.dmesg_restrict = 1' /etc/sysctl.d/zz-lintune.conf && [ \"\$(cat /proc/sys/kernel/dmesg_restrict)\" = 1 ]"
expect "a module is disabled" "grep -qx 'install cramfs /bin/false' /etc/modprobe.d/lintune.conf"
expect "login.defs gains a delimited block, the rest as shipped" "grep -q '^# BEGIN LinTune' /etc/login.defs && grep -qx 'PASS_WARN_AGE 14' /etc/login.defs"
expect "a sudo default is checked by visudo and installed" "grep -qx 'Defaults timestamp_timeout=5' /etc/sudoers.d/zz-lintune-defaults"
expect "the banner is written" "grep -q 'LinTune end-to-end test' /etc/issue.net"
expect "the agent reports every setting enforced, none failed" "[ \"\$(q \"select concat(sum(mode='enforce'), ':', sum(state='failed')) from system_settings where system_id='$SID'\")\" = 6:0 ]"
# A change made by hand is found within thirty seconds, put right and reported.
echo tampered > /etc/issue.net; sleep 31; /usr/sbin/lintune-agent applier-once
expect "a change made by hand is put right" "grep -q 'LinTune end-to-end test' /etc/issue.net"
F; worker
expect "and reported" "[ \"\$(q \"select group_concat(distinct cast(kind as char) order by cast(kind as char)) from config_events where system_id='$SID'\")\" = corrected,drift ]"
# The firewall: provisional until the system checks in; reversed if it cannot.
unlimit; drive configfirewall "$SID" "$W"
# Where systemd runs the agent's own services, they would check in by
# themselves in the middle of the guard time: they wait while it is tested.
if [ -d /run/systemd/system ]; then systemctl stop lintune-fetcher.service lintune-applier.service 2>/dev/null || true; fi
worker; F; LINTUNE_GUARD_SECONDS=5 /usr/sbin/lintune-agent applier-once
expect "the firewall table is loaded, provisionally" "nft list table inet lintune | grep -q 'the agent API' && jq -e '.settings[] | select(.id==\"firewall.inbound\" and .state==\"provisional\")' /var/lib/lintune/results/settings.json >/dev/null"
sleep 6; LINTUNE_GUARD_SECONDS=5 /usr/sbin/lintune-agent applier-once
expect "with no check-in in time, it is reversed" "! nft list table inet lintune >/dev/null 2>&1 && [ ! -e /etc/lintune/firewall.nft ]"
if [ -d /run/systemd/system ]; then systemctl start lintune-fetcher.service lintune-applier.service 2>/dev/null || true; fi
q "UPDATE systems SET desired_generation = desired_generation + 1 WHERE id = '$SID'"
worker; F; LINTUNE_GUARD_SECONDS=300 /usr/sbin/lintune-agent applier-once; F; LINTUNE_GUARD_SECONDS=300 /usr/sbin/lintune-agent applier-once
expect "after a check-in it is kept" "nft list table inet lintune | grep -q 'administration over SSH' && jq -e '.events[] | select(.kind==\"confirmed\")' /var/lib/lintune/results/settings.json >/dev/null"
F; worker
unlimit; drive configcheck "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F
expect "withdrawn profiles leave nothing behind" "[ ! -e /etc/sysctl.d/zz-lintune.conf ] && [ ! -e /etc/sudoers.d/zz-lintune-defaults ] && ! grep -q 'BEGIN LinTune' /etc/login.defs && ! nft list table inet lintune >/dev/null 2>&1"
expect "and the distribution's banner comes back" "[ ! -e /tmp/issue.net.orig ] || cmp -s /etc/issue.net /tmp/issue.net.orig"

echo "== standard configurations and exceptions"
unlimit; drive standards "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F; worker
expect "a standard in audit mode reports every setting and changes nothing" "[ ! -e /etc/security/pwquality.conf.d/60-lintune.conf ] && [ \"\$(q \"select count(*) from system_settings where system_id='$SID' and profile='Cyber Essentials (workstation)' and mode='audit'\")\" -ge 15 ]"
unlimit; drive standardready "$SID" "$W"
drive keyapprove "$SID" "$W"
unlimit; drive standardenforce "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F; worker
expect "the standard is applied, with the organisation's own value" "grep -qx 'minlen = 16' /etc/security/pwquality.conf.d/60-lintune.conf && grep -qx 'deny = 10' /etc/security/faillock.conf"
expect "the excepted setting is not sent, and the firewall is left alone" "! jq -e '.settings[] | select(.id==\"firewall.enabled\")' /var/lib/lintune/results/settings.json >/dev/null && ! nft list table inet lintune >/dev/null 2>&1"
expect "every other setting is enforced, none failed" "[ \"\$(q \"select concat(sum(mode='audit' and setting_id <> 'mac.apparmor'), ':', sum(state='failed')) from system_settings where system_id='$SID'\")\" = 0:0 ]"
unlimit; drive standardcheck "$SID" "$W"
# Notice to the owner a week before the end, then the end itself.
q "UPDATE config_exceptions SET expires_at = UTC_TIMESTAMP() + INTERVAL 2 DAY"
worker
expect "the owner is told by mail, once" "[ \"\$(q \"select count(*) from mail_outbox where subject like 'LinTune: an exception you own ends on %'\")\" = 1 ] && worker && [ \"\$(q \"select count(*) from mail_outbox where subject like 'LinTune: an exception you own ends on %'\")\" = 1 ]"
q "UPDATE config_exceptions SET expires_at = UTC_TIMESTAMP() - INTERVAL 1 SECOND"
worker; worker; F
expect "when it ends, the setting is sent again" "[ \"\$(q \"select state from config_exceptions\")\" = expired ] && jq -r .manifest.payload /var/lib/lintune/spool/manifest.json | base64 -d | jq -e '.resources[] | select(.kind==\"os_settings\") | .spec.settings[\"firewall.enabled\"]' >/dev/null"
unlimit; drive standardexpired "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F
expect "a withdrawn standard leaves nothing behind" "[ ! -e /etc/security/pwquality.conf.d/60-lintune.conf ] && ! grep -q 'BEGIN LinTune' /etc/security/faillock.conf && ! grep -q pam_faillock /etc/pam.d/common-auth && ! nft list table inet lintune >/dev/null 2>&1"

echo "== disk encryption and recovery keys in escrow"
truncate -s 64M $W/disk.img; DISK=$(losetup -f --show $W/disk.img)
printf 'e2e build passphrase' > $W/disk.pw; printf 'not the passphrase' > $W/wrong.pw; chmod 600 $W/disk.pw $W/wrong.pw
cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 $DISK $W/disk.pw
unlimit; drive disks "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F; worker
expect "an encrypted volume is found, waiting to be handed over" "[ \"\$(q \"select state from system_volumes where system_id='$SID' and device='$DISK'\")\" = awaiting_handover ]"
expect "handover with the wrong passphrase is refused" "! /usr/bin/lintune disk handover $DISK --passphrase-file $W/wrong.pw 2>/dev/null"
expect "handover gives LinTune a key slot of its own" "/usr/bin/lintune disk handover $DISK --passphrase-file $W/disk.pw | grep -q 'now holds key slot 1'"
/usr/sbin/lintune-agent applier-once; F
expect "a recovery key is made on the system and deposited, sealed" "[ \"\$(q \"select count(*) from disk_escrow where system_id='$SID'\")\" = 1 ] && ! q \"select sealed from disk_escrow\" | grep -Eq '[cbdefghijklnrtuv]{8}-[cbdefghijklnrtuv]{8}'"
/usr/sbin/lintune-agent applier-once; F; worker
expect "once the server holds it, the agent reports it in escrow" "[ \"\$(q \"select concat(state, ':', recovery_in_escrow) from system_volumes where system_id='$SID' and device='$DISK'\")\" = managed:1 ]"
expect "the passphrase never reached the server" "! q 'select * from disk_escrow, system_volumes, disk_events' | grep -q 'e2e build passphrase'"
unlimit; drive diskretrieve "$SID" "$W"
drive keyapprove "$SID" "$W"
worker
unlimit; drive diskcollect "$SID" "$W"
expect "the key shown opens the volume" "cryptsetup open --test-passphrase --key-file $W/recovery.key $DISK"
q "UPDATE disk_retrievals SET rotate_at = UTC_TIMESTAMP() - INTERVAL 1 SECOND"
worker; worker; F; /usr/sbin/lintune-agent applier-once; F; /usr/sbin/lintune-agent applier-once; F; worker
expect "after use the key is replaced, and the one read no longer opens the volume" "[ \"\$(q \"select count(*) from disk_escrow where system_id='$SID'\")\" = 2 ] && ! cryptsetup open --test-passphrase --key-file $W/recovery.key $DISK 2>/dev/null"
expect "the build passphrase still opens it, reported as not LinTune's" "cryptsetup open --test-passphrase --key-file $W/disk.pw $DISK && q \"select slots from system_volumes where device='$DISK'\" | grep -q '\"owner\": \"other\"'"
unlimit; drive diskcheck "$SID" "$W"
losetup -d $DISK

echo "== application configuration, with variables and secrets"
PHPV=$(ls /etc/php | sort -V | tail -1)
cp /etc/php/$PHPV/cli/php.ini $W/php.ini.orig
unlimit; drive appcfg "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F; worker
expect "the agent reports its key for secrets, and the server seals them to it" "[ \"\$(q \"select length(secrets_key) from systems where id='$SID'\")\" = 44 ] && [ \"\$(q \"select count(*) from appcfg_secret_copies where system_id='$SID'\")\" = 1 ]"
F; /usr/sbin/lintune-agent applier-once; F; worker
expect "a key in php.ini is set, the rest of the file as it was" "grep -qx 'expose_php = Off' /etc/php/$PHPV/cli/php.ini && [ \"\$(diff /etc/php/$PHPV/cli/php.ini $W/php.ini.orig | grep -c '^[<>]')\" = 2 ]"
expect "a template is rendered with a variable, a fact and a secret" "grep -q 'auth=e2e-secret-value' /etc/php/$PHPV/apache2/conf.d/99-lintune-sessions.ini && grep -q 'tcp://cache.e2e.internal:6379' /etc/php/$PHPV/apache2/conf.d/99-lintune-sessions.ini && grep -qx \"; \$(hostname)\" /etc/php/$PHPV/apache2/conf.d/99-lintune-sessions.ini"
expect "a file holding a secret is readable only by root and the web server's group" "[ \"\$(stat -c '%a %U %G' /etc/php/$PHPV/apache2/conf.d/99-lintune-sessions.ini)\" = '640 root www-data' ]"
expect "an Apache snippet passed apache2ctl and is in place" "grep -qx 'ServerSignature Off' /etc/apache2/conf-enabled/lintune-e2e.conf"
expect "the secret is nowhere on the server, in the manifest or in the signing log" "! q 'select * from appcfg_variables, appcfg_secret_copies' | grep -q e2e-secret-value && ! jq -r .manifest.payload /var/lib/lintune/spool/manifest.json | base64 -d | grep -q e2e-secret-value && grep -q '\"secrets-seal\"' /var/lib/lintune-signer/signing.log && ! grep -q e2e-secret-value /var/lib/lintune-signer/signing.log"
expect "nor in the agent's own state and report" "! grep -q e2e-secret-value /var/lib/lintune/applier/appconfig.json /var/lib/lintune/results/appconfig.json"
expect "the agent reports both applications configured, none failed" "[ \"\$(q \"select group_concat(app order by app) from system_appcfg where system_id='$SID' and state in ('compliant','changed')\")\" = apache2,php ]"
# A change made by hand is found within a minute and put right.
sed -i 's/^expose_php = Off/expose_php = On/' /etc/php/$PHPV/cli/php.ini; sleep 61; /usr/sbin/lintune-agent applier-once
expect "a key changed by hand is put right" "grep -qx 'expose_php = Off' /etc/php/$PHPV/cli/php.ini"
F; worker
unlimit; drive appcfgbad "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F; worker
expect "a snippet apache2ctl refuses is put back, and reported" "grep -qx 'ServerSignature Off' /etc/apache2/conf-enabled/lintune-e2e.conf && [ \"\$(q \"select state from system_appcfg where system_id='$SID' and app='apache2'\")\" = failed ]"
unlimit; drive appcfgcheck "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F
expect "withdrawn profiles leave nothing behind, and php.ini is as it was" "[ ! -e /etc/apache2/conf-enabled/lintune-e2e.conf ] && [ ! -e /etc/php/$PHPV/apache2/conf.d/99-lintune-sessions.ini ] && cmp -s /etc/php/$PHPV/cli/php.ini $W/php.ini.orig"

echo "== desktop settings, and typed policy for the browsers, mail client and office suite"
# A policies file written by hand before LinTune, and the organisation's own certificate authority.
install -d -m 0755 /etc/firefox/policies; printf '{"policies": {"DisableAppUpdate": true}}\n' > /etc/firefox/policies/policies.json
printf -- '-----BEGIN CERTIFICATE-----\nMIIBe2e\n-----END CERTIFICATE-----\n' > /usr/local/share/ca-certificates/e2e-root.crt
unlimit; drive typed "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F; worker
FFP=/etc/firefox/policies/policies.json
expect "Firefox's policies are written, the hand-written file kept aside" "jq -e '.policies.Homepage.URL == \"https://intranet.e2e.internal/\" and .policies.ExtensionSettings[\"*\"].installation_mode == \"blocked\" and .policies.ExtensionSettings[\"passwords@nextcloud\"].installation_mode == \"force_installed\" and (.policies | has(\"DisableAppUpdate\") | not)' $FFP >/dev/null"
expect "with the organisation's authority beside them, all readable by the people who run Firefox" "cmp -s /usr/local/share/ca-certificates/e2e-root.crt /etc/firefox/policies/certificates/e2e-root.crt && jq -e '.policies.Certificates.Install == [\"/etc/firefox/policies/certificates/e2e-root.crt\"]' $FFP >/dev/null && [ \"\$(stat -c %a /etc/firefox/policies/certificates /etc/chromium-browser /etc/chromium-browser/policies/managed /etc/thunderbird/policies $FFP | tr '\\n' ' ')\" = '755 755 755 755 644 ' ]"
expect "Chromium and Chrome get the same policies, in their own form" "jq -e '.ExtensionInstallBlocklist == [\"*\"] and .HomepageLocation == \"https://intranet.e2e.internal/\" and .DnsOverHttpsMode == \"off\"' /etc/chromium-browser/policies/managed/00-lintune.json >/dev/null && cmp -s /etc/chromium-browser/policies/managed/00-lintune.json /etc/opt/chrome/policies/managed/00-lintune.json"
expect "Thunderbird blocks remote content, and people cannot change it" "jq -e '.policies.Preferences[\"mailnews.message_display.disable_remote_image\"] == {\"Value\": true, \"Status\": \"locked\"}' /etc/thunderbird/policies/policies.json >/dev/null"
expect "LibreOffice's layer is well formed, with macros off and every value final" "python3 -I -c 'import sys, xml.dom.minidom as m; m.parse(sys.argv[1])' /etc/libreoffice/registry/lintune.xcd && grep -q '<prop oor:name=\"DisableMacrosExecution\" oor:type=\"xs:boolean\" oor:finalized=\"true\"><value>true</value>' /etc/libreoffice/registry/lintune.xcd && ! grep -q 'finalized=\"false\"' /etc/libreoffice/registry/lintune.xcd"
expect "the default applications are set" "grep -qx 'application/pdf=org.gnome.Papers.desktop;' /etc/xdg/mimeapps.list"
expect "the agent reports every typed setting in force, none failed" "[ \"\$(q \"select concat(count(*), ':', sum(state in ('compliant','changed'))) from system_settings where system_id='$SID' and (setting_id like 'browser.%' or setting_id like 'mail.%' or setting_id like 'office.%' or setting_id = 'desktop.default_apps')\")\" = 10:10 ]"
# A change made within an application's policy is found and put right.
printf '{"policies": {}}\n' > /etc/thunderbird/policies/policies.json; sleep 31; /usr/sbin/lintune-agent applier-once
expect "a policy changed by hand is put right" "grep -q disable_remote_image /etc/thunderbird/policies/policies.json"
F; worker
unlimit; drive typedcheck "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F
expect "withdrawn, LinTune's policies go and the hand-written file comes back" "[ ! -e /etc/chromium-browser/policies/managed/00-lintune.json ] && [ ! -e /etc/opt/chrome/policies/managed/00-lintune.json ] && [ ! -e /etc/thunderbird/policies/policies.json ] && [ ! -e /etc/libreoffice/registry/lintune.xcd ] && [ ! -e /etc/xdg/mimeapps.list ] && [ ! -e /etc/firefox/policies/certificates/e2e-root.crt ] && jq -e '.policies.DisableAppUpdate == true' $FFP >/dev/null"

echo "== remote support through the relay"
dpkg -i "$W"/dist/lintune-relay_*.deb >/dev/null
expect "the relay has an account of its own, which cannot reach the signing service" "id lintune-relay && ! id -nG lintune-relay | grep -qw lintune-signclients"
cp tls/server.pem /etc/lintune/relay/server.pem; cp tls/server.key /etc/lintune/relay/server.key; cp $S/ca.pem /etc/lintune/relay/ca.pem; cp $S/roots.json /etc/lintune/relay/roots.json
printf '{"listen": "127.0.0.1:8446", "cert": "/etc/lintune/relay/server.pem", "key": "/etc/lintune/relay/server.key", "ca": "/etc/lintune/relay/ca.pem", "roots": "/etc/lintune/relay/roots.json"}\n' > /etc/lintune/relay/relay.json
chgrp lintune-relay /etc/lintune/relay/*; chmod 0640 /etc/lintune/relay/*
expect "the relay will not run as root" "! /usr/sbin/lintune-relay -config /etc/lintune/relay/relay.json 2>/dev/null"
runuser -u lintune-relay -- /usr/sbin/lintune-relay -config /etc/lintune/relay/relay.json > $W/relay.out 2>&1 &
sleep 1
listening() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
expect "the relay listens, holding nothing that can sign or open a session" "listening 8446 && ! ls /etc/lintune/relay | grep -Eq 'online|escrow|secrets|ca.key|signer'"
sed -i "s#'support_relay' => 'agent.lintune.example.org:8446'#'support_relay' => 'localhost:8446'#" /etc/lintune/common.php
# The system's own SSH server, on the loopback address, unless one is already there.
mkdir -p /run/sshd; listening 22 || /usr/sbin/sshd -o ListenAddress=127.0.0.1 -o PidFile=$W/sshd.pid || true
unlimit; drive support "$SID" "$W"
worker
expect "the signing service grants the session, and logs it" "[ \"\$(q \"select state from support_sessions where system_id='$SID' order by requested_at limit 1\")\" = granted ] && grep -q '\"support-grant\"' /var/lib/lintune-signer/signing.log"
F
expect "the system takes the session up at its check-in, and connects out to the relay" "sleep 2; pgrep -u lintune -f 'lintune-agent support-tunnel' >/dev/null && [ \"\$(q \"select concat(accepted_at is not null, ':', agent_token is null) from support_sessions where system_id='$SID' order by requested_at limit 1\")\" = 1:1 ] && grep -q '\"side\":\"agent\"' $W/relay.out"
/usr/sbin/lintune-agent applier-once
CODE=$(cat $W/support.code); SESS=${CODE%%.*}
expect "a wrong code is turned away" "! lintune support connect localhost:8446 $SESS.\$(openssl rand -hex 32) </dev/null 2>$W/wrong.err && grep -q 'token' $W/wrong.err"
ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$W/support_known_hosts -o HostKeyAlgorithms=ssh-ed25519 -o HostKeyAlias=e2e-system \
    -o ProxyCommand="lintune support connect localhost:8446 $CODE" nobody-adm@e2e-system true >$W/support-ssh.out 2>&1 || true
expect "the sysadmin's SSH connection reaches the system's own SSH server through the relay" "grep -qF \"\$(cut -d' ' -f2 /etc/ssh/ssh_host_ed25519_key.pub)\" $W/support_known_hosts"
expect "which still asks for a security key and certificate" "grep -qi 'permission denied' $W/support-ssh.out"
sleep 2
expect "the session is recorded as joined and ended, with what passed" "[ \"\$(q \"select concat(state, ':', connected_at is not null, ':', bytes_to_system > 0, ':', bytes_from_system > 0) from support_sessions where id='$SESS'\")\" = ended:1:1:1 ]"
expect "a session's code works once" "! lintune support connect localhost:8446 $CODE </dev/null 2>$W/again.err && grep -Eq 'already been used|did not arrive' $W/again.err"
expect "the relay logs the session and never its codes" "grep -q '\"event\":\"joined\"' $W/relay.out && grep -q '\"event\":\"closed\"' $W/relay.out && ! grep -q \"\${CODE#*.}\" $W/relay.out"
expect "the tunnel has gone" "! pgrep -u lintune -f 'lintune-agent support-tunnel' >/dev/null"
unlimit; drive supportcheck "$SID" "$W"
worker; F
expect "a session ended in the console before it was taken up is never offered to the system" "[ \"\$(q \"select count(*) from support_sessions where system_id='$SID' and accepted_at is not null\")\" = 1 ]"

echo "== recording of sessions"
dpkg -i "$W"/dist/lintune-recorder_*.deb >/dev/null
expect "the recorder and its gate have accounts of their own, and the worker may take sessions in" \
    "id lintune-recorder >/dev/null && id lintune-recorder-gate >/dev/null && ! id -nG lintune-recorder-gate | tr ' ' '\\n' | grep -qx lintune-recorder && id -nG lintune-worker | tr ' ' '\\n' | grep -qx lintune-recorder && [ \"\$(stat -c %U:%G:%a /var/lib/lintune-recorder/io)\" = lintune-recorder:lintune-recorder:2770 ]"
cp tls/server.pem /etc/lintune/recorder-gate/server.pem; cp tls/server.key /etc/lintune/recorder-gate/server.key; cp $S/ca.pem /etc/lintune/recorder-gate/ca.pem
sed 's/"0.0.0.0:8447"/"127.0.0.1:8447"/' /usr/share/lintune-recorder/gate.json.example > /etc/lintune/recorder-gate/gate.json
cp /usr/share/lintune-recorder/sudo_logsrvd.conf.example /etc/lintune/recorder/sudo_logsrvd.conf
chgrp lintune-recorder-gate /etc/lintune/recorder-gate/*; chmod 0640 /etc/lintune/recorder-gate/*
chgrp lintune-recorder /etc/lintune/recorder/*; chmod 0640 /etc/lintune/recorder/*
install -d -o lintune-recorder -g lintune-recorder -m 0750 /run/lintune-recorder
expect "the gate will not run as root" "! /usr/sbin/lintune-recorder -config /etc/lintune/recorder-gate/gate.json 2>/dev/null"
recorder() {
    setpriv --reuid=lintune-recorder --regid=lintune-recorder --init-groups /usr/sbin/sudo_logsrvd -n -f /etc/lintune/recorder/sudo_logsrvd.conf >> $W/recorder.out 2>&1 & LOGPID=$!
    setpriv --reuid=lintune-recorder-gate --regid=lintune-recorder-gate --init-groups /usr/sbin/lintune-recorder -config /etc/lintune/recorder-gate/gate.json >> $W/gate.out 2>&1 & RECPID=$!
    sleep 1
}
recorder
expect "the gate listens with TLS, and the log server on the loopback address alone" \
    "listening 8447 && listening 30343 && grep -qx 'listen_address = 127.0.0.1:30343' /etc/lintune/recorder/sudo_logsrvd.conf && [ \"\$(ps -o uid= -p $RECPID | tr -d ' ')\" = \"\$(id -u lintune-recorder-gate)\" ]"
expect "the gate turns away a client with no certificate" "timeout 5 openssl s_client -connect 127.0.0.1:8447 -CAfile /etc/lintune/ca.pem </dev/null >/dev/null 2>&1; sleep 1; grep -q '\"event\":\"refused\"' $W/gate.out"
sed -i "s#'recorder' => ''#'recorder' => 'localhost:8447'#" /etc/lintune/common.php
unlimit; drive recording "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once
expect "the system sends what is done through sudo to the recorder, with its own certificate" \
    "visudo -cf /etc/sudoers.d/zz-lintune-recording >/dev/null && grep -q 'log_servers = localhost:8447(tls)' /etc/sudoers.d/zz-lintune-recording && grep -q '^Defaults log_input' /etc/sudoers.d/zz-lintune-recording && [ \"\$(stat -c %a /etc/sudoers.d/zz-lintune-recording)\" = 440 ]"
expect "a command run through sudo runs, and reaches the recorder" \
    "[ \"\$(LINTUNE_E2E_SECRET=hunter2 sudo -u nobody sh -c 'echo recorded-by-lintune')\" = recorded-by-lintune ] && sleep 2 && find /var/lib/lintune-recorder/io -name log.json | grep -q ."
worker
expect "the worker takes the session in, for this system, and removes the recorder's copy" \
    "[ \"\$(q \"select concat(system_id, ':', run_user, ':', complete) from session_recordings where command like '%recorded-by-lintune%'\")\" = \"$SID:nobody:1\" ] && ! find /var/lib/lintune-recorder/io -name log.json -not -path '*/unmatched/*' | grep -q ."
expect "the gate logs which system sent it, and nothing of what was sent" "grep -q 'acme/$SID' $W/gate.out && ! grep -q recorded-by-lintune $W/gate.out"
unlimit; drive recordingcheck "$SID" "$W"
kill $RECPID $LOGPID 2>/dev/null; wait $RECPID $LOGPID 2>/dev/null || true
expect "while the recorder cannot be reached, strict recording refuses privilege" "! sudo -u nobody true 2>/dev/null"
recorder
expect "and once it can again, privilege is back" "sudo -u nobody true"
unlimit; drive recordingoff "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once
kill $RECPID $LOGPID 2>/dev/null; wait $RECPID $LOGPID 2>/dev/null || true
expect "withdrawn, sudo no longer needs the recorder" "[ ! -e /etc/sudoers.d/zz-lintune-recording ] && sudo -u nobody true"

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
# Mail to people, queued while no relay was listening, is held back until the alert tests are done.
q "UPDATE mail_outbox SET next_at = UTC_TIMESTAMP() + INTERVAL 1 DAY WHERE status = 'queued'"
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
# Mail to people waits while the relay is away and is sent when it is back.
q "UPDATE mail_outbox SET next_at = NULL"; worker; sleep 1
expect "a person is told when their password changes" "grep -l 'Subject: Your password was changed' $W/mail/*.eml | xargs grep -l 'X-Rcpt: <alice@example.org>' >/dev/null"
unlimit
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
m['generation'] += 1; m['resources'] = [{'kind': 'package', 'id': 'evil', 'spec': {'name': 'netcat-openbsd'}}]
open(sys.argv[1] + '.gen', 'w').write('%020d' % m['generation'])
sm['manifest']['payload'] = base64.b64encode(json.dumps(m).encode()).decode()
json.dump(sm, open(sys.argv[1], 'w'))
PY
/usr/sbin/lintune-agent applier-once 2>/dev/null || true
expect "applier refuses a tampered manifest and says so" \
    "[ ! -f /var/lib/lintune/results/result-\$(cat /var/lib/lintune/spool/manifest.json.gen).json ] && jq -e '.last_rejection | test(\"signature\")' /var/lib/lintune/results/applier-status.json >/dev/null"
cp good.json /var/lib/lintune/spool/manifest.json; rm -f /var/lib/lintune/spool/manifest.json.gen
expect "signer refuses a resource of a kind it does not know" \
    "runuser -u lintune-worker -- curl -s --unix-socket /run/lintune/signer.sock -X POST http://s/v1/manifest -d '{\"manifest\":{\"type\":\"lintune.manifest.v1\",\"tenant\":\"acme\",\"system_id\":\"$SID\",\"generation\":9,\"issued_at\":\"$(date -u +%FT%TZ)\",\"not_after\":\"$(date -u -d '+1 day' +%FT%TZ)\",\"resources\":[{\"kind\":\"package\",\"id\":\"x\",\"spec\":{}}]}}' | grep -qi resource"
expect "spent token is refused" "! LINTUNE_ROOT=$W/agent3 LINTUNE_TOKEN='$TOKEN' /usr/sbin/lintune-agent enrol >/dev/null 2>&1"
echo "$TOKEN" > $W/loose.token; chmod 0644 $W/loose.token
expect "a token file readable by others is refused" "! LINTUNE_ROOT=$W/agent3 /usr/sbin/lintune-agent enrol -token-file $W/loose.token >/dev/null 2>&1"

echo "== roles and standard tooling"
unlimit; drive roles "$SID" "$W"
OG=$(q "select id from system_groups where name='Office workstations'"); PG=$(q "select id from system_groups where name='Penetration testing workstations'")
expect "the office role's applications are in the catalogue, the repository's one left out" "[ \"\$(q \"select count(*) from applications where package in ('libreoffice-writer','nextcloud-desktop','papers','ptyxis','remmina','clamav') or (kind='snap' and package in ('firefox','thunderbird'))\")\" = 8 ] && [ \"\$(q \"select count(*) from applications where package='element-desktop'\")\" = 0 ]"
expect "and required for its group, in enforce mode" "[ \"\$(q \"select count(*) from app_assignments where target_id='$OG' and intent='required' and mode='enforce'\")\" = 31 ]"
expect "the penetration testing group requires the office tooling and its own, the two from publishers' repositories left out" "[ \"\$(q \"select count(*) from app_assignments where target_id='$PG' and intent='required'\")\" = 68 ] && [ \"\$(q \"select count(*) from applications where package in ('element-desktop','metasploit-framework')\")\" = 0 ]"
expect "the universe packages are admitted by name" "q \"select component_exceptions from tenants where slug='acme'\" | grep -q '\"nextcloud-desktop\"' && q \"select component_exceptions from tenants where slug='acme'\" | grep -q '\"masscan\"'"
expect "the profile is made once and assigned to both groups" "[ \"\$(q \"select count(*) from config_profiles where name='Office desktop and applications'\")\" = 1 ] && [ \"\$(q \"select count(*) from config_assignments a join config_profiles p on p.id=a.profile_id where p.name='Office desktop and applications' and a.target_id in ('$OG','$PG')\")\" = 2 ]"
expect "Cyber Essentials and Level 1 are assigned to the office group, in audit mode" "[ \"\$(q \"select group_concat(standard order by standard) from standard_assignments where target_id='$OG' and mode='audit'\")\" = 'ce,level1' ]"
expect "allstaff and pentest may log in to their groups" "[ \"\$(q \"select count(*) from grants g join user_groups u on u.id=g.user_group_id where (u.name='allstaff' and g.system_group_id='$OG') or (u.name='pentest' and g.system_group_id='$PG')\")\" = 2 ]"
expect "adoption is in the audit record" "[ \"\$(q \"select count(*) from audit_log where action='role.adopted'\")\" = 3 ]"

echo "== printers, and the printing and sync client settings"
pgrep -x cupsd >/dev/null || systemctl start cups 2>/dev/null || /usr/sbin/cupsd
for p in Home-Inkjet Reception Boardroom; do lpadmin -x $p 2>/dev/null || true; done
# A printer added by hand, and the sync client's desktop file as its package would install it.
lpadmin -p Home-Inkjet -v socket://127.0.0.1:9101
NCD=/usr/share/applications/com.nextcloud.desktopclient.nextcloud.desktop
[ -e $NCD ] && NCD_KEEP=1 || { printf '[Desktop Entry]\nType=Application\nName=Nextcloud Desktop\nExec=nextcloud %%u\n' > $NCD; chmod 0644 $NCD; }
rm -f /etc/cups/cups-browsed.conf.e2e-was; [ -e /etc/cups/cups-browsed.conf ] && cp -p /etc/cups/cups-browsed.conf /etc/cups/cups-browsed.conf.e2e-was
unlimit; drive printers "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F; worker
expect "the reception queue is made, with its address, description and location, and shared with no one" "lpstat -v Reception | grep -q 'socket://127.0.0.1:9100' && lpstat -l -p Reception | grep -q 'Description: Reception desk' && lpstat -l -p Reception | grep -q 'Location: Duxford' && lpoptions -p Reception | grep -q 'printer-is-shared=false'"
expect "and it is the default printer" "lpstat -d | grep -qx 'system default destination: Reception'"
expect "the driverless printer CUPS could not reach leaves no half-made queue" "! lpstat -v Boardroom 2>/dev/null | grep -q device"
expect "the printer added by hand is left alone" "lpstat -v Home-Inkjet | grep -q 'socket://127.0.0.1:9101'"
expect "the agent reports the queue added and the refusal" "[ \"\$(q \"select count(*) from reports r, json_table(r.result, '\$.resources[*]' columns (kind varchar(32) path '\$.kind', rid varchar(64) path '\$.id', outcome varchar(16) path '\$.outcome', detail varchar(400) path '\$.detail')) j where r.system_id='$SID' and j.kind='printer' and ((j.rid='Reception' and j.outcome='changed' and j.detail like 'added: socket%') or (j.rid='Boardroom' and j.outcome='failed' and j.detail like 'CUPS refused the queue%'))\")\" = 2 ]"
expect "printers found on the network are not added" "grep -qx 'CreateIPPPrinterQueues No' /etc/cups/cups-browsed.conf && grep -qx 'BrowseRemoteProtocols none' /etc/cups/cups-browsed.conf"
expect "the sync client starts at login, told where the organisation's Nextcloud is" "grep -qx 'Exec=nextcloud --overrideserverurl https://cloud.e2e.internal' /etc/xdg/autostart/lintune-com.nextcloud.desktopclient.nextcloud.desktop"
unlimit; drive printerscheck "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F; worker
expect "a printer moved is moved on the system" "lpstat -l -p Reception | grep -q 'Location: Penryn'"
unlimit; drive printersgone "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F; worker
expect "printers deleted, LinTune's queue goes and the one added by hand stays" "! lpstat -v Reception 2>/dev/null | grep -q device && lpstat -v Home-Inkjet | grep -q device"
expect "withdrawn, cups-browsed's configuration is as it was and the sync client no longer starts at login" "{ [ -e /etc/cups/cups-browsed.conf.e2e-was ] && cmp -s /etc/cups/cups-browsed.conf /etc/cups/cups-browsed.conf.e2e-was || [ ! -e /etc/cups/cups-browsed.conf ]; } && [ ! -e /etc/xdg/autostart/lintune-com.nextcloud.desktopclient.nextcloud.desktop ]"
lpadmin -x Home-Inkjet 2>/dev/null || true; rm -f /etc/cups/cups-browsed.conf.e2e-was; [ -n "${NCD_KEEP:-}" ] || rm -f $NCD

echo "== the desktop companion"
unlimit; drive companionoffer "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F
expect "policy installs the desktop companion from LinTune's own repository" "dpkg -s lintune-companion 2>/dev/null | grep -q 'Status: install ok installed' && apt-cache policy lintune-companion | grep -q localhost:8443/repo"
expect "the companion's account and its two directories are made" "getent passwd lintune-companion >/dev/null && [ \"\$(stat -c %U:%G:%a /var/lib/lintune/companion)\" = lintune-companion:lintune:2750 ] && [ \"\$(stat -c %U:%G:%a /var/lib/lintune/companion-in)\" = lintune:lintune-companion:2750 ]"
if [ -d /run/systemd/system ]; then
expect "its socket is enabled, for the service to start on demand" "systemctl is-enabled lintune-companion.socket >/dev/null"
fi
expect "the service refuses to run as root" "! /usr/sbin/lintune-agent companion -socket /tmp/lintune-e2e-root.sock 2>/dev/null"
# The service on a socket of the test's own, whether or not systemd runs here.
install -d -o lintune-companion -m 0755 /run/lintune-companion-e2e
CS=/run/lintune-companion-e2e/companion.sock
runuser -u lintune-companion -- /usr/sbin/lintune-agent companion -socket $CS -idle 30m & CPID=$!
sleep 1
C() { runuser -u bob -- env LINTUNE_COMPANION_SOCKET=$CS /usr/bin/lintune-companion "$@"; }
expect "bob sees that his computer is managed, healthy and in touch" "C --status | grep -q 'Managed by: LinTune (acme)' && C --status | grep -q 'Health:     all is well'"
expect "root, who is not a person, is not answered" "! env LINTUNE_COMPANION_SOCKET=$CS /usr/bin/lintune-companion --status 2>/dev/null"
EXTRA=$(q "select id from applications where name='E2E Extra'")
expect "the fetcher brings what each person is offered on this computer" "C --apps | grep -qx '$EXTRA  E2E Extra: available'"
expect "something not offered cannot be asked for" "! C --install 00000000-0000-4000-8000-000000000000 2>/dev/null"
expect "bob asks to install it, with no administrator's rights" "C --install $EXTRA && C --apps | grep -q 'E2E Extra: waiting to install'"
# A companion that lied would put in the outbox what the person could not ask for.
jq --arg at "$(date -u +%FT%TZ)" '. + [{"id":"ffffffffffffffffffffffff","user":"bob","kind":"install","application_id":"00000000-0000-4000-8000-00000000000f","at":$at}]' \
    /var/lib/lintune/companion/outbox.json > $W/outbox.json && install -o lintune-companion -g lintune -m 0640 $W/outbox.json /var/lib/lintune/companion/outbox.json
F
expect "the server takes bob's request, and refuses one he could not have made" \
    "[ \"\$(q \"select i.state from app_self_installs i join users u on u.id = i.user_id where u.username = 'bob' and i.application_id = '$EXTRA' and i.system_id = '$SID'\")\" = installed ] && jq -e '.ffffffffffffffffffffffff.outcome == \"refused\"' /var/lib/lintune/companion-in/results.json >/dev/null"
worker; F; /usr/sbin/lintune-agent applier-once; F
expect "the application is installed, and bob sees it so" "dpkg -s e2e-extra 2>/dev/null | grep -q 'Status: install ok installed' && C --apps | grep -q 'E2E Extra: installed'"
drive companioncheck "$SID" "$W"
expect "bob asks to remove it again" "C --remove $EXTRA"
F; worker; F; /usr/sbin/lintune-agent applier-once; F
expect "and it is removed" "! dpkg -s e2e-extra >/dev/null 2>&1"
# A pending restart: the applier's published state stands in for a real one.
NOW=$(date -u +%s)
printf '{"needed":true,"since":"%s","due":"%s","class":"workstation"}\n' "$(date -u -d @$((NOW-60)) +%FT%TZ)" "$(date -u -d @$((NOW+86400)) +%FT%TZ)" > /var/lib/lintune/status/restart.json
expect "a restart cannot be put off beyond its limit" "! C --restart $(date -d @$((NOW+3*86400)) +%FT%H:%M) 2>/dev/null"
expect "bob chooses a time before it is due, which the service records as his" \
    "C --restart $(date -d @$((NOW+7200)) +%FT%H:%M) | grep -q 'This computer will restart' && jq -e --argjson uid $(id -u bob) '.user == \"bob\" and .uid == \$uid' /var/lib/lintune/companion/restart-choice.json >/dev/null"
expect "his status shows the time he chose" "C --status | grep -q 'you chose'"
expect "the lintune command shows the restart" "lintune status | grep -q '^Restart:       needed by'"
rm -f /var/lib/lintune/status/restart.json /var/lib/lintune/companion/restart-choice.json
# Help: asked on the computer, answered in the console, read on the computer.
expect "a request for help needs a topic LinTune knows" "! C --ask-help lunch --message 'where?' 2>/dev/null"
expect "bob asks for help with a device" "C --ask-help device --message 'My new USB headset is not recognised.' && C --requests | grep -q 'A device or accessory, asked .*: waiting to be sent'"
F; worker
expect "the request reaches the console, and raises an alert" "[ \"\$(q \"select h.status from help_requests h join users u on u.id = h.user_id where u.username = 'bob' and h.topic = 'device'\")\" = open ] && [ \"\$(q \"select count(*) from events where type = 'help.requested' and state = 'open'\")\" = 1 ]"
expect "bob sees that it waits for an answer" "C --requests | grep -q ': waiting for an answer'"
unlimit; drive companionhelp "$SID" "$W"
F; worker
expect "bob reads the answer on his computer, and the alert clears" "C --requests | grep -q 'Answer from' && C --requests | grep -q 'left-hand port' && [ \"\$(q \"select count(*) from events where type = 'help.requested' and state = 'open'\")\" = 0 ]"
# A security key enrolled on the computer, which counts only once confirmed in the portal.
cred() { echo "$(head -c 64 /dev/urandom | base64 -w0),$( (printf '\004'; head -c 64 /dev/urandom) | base64 -w0),es256,+presence"; }
E() { runuser -u bob -- env LINTUNE_COMPANION_SOCKET=$CS /usr/bin/python3 -I -c "import sys; sys.path.insert(0, '/usr/lib/lintune-companion'); from lintune_companion import client; print(client.enrol_key(sys.argv[1])['code'])" "$1"; }
KEYCRED=$(cred)
expect "a credential made for someone else is refused" "! E alice:$KEYCRED 2>/dev/null"
CODE=$(E "bob:$KEYCRED")
expect "bob enrols a key and is given a code to confirm it with" "[ \${#CODE} -eq 6 ] && C --requests | grep -q 'waiting to be sent (code ${CODE:0:3} ${CODE:3})'"
F
expect "the enrolment waits at the server, and counts nowhere yet" "[ \"\$(q \"select e.state from u2f_enrolments e join users u on u.id = e.user_id where u.username = 'bob'\")\" = pending ] && ! grep -qF '$KEYCRED' /etc/lintune/u2f_keys"
unlimit; drive companionkey "$SID" "$W" "$CODE"
worker; F; /usr/sbin/lintune-agent applier-once; F
expect "confirmed in the portal, bob's key signs him in to the computer" "grep '^bob:' /etc/lintune/u2f_keys | grep -qF '$KEYCRED' && C --requests | grep -q 'Security key, enrolled .*: confirmed'"
CODE2=$(E "$(cred)"); F
unlimit; drive companionkeyreject "$SID" "$W"
worker
expect "a key bob says he did not enrol is set aside, and raises an alert" "[ \"\$(q \"select count(*) from events where type = 'security_key.enrolment_rejected' and state = 'open'\")\" = 1 ]"
# Attended support at bob's desktop. This machine stands in for a
# workstation while it lasts; a listener on the remote desktop port stands in
# for GNOME Remote Desktop, and bob's answer is given through the service as
# his companion gives it.
SCLASS=$(q "select class from systems where id='$SID'")
q "update systems set class='workstation' where id='$SID'" >/dev/null
python3 -I -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', 3389)); s.listen()
c, _ = s.accept(); d = c.recv(100); c.sendall(d.upper()); c.close()" & RDPID=$!
unlimit; drive desktopsupport "$SID" "$W"
worker; F; sleep 2
DCODE=$(cat $W/desktop.code); DSESS=${DCODE%%.*}
expect "the workstation takes the session up and asks bob, naming the sysadmin and the reason, before anything is shared" \
    "C --support | grep -q 'peter asks to see your screen (waiting for your answer)' && C --support | grep -q 'headset' && [ ! -e /var/lib/lintune/spool/support/$DSESS.json ] && [ \"\$(q \"select consent from support_sessions where id='$DSESS'\")\" = asking ]"
SA() { runuser -u "$1" -- env LINTUNE_COMPANION_SOCKET=$CS /usr/bin/python3 -I -c "import sys; sys.path.insert(0, '/usr/lib/lintune-companion'); from lintune_companion import client
client.allow_support(sys.argv[1], {'port': 3389, 'fingerprint': ':'.join(['ab'] * 32), 'username': 'lintune', 'password': 'Zq3VtY8mN2pK7rLs9wXcE2Ee'})" "$2"; }
expect "root, who is not a person, cannot answer for bob's screen" "! SA root $DSESS 2>/dev/null && ! C --support | grep -q 'shared'"
expect "bob allows viewing" "SA bob $DSESS && sleep 4 && [ \"\$(q \"select concat(consent, ':', rdp_username, ':', rdp_port, ':', rdp_password_sealed is not null, ':', instr(hex(rdp_password_sealed), hex('Zq3VtY8mN2pK7rLs9wXcE2Ee'))) from support_sessions where id='$DSESS'\")\" = view:lintune:3389:1:0 ]"
unlimit; drive desktopcreds "$SID" "$W"
lintune support forward --listen 127.0.0.1:3391 localhost:8446 "$DCODE" 2>$W/forward.err & FWD=$!
sleep 1
expect "forward listens on loopback addresses only" "! timeout 5 lintune support forward --listen 0.0.0.0:3392 localhost:8446 $DCODE >$W/forward-any.err 2>&1 && grep -q 'loopback address only' $W/forward-any.err"
expect "the sysadmin's client reaches bob's screen through the relay" \
    "[ \"\$(python3 -I -c \"import socket; c = socket.create_connection(('127.0.0.1', 3391)); c.sendall(b'rdp-hello'); print(c.recv(100).decode())\")\" = RDP-HELLO ]"
wait $RDPID 2>/dev/null || true; wait $FWD 2>/dev/null || true
expect "the session is recorded as joined" "sleep 2; [ \"\$(q \"select connected_at is not null from support_sessions where id='$DSESS'\")\" = 1 ]"
expect "when the session ends, its password is forgotten, the tunnel goes and so does the ask" \
    "sleep 3; [ \"\$(q \"select concat(state, ':', rdp_password_sealed is null) from support_sessions where id='$DSESS'\")\" = ended:1 ] && [ ! -e /var/lib/lintune/companion-in/support-$DSESS.json ] && ! pgrep -u lintune -f \"support-tunnel $DSESS\" >/dev/null"
# A second session, which bob lets control and then ends himself.
python3 -I -c "
import socket, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', 3389)); s.listen()
c, _ = s.accept(); time.sleep(60)" & RDPID=$!
unlimit; drive desktopsupport2 "$SID" "$W"
worker; F; sleep 2
DCODE2=$(cat $W/desktop2.code); DSESS2=${DCODE2%%.*}
SA bob $DSESS2; sleep 3
lintune support forward --listen 127.0.0.1:3391 localhost:8446 "$DCODE2" 2>/dev/null & FWD=$!
sleep 1; python3 -I -c "import socket, time; c = socket.create_connection(('127.0.0.1', 3391)); time.sleep(30)" & HOLD=$!
sleep 3
expect "bob lets the sysadmin take control, which is recorded" \
    "runuser -u bob -- env LINTUNE_COMPANION_SOCKET=$CS /usr/bin/python3 -I -c \"import sys; sys.path.insert(0, '/usr/lib/lintune-companion'); from lintune_companion import client; client.support_control('$DSESS2')\" && sleep 4 && [ \"\$(q \"select consent from support_sessions where id='$DSESS2'\")\" = control ]"
expect "bob ends the session himself, which closes it at once" \
    "C --end-support $DSESS2 >/dev/null && sleep 4 && [ \"\$(q \"select concat(state, ':', ended_by, ':', rdp_password_sealed is null) from support_sessions where id='$DSESS2'\")\" = 'ended:the person:1' ] && ! pgrep -u lintune -f \"support-tunnel $DSESS2\" >/dev/null"
kill $HOLD $FWD $RDPID 2>/dev/null || true
# A third, which bob refuses.
unlimit; drive desktopsupport3 "$SID" "$W"
worker; F; sleep 2
DSESS3=$(cut -d. -f1 $W/desktop3.code)
expect "bob refuses, and nothing is shared" "C --refuse-support $DSESS3 | grep -q Refused && sleep 4 && [ \"\$(q \"select concat(state, ':', consent, ':', rdp_username is null) from support_sessions where id='$DSESS3'\")\" = ended:refused:1 ]"
unlimit; drive desktopcheck "$SID" "$W"
# What bob finds set up when he signs in: a mail account in Thunderbird,
# a share in Files, and a login and a logout script, which run only once
# another administrator has approved them. The helper runs as bob, as his
# user unit would run it at login and logout, with none of the runner's own
# XDG directories.
echo "== the per-person session helper"
expect "the companion's package enables the session helper for every graphical session" "[ -f /usr/lib/systemd/user/lintune-session.service ] && [ -L /etc/systemd/user/graphical-session.target.wants/lintune-session.service ]"
unlimit; drive sessionsetup "$SID" "$W"
q "select id from session_scripts where state='pending' order by name" > $W/session.ids
unlimit; drive sessionapprove "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F
expect "bob's session file is written, readable by bob and root alone" \
    "[ \"\$(stat -c '%a %U %G' /var/lib/lintune/session/bob.json)\" = '640 root bob' ] && [ \"\$(stat -c %a /var/lib/lintune/session)\" = 711 ] && jq -e '.user == \"bob\" and .email == \"bob@example.org\" and .mail.imap_host == \"mail.acme.example\" and (.shares | length) == 1 and .login[0].name == \"Greeting\" and .logout[0].name == \"Farewell\"' /var/lib/lintune/session/bob.json >/dev/null"
expect "no other account here can read bob's file" "! runuser -u lintune -- cat /var/lib/lintune/session/bob.json >/dev/null 2>&1"
SR() { (cd / && runuser -u bob -- env -u XDG_RUNTIME_DIR -u XDG_CONFIG_HOME -u XDG_DATA_HOME -u XDG_STATE_HOME -u XDG_CACHE_HOME HOME=/home/bob LINTUNE_COMPANION_SOCKET=$CS /usr/sbin/lintune-agent session "$1"); }
expect "the helper does not run as root" "! /usr/sbin/lintune-agent session start 2>/dev/null"
expect "at login, bob's helper adds his mail account to Thunderbird and the share to Files, and runs the login script" \
    "SR start 2>$W/session-start.log && P=\$(ls -d /home/bob/.thunderbird/*/ | head -1) && grep -q 'mail.server.server901.hostname\", \"mail.acme.example\"' \$P/prefs.js && grep -q 'useremail\", \"bob@example.org\"' \$P/prefs.js && grep -qx 'smb://files.acme.example/finance Finance' /home/bob/.config/gtk-3.0/bookmarks && [ \"\$(cat /home/bob/.lintune-e2e-login)\" = bob ] && [ \"\$(stat -c %U /home/bob/.lintune-e2e-login)\" = bob ]"
expect "a second login leaves the account as bob has it" "SR start 2>/dev/null && [ \"\$(grep -c 'server901.hostname' /home/bob/.thunderbird/*/prefs.js)\" = 1 ] && [ \"\$(grep -c Finance /home/bob/.config/gtk-3.0/bookmarks)\" = 1 ]"
expect "at logout, the logout script runs, and its failure is reported" "SR stop 2>$W/session-stop.log; grep -q 'logout script Farewell: failed' $W/session-stop.log"
sleep 2; F; sleep 1
expect "what the helper did reaches the console" \
    "[ \"\$(q \"select count(*) from session_runs where system_id='$SID' and username='bob' and kind='script' and name='Greeting' and outcome='done' and exit_value = 0\")\" -ge 1 ] && [ \"\$(q \"select concat(outcome, ':', exit_value, ':', trim(trailing '\\n' from output)) from session_runs where system_id='$SID' and name='Farewell' order by id desc limit 1\")\" = 'failed:3:leaving' ]"
unlimit; drive sessioncheck "$SID" "$W"
unlimit; drive sessionwithdraw "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F
expect "once the profile goes, bob's session file goes too" "[ ! -e /var/lib/lintune/session/bob.json ]"
expect "and the helper has nothing to do at the next login" "SR start 2>$W/session-again.log && ! grep -q 'login' $W/session-again.log"
rm -rf /home/bob/.thunderbird /home/bob/.lintune-e2e-login /home/bob/.config/gtk-3.0/bookmarks /home/bob/.local/state/lintune
q "update systems set class='$SCLASS' where id='$SID'" >/dev/null
kill $CPID 2>/dev/null || true; rm -rf /run/lintune-companion-e2e
unlimit; drive companionwithdraw "$SID" "$W"
worker; F; /usr/sbin/lintune-agent applier-once; F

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

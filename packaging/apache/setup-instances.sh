#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Creates the three Apache instances that serve LinTune, each under its own
# account, so that no part can read another's configuration or database
# credentials:
#
#   apache2@lintune-agent    the agent API and package repository, port 443,
#                            running as lintune-agentapi
#   apache2@lintune-console  the console and administrative API, port 8443,
#                            running as lintune-console
#   apache2@lintune-portal   the self-service portal, port 8445,
#                            running as lintune-portal
#
# The default apache2 instance is left alone. Run as root after installing
# the lintune-server package. Safe to run again.

set -eu
SHARE=${LINTUNE_SHARE:-/usr/share/lintune}
AGENT_PORT=${LINTUNE_AGENT_PORT:-443}
CONSOLE_PORT=${LINTUNE_CONSOLE_PORT:-8443}
PORTAL_PORT=${LINTUNE_PORTAL_PORT:-8445}

instance() {
    name=$1 user=$2 port=$3 site=$4
    dir=/etc/apache2-$name
    if [ ! -d "$dir" ]; then
        cp -a /etc/apache2 "$dir"
        rm -f "$dir"/sites-enabled/* "$dir"/conf-enabled/* "$dir"/sites-available/lintune-*.conf
    fi
    sed -i -e "s/^export APACHE_RUN_USER=.*/export APACHE_RUN_USER=$user/" \
           -e "s/^export APACHE_RUN_GROUP=.*/export APACHE_RUN_GROUP=$user/" "$dir/envvars"
    printf '# Managed by LinTune setup-instances.sh\nListen %s\n' "$port" > "$dir/ports.conf"
    for m in mpm_event mpm_worker; do rm -f "$dir/mods-enabled/$m.load" "$dir/mods-enabled/$m.conf"; done
    php=$(cd "$dir/mods-available" && ls php*.load 2>/dev/null | sort -V | tail -n 1 | sed 's/\.load$//')
    [ -n "$php" ] || { echo "libapache2-mod-php is not installed" >&2; exit 1; }
    for m in mpm_prefork "$php" ssl socache_shmcb headers; do
        for ext in load conf; do
            [ -f "$dir/mods-available/$m.$ext" ] && ln -sf "../mods-available/$m.$ext" "$dir/mods-enabled/$m.$ext"
        done
    done
    for c in security; do
        [ -f "$dir/conf-available/$c.conf" ] && ln -sf "../conf-available/$c.conf" "$dir/conf-enabled/$c.conf"
    done
    if [ ! -f "$dir/sites-available/$site" ]; then
        cp "$SHARE/apache/$site" "$dir/sites-available/$site"
    fi
    sed -i "s/<VirtualHost \*:[0-9]*>/<VirtualHost *:$port>/" "$dir/sites-available/$site"
    ln -sf "../sites-available/$site" "$dir/sites-enabled/$site"
    install -d -m 0750 -o root -g adm "/var/log/apache2-$name"
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl enable "apache2@$name" >/dev/null
    fi
}

install -d -m 0755 /etc/lintune/apache
cp "$SHARE/apache/lintune-common.conf" /etc/lintune/apache/lintune-common.conf
instance lintune-agent lintune-agentapi "$AGENT_PORT" lintune-agent.conf
instance lintune-console lintune-console "$CONSOLE_PORT" lintune-console.conf
instance lintune-portal lintune-portal "$PORTAL_PORT" lintune-portal.conf
echo "Apache instances apache2@lintune-agent (port $AGENT_PORT), apache2@lintune-console (port $CONSOLE_PORT) and apache2@lintune-portal (port $PORTAL_PORT) are configured."
echo "Set the server names and certificates in /etc/apache2-lintune-*/sites-available/, then start them."

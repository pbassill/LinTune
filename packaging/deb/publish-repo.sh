#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Publishes LinTune packages as a signed apt repository, which the LinTune
# server serves at /repo on the agent address.
#
#   packaging/deb/publish-repo.sh <directory of .deb files> <repository directory> <signing key>
#
# The signing key is an OpenPGP key held in the GnuPG keyring of the person
# publishing, ideally on the build machine and nowhere else. Create one with:
#   gpg --quick-gen-key "LinTune Archive Signing Key <you@example.org>" ed25519 sign 2y
# Its public half is written into the repository as lintune-archive-keyring.gpg.
# Agents are given it only over a connection pinned to the LinTune
# certificate authority (see lintune-bootstrap), and apt then checks every
# package against it.
#
# Needs apt-utils (apt-ftparchive) and gnupg, both in Ubuntu main.

set -euo pipefail
DEBS=$1 REPO=$2 KEY=$3
export TZ=UTC LC_ALL=C.UTF-8
umask 022
mkdir -p "$REPO/pool/main" "$REPO/dists/stable/main"
cp "$DEBS"/*.deb "$REPO/pool/main/"
cd "$REPO"
ARCHES=$(for d in pool/main/*.deb; do dpkg-deb -f "$d" Architecture; done | grep -v '^all$' | sort -u)
for a in $ARCHES; do
    mkdir -p "dists/stable/main/binary-$a"
    apt-ftparchive --arch "$a" packages pool/main > "dists/stable/main/binary-$a/Packages"
    gzip -9n -c "dists/stable/main/binary-$a/Packages" > "dists/stable/main/binary-$a/Packages.gz"
done
apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=LinTune \
    -o APT::FTPArchive::Release::Label=LinTune \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o "APT::FTPArchive::Release::Architectures=$(echo $ARCHES)" \
    -o APT::FTPArchive::Release::Components=main \
    release dists/stable > dists/stable/Release.new
mv dists/stable/Release.new dists/stable/Release
rm -f dists/stable/InRelease dists/stable/Release.gpg
gpg --batch --yes --local-user "$KEY" --digest-algo SHA512 --clearsign -o dists/stable/InRelease dists/stable/Release
gpg --batch --yes --local-user "$KEY" --digest-algo SHA512 --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release
gpg --batch --yes --export "$KEY" > lintune-archive-keyring.gpg
echo "Published $(ls pool/main | wc -l) package(s) for: $ARCHES"

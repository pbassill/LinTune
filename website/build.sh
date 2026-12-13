#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copies the vendored Bootstrap and Font Awesome from the console into the
# website, so that the site loads nothing from any other host. Run before
# deploying, from anywhere.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE/../server/public/assets/vendor"
DST="$HERE/public/assets/vendor"
rm -rf "$DST"
install -d "$DST/bootstrap/css" "$DST/fontawesome/css" "$DST/fontawesome/webfonts"
cp "$SRC/bootstrap/css/bootstrap.min.css" "$SRC/bootstrap/LICENSE" "$DST/bootstrap/" 2>/dev/null || true
mv "$DST/bootstrap/bootstrap.min.css" "$DST/bootstrap/css/"
cp "$SRC/fontawesome/css/all.min.css" "$DST/fontawesome/css/"
cp "$SRC/fontawesome/LICENSE.txt" "$DST/fontawesome/"
cp "$SRC"/fontawesome/webfonts/* "$DST/fontawesome/webfonts/"
echo "vendor assets copied to $DST"

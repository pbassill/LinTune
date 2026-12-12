#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Advisory data for the end-to-end test, in the forms LinTune imports: an OSV
# archive as Canonical publishes it, CISA's catalogue, EPSS and lifecycle
# dates. Usage: feeds.py DIR RELEASE one|two
#   one  CVE-2099-0001, high and known to be exploited, in e2e-hello and fixed
#        in 1.0-4 by USN-9990-1; the release's support ends in 30 days
#   two  adds CVE-2099-0002, critical, published today, with no fix yet

import datetime
import gzip
import io
import json
import os
import sys
import tarfile
import time

out, release, which = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(out, exist_ok=True)
now = datetime.datetime.now(datetime.timezone.utc)
iso = lambda d: d.strftime('%Y-%m-%dT%H:%M:%SZ')
eco = 'Ubuntu:%s:LTS' % release

cve1 = {'schema_version': '1.9.2', 'id': 'UBUNTU-CVE-2099-0001', 'upstream': ['CVE-2099-0001'], 'details': 'A flaw in e2e-hello found by the end-to-end test.',
        'published': iso(now - datetime.timedelta(days=20)), 'modified': iso(now - datetime.timedelta(days=2)),
        'severity': [{'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', 'source': 'NVD'}, {'type': 'Ubuntu', 'score': 'high', 'source': 'SELF'}],
        'affected': [{'package': {'ecosystem': eco, 'name': 'e2e-hello'}, 'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '1.0-4'}]}]},
                     {'package': {'ecosystem': 'Ubuntu:Pro:' + release + ':LTS', 'name': 'e2e-hello'}, 'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '1.0-4'}]}]}]}
usn = {'schema_version': '1.9.2', 'id': 'USN-9990-1', 'summary': 'e2e-hello vulnerability', 'upstream': ['UBUNTU-CVE-2099-0001'],
       'published': iso(now - datetime.timedelta(days=1)),
       'affected': [{'package': {'ecosystem': eco, 'name': 'e2e-hello'}, 'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '1.0-4'}]}]}]}
cve2 = {'schema_version': '1.9.2', 'id': 'UBUNTU-CVE-2099-0002', 'upstream': ['CVE-2099-0002'], 'details': 'A second flaw in e2e-hello, with no fix yet.',
        'published': iso(now), 'modified': iso(now),
        'severity': [{'type': 'Ubuntu', 'score': 'critical', 'source': 'SELF'}],
        'affected': [{'package': {'ecosystem': eco, 'name': 'e2e-hello'}, 'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}]}]}]}

# Entries carry their modification time, which the import uses to take only
# what changed: the second archive's new entry is newer than the first's.
old = int(time.time()) - 3600
entries = [('osv/cve/2099/UBUNTU-CVE-2099-0001.json', cve1, old), ('osv/usn/USN-9990-1.json', usn, old)]
if which == 'two':
    entries.append(('osv/cve/2099/UBUNTU-CVE-2099-0002.json', cve2, int(time.time())))
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode='w:xz', format=tarfile.GNU_FORMAT) as t:
    for d in ('osv/', 'osv/cve/', 'osv/cve/2099/', 'osv/usn/'):
        ti = tarfile.TarInfo(d.rstrip('/')); ti.type = tarfile.DIRTYPE; ti.mtime = old; ti.mode = 0o755
        t.addfile(ti)
    for name, doc, mtime in entries:
        data = json.dumps(doc, indent=1).encode()
        ti = tarfile.TarInfo(name); ti.size = len(data); ti.mtime = mtime; ti.mode = 0o644
        t.addfile(ti, io.BytesIO(data))
open(os.path.join(out, 'osv.tar.xz'), 'wb').write(buf.getvalue())

json.dump({'title': 'CISA Catalog of Known Exploited Vulnerabilities', 'vulnerabilities': [
    {'cveID': 'CVE-2099-0001', 'dateAdded': (now - datetime.timedelta(days=3)).strftime('%Y-%m-%d'), 'knownRansomwareCampaignUse': 'Unknown'},
    {'cveID': 'CVE-1999-0001', 'dateAdded': '2021-11-03', 'knownRansomwareCampaignUse': 'Known'}]}, open(os.path.join(out, 'kev.json'), 'w'))
with gzip.open(os.path.join(out, 'epss.csv.gz'), 'wt') as g:
    g.write('#model_version:v2025.03.14,score_date:%s\ncve,epss,percentile\nCVE-2099-0001,0.91234,0.99500\nCVE-1999-0001,0.00100,0.10000\n' % iso(now))
json.dump({'products': {'ubuntu': [{'cycle': release, 'eol': (now + datetime.timedelta(days=30)).strftime('%Y-%m-%d'), 'latest': release}],
                        'nodejs': [{'cycle': '18', 'eol': '2025-04-30', 'latest': '18.20.8'}]}}, open(os.path.join(out, 'lifecycle.json'), 'w'))
for f in ('osv.tar.xz', 'kev.json', 'epss.csv.gz', 'lifecycle.json'):
    os.chmod(os.path.join(out, f), 0o644)

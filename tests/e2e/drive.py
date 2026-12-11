#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Drives the LinTune console as a browser would, for the end-to-end test.
#   drive.py setup                 sign in, enrol an authenticator, change password, create a group and token
#   drive.py approve <system-id>   sign in and approve a system
#   drive.py pages <system-id>     render every page and every theme
#   drive.py retire <system-id>    sign in and retire a system
import base64, hashlib, hmac, http.cookiejar, json, re, ssl, struct, sys, time, urllib.error, urllib.parse, urllib.request

WORK = sys.argv[2] if sys.argv[1] == 'setup' else sys.argv[3]
BASE = 'https://localhost:8444'
STATE = WORK + '/state.json'
FIRST_PW, NEW_PW = 'correct horse battery staple', 'Gantry-Willow-Copper-41'

ctx = ssl.create_default_context(cafile=WORK + '/signer/ca.pem')
jar = http.cookiejar.CookieJar()
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(jar), NoRedirect)
failures = []

def call(path, data=None):
    try:
        r = op.open(BASE + path, urllib.parse.urlencode(data).encode() if data is not None else None)
        return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers

def field(html, name):
    m = re.search(r'name="%s" value="([^"]*)"' % name, html)
    return m.group(1) if m else None

def totp(secret, step=0):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    h = hmac.new(key, struct.pack('>Q', int(time.time() // 30) + step), hashlib.sha1).digest()
    o = h[19] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)

def check(label, ok, detail=''):
    print(('PASS ' if ok else 'FAIL ') + label + (' — ' + str(detail) if detail and not ok else ''))
    if not ok: failures.append(label)

def signin(password, secret):
    s, h, _ = call('/login')
    s, h, hd = call('/login', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'peter', 'password': password})
    if s != 303: return False
    s, h, _ = call('/mfa')
    csrf = field(h, '_csrf')
    for _ in range(3):  # a code already used cannot be used again: wait for the next one if need be
        s, h, hd = call('/mfa', {'_csrf': csrf, 'code': totp(secret)})
        if s == 303: return True
        time.sleep(31)
    return False

cmd = sys.argv[1]
if cmd == 'setup':
    s, h, hd = call('/'); check('anonymous request is sent to sign in', s == 303 and hd.get('Location') == '/login')
    s, h, hd = call('/login'); check('console sends a script-src CSP', "script-src 'self'" in hd.get('Content-Security-Policy', ''))
    s, h, _ = call('/login', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'peter', 'password': 'not the password'})
    check('wrong password refused', s == 401)
    s, h, _ = call('/login', {'_pre': 'forged', 'tenant': 'acme', 'username': 'peter', 'password': FIRST_PW})
    check('sign-in without the form token refused', s == 400)
    s, h, _ = call('/login'); s, h, hd = call('/login', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'peter', 'password': FIRST_PW})
    check('right password leads to the second factor', s == 303 and hd.get('Location') == '/mfa')
    s, h, hd = call('/'); check('half-signed-in session cannot reach the console', s == 303 and hd.get('Location') == '/mfa')
    s, h, _ = call('/mfa')
    secret = re.search(r'user-select-all border rounded p-2">([A-Z2-7 ]+)<', h).group(1).replace(' ', '')
    check('authenticator enrolment shows a QR code', 'data-qr="otpauth://totp/' in h)
    csrf = field(h, '_csrf')
    s, h, _ = call('/mfa', {'_csrf': csrf, 'code': '000000'}); check('wrong code refused', 'not accepted' in h)
    s, h, hd = call('/mfa', {'_csrf': csrf, 'code': totp(secret)}); check('right code accepted', s == 303)
    s, h, hd = call('/'); check('initial password must be changed first', hd.get('Location') == '/profile?must=1')
    s, h, _ = call('/profile'); csrf = field(h, '_csrf')
    s, h, _ = call('/profile/password', {'_csrf': csrf, 'current': FIRST_PW, 'new': 'aaaaaaaaaaaaaa', 'again': 'aaaaaaaaaaaaaa', 'code': totp(secret, 1)})
    check('weak new password refused', 'too few different' in h)
    for _ in range(3):
        s, h, hd = call('/profile/password', {'_csrf': csrf, 'current': FIRST_PW, 'new': NEW_PW, 'again': NEW_PW, 'code': totp(secret, 1)})
        if s == 303: break
        time.sleep(31)
    check('password changed', s == 303)
    s, h, _ = call('/'); check('overview reachable', s == 200 and 'Overview' in h)
    s, h, _ = call('/groups'); csrf = field(h, '_csrf')
    s, h, hd = call('/groups', {'_csrf': csrf, 'name': 'Duxford workstations', 'description': 'End-to-end test'})
    gid = hd.get('Location', '').split('/')[2].split('?')[0]; check('group created', s == 303 and len(gid) == 36)
    s, h, _ = call('/tokens', {'_csrf': csrf, 'name': 'e2e', 'group_id': gid, 'max_uses': '2', 'hours': '24'})
    m = re.search(r"--token '(lt1\.[A-Za-z0-9_-]+)'", h); check('enrolment token shown once', m is not None)
    s, h, _ = call('/tokens', {'name': 'forged', 'max_uses': '1', 'hours': '1'}); check('token creation without CSRF token refused', s == 400)
    json.dump({'token': m.group(1), 'secret': secret, 'gid': gid}, open(STATE, 'w'))
else:
    st = json.load(open(STATE))
    sid = sys.argv[2]
    check('signed in again', signin(NEW_PW, st['secret']))
    if cmd == 'approve':
        s, h, _ = call('/systems?filter=pending'); check('system listed as awaiting approval', sid[:8] in h)
        s, h, _ = call('/systems/' + sid); csrf = field(h, '_csrf')
        s, h, hd = call('/systems/' + sid + '/approve', {'_csrf': '0' * 64}); check('approval with a forged CSRF token refused', s == 400)
        s, h, hd = call('/systems/' + sid + '/approve', {'_csrf': csrf}); check('system approved', s == 303 and 'm=approved' in hd.get('Location', ''))
        s, h, _ = call('/systems/' + sid + '/approve', {'_csrf': csrf}); check('approving twice refused', s == 409)
    elif cmd == 'pages':
        for path in ['/', '/systems', '/systems?filter=server', '/systems/' + sid, '/groups', '/groups/' + st['gid'], '/tokens', '/audit', '/admins', '/profile']:
            s, h, _ = call(path); check('page ' + path, s == 200 and '<b>Warning</b>' not in h and '<b>Deprecated</b>' not in h, s)
        s, h, _ = call('/audit?verify=1'); check('audit chain verifies in the console', 'chain is intact' in h)
        s, h, _ = call('/systems/' + sid); check('inventory shown', 'Installed packages' in h and 'Ubuntu' in h)
        s, h, _ = call('/profile'); csrf = field(h, '_csrf')
        for theme in ['vt100', 'dark', 'light']:
            call('/profile/theme', {'_csrf': csrf, 'theme': theme, 'vt100_variant': 'amber'})
            s, h, _ = call('/'); check('theme ' + theme, 'data-bs-theme="%s"' % theme in h)
        s, h, _ = call('/systems/' + sid + '/../../admins'); check('path tricks do not escape routing', s in (200, 303, 404))
    elif cmd == 'retire':
        s, h, _ = call('/systems/' + sid); csrf = field(h, '_csrf')
        s, h, _ = call('/systems/' + sid + '/retire', {'_csrf': csrf, 'confirm': 'no'}); check('retirement needs confirmation', s == 400)
        s, h, hd = call('/systems/' + sid + '/retire', {'_csrf': csrf, 'confirm': 'retire'}); check('system retired', s == 303)
sys.exit(1 if failures else 0)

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

ctx = ssl.create_default_context(cafile='/etc/lintune/ca.pem')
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

def totp_at(secret, counter):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    h = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    o = h[19] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)

def totp(secret, step=0):
    return totp_at(secret, int(time.time() // 30) + step)

LAST = {}
def fresh(secret):
    """A code the server will accept: one step either side of now, and never one already used."""
    while True:
        now = int(time.time() // 30)
        for c in (now - 1, now, now + 1):
            if c > LAST.get(secret, 0):
                LAST[secret] = c
                return totp_at(secret, c)
        time.sleep(5)

def check(label, ok, detail=''):
    print(('PASS ' if ok else 'FAIL ') + label + (' — ' + str(detail) if detail and not ok else ''))
    if not ok: failures.append(label)

def signin(password, secret, user='peter'):
    s, h, _ = call('/login')
    s, h, hd = call('/login', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': user, 'password': password})
    if s != 303: return False
    s, h, _ = call('/mfa')
    s, h, hd = call('/mfa', {'_csrf': field(h, '_csrf'), 'code': fresh(secret)})
    return s == 303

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
    s, h, hd = call('/mfa', {'_csrf': csrf, 'code': fresh(secret)}); check('right code accepted', s == 303)
    s, h, hd = call('/'); check('initial password must be changed first', hd.get('Location') == '/profile?must=1')
    s, h, _ = call('/profile'); csrf = field(h, '_csrf')
    s, h, _ = call('/profile/password', {'_csrf': csrf, 'current': FIRST_PW, 'new': 'aaaaaaaaaaaaaa', 'again': 'aaaaaaaaaaaaaa', 'code': fresh(secret)})
    check('weak new password refused', 'too few different' in h)
    s, h, hd = call('/profile/password', {'_csrf': csrf, 'current': FIRST_PW, 'new': NEW_PW, 'again': NEW_PW, 'code': fresh(secret)})
    check('password changed', s == 303)
    s, h, _ = call('/'); check('overview reachable', s == 200 and 'Overview' in h)
    s, h, _ = call('/groups'); csrf = field(h, '_csrf')
    s, h, hd = call('/groups', {'_csrf': csrf, 'name': 'Duxford workstations', 'description': 'End-to-end test'})
    gid = hd.get('Location', '').split('/')[2].split('?')[0]; check('group created', s == 303 and len(gid) == 36)
    s, h, _ = call('/tokens', {'_csrf': csrf, 'name': 'e2e', 'group_id': gid, 'max_uses': '2', 'hours': '24'})
    m = re.search(r"--token '(lt1\.[A-Za-z0-9_-]+)'", h); check('enrolment token shown once', m is not None)
    s, h, _ = call('/tokens', {'name': 'forged', 'max_uses': '1', 'hours': '1'}); check('token creation without CSRF token refused', s == 400)
    json.dump({'token': m.group(1), 'secret': secret, 'gid': gid, 'last': LAST}, open(STATE, 'w'))
else:
    st = json.load(open(STATE))
    LAST.update(st.get('last', {}))
    sid = sys.argv[2]
    check('signed in again', signin(NEW_PW, st['secret']))
    if cmd == 'approve':
        s, h, _ = call('/systems?filter=pending'); check('system listed as awaiting approval', sid[:8] in h)
        s, h, _ = call('/systems/' + sid); csrf = field(h, '_csrf')
        s, h, hd = call('/systems/' + sid + '/approve', {'_csrf': '0' * 64}); check('approval with a forged CSRF token refused', s == 400)
        s, h, hd = call('/systems/' + sid + '/approve', {'_csrf': csrf}); check('system approved', s == 303 and 'm=approved' in hd.get('Location', ''))
        s, h, _ = call('/systems/' + sid + '/approve', {'_csrf': csrf}); check('approving twice refused', s == 409)
    elif cmd == 'pages':
        for path in ['/', '/systems', '/systems?filter=server', '/systems/' + sid, '/groups', '/groups/' + st['gid'], '/tokens', '/audit', '/admins', '/profile', '/asset-register', '/builds']:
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
    elif cmd == 'admins':
        s, h, _ = call('/admins'); csrf = field(h, '_csrf')
        s, h, _ = call('/admins', {'_csrf': csrf, 'username': 'sam', 'display_name': 'Sam Jones', 'email': 'sam@example.org', 'role': 'systems_admin', 'code': '000000'})
        check('adding an administrator needs a fresh code', s == 400)
        s, h, _ = call('/admins', {'_csrf': csrf, 'username': 'sam', 'display_name': 'Sam Jones', 'email': 'sam@example.org', 'role': 'systems_admin', 'code': fresh(st['secret'])})
        m = re.search(r'fs-5">([a-z2-9-]{23})<', h); check('administrator added with a temporary password shown once', s == 200 and m is not None)
        sam_id = re.search(r'href="/admins/([0-9a-f-]{36})">sam<', h).group(1)
        peter_id = re.search(r'href="/admins/([0-9a-f-]{36})">peter<', call('/admins')[1]).group(1)
        s, h, _ = call('/admins/' + peter_id + '/disable', {'_csrf': csrf, 'code': fresh(st['secret'])}); check('an administrator cannot disable themselves', s == 409)
        s, h, _ = call('/admins/' + sam_id + '/role', {'_csrf': csrf, 'role': 'auditor', 'code': fresh(st['secret'])}); check('role changed', s == 303)
        s, h, _ = call('/admins/' + sam_id + '/disable', {'_csrf': csrf, 'code': fresh(st['secret'])}); check('administrator disabled', s == 303)
        # Sam, in a browser of his own, cannot sign in while disabled.
        jar.clear()
        s, h, _ = call('/login'); s, h, _ = call('/login', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'sam', 'password': m.group(1)})
        check('disabled administrator cannot sign in', s == 401)
        signin(NEW_PW, st['secret']); s, h, _ = call('/admins'); csrf = field(h, '_csrf')
        s, h, _ = call('/admins/' + sam_id + '/enable', {'_csrf': csrf, 'code': fresh(st['secret'])}); check('administrator enabled', s == 303)
        jar.clear()
        s, h, _ = call('/login'); s, h, hd = call('/login', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'sam', 'password': m.group(1)})
        check('new administrator signs in with the temporary password and must enrol a second factor', s == 303 and hd.get('Location') == '/mfa')
        s, h, _ = call('/mfa'); check('new administrator is shown authenticator enrolment', 'data-qr="otpauth://' in h)
        jar.clear(); signin(NEW_PW, st['secret'])
    elif cmd == 'assets':
        s, h, _ = call('/asset-register'); csrf = field(h, '_csrf')
        s, h, hd = call('/asset-register', {'_csrf': csrf, 'serial': 'PF3XK2LM', 'group_id': st['gid'], 'primary_user': 'Jane Smith', 'hostname': 'dux-ws-014', 'notes': ''})
        check('asset registered', s == 303)
        s, h, _ = call('/asset-register', {'_csrf': csrf, 'serial': 'PF3XK2LM', 'group_id': '', 'primary_user': '', 'hostname': '', 'notes': ''}); check('duplicate serial refused', s == 409)
        s, h, _ = call('/asset-register/import', {'_csrf': csrf, 'csv': 'serial,role,primary user,hostname,notes\nAB12,Duxford workstations,Ann,,\nCD34,No Such Group,Bob,,\n"EF,56",,Cat,,quoted'})
        check('CSV import takes good lines and reports bad ones', '2 assets imported' in h and 'No Such Group' in h)
        s, h, _ = call('/systems/' + sid); csrf = field(h, '_csrf')
        s, h, _ = call('/systems/' + sid + '/labels', {'_csrf': csrf, 'op': 'set', 'key': 'role', 'value': 'web'}); check('label set', s == 303)
        s, h, _ = call('/systems/' + sid + '/labels', {'_csrf': csrf, 'op': 'set', 'key': 'Bad Key', 'value': 'x'}); check('invalid label refused', s == 400)
        s, h, _ = call('/systems/' + sid); check('label shown', 'role=web' in h)
    elif cmd == 'build':
        s, h, _ = call('/builds'); csrf = field(h, '_csrf'); check('builds page', s == 200)
        s, body, hd = call('/builds', {'_csrf': csrf, 'target': 'server-2404', 'group_id': st['gid'], 'machines': '3', 'days': '2', 'hostname': 'web-01',
                                       'admin_user': 'ops', 'admin_password': '', 'admin_ssh_key': 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvW5iJk2s5H2b7Zr0fPq7pJ1m3dQ0aQ2y3l9u8x7cXk ops@example'})
        check('autoinstall file downloaded', s == 200 and 'attachment' in hd.get('Content-Disposition', ''))
        import yaml
        doc = yaml.safe_load(body)['autoinstall']
        check('autoinstall file is valid YAML for the installer', doc['version'] == 1 and doc['source']['id'] == 'ubuntu-server-minimal' and doc['identity']['hostname'] == 'web-01')
        check('interim administrator gets the SSH key and no password login', doc['ssh']['authorized-keys'][0].startswith('ssh-ed25519') and doc['ssh']['allow-pw'] is False and doc['identity']['password'].startswith('$6$'))
        boot = base64.b64decode(re.search(r'echo ([A-Za-z0-9+/=]+) \| base64 -d > /target/usr/local/sbin', '\n'.join(doc['late-commands'])).group(1))
        check('the build embeds the published bootstrap', boot == open(sys.argv[4], 'rb').read())
        tok = base64.b64decode(re.search(r"echo ([A-Za-z0-9+/=]+) \| base64 -d > /target/etc/lintune/enrol.token", '\n'.join(doc['late-commands'])).group(1)).decode()
        check('the build carries a build token for this server', tok.startswith('lt1.'))
        st['build_token'] = tok
        s, body, _ = call('/builds', {'_csrf': csrf, 'target': 'server-2404', 'machines': '1', 'days': '1', 'admin_user': 'root', 'admin_ssh_key': 'x'}); check('root cannot be the interim administrator', s == 400)
        s, h, _ = call('/tokens'); check('build token listed', 'badge text-bg-info">Build' in h)
    elif cmd == 'observe':
        s, h, _ = call('/tokens'); csrf = field(h, '_csrf')
        s, h, _ = call('/tokens', {'_csrf': csrf, 'name': 'adopt', 'max_uses': '1', 'hours': '1', 'mode': 'observe', 'pre_approved': '1'})
        m = re.search(r"--token '(lt1\.[A-Za-z0-9_-]+)'", h); check('observe-mode token created', m is not None and 'Observe</span>' in h)
        st['observe_token'] = m.group(1)
    elif cmd == 'takeover':
        s, h, _ = call('/systems/' + sid); csrf = field(h, '_csrf')
        check('system shows observe mode', 'Observe mode' in h)
        s, h, hd = call('/systems/' + sid + '/mode', {'_csrf': csrf, 'mode': 'enforce'}); check('system taken over', s == 303)
        s, h, _ = call('/systems/' + sid); check('observe mode badge gone', 'Observe mode</span>' not in h)
    elif cmd == 'discovery':
        s, h, _ = call('/systems/' + sid + '/discovery')
        check('discovery report renders', s == 200 and 'Discovery report' in h and '<b>Warning</b>' not in h)
        check('discovery shows privileged facts', 'have not arrived yet' not in h and 'Privilege (sudo)' in h and 'root ALL=' in h)
        check('discovery lists repositories and accounts', 'Package repositories' in h and '>root<' in h)
    elif cmd == 'alerts':
        s, h, _ = call('/alerts'); csrf = field(h, '_csrf')
        check('pending system raises an alert', 'is waiting for approval' in h)
        s, h, _ = call('/alerts/rules', {'_csrf': csrf, 'name': 'Escalation', 'min_severity': 'info', 'delivery': 'immediate', 'channel': 'email', 'target': 'duty-manager@example.org'})
        check('email rule created', s == 303)
        esc = re.search(r'<option value="([0-9a-f-]{36})">Escalation</option>', call('/alerts')[1]).group(1)
        s, h, _ = call('/alerts/rules', {'_csrf': csrf, 'name': 'SOC', 'min_severity': 'info', 'delivery': 'immediate', 'channel': 'email',
                                         'target': 'soc@example.org', 'escalate_after': '5', 'escalate_rule_id': esc, 'types[]': 'system.pending'})
        check('rule with escalation created', s == 303)
        s, h, _ = call('/alerts/rules', {'_csrf': csrf, 'name': 'Bad', 'min_severity': 'info', 'delivery': 'immediate', 'channel': 'webhook', 'target': 'http://example.org/x', 'secret': 'x' * 40})
        check('plain-HTTP webhook refused', s == 400)
        s, h, _ = call('/alerts/rules', {'_csrf': csrf, 'name': 'Bad', 'min_severity': 'info', 'delivery': 'immediate', 'channel': 'email', 'target': 'not an address'})
        check('bad email address refused', s == 400)
    elif cmd == 'acknowledge':
        s, h, _ = call('/alerts'); csrf = field(h, '_csrf')
        ids = re.findall(r'action="/alerts/(\d+)/acknowledge"', h)
        s, h, hd = call('/alerts/' + ids[0] + '/acknowledge', {'_csrf': csrf}) if ids else (0, '', {})
        check('alert acknowledged', s == 303)
        s, h, _ = call('/health'); check('health page renders', s == 200 and 'Restore drill' in h)
if cmd != 'setup':
    st['last'] = LAST
    json.dump(st, open(STATE, 'w'))
sys.exit(1 if failures else 0)

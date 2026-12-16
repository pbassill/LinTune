#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Drives the LinTune console as a browser would, for the end-to-end test.
#   drive.py setup                 sign in, enrol an authenticator, change password, create a group and token
#   drive.py approve <system-id>   sign in and approve a system
#   drive.py pages <system-id>     render every page and every theme
#   drive.py retire <system-id>    sign in and retire a system
#   drive.py people <system-id>    people, user groups, sudo roles and grants in the console
#   drive.py portal <system-id>    enrolment, sign-in, recovery and password reset in the portal
#   drive.py approvals <system-id> a second administrator approves the changes that give root
#   drive.py sshcert <system-id>   an administrator registers a security key and collects a certificate
#   drive.py keys <system-id>      WebAuthn sign-in, issuing YubiKeys, one-time passwords, sign-in credentials, bypasses, leases
#   drive.py keyapprove <sid>      dana approves what waits, confirming each with her security key
#   drive.py breakglass <sid>      a break-glass password is asked for, and collected once approved
#   drive.py lost <system-id>      a person reports their security key lost
#   drive.py apps <system-id>      repositories, the catalogue and assignments, with precedence and audit mode
#   drive.py appcheck <sid>        the effective policy and what the agent reported
#   drive.py selfservice <sid>     a person installs, and later removes, an available application in the portal
#   drive.py appwithdraw <sid>     every assignment is withdrawn
#   drive.py patching <sid>        patching policies, a pilot and a broad ring
#   drive.py patchcheck <sid>      the run reported and the health gate's decision
#   drive.py expedite <sid>        an update that cannot wait is asked for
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
        r = op.open(BASE + path, urllib.parse.urlencode(data, doseq=True).encode() if data is not None else None)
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

PORTAL = 'https://localhost:8445'
pjar = http.cookiejar.CookieJar()
pop = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(pjar), NoRedirect)

def pcall(path, data=None):
    """A request to the self-service portal, in a browser of its own."""
    try:
        r = pop.open(PORTAL + path, urllib.parse.urlencode(data, doseq=True).encode() if data is not None else None)
        return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers

def psignin(user, password, code):
    pjar.clear()
    s, h, _ = pcall('/login')
    s, h, _ = pcall('/login', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': user, 'password': password})
    if s != 303: return False
    s, h, _ = pcall('/mfa')
    s, h, hd = pcall('/mfa', {'_csrf': field(h, '_csrf'), 'code': code})
    return s == 303 and hd.get('Location') == '/'

def enrol(user, code, password):
    """Enrols a person in the portal; returns (authenticator secret, recovery codes)."""
    pjar.clear()
    s, h, _ = pcall('/enrol')
    s, h, hd = pcall('/enrol', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': user, 'code': code})
    if s != 303: return None, []
    s, h, _ = pcall('/enrol/setup')
    secret = re.search(r'user-select-all border rounded p-2">([A-Z2-7 ]+)<', h).group(1).replace(' ', '')
    s, h, _ = pcall('/enrol/setup', {'_csrf': field(h, '_csrf'), 'password': password, 'again': password, 'code': fresh(secret)})
    return secret, re.findall(r'<li class="col user-select-all">([A-Z0-9-]{19})</li>', h)

def sk_key(comment):
    """The public half of an Ed25519 security key, as ssh-keygen -t ed25519-sk writes it."""
    import os
    blob = b''.join(struct.pack('>I', len(x)) + x for x in (b'sk-ssh-ed25519@openssh.com', os.urandom(32), b'ssh:'))
    return 'sk-ssh-ed25519@openssh.com ' + base64.b64encode(blob).decode() + ' ' + comment

def options(html, name):
    m = re.search(r'name="%s">(.*?)</select>' % name, html, re.S)
    return dict((t, v) for v, t in re.findall(r'<option value="([^"]*)"[^>]*>([^<]*)<', m.group(1))) if m else {}

ALICE_PW, BOB_PW, BOB_ADM_PW = 'Lantern-Harbour-Quill-27', 'Meadow-Signal-Ember-58', 'Cobalt-Rafter-Juniper-63'

# --- a software security key, for WebAuthn ---
import html as htmlmod, os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()

def cbor(v):
    def head(major, n):
        if n < 24: return bytes([major << 5 | n])
        if n < 256: return bytes([major << 5 | 24, n])
        if n < 65536: return bytes([major << 5 | 25]) + struct.pack('>H', n)
        return bytes([major << 5 | 26]) + struct.pack('>I', n)
    if isinstance(v, int): return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes): return head(2, len(v)) + v
    if isinstance(v, str): return head(3, len(v.encode())) + v.encode()
    if isinstance(v, list): return head(4, len(v)) + b''.join(cbor(x) for x in v)
    return head(5, len(v)) + b''.join(cbor(k) + cbor(x) for k, x in v.items())

class SoftKey:
    """A P-256 credential with a signature counter, kept in the state file between runs."""
    def __init__(self, d=None):
        if d:
            self.priv = serialization.load_pem_private_key(d['pem'].encode(), None); self.id = base64.b64decode(d['id']); self.count = d['count']
        else:
            self.priv = ec.generate_private_key(ec.SECP256R1()); self.id = os.urandom(32); self.count = 0
    def dump(self):
        return {'pem': self.priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode(),
                'id': base64.b64encode(self.id).decode(), 'count': self.count}
    def create(self, o, origin, attest=True):
        client = json.dumps({'type': 'webauthn.create', 'challenge': o['challenge'], 'origin': origin, 'crossOrigin': False}).encode()
        n = self.priv.public_key().public_numbers()
        cose = cbor({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, 'big'), -3: n.y.to_bytes(32, 'big')})
        self.count += 1
        ad = hashlib.sha256(o['rp']['id'].encode()).digest() + b'\x41' + struct.pack('>I', self.count) + b'\x11' * 16 + struct.pack('>H', len(self.id)) + self.id + cose
        if attest:
            leaf = x509.load_pem_x509_certificate(open(WORK + '/att-leaf.pem', 'rb').read())
            lkey = serialization.load_pem_private_key(open(WORK + '/att-leaf.key', 'rb').read(), None)
            stmt = {'alg': -7, 'sig': lkey.sign(ad + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256())), 'x5c': [leaf.public_bytes(serialization.Encoding.DER)]}
            fmt = 'packed'
        else:
            stmt, fmt = {}, 'none'
        return {'webauthn_client': b64u(client), 'webauthn_data': b64u(cbor({'fmt': fmt, 'attStmt': stmt, 'authData': ad})), 'webauthn_id': b64u(self.id), 'webauthn_sig': ''}
    def get(self, o, origin):
        client = json.dumps({'type': 'webauthn.get', 'challenge': o['challenge'], 'origin': origin}).encode()
        self.count += 1
        ad = hashlib.sha256(o['rpId'].encode()).digest() + b'\x01' + struct.pack('>I', self.count)
        sig = self.priv.sign(ad + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {'webauthn_client': b64u(client), 'webauthn_data': b64u(ad), 'webauthn_sig': b64u(sig), 'webauthn_id': b64u(self.id)}

def webauthn_options(html, kind='create'):
    m = re.search(r'data-webauthn="%s" data-options="([^"]*)"' % kind, html)
    return json.loads(htmlmod.unescape(m.group(1))) if m else None

def stepup_options(html):
    return [json.loads(htmlmod.unescape(x)) for x in re.findall(r'data-stepup-options="([^"]*)"', html)]

# --- YubiKey one-time passwords, as the key types them ---
MODHEX = 'cbdefghijklnrtuv'
def yubico_otp(public_id, private_id, aes, use, session):
    t = private_id + struct.pack('<H', use) + os.urandom(3) + bytes([session]) + os.urandom(2)
    crc = 0xffff
    for b in t:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    t += struct.pack('<H', ~crc & 0xffff)
    e = Cipher(algorithms.AES(aes), modes.ECB()).encryptor()
    return public_id + ''.join(MODHEX[c >> 4] + MODHEX[c & 15] for c in e.update(t) + e.finalize())

def check(label, ok, detail=''):
    print(('PASS ' if ok else 'FAIL ') + label + (' — ' + str(detail) if detail and not ok else ''))
    if not ok: failures.append(label)

def signin(password, secret, user='peter', key=None):
    s, h, _ = call('/login')
    s, h, hd = call('/login', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': user, 'password': password})
    if s != 303: return False
    s, h, _ = call('/mfa')
    if key is not None:
        s, h, hd = call('/mfa', {'_csrf': field(h, '_csrf'), **key.get(webauthn_options(h, 'get'), BASE)})
    else:
        s, h, hd = call('/mfa', {'_csrf': field(h, '_csrf'), 'code': fresh(secret)})
    return s == 303 and hd.get('Location') == '/'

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
        for path in ['/', '/systems', '/systems?filter=server', '/systems/' + sid, '/groups', '/groups/' + st['gid'], '/tokens', '/audit', '/admins', '/profile', '/asset-register', '/builds',
                     '/users', '/users?filter=admins', '/users/' + st['alice_id'], '/users/' + st['bob_id'], '/user-groups', '/user-groups/' + st['ug'],
                     '/user-groups/' + st['sysadmin'], '/sudo-roles', '/approvals', '/alerts', '/health', '/security-keys', '/security-keys?status=lost',
                     '/breakglass/' + st['bg_id'], '/groups/' + st['all_systems'], '/applications', '/repositories', '/applications/' + st['apps']['e2e-hello'],
                     '/systems/' + sid + '/applications', '/patching', '/patching/policies/' + st['patch_policies'][0], '/systems/' + sid + '/patching',
                     '/vulnerabilities', '/vulnerabilities?priority=high&kev=1', '/vulnerabilities/CVE-2099-0001', '/systems/' + sid + '/vulnerabilities',
                     '/configuration', '/configuration/catalogue', '/systems/' + sid + '/configuration']:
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
    elif cmd == 'people':
        s, h, _ = call('/user-groups'); csrf = field(h, '_csrf')
        s, h, hd = call('/user-groups', {'_csrf': csrf, 'name': 'engineers', 'description': 'Engineering'})
        ug = hd.get('Location', '').split('/')[2].split('?')[0]; check('user group created', s == 303 and len(ug) == 36)
        s, h, _ = call('/user-groups', {'_csrf': csrf, 'name': 'docker'}); check('a root-equivalent group name is refused', s == 400)
        s, h, _ = call('/sudo-roles', {'_csrf': csrf, 'name': 'lazy', 'commands': 'NOPASSWD: ALL'}); check('a sudo role without a password is refused', s == 400)
        s, h, hd = call('/sudo-roles', {'_csrf': csrf, 'name': 'full', 'description': 'Everything', 'commands': 'ALL'}); check('sudo role created', s == 303)
        s, h, _ = call('/users', {'_csrf': csrf, 'display_name': 'Root', 'username': 'root', 'shell': '/bin/bash'}); check('a system account name is refused', s == 400)
        s, h, _ = call('/users', {'_csrf': csrf, 'display_name': 'Bob', 'username': 'bob-adm', 'shell': '/bin/bash'}); check('an administrative name cannot be taken directly', s == 400)
        codes = {}
        for user, name in (('alice', 'Alice Smith'), ('bob', 'Bob Jones')):
            s, h, _ = call('/users', {'_csrf': csrf, 'display_name': name, 'username': user, 'email': user + '@example.org', 'shell': '/bin/bash', 'groups[]': ug})
            m = re.search(r'id="enrolment-code">([A-Z0-9-]{24})<', h)
            check(user + ' added with an enrolment code shown once', s == 200 and m is not None)
            codes[user] = m.group(1)
            st[user + '_id'] = re.search(r'action="/users/([0-9a-f-]{36})/update"', h).group(1)
        s, h, _ = call('/users', {'_csrf': csrf, 'display_name': 'Again', 'username': 'alice', 'shell': '/bin/bash'}); check('a name is never issued twice', s == 409)
        s, h, _ = call('/user-groups/' + ug); groups = options(h, 'system_group_id')
        s, h, hd = call('/user-groups/' + ug + '/grants', {'_csrf': csrf, 'system_group_id': groups['All systems']}); check('engineers granted every system', 'm=grant_created' in hd.get('Location', ''))
        s, h, _ = call('/user-groups'); sysadmin = re.search(r'href="/user-groups/([0-9a-f-]{36})">sysadmin<', h).group(1)
        s, h, _ = call('/user-groups/' + sysadmin); roles = options(h, 'sudo_role_id')
        s, h, hd = call('/user-groups/' + sysadmin + '/grants', {'_csrf': csrf, 'system_group_id': groups['All systems'], 'sudo_role_id': roles['full']})
        check('a sudo grant waits for a second administrator', 'm=grant_requested' in hd.get('Location', ''))
        s, h, _ = call('/user-groups/' + ug + '/grants', {'_csrf': csrf, 'system_group_id': groups['All systems'], 'sudo_role_id': roles['full']})
        check('only sysadmin may hold a sudo role', s == 400)
        s, h, _ = call('/users/' + st['bob_id'] + '/admin-account', {'_csrf': csrf}); check('a person not yet enrolled cannot be made an administrator', s == 409)
        st.update({'codes': codes, 'ug': ug, 'sysadmin': sysadmin})
    elif cmd == 'portal':
        s, h, hd = pcall('/'); check('portal sends strangers to sign in', s == 303 and hd.get('Location') == '/login')
        s, h, hd = pcall('/login'); check('portal sends a script-src CSP', "script-src 'self'" in hd.get('Content-Security-Policy', ''))
        s, h, _ = pcall('/api/v1/health'); check('portal reaches nothing else of LinTune', s == 403)
        s, h, _ = pcall('/enrol'); s, h, _ = pcall('/enrol', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'alice', 'code': 'AAAA-BBBB-CCCC-DDDD-EEEE'})
        check('a wrong enrolment code is refused', s == 401)
        s, h, _ = pcall('/enrol'); s, h, _ = pcall('/enrol', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'alice', 'code': st['codes']['alice'].lower()})
        s, h, _ = pcall('/enrol/setup'); sec = re.search(r'user-select-all border rounded p-2">([A-Z2-7 ]+)<', h).group(1).replace(' ', '')
        s, h, _ = pcall('/enrol/setup', {'_csrf': field(h, '_csrf'), 'password': 'password1234', 'again': 'password1234', 'code': fresh(sec)})
        check('enrolment refuses a common password', 'common passwords' in h)
        s, h, _ = pcall('/enrol/setup', {'_csrf': field(h, '_csrf'), 'password': ALICE_PW, 'again': ALICE_PW, 'code': fresh(sec)})
        rc = re.findall(r'<li class="col user-select-all">([A-Z0-9-]{19})</li>', h)
        check('enrolment sets the password and authenticator and shows ten recovery codes', len(rc) == 10)
        s, h, _ = pcall('/enrol'); s, h, _ = pcall('/enrol', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'alice', 'code': st['codes']['alice']})
        check('an enrolment code works once', s == 401)
        check('the person signs in with password and authenticator', psignin('alice', ALICE_PW, fresh(sec)))
        s, h, _ = pcall('/'); check('their page shows their groups', 'Hello, Alice Smith' in h and 'engineers' in h)
        check('a recovery code signs in in place of the authenticator', psignin('alice', ALICE_PW, rc[0]))
        check('a recovery code works once', not psignin('alice', ALICE_PW, rc[0]))
        psignin('alice', ALICE_PW, fresh(sec)); s, h, _ = pcall('/'); csrf = field(h, '_csrf')
        s, h, _ = pcall('/password', {'_csrf': csrf, 'current': 'wrong password', 'new': 'Another-Long-Phrase-1', 'again': 'Another-Long-Phrase-1', 'code': fresh(sec)})
        check('a password change needs the current password', 'not correct' in h)
        pjar.clear(); s, h, _ = pcall('/reset')
        s, h, _ = pcall('/reset', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'alice', 'code': '000000', 'new': ALICE_PW, 'again': ALICE_PW})
        check('a reset with a wrong code says nothing about the password', s == 401 and 'differ' not in h)
        s, h, _ = pcall('/reset'); NEW_ALICE = 'Lantern-Harbour-Quill-28'
        s, h, hd = pcall('/reset', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'alice', 'code': fresh(sec), 'new': NEW_ALICE, 'again': NEW_ALICE})
        check('a forgotten password is reset with the authenticator', s == 303 and 'm=reset' in hd.get('Location', ''))
        check('the old password no longer works', not psignin('alice', ALICE_PW, fresh(sec)))
        check('the new one does', psignin('alice', NEW_ALICE, fresh(sec)))
        bsec, brc = enrol('bob', st['codes']['bob'], BOB_PW); check('a second person enrols', bsec is not None and len(brc) == 10)
        st.update({'alice_secret': sec, 'bob_secret': bsec, 'alice_pw': NEW_ALICE})
        # Back in the console: ask for Bob's administrative account.
        s, h, _ = call('/users/' + st['bob_id']); csrf = field(h, '_csrf')
        s, h, hd = call('/users/' + st['bob_id'] + '/admin-account', {'_csrf': csrf}); check('an administrative account is asked for', 'm=admin_requested' in hd.get('Location', ''))
        s, h, _ = call('/approvals'); ids = re.findall(r'action="/approvals/([0-9a-f-]{36})/reject"', h)
        check('both requests wait for approval, and the asker cannot approve them', len(ids) == 2 and '/approve"' not in h)
    elif cmd == 'approvals':
        jar.clear()
        s, h, _ = call('/login'); s, h, hd = call('/login', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'dana', 'password': FIRST_PW})
        s, h, _ = call('/mfa'); dsec = re.search(r'user-select-all border rounded p-2">([A-Z2-7 ]+)<', h).group(1).replace(' ', '')
        call('/mfa', {'_csrf': field(h, '_csrf'), 'code': fresh(dsec)})
        s, h, _ = call('/profile'); call('/profile/password', {'_csrf': field(h, '_csrf'), 'current': FIRST_PW, 'new': NEW_PW, 'again': NEW_PW, 'code': fresh(dsec)})
        s, h, _ = call('/approvals'); csrf = field(h, '_csrf'); ids = re.findall(r'action="/approvals/([0-9a-f-]{36})/approve"', h)
        s, h, _ = call('/approvals/' + ids[0] + '/approve', {'_csrf': csrf, 'code': '000000'}); check('approval needs a fresh code', s == 400)
        ok = all(call('/approvals/' + i + '/approve', {'_csrf': csrf, 'code': fresh(dsec)})[0] == 303 for i in ids)
        check('a second global administrator approves both', ok and len(ids) == 2)
        s, h, _ = call('/users/' + st['bob_id']); check('bob now has bob-adm in sysadmin', 'bob-adm' in h and 'Withdraw administrative access' in h)
        st['dana_secret'] = dsec
    elif cmd == 'sshcert':
        check('bob signs in to the portal', psignin('bob', BOB_PW, fresh(st['bob_secret'])))
        s, h, _ = pcall('/'); csrf = field(h, '_csrf'); check('the portal shows his administrative account', 'bob-adm' in h)
        s, h, _ = pcall('/admin-password', {'_csrf': csrf, 'new': BOB_PW, 'again': BOB_PW, 'code': fresh(st['bob_secret'])})
        check('the administrative password must differ from the everyday one', 'different password' in h)
        s, h, hd = pcall('/admin-password', {'_csrf': csrf, 'new': BOB_ADM_PW, 'again': BOB_ADM_PW, 'code': fresh(st['bob_secret'])})
        check('administrative password set', s == 303)
        import subprocess
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', WORK + '/plain'], check=True, input=b'y\n', stdout=subprocess.DEVNULL)
        s, h, _ = pcall('/keys', {'_csrf': csrf, 'key': open(WORK + '/plain.pub').read(), 'label': 'file'}); check('a key kept in a file is refused', 'security key' in h)
        s, h, hd = pcall('/keys', {'_csrf': csrf, 'key': sk_key('bob@laptop'), 'label': 'Blue YubiKey'}); check('a security key is registered', s == 303)
        s, h, _ = pcall('/'); kid = re.search(r'action="/keys/([0-9a-f-]{36})/certificate"', h).group(1)
        s, h, hd = pcall('/keys/' + kid + '/certificate', {'_csrf': csrf}); check('a certificate is asked for', 'm=certificate' in hd.get('Location', ''))
        s, h, _ = pcall('/keys/' + kid + '/certificate', {'_csrf': csrf}); check('asking again at once is refused', s == 429)
        st['bob_key'] = kid
    elif cmd == 'collect':
        psignin('bob', BOB_PW, fresh(st['bob_secret']))
        s, h, _ = pcall('/'); m = re.search(r'href="/certificates/(\d+)"', h); check('the certificate is issued', m is not None)
        s, h, hd = pcall('/certificates/' + m.group(1)) if m else (0, '', {})
        check('and downloaded', s == 200 and h.startswith('sk-ssh-ed25519-cert-v01@openssh.com '))
        open(WORK + '/bob-adm-cert.pub', 'w').write(h)
    elif cmd == 'keys':
        # Dana registers a security key; from then on it is her second factor and the app is refused.
        jar.clear(); check('dana signs in with her authenticator', signin(NEW_PW, st['dana_secret'], 'dana'))
        dk = SoftKey()
        s, h, _ = call('/profile'); o = webauthn_options(h)
        s, h, _ = call('/profile/keys', {'_csrf': field(h, '_csrf'), 'label': 'Dana YubiKey', 'code': '000000', **dk.create(o, BASE)})
        check('registering a key needs the current second factor', s == 400)
        s, h, _ = call('/profile'); o = webauthn_options(h)
        s, h, hd = call('/profile/keys', {'_csrf': field(h, '_csrf'), 'label': 'Dana YubiKey', 'code': fresh(st['dana_secret']), **dk.create(o, BASE)})
        check('dana registers a security key', s == 303 and 'key_registered' in hd.get('Location', ''))
        jar.clear(); check('her authenticator app is no longer accepted', not signin(NEW_PW, st['dana_secret'], 'dana'))
        jar.clear(); check('she signs in with the key', signin(NEW_PW, None, 'dana', dk))
        s, h, _ = call('/profile'); check('a key answers for sensitive actions in place of a code', 'data-stepup-options' in h and 'id="code"' not in h)
        st['dana_key'] = dk.dump()
        # Peter, at the issuing station, issues YubiKeys that prove they are genuine.
        jar.clear(); signin(NEW_PW, st['secret'])
        s, h, _ = call('/security-keys'); check('the key register renders', s == 200 and 'Issuing station' in h)
        issue = lambda serial, fw, uid, otp, attest=True: (lambda h: call('/security-keys', {'_csrf': field(h, '_csrf'), 'serial': serial, 'model': 'YubiKey 5C NFC', 'firmware': fw,
                     'user_id': uid, **({'program_otp': '1'} if otp else {}), **SoftKey().create(webauthn_options(h), BASE, attest)}))(call('/security-keys')[1])
        s, h, _ = issue('23456789', '5.4.3', st['alice_id'], True); check('a key with vulnerable firmware is refused', s == 409 and 'firmware' in h)
        s, h, _ = issue('23456789', '5.7.1', st['alice_id'], True, False); check('a key that cannot prove it is genuine is refused', s == 409 and 'trusted manufacturer' in h)
        s, h, _ = issue('23456789', '5.7.1', st['alice_id'], True)
        m = re.search(r'--public-id ([cbdefghijklnrtuv]{12}) --private-id ([0-9a-f]{12}) --key ([0-9a-f]{32}) 1', h)
        check('a genuine key is issued with its one-time password slot', s == 200 and m is not None and 'LinTune Test Key EE' in h)
        s, h, _ = issue('23456789', '5.7.1', st['bob_id'], False); check('a key cannot be issued twice', s == 409)
        s, h, _ = issue('34567890', '5.7.1', st['bob_id'], False); check('bob is issued a key', s == 200)
        s, h, _ = call('/users/' + st['alice_id']); check('her page shows the key she holds', '23456789' in h)
        # Alice signs in to the portal with a touch of her YubiKey.
        otp = lambda n: yubico_otp(m.group(1), bytes.fromhex(m.group(2)), bytes.fromhex(m.group(3)), n, 0)
        first = otp(1)
        check('a YubiKey one-time password is a second factor in the portal', psignin('alice', st['alice_pw'], first))
        check('the same one-time password works once', not psignin('alice', st['alice_pw'], first))
        check('a later one works', psignin('alice', st['alice_pw'], otp(2)))
        s, h, _ = pcall('/'); csrf = field(h, '_csrf'); kid = options(h, 'key_id')
        check('the portal shows the key she holds', len(kid) == 1 and 'Your security keys' in h)
        ak = SoftKey()
        s, h, hd = pcall('/security/webauthn', {'_csrf': csrf, 'key_id': list(kid.values())[0], **ak.create(webauthn_options(h), PORTAL)})
        check('she registers it for portal sign-in', s == 303 and 'm=webauthn' in hd.get('Location', ''))
        pjar.clear(); s, h, _ = pcall('/login'); s, h, _ = pcall('/login', {'_pre': field(h, '_pre'), 'tenant': 'acme', 'username': 'alice', 'password': st['alice_pw']})
        s, h, _ = pcall('/mfa'); o = webauthn_options(h, 'get')
        s, h, hd = pcall('/mfa', {'_csrf': field(h, '_csrf'), **ak.get(o, PORTAL)}); check('she signs in to the portal with the key', s == 303 and hd.get('Location') == '/')
        u2f = lambda who: who + ':' + base64.b64encode(os.urandom(64)).decode() + ',' + base64.b64encode(b'\x04' + os.urandom(64)).decode() + ',es256,+presence'
        s, h, _ = pcall('/'); csrf = field(h, '_csrf')
        s, h, _ = pcall('/security/u2f', {'_csrf': csrf, 'key_id': list(kid.values())[0], 'credential': u2f('alice') + '\nrm -rf /'}); check('a credential line with anything else is refused', s == 400)
        s, h, hd = pcall('/security/u2f', {'_csrf': csrf, 'key_id': list(kid.values())[0], 'credential': u2f('alice')}); check('she enrols her key for computer sign-in', s == 303)
        # Bob: a computer sign-in credential and an SSH key, both tied to his YubiKey.
        check('bob signs in to the portal', psignin('bob', BOB_PW, fresh(st['bob_secret'])))
        s, h, _ = pcall('/'); csrf = field(h, '_csrf'); bkid = list(options(h, 'key_id').values())[0]
        s, h, _ = pcall('/keys', {'_csrf': csrf, 'key': sk_key('bob@yubikey'), 'label': 'Issued key'}); check('an SSH key must say which YubiKey holds it', s == 400)
        st['bob_linked_ssh'] = sk_key('bob@yubikey')
        s, h, hd = pcall('/keys', {'_csrf': csrf, 'key_id': bkid, 'key': st['bob_linked_ssh'], 'label': 'Issued key'}); check('bob registers the SSH key his YubiKey holds', s == 303)
        s, h, hd = pcall('/security/u2f', {'_csrf': csrf, 'key_id': bkid, 'credential': u2f('bob')}); check('bob enrols his key for computer sign-in', s == 303)
        st['bob_yubikey'] = bkid
        # In the console: the machine becomes a workstation, a lease is set, and bob may sign in without his key for a while.
        s, h, _ = call('/systems/' + sid); csrf = field(h, '_csrf')
        s, h, hd = call('/systems/' + sid + '/class', {'_csrf': csrf, 'class': 'workstation'}); check('the system is made a workstation', s == 303)
        s, h, _ = call('/systems/' + sid); check('the system page offers its break-glass account', 'Break-glass account' in h)
        allg = re.search(r'href="/groups/([0-9a-f-]{36})">All systems<', call('/groups')[1]).group(1)
        s, h, hd = call('/groups/' + allg + '/lease', {'_csrf': csrf, 'lease_days': '30'}); check('a thirty-day lease is set', s == 303)
        s, h, _ = call('/users/' + st['bob_id'] + '/bypass', {'_csrf': csrf, 'system_id': sid, 'hours': '30', 'reason': 'Key left at home'}); check('a bypass is a day at most', s == 400)
        s, h, hd = call('/users/' + st['bob_id'] + '/bypass', {'_csrf': csrf, 'system_id': sid, 'hours': '8', 'reason': 'Key left at home'})
        check('a bypass waits for a second administrator', s == 303)
        st['all_systems'] = allg
    elif cmd == 'keyapprove':
        jar.clear(); dk = SoftKey(st['dana_key']); signin(NEW_PW, None, 'dana', dk)
        s, h, _ = call('/approvals'); csrf = field(h, '_csrf'); ids = re.findall(r'action="/approvals/([0-9a-f-]{36})/approve"', h)
        s, h, _ = call('/approvals/' + ids[0] + '/approve', {'_csrf': csrf, 'code': fresh(st['dana_secret'])}); check('a code is not accepted from an administrator with a key', s == 400)
        # One challenge serves a page, so each approval is made from a fresh page, as a browser would.
        ok = all(call('/approvals/' + i + '/approve', {'_csrf': csrf, **dk.get(stepup_options(call('/approvals')[1])[0], BASE)})[0] == 303 for i in ids)
        check('dana approves with her security key', ok and len(ids) >= 1)
        st['dana_key'] = dk.dump()
    elif cmd == 'breakglass':
        s, h, _ = call('/systems/' + sid); csrf = field(h, '_csrf'); check('the deposit is shown', 'Deposited' in h)
        s, h, hd = call('/systems/' + sid + '/breakglass', {'_csrf': csrf, 'reason': 'Agent stopped; repairing at the console'})
        check('the break-glass password is asked for', s == 303)
        st['bg_id'] = hd.get('Location', '').split('/')[2].split('?')[0]
        s, h, _ = call('/breakglass/' + st['bg_id']); check('it waits for approval', 'second global administrator' in h)
    elif cmd == 'bgcollect':
        s, h, _ = call('/breakglass/' + st['bg_id']); check('it is released to the one who asked', 'Show the password once' in h)
        csrf = field(h, '_csrf')
        s, h, hd = call('/breakglass/' + st['bg_id'] + '/collect', {'_csrf': csrf, 'code': fresh(st['secret'])})
        m = re.search(r'id="breakglass-password">([^<]+)<', h)
        check('the password is shown once, and kept out of caches', s == 200 and m is not None and 'no-store' in hd.get('Cache-Control', ''))
        open(WORK + '/bg.pw', 'w').write(htmlmod.unescape(m.group(1)) if m else '')
        s, h, _ = call('/breakglass/' + st['bg_id'] + '/collect', {'_csrf': csrf, 'code': fresh(st['secret'])}); check('and never again', s == 409)
    elif cmd == 'lost':
        psignin('bob', BOB_PW, fresh(st['bob_secret']))
        s, h, _ = pcall('/'); csrf = field(h, '_csrf')
        s, h, hd = pcall('/security/keys/' + st['bob_yubikey'] + '/lost', {'_csrf': csrf}); check('bob reports his key lost', s == 303 and 'key_lost' in hd.get('Location', ''))
        s, h, _ = pcall('/'); check('it no longer appears among his keys', st['bob_yubikey'] not in h)
    elif cmd == 'apps':
        s, h, _ = call('/repositories'); csrf = field(h, '_csrf'); check('the repositories page renders', s == 200)
        key = open(WORK + '/e2e-key.asc').read()
        s, h, _ = call('/repositories', {'_csrf': csrf, 'name': 'plain', 'uri': 'http://localhost/repo', 'suites': 'stable', 'components': 'main', 'priority': '500', 'key': key})
        check('a repository over plain HTTP is refused', s == 400)
        s, h, _ = call('/repositories', {'_csrf': csrf, 'name': 'ubuntu', 'uri': 'https://gb.archive.ubuntu.com/ubuntu', 'suites': 'noble', 'components': 'main', 'priority': '500', 'key': key})
        check('the Ubuntu archive is not taken over', s == 400)
        s, h, _ = call('/repositories', {'_csrf': csrf, 'name': 'bad-key', 'uri': 'https://localhost:8443/repo/e2e/', 'suites': 'stable', 'components': 'main', 'priority': '500',
                                         'key': '-----BEGIN PGP PRIVATE KEY BLOCK-----\nxx\n-----END PGP PRIVATE KEY BLOCK-----'})
        check('a private key is refused', s == 400)
        s, h, hd = call('/repositories', {'_csrf': csrf, 'name': 'e2e', 'uri': 'https://localhost:8443/repo/e2e/', 'suites': 'stable', 'components': 'main', 'priority': '600', 'key': key,
                                          'description': 'End-to-end test packages'})
        check('a repository is added', s == 303)
        s, h, _ = call('/repositories'); check('its key is shown as named by the signing service', 'Named by the signing service' in h and 'Not yet named' not in h)
        repo = re.search(r'<option value="([0-9a-f-]{36})">e2e</option>', call('/applications')[1]).group(1)
        ids = {}
        for name, pkg, extra in (('E2E Hello', 'e2e-hello', {'hold': '1', 'repository_id': repo}), ('E2E Goodbye', 'e2e-goodbye', {'repository_id': repo}),
                                 ('E2E Audit', 'e2e-audit', {'repository_id': repo}), ('E2E Extra', 'e2e-extra', {'repository_id': repo, 'publisher': 'LinTune tests', 'description': 'An optional extra'}),
                                 ('Cowsay', 'cowsay', {})):
            s, h, hd = call('/applications', {'_csrf': csrf, 'name': name, 'kind': 'deb', 'package': pkg, **extra})
            ids[pkg] = hd.get('Location', '').split('/')[2].split('?')[0]
            check(name + ' is added to the catalogue', s == 303 and len(ids[pkg]) == 36)
        s, h, _ = call('/applications', {'_csrf': csrf, 'name': 'Agent', 'kind': 'deb', 'package': 'lintune-agent'}); check('LinTune’s own packages are refused', s == 400)
        s, h, _ = call('/applications', {'_csrf': csrf, 'name': 'Bad', 'kind': 'deb', 'package': 'hello', 'version': '1.0; reboot'}); check('a version with shell in it is refused', s == 400)
        assign = lambda pkg, **kv: call('/applications/' + ids[pkg] + '/assignments', {'_csrf': csrf, **kv})[0]
        g = st['gid']
        check('hello is prohibited everywhere', assign('e2e-hello', target_type='tenant', intent='prohibited') == 303)
        check('and required for the workstation group, which outranks it', assign('e2e-hello', target_type='group', group_id=g, intent='required') == 303)
        check('goodbye is prohibited for the group', assign('e2e-goodbye', target_type='group', group_id=g, intent='prohibited') == 303)
        check('audit is required in audit mode', assign('e2e-audit', target_type='system', system_id=sid, intent='required', mode='audit') == 303)
        check('extra is made available', assign('e2e-extra', target_type='group', group_id=g, intent='available') == 303)
        check('cowsay, from universe, is required', assign('cowsay', target_type='system', system_id=sid, intent='required') == 303)
        check('the same target cannot be assigned twice', assign('cowsay', target_type='system', system_id=sid, intent='prohibited') == 409)
        s, h, _ = call('/applications/policy', {'_csrf': csrf, 'mode': 'strict', 'exceptions': 'libpam-u2f'}); check('the component policy is made strict', s == 303)
        s, h, _ = call('/systems/' + sid + '/applications')
        check('the effective policy shows the group outranking every system', 'Prohibited from every system' in h and 'offered, not chosen' in h)
        st['apps'] = ids
    elif cmd == 'appcheck':
        s, h, _ = call('/systems/' + sid + '/applications')
        check('the agent reported hello installed and audit as a change it would make', re.search(r'changed</span> installed 1\.0-1', h) is not None and 'would change</span> audit mode' in h, h[-3000:])
        check('cowsay was refused by the component policy', 'component policy permits packages from main and restricted only' in h)
        s, h, _ = call('/systems/' + sid); check('the package list shows where each package came from', 'third party' in h or 'main</span>' in h)
    elif cmd == 'selfservice':
        check('bob signs in to the portal', psignin('bob', BOB_PW, fresh(st['bob_secret'])))
        s, h, _ = pcall('/'); csrf = field(h, '_csrf')
        check('the portal offers the available application on his workstation', 'Applications you can install' in h and 'E2E Extra' in h)
        s, h, _ = pcall('/applications', {'_csrf': csrf, 'system_id': sid, 'application_id': st['apps']['e2e-hello'], 'do': 'install'})
        check('an application not offered to him is refused', s == 404)
        s, h, hd = pcall('/applications', {'_csrf': csrf, 'system_id': sid, 'application_id': st['apps']['e2e-extra'], 'do': sys.argv[4]})
        check('he chooses to ' + sys.argv[4] + ' it', s == 303)
    elif cmd == 'appwithdraw':
        for pkg, aid in st['apps'].items():
            s, h, _ = call('/applications/' + aid)
            csrf = field(h, '_csrf')
            for x in re.findall(r'action="/assignments/([0-9a-f-]{36})/delete"', h):
                call('/assignments/' + x + '/delete', {'_csrf': csrf})
        s, h, _ = call('/applications'); csrf = field(h, '_csrf')
        call('/applications/policy', {'_csrf': csrf, 'mode': 'open', 'exceptions': ''})
        s, h, _ = call('/repositories'); check('a repository in use cannot be removed', 'disabled title="Applications come from it"' in h)
    elif cmd == 'patching':
        s, h, _ = call('/patching'); csrf = field(h, '_csrf'); check('the patching page renders', s == 200 and 'Snapshots and the health gate' in h)
        base = {'_csrf': csrf, 'window_start': '00:00', 'window_hours': '24', 'other_updates': 'weekly', 'other_weekday': '6', 'reboot_days_workstation': '3', 'reboot_days_server': '7'}
        s, h, _ = call('/patching/policies', {**base, 'name': 'No days', 'stage': 'broad'}); check('a window needs a day', s == 400)
        s, h, _ = call('/patching/policies', {**base, 'name': 'Long', 'stage': 'broad', 'days[]': ['1'], 'reboot_days_server': '90'}); check('a restart cannot be put off for months', s == 400)
        s, h, hd = call('/patching/policies', {**base, 'name': 'Pilot', 'stage': 'pilot', 'days[]': [str(d) for d in range(7)], 'description': 'Tests each snapshot first'})
        pilot = hd.get('Location', '').split('/')[3].split('?')[0]; check('a pilot policy is created', s == 303 and len(pilot) == 36)
        s, h, hd = call('/patching/policies', {**base, 'name': 'Everyone else', 'stage': 'broad', 'days[]': ['1', '2', '3', '4', '5'], 'window_start': '02:00', 'window_hours': '4', 'restart_services': '1'})
        broad = hd.get('Location', '').split('/')[3].split('?')[0]; check('a broad policy is created', s == 303)
        check('the pilot policy is assigned to the system', call('/patching/policies/' + pilot + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid})[0] == 303)
        check('the broad policy to every system', call('/patching/policies/' + broad + '/assignments', {'_csrf': csrf, 'target_type': 'tenant'})[0] == 303)
        check('a target has one policy', call('/patching/policies/' + broad + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid})[0] == 409)
        st['patch_policies'] = [pilot, broad]
    elif cmd == 'patchcheck':
        s, h, _ = call('/patching')
        check('the snapshot passed the health gate and was promoted', 'Promoted</span>' in h and '1 of 1 pilot system healthy' in h, re.findall(r'<td class="small">[^<]*</td>', h)[:3])
        s, h, _ = call('/systems/' + sid + '/patching')
        check('the run is reported, with the update from the LinTune repository', 'Daily run' in h and 'e2e-hello 1.0-1 → 1.0-2' in h)
    elif cmd == 'expedite':
        s, h, _ = call('/patching'); csrf = field(h, '_csrf')
        s, h, _ = call('/patching/expedite', {'_csrf': csrf, 'packages': '--force-yes', 'target_type': 'tenant', 'reason': 'test'}); check('an option is not a package', s == 400)
        s, h, hd = call('/patching/expedite', {'_csrf': csrf, 'packages': 'e2e-hello', 'target_type': 'system', 'system_id': sid, 'reason': 'Fixes a flaw found in testing'})
        check('an expedited update is asked for', s == 303)
        s, h, _ = call('/approvals'); check('and waits for a second administrator', 'Expedite e2e-hello' in h)
    elif cmd == 'config':
        s, h, _ = call('/configuration'); csrf = field(h, '_csrf'); check('the configuration page renders', s == 200 and 'New profile' in h)
        s, h, _ = call('/configuration/catalogue'); check('the settings catalogue lists every domain', s == 200 and 'Host firewall' in h and 'kernel.dmesg_restrict' in h)
        s, h, hd = call('/configuration/profiles', {'_csrf': csrf, 'name': 'E2E baseline', 'description': 'Settings the end-to-end test applies'})
        pid = hd.get('Location', '').split('/')[3].split('?')[0]; check('a profile is created', s == 303 and len(pid) == 36)
        settings = {'kernel.dmesg_restrict': 'true', 'modules.cramfs': 'true', 'accounts.pass_warn_age': '14', 'sudo.timestamp_timeout': '5',
                    'banners.issue_net': 'Authorised use only. LinTune end-to-end test.\n', 'services.apport': 'disabled'}
        form = {'_csrf': csrf, 'name': 'E2E baseline', 'note': 'First settings'}
        for k, v in settings.items():
            form['inc[' + k + ']'] = '1'; form['val[' + k + ']'] = v
        s, h, _ = call('/configuration/profiles/' + pid, {**form, 'inc[firewall.rules]': '1', 'val[firewall.rules]': 'tcp 22 from everywhere'})
        check('a firewall rule without a reason or a real source is refused', s == 400 and 'is not a rule' in h)
        s, h, _ = call('/configuration/profiles/' + pid, {**form, 'inc[accounts.quality.minlen]': '1', 'val[accounts.quality.minlen]': '6'})
        check('a value outside its range is refused', s == 400 and 'Minimum password length: must be from 8 to 64' in h)
        s, h, hd = call('/configuration/profiles/' + pid, {**form, 'action': 'save'}); check('the settings are saved as revision 2', s == 303 and 'config_saved' in hd.get('Location', ''))
        s, h, _ = call('/configuration/profiles/' + pid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid, 'mode': 'audit', 'action': 'simulate'})
        check('simulating the assignment shows what would be checked, and sends nothing', s == 200 and 'nothing has been sent' in h and 'would be checked' in h)
        s, h, _ = call('/configuration/profiles/' + pid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid, 'mode': 'audit', 'action': 'assign'})
        check('the profile is assigned to the system in audit mode', s == 303)
        st['config_profile'] = pid
    elif cmd == 'configenforce':
        pid = st['config_profile']
        s, h, _ = call('/configuration/profiles/' + pid); csrf = field(h, '_csrf')
        aid = re.search(r'/config-assignments/([0-9a-f-]{36})/delete', h).group(1)
        check('the audit assignment is removed', call('/config-assignments/' + aid + '/delete', {'_csrf': csrf})[0] == 303)
        s, h, _ = call('/configuration/profiles/' + pid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid, 'mode': 'enforce', 'action': 'simulate'})
        check('simulating enforcement shows what would change', s == 200 and 'would change' in h)
        check('the profile is enforced on the system', call('/configuration/profiles/' + pid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid, 'mode': 'enforce', 'action': 'assign'})[0] == 303)
    elif cmd == 'configfirewall':
        s, h, _ = call('/configuration'); csrf = field(h, '_csrf')
        s, h, hd = call('/configuration/profiles', {'_csrf': csrf, 'name': 'E2E firewall'})
        fid = hd.get('Location', '').split('/')[3].split('?')[0]
        form = {'_csrf': csrf, 'name': 'E2E firewall', 'action': 'save', 'inc[firewall.enabled]': '1', 'val[firewall.enabled]': 'true', 'inc[firewall.inbound]': '1',
                'val[firewall.inbound]': 'accept', 'inc[firewall.rules]': '1', 'val[firewall.rules]': 'tcp 8443 # the agent API\ntcp 22 from 10.0.0.0/8 # administration over SSH'}
        check('a firewall profile is saved', call('/configuration/profiles/' + fid, form)[0] == 303)
        check('and enforced on the system', call('/configuration/profiles/' + fid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid, 'mode': 'enforce', 'action': 'assign'})[0] == 303)
        st['config_firewall'] = fid
    elif cmd == 'configcheck':
        pid = st['config_profile']
        s, h, _ = call('/systems/' + sid + '/configuration')
        check('the effective configuration shows each setting, where it comes from and its state', s == 200 and 'E2E baseline' in h and 'kernel.dmesg_restrict' in h and 'in effect' in h)
        check('and what the agent noticed', 'Changed by hand' in h and 'Put right' in h and 'Reversed' in h and 'Confirmed' in h)
        s, h, _ = call('/configuration/profiles/' + pid); csrf = field(h, '_csrf')
        s, h, hd = call('/configuration/profiles/' + pid + '/revert/1', {'_csrf': csrf}); check('a profile returns to an earlier revision', s == 303)
        s, h, _ = call('/configuration/profiles/' + pid); check('as a new revision, with history kept', 'revision 3' in h and 'Reverted to revision 1' in h)
        s, h, _ = call('/alerts'); check('changes by hand and reversals are alerts', 'changed by hand in the last day' in h and 'had a change reversed' in h)
        for p in (pid, st['config_firewall']):
            check('a profile is deleted', call('/configuration/profiles/' + p + '/delete', {'_csrf': csrf})[0] == 303)
    elif cmd == 'standards':
        s, h, _ = call('/configuration/standards'); csrf = field(h, '_csrf')
        check('the three standard configurations are listed', s == 200 and all(n in h for n in ('Cyber Essentials', 'Level 1 hardening', 'Level 2 hardening')))
        s, h, _ = call('/configuration/standards/level2')
        check('Level 2 shows what it takes from Level 1 and what it would affect', s == 200 and 'from Level 1 hardening' in h and 'Snap packages stop working' in h)
        s, h, _ = call('/configuration/standards/ce')
        check('Cyber Essentials shows each requirement, and what is assessed by hand', s == 200 and 'Unapproved inbound connections are blocked by default' in h and 'Boundary firewalls and routers' in h)
        s, h, hd = call('/configuration/standards/ce/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid, 'mode': 'enforce'})
        aid = hd.get('Location', '').split('/')[3].split('?')[0]
        check('Cyber Essentials is assigned to the system, in audit mode whatever is asked', s == 303 and len(aid) == 36 and 'std_assigned' in hd.get('Location', ''))
        check('and only once', call('/configuration/standards/ce/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid})[0] == 409)
        s, h, _ = call('/configuration/standard-assignments/' + aid); check('its readiness view shows it in audit mode', s == 200 and '>audit</span>' in h and 'Enforce' in h)
        s, h, _ = call('/configuration/standard-assignments/' + aid + '/variables', {'_csrf': csrf, 'var[desktop.idle_delay]': '1200'})
        check('a value outside the standard\'s range is refused', s == 400 and 'this standard allows 60 to 900' in h)
        s, h, _ = call('/configuration/standard-assignments/' + aid + '/variables', {'_csrf': csrf, 'var[accounts.quality.minlen]': '8'})
        check('as is one the catalogue allows but the standard does not', s == 400 and 'this standard allows 12 to 64' in h)
        s, h, hd = call('/configuration/standard-assignments/' + aid + '/variables', {'_csrf': csrf, 'var[accounts.quality.minlen]': '16'})
        check('the organisation sets its own minimum length', s == 303)
        st['std_assignment'] = aid
    elif cmd == 'standardready':
        aid = st['std_assignment']
        s, h, _ = call('/configuration/standard-assignments/' + aid); csrf = field(h, '_csrf')
        check('readiness shows what is met and what would change', s == 200 and '>met</span>' in h and '>would change</span>' in h, re.findall(r'class="badge [^"]*">([^<]*)<', h)[:20])
        check('and what a change would affect', 'Connections from other systems are refused unless a rule allows them' in h)
        link = re.search(r'href="(/configuration/exceptions/new\?[^"]*setting_id=firewall.enabled[^"]*)"', h)
        check('an exception can be asked for from a setting that would change', link is not None)
        s, h, _ = call(link.group(1).replace('&amp;', '&')); check('the form names the setting and the system', s == 200 and 'Host firewall' in h and 'This system only' in h)
        owner = re.search(r'<option value="([0-9a-f-]{36})" selected>', h).group(1)
        form = {'_csrf': csrf, 'standard': 'ce', 'setting_id': 'firewall.enabled', 'target_type': 'system', 'system_id': sid, 'owner_id': owner}
        check('an exception without a reason is refused', call('/configuration/exceptions', {**form, 'reason': 'x', 'expires': '2099-01-01'})[0] == 400)
        s, h, _ = call('/configuration/exceptions', {**form, 'reason': 'The test runner is reached over the network', 'expires': '2099-01-01'})
        check('or one that lasts more than a year', s == 400 and 'within a year' in h)
        when = time.strftime('%Y-%m-%d', time.gmtime(time.time() + 60 * 86400))
        s, h, hd = call('/configuration/exceptions', {**form, 'reason': 'The test runner is reached over the network', 'expires': when})
        check('an exception is asked for', s == 303 and 'exception_requested' in hd.get('Location', ''))
        check('the same one cannot be asked for twice', call('/configuration/exceptions', {**form, 'reason': 'The test runner is reached over the network', 'expires': when})[0] == 409)
        s, h, _ = call('/configuration/exceptions'); check('it waits for approval', 'waiting for approval' in h)
        s, h, _ = call('/approvals'); check('and the person who asked cannot approve it', 'Except “Host firewall” from Cyber Essentials' in h and 'You asked; another administrator approves.' in h)
    elif cmd == 'standardenforce':
        aid = st['std_assignment']
        s, h, _ = call('/configuration/exceptions'); csrf = field(h, '_csrf')
        check('once approved the exception is in force', 'in force' in h and 'The test runner is reached over the network' in h)
        s, h, hd = call('/configuration/standard-assignments/' + aid + '/mode', {'_csrf': csrf, 'mode': 'enforce'})
        check('the standard is enforced, as a second step', s == 303 and 'std_enforced' in hd.get('Location', ''))
    elif cmd == 'standardcheck':
        aid = st['std_assignment']
        s, h, _ = call('/configuration/standard-assignments/' + aid); csrf = field(h, '_csrf')
        # The firewall is excepted here, so its inbound policy stays unmet; AppArmor is unmet only where the
        # machine runs without it, as a container may.
        rows = re.findall(r'<tr><td class="ps-3">([^<]*)<div(?:(?!</tr>).)*?class="badge [^"]*">([^<]*)</span>', h)
        unmet = [r[0] for r in rows if r[1] in ('not met', 'failed', 'overridden', 'reversed')]
        check('readiness shows the standard met, with the exception', '>enforce</span>' in h and ('Host firewall', 'excepted') in rows and 'owns the risk' in h
              and 'Other inbound connections' in unmet and set(unmet) <= {'Other inbound connections', 'AppArmor enabled'}, rows)
        s, h, _ = call('/systems/' + sid + '/configuration')
        check('the effective configuration names the standard and the exception', 'Cyber Essentials (workstation)' in h and 'Exceptions in force' in h)
    elif cmd == 'standardexpired':
        aid = st['std_assignment']
        s, h, _ = call('/alerts'); check('the owner is warned before an exception ends', 'ends on' in h and 'owns the risk' in h)
        s, h, _ = call('/configuration/exceptions'); csrf = field(h, '_csrf'); check('and when it ends, it is shown as expired', '>expired</span>' in h)
        s, h, hd = call('/configuration/standard-assignments/' + aid + '/delete', {'_csrf': csrf}); check('the standard is withdrawn', s == 303)
    elif cmd == 'disks':
        s, h, _ = call('/disk-encryption'); csrf = field(h, '_csrf')
        check('the disk encryption page renders', s == 200 and 'New policy' in h)
        form = {'_csrf': csrf, 'name': 'E2E volumes', 'unlock': 'tpm2', 'pcrs': '7 24', 'require_enc': 'none', 'offline_days': '0'}
        s, h, _ = call('/disk-encryption/policies', form); check('a PCR that does not exist is refused', s == 400 and 'distinct numbers from 0 to 23' in h)
        s, h, hd = call('/disk-encryption/policies', {**form, 'pcrs': '7'})
        pid = hd.get('Location', '').split('/')[3].split('?')[0]; check('a disk encryption policy is created', s == 303 and len(pid) == 36)
        check('and assigned to the system', call('/disk-encryption/policies/' + pid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid})[0] == 303)
        check('a target takes one policy', call('/disk-encryption/policies/' + pid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid})[0] == 409)
        st['disk_policy'] = pid
    elif cmd == 'diskretrieve':
        s, h, _ = call('/systems/' + sid + '/disks'); csrf = field(h, '_csrf')
        check('the system\'s disks show the volume managed, its recovery key in escrow, and a slot LinTune did not make',
              s == 200 and '>managed</span>' in h and 'in escrow since' in h and 'not LinTune’s' in h, re.findall(r'class="badge [^"]*">([^<]*)<', h)[:12])
        uuid = re.search(r'name="uuid" value="([0-9a-f-]{36})"', h).group(1)
        s, h, _ = call('/systems/' + sid + '/disks/retrieve', {'_csrf': csrf, 'uuid': uuid, 'reason': 'x'}); check('a retrieval needs a reason', s == 400)
        s, h, hd = call('/systems/' + sid + '/disks/retrieve', {'_csrf': csrf, 'uuid': uuid, 'reason': 'The test machine asks for its passphrase'})
        st['disk_retrieval'] = hd.get('Location', '').split('/')[2].split('?')[0]
        check('the recovery key is asked for, and waits for a second administrator', s == 303 and len(st['disk_retrieval']) == 36)
        s, h, _ = call('/approvals'); check('the asker cannot approve it', 'Retrieve the recovery key of a volume on' in h and 'You asked; another administrator approves.' in h)
    elif cmd == 'diskcollect':
        s, h, _ = call('/disk-retrievals/' + st['disk_retrieval']); csrf = field(h, '_csrf')
        check('once approved, the key is offered to the administrator who asked', 'Show the recovery key once' in h, re.findall(r'role="status">([^<]*)<', h))
        s, h, _ = call('/disk-retrievals/' + st['disk_retrieval'] + '/collect', {'_csrf': csrf, 'code': fresh(st['secret'])})
        m = re.search(r'id="recovery-key">([a-z-]+)<', h)
        check('it is shown once', s == 200 and m is not None)
        open(os.path.join(WORK, 'recovery.key'), 'w').write(m.group(1) if m else '')
        s, h, _ = call('/disk-retrievals/' + st['disk_retrieval'] + '/collect', {'_csrf': csrf, 'code': fresh(st['secret'])})
        check('and not twice', s == 409)
        s, h, _ = call('/alerts'); check('and the release is an alert', 'A disk recovery key was released for retrieval' in h)
    elif cmd == 'diskcheck':
        s, h, _ = call('/systems/' + sid + '/disks')
        check('a new recovery key replaced the one read', 'Recovery key replaced' in h and 'Recovery key made' in h)
        s, h, _ = call('/disk-encryption'); check('the estate shows the system with its key in escrow', '1 of 1' in h)
        check('the policy is deleted', call('/disk-encryption/policies/' + st['disk_policy'] + '/delete', {'_csrf': field(h, '_csrf')})[0] == 303)
    elif cmd == 'appcfg':
        s, h, _ = call('/app-config'); csrf = field(h, '_csrf')
        check('the application configuration page lists the applications LinTune defines', s == 200 and 'Apache HTTP Server' in h and 'Wazuh agent' in h and 'apache2ctl -t' in h)
        s, h, hd = call('/app-config', {'_csrf': csrf, 'app': 'php', 'name': 'E2E PHP'})
        pid = hd.get('Location', '').split('/')[2].split('?')[0]; check('a PHP profile is created', s == 303 and len(pid) == 36)
        base = {'_csrf': csrf, 'name': 'E2E PHP', 'note': 'Sessions in the cache, and PHP not announced',
                'item[1][target]': 'cli-ini', 'item[1][kind]': 'set', 'item[1][key]': 'PHP / expose_php', 'item[1][value]': 'Off',
                'item[2][target]': 'apache2-conf', 'item[2][kind]': 'template', 'item[2][name]': '99-lintune-sessions.ini',
                'item[2][content]': '; {{fact.hostname}}\nsession.save_handler = redis\nsession.save_path = "tcp://{{var.cache_host}}:6379?auth={{secret.cache_password}}"\n'}
        s, h, _ = call('/app-config/' + pid, {**base, 'item[2][target]': 'cli-conf'})
        check('a secret in a file everyone may read is refused', s == 400 and 'may not hold secrets' in h)
        s, h, _ = call('/app-config/' + pid, {**base, 'item[2][name]': '../../../sudoers.d/x'})
        check('a file name outside the definition is refused', s == 400 and 'is not a name allowed' in h)
        s, h, _ = call('/app-config/' + pid, {**base, 'item[2][content]': '{{> /etc/shadow}}'})
        check('a template tag LinTune does not know is refused', s == 400 and 'not a tag LinTune understands' in h)
        s, h, hd = call('/app-config/' + pid, base); check('the profile is saved as revision 2', s == 303 and 'appcfg_saved' in hd.get('Location', ''))
        s, h, _ = call('/variables'); vcsrf = field(h, '_csrf')
        check('the variables page renders, with the secrets key known', s == 200 and 'Seal and save' in h and 'has no secrets key' not in h)
        check('a variable is set for every system', call('/variables', {'_csrf': vcsrf, 'kind': 'value', 'name': 'cache_host', 'target_type': 'tenant', 'type': 'text', 'value': 'cache.e2e.internal'})[0] == 303)
        s, h, _ = call('/variables', {'_csrf': vcsrf, 'kind': 'value', 'name': 'Bad Name', 'target_type': 'tenant', 'type': 'text', 'value': 'x'})
        check('a badly named variable is refused', s == 400)
        s, h, hd = call('/variables', {'_csrf': vcsrf, 'kind': 'secret', 'name': 'cache_password', 'target_type': 'tenant', 'secret': 'e2e-secret-value'})
        check('a secret is sealed and saved', s == 303 and 'secret_saved' in hd.get('Location', ''))
        s, h, _ = call('/variables'); check('and never shown again', 'secret.cache_password' in h and 'sealed, version 1' in h and 'e2e-secret-value' not in h)
        check('the profile is enforced on the system', call('/app-config/' + pid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid, 'mode': 'enforce'})[0] == 303)
        s, h, hd = call('/app-config', {'_csrf': csrf, 'app': 'apache2', 'name': 'E2E Apache'})
        aid = hd.get('Location', '').split('/')[2].split('?')[0]
        form = {'_csrf': csrf, 'name': 'E2E Apache', 'item[1][target]': 'conf', 'item[1][kind]': 'file', 'item[1][name]': 'lintune-e2e.conf', 'item[1][content]': 'ServerSignature Off\n'}
        check('an Apache snippet is saved', call('/app-config/' + aid, form)[0] == 303)
        check('and enforced on the system', call('/app-config/' + aid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid, 'mode': 'enforce'})[0] == 303)
        st['appcfg_php'], st['appcfg_apache'] = pid, aid
    elif cmd == 'typed':
        s, h, _ = call('/configuration/catalogue')
        check('the catalogue lists the browsers, the mail client and the office suite', s == 200 and all(n in h for n in ('Web browsers', 'Mail client', 'Office suite', 'Language and keyboard', 'office.macro_security')))
        s, h, _ = call('/configuration'); csrf = field(h, '_csrf')
        s, h, hd = call('/configuration/profiles', {'_csrf': csrf, 'name': 'E2E workstation', 'description': 'The browsers, mail client and office suite'})
        pid = hd.get('Location', '').split('/')[3].split('?')[0]; check('a workstation profile is created', s == 303 and len(pid) == 36)
        settings = {'browser.home_page': 'https://intranet.e2e.internal/', 'browser.block_other_extensions': 'true', 'browser.secure_dns': 'off',
                    'browser.firefox_extensions_required': 'passwords@nextcloud https://addons.mozilla.org/firefox/downloads/latest/nextcloud-passwords/latest.xpi',
                    'browser.certificates': 'e2e-root.crt', 'mail.remote_content': 'false', 'office.macros': 'false', 'office.update_links': 'never',
                    'office.default_format': 'odf', 'desktop.default_apps': 'application/pdf=org.gnome.Papers.desktop'}
        form = {'_csrf': csrf, 'name': 'E2E workstation', 'note': 'Typed policy', 'action': 'save'}
        for k, v in settings.items():
            form['inc[' + k + ']'] = '1'; form['val[' + k + ']'] = v
        s, h, _ = call('/configuration/profiles/' + pid, {**form, 'val[browser.home_page]': 'javascript:alert(1)'})
        check('a home page that is not an https address is refused', s == 400 and 'is not in the form required' in h)
        s, h, _ = call('/configuration/profiles/' + pid, {**form, 'val[office.trusted_locations]': '/srv/../etc', 'inc[office.trusted_locations]': '1'})
        check('a trusted location that climbs out of its folder is refused', s == 400)
        check('the profile is saved', call('/configuration/profiles/' + pid, form)[0] == 303)
        check('and enforced on the system', call('/configuration/profiles/' + pid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid, 'mode': 'enforce', 'action': 'assign'})[0] == 303)
        st['typed_profile'] = pid
    elif cmd == 'typedcheck':
        pid = st['typed_profile']
        s, h, _ = call('/systems/' + sid + '/configuration')
        check('the system shows the typed settings, where they come from and their state', s == 200 and 'E2E workstation' in h and 'office.macros' in h and 'browser.home_page' in h)
        s, h, _ = call('/configuration/profiles/' + pid); csrf = field(h, '_csrf')
        check('the workstation profile is deleted', call('/configuration/profiles/' + pid + '/delete', {'_csrf': csrf})[0] == 303)
    elif cmd == 'appcfgbad':
        aid = st['appcfg_apache']
        s, h, _ = call('/app-config/' + aid); csrf = field(h, '_csrf')
        form = {'_csrf': csrf, 'name': 'E2E Apache', 'item[1][target]': 'conf', 'item[1][kind]': 'file', 'item[1][name]': 'lintune-e2e.conf', 'item[1][content]': 'ThisIsNotAnApacheDirective on\n'}
        check('a snippet Apache will refuse is saved', call('/app-config/' + aid, form)[0] == 303)
    elif cmd == 'appcfgcheck':
        s, h, _ = call('/systems/' + sid + '/apps')
        check('the system shows each item, where it comes from and its state', s == 200 and 'E2E PHP' in h and 'PHP / expose_php' in h and '99-lintune-sessions.ini' in h and '>compliant</span>' in h,
              re.findall(r'class="badge [^"]*">([^<]*)<', h)[:12])
        check('the check that refused the Apache snippet, and that it was put back', 'apache2ctl refused the change' in h and '>failed</span>' in h)
        check('secrets are sealed to the system\'s own key', 'Secrets are sealed to this system' in h and 'e2e-secret-value' not in h)
        check('and the change made by hand', 'changed by hand; LinTune put it right' in h)
        s, h, _ = call('/alerts'); check('a refused change is an alert', 'could not be applied' in h and 'apache2' in h)
        s, h, _ = call('/app-config/' + st['appcfg_php']); csrf = field(h, '_csrf')
        for p in (st['appcfg_php'], st['appcfg_apache']):
            check('a profile is deleted', call('/app-config/' + p + '/delete', {'_csrf': csrf})[0] == 303)
    elif cmd == 'support':
        s, h, _ = call('/systems/' + sid + '/support'); csrf = field(h, '_csrf')
        check('the remote support page renders', s == 200 and 'Open the session' in h and 'cannot read it' in h)
        form = {'_csrf': csrf, 'reason': 'The user cannot reach the file server', 'person': 'Alice Smith', 'minutes': '30'}
        s, h, _ = call('/systems/' + sid + '/support', form); check('a session needs a fresh second factor', s == 400 and 'authenticator code' in h)
        s, h, _ = call('/systems/' + sid + '/support', {**form, 'minutes': '600', 'code': fresh(st['secret'])}); check('and a length LinTune offers', s == 400)
        s, h, hd = call('/systems/' + sid + '/support', {**form, 'code': fresh(st['secret'])})
        m = re.search(r"lintune support connect localhost:8446 ([0-9a-f-]{36}\.[0-9a-f]{64})'", h)
        check('a session is opened, and its code shown once', s == 200 and m is not None and hd.get('Cache-Control') == 'no-store')
        open(os.path.join(WORK, 'support.code'), 'w').write(m.group(1) if m else '')
        s, h, _ = call('/systems/' + sid + '/support', {**form, 'code': fresh(st['secret'])})
        check('one session at a time on a system', s == 409 and 'already open' in h)
        s, h, _ = call('/systems/' + sid + '/support')
        check('and the code is not shown again', m is not None and m.group(1).split('.')[1] not in h)
    elif cmd == 'supportcheck':
        s, h, _ = call('/systems/' + sid + '/support'); csrf = field(h, '_csrf')
        check('the session is recorded: who, for whom, why, and how long', s == 200 and 'peter, for Alice Smith' in h and 'cannot reach the file server' in h and '>Ended</span>' in h)
        s, h, _ = call('/audit'); check('opening and closing are in the audit record', 'support.opened' in h and 'support.connected' in h and 'support.closed' in h)
        s, h, _ = call('/systems/' + sid + '/support', {'_csrf': csrf, 'reason': 'Opened in error', 'minutes': '15', 'code': fresh(st['secret'])})
        check('a second session is opened', s == 200)
        s, h, _ = call('/support'); sess = re.findall(r'/support-sessions/([0-9a-f-]{36})/end', call('/systems/' + sid + '/support')[1])
        check('the estate\'s sessions are listed', s == 200 and 'Opened in error' in h and len(sess) == 1)
        check('and the open one is ended in the console', call('/support-sessions/' + sess[0] + '/end', {'_csrf': csrf})[0] == 303)
    elif cmd in ('desktopsupport', 'desktopsupport2', 'desktopsupport3'):
        s, h, _ = call('/systems/' + sid + '/support'); csrf = field(h, '_csrf')
        if cmd == 'desktopsupport':
            check('a workstation offers support at a person\'s desktop, naming who may sign in', s == 200 and 'Whose desktop' in h and 'value="bob"' in h and 'They are asked first' in h)
        form = {'_csrf': csrf, 'kind': 'desktop', 'account': 'bob', 'reason': "Bob's USB headset is not recognised", 'minutes': '30'}
        if cmd == 'desktopsupport':
            s, h, _ = call('/systems/' + sid + '/support', {**form, 'minutes': '240', 'code': fresh(st['secret'])})
            check('a desktop session lasts at most two hours', s == 400 and 'up to two hours' in h)
            s, h, _ = call('/systems/' + sid + '/support', {**form, 'account': 'root', 'code': fresh(st['secret'])})
            check('and is for someone who may sign in to the workstation', s == 400 and 'Choose the person' in h)
        s, h, hd = call('/systems/' + sid + '/support', {**form, 'code': fresh(st['secret'])})
        m = re.search(r'lintune support forward localhost:8446 ([0-9a-f-]{36}\.[0-9a-f]{64})<', h)
        check('a desktop session is opened, with its code shown once and the forward command', s == 200 and m is not None and 'keep this code' in h)
        open(os.path.join(WORK, {'desktopsupport': 'desktop', 'desktopsupport2': 'desktop2', 'desktopsupport3': 'desktop3'}[cmd] + '.code'), 'w').write(m.group(1) if m else '')
    elif cmd == 'desktopcreds':
        s, h, _ = call('/systems/' + sid + '/support')
        fp = ':'.join(['ab'] * 32)
        check('once bob allows it, the sysadmin who opened the session is shown how to connect', s == 200
              and '/u:lintune /p:Zq3VtY8mN2pK7rLs9wXcE2Ee /cert:fingerprint:sha256:' + fp in h and 'Viewing allowed' in h)
    elif cmd == 'desktopcheck':
        s, h, _ = call('/systems/' + sid + '/support')
        check('the desktop sessions are recorded, with bob\'s answers', s == 200 and 'The person declined' in h and 'Viewing and control allowed' in h
              and 'ended by the person' in h and 'Zq3VtY8mN2pK7rLs9wXcE2Ee' not in h)
        s, h, _ = call('/audit')
        check('allowing, control and refusal are in the audit record', 'support.allowed' in h and 'support.control_allowed' in h and 'support.refused' in h)
    elif cmd == 'sessionsetup':
        s, h, _ = call('/session-profiles'); csrf = field(h, '_csrf')
        check('the sign-in page renders, with scripts off', s == 200 and 'Login and logout scripts are off' in h)
        s, h, hd = call('/session-profiles', {'_csrf': csrf, 'name': 'E2E sign-in', 'description': 'End-to-end test of the session helper'})
        pid = hd.get('Location', '').split('/')[2].split('?')[0]; check('a session profile is made', s == 303 and len(pid) == 36)
        st['session_profile'] = pid
        form = {'_csrf': csrf, 'name': 'E2E sign-in', 'description': 'End-to-end test of the session helper', 'mail_label': 'Acme mail',
                'imap_host': 'mail.acme.example', 'imap_port': '993', 'imap_security': 'ssl', 'smtp_host': 'mail.acme.example', 'smtp_port': '587',
                'smtp_security': 'starttls', 'mail_login': 'email'}
        s, h, _ = call('/session-profiles/' + pid, {**form, 'shares': 'Finance = smb://bob:secret@files.acme.example/finance'})
        check('a share with a password in its address is refused', s == 400 and 'no user name or password' in h)
        s, h, hd = call('/session-profiles/' + pid, {**form, 'shares': 'Finance = smb://files.acme.example/finance'})
        check('the mail service and a share are saved', s == 303 and 'session-saved' in hd.get('Location', ''))
        script = {'_csrf': csrf, 'phase': 'login', 'name': 'Greeting', 'interpreter': '/bin/sh', 'timeout': '30',
                  'body': '#!/bin/sh\nid -un > "$HOME/.lintune-e2e-login"\necho "greeted $(id -un)"\n'}
        s, h, _ = call('/session-profiles/' + pid + '/scripts', script); check('a script is not proposed without the second factor', s == 400)
        s, h, hd = call('/session-profiles/' + pid + '/scripts', {**script, 'code': fresh(st['secret'])})
        check('a login script is proposed for approval', s == 303 and 'script-proposed' in hd.get('Location', ''))
        s, h, hd = call('/session-profiles/' + pid + '/scripts', {**script, 'phase': 'logout', 'name': 'Farewell', 'body': '#!/bin/sh\necho leaving\nexit 3\n', 'code': fresh(st['secret'])})
        check('a logout script is proposed for approval', s == 303)
        s, h, _ = call('/session-profiles/' + pid); ids = re.findall(r'class="badge text-bg-warning">Pending</span>', h)
        check('both wait for another administrator, and peter is offered no approval of his own', len(ids) == 2 and '/decide"' not in h and 'Waiting for a global administrator other than peter' in h)
        s, h, _ = call('/session-profiles/' + pid + '/assignments', {'_csrf': csrf, 'target': 'tenant'}); check('the profile applies to every workstation', s == 303)
        s, h, _ = call('/session-scripts-switch', {'_csrf': csrf, 'on': '1', 'code': fresh(st['secret'])}); check('scripts are switched on', s == 303)
    elif cmd == 'sessionapprove':
        pid = st['session_profile']
        ids = open(os.path.join(WORK, 'session.ids')).read().split()
        s, h, _ = call('/session-profiles/' + pid); csrf = field(h, '_csrf')
        s, h, _ = call('/session-scripts/' + ids[0] + '/decide', {'_csrf': csrf, 'profile': pid, 'decision': 'approve', 'code': fresh(st['secret'])})
        check('peter cannot approve his own script', s == 403)
        jar.clear(); dk = SoftKey(st['dana_key']); signin(NEW_PW, None, 'dana', dk)
        s, h, _ = call('/session-profiles/' + pid); csrf = field(h, '_csrf')
        check('dana is offered the approval', all(('/session-scripts/' + i + '/decide') in h for i in ids))
        ok = all(call('/session-scripts/' + i + '/decide', {'_csrf': csrf, 'profile': pid, 'decision': 'approve', **dk.get(stepup_options(call('/session-profiles/' + pid)[1])[0], BASE)})[0] == 303 for i in ids)
        check('dana approves both with her security key', ok and len(ids) == 2)
        s, h, _ = call('/session-profiles/' + pid); check('they are in force', h.count('revision 1 in force') == 2)
        st['dana_key'] = dk.dump()
    elif cmd == 'sessioncheck':
        pid = st['session_profile']
        s, h, _ = call('/systems/' + sid + '/sessions')
        check('the workstation\'s sign-ins show the mail account, the share and both scripts, with their output', s == 200 and 'Mail account: Acme mail' in h
              and 'Share: Finance' in h and 'Script: Greeting' in h and 'greeted bob' in h and 'Script: Farewell' in h and 'exit 3' in h)
        s, h, _ = call('/session-profiles'); check('the sign-in page lists them too', 'greeted bob' in h and 'E2E sign-in' in h)
        s, h, _ = call('/audit')
        check('proposal, approval, the switch and each script run are in the audit record', all(a in h for a in ['session_script.proposed', 'session_script.approved', 'session_scripts.enabled', 'session_script.ran']))
    elif cmd == 'sessionwithdraw':
        pid = st['session_profile']
        s, h, _ = call('/session-profiles/' + pid); csrf = field(h, '_csrf')
        for phase, name in (('login', 'Greeting'), ('logout', 'Farewell')):
            s, h, _ = call('/session-profiles/' + pid + '/scripts/withdraw', {'_csrf': csrf, 'phase': phase, 'name': name})
        s, h, _ = call('/session-profiles/' + pid); check('both scripts are withdrawn', h.count('Withdrawn</span>') == 2 and 'in force' not in h.replace('no revision in force', ''))
        s, h, _ = call('/session-scripts-switch', {'_csrf': csrf, 'on': '0', 'code': fresh(st['secret'])}); check('scripts are switched off again', s == 303)
        s, h, _ = call('/session-profiles/' + pid + '/delete', {'_csrf': csrf}); check('the profile is deleted', s == 303)
    elif cmd == 'recording':
        s, h, _ = call('/recordings'); csrf = field(h, '_csrf')
        check('the session recording page renders, with its recorder', s == 200 and 'Groups recorded' in h and 'No group is recorded' in h and 'not configured' not in h)
        s, h, hd = call('/groups', {'_csrf': csrf, 'name': 'Recorded servers', 'description': 'End-to-end test of session recording'})
        rg = hd.get('Location', '').split('/')[2].split('?')[0]
        s, h, _ = call('/systems/' + sid + '/groups', {'_csrf': csrf, 'op': 'add', 'group_id': rg})
        check('the system joins a group to be recorded', s == 303)
        s, h, _ = call('/recordings/groups', {'_csrf': csrf, 'group': rg, 'input': '1', 'strict': '1'})
        check('recording a group needs a fresh second factor', s == 400 and 'authenticator code' in h)
        s, h, hd = call('/recordings/groups', {'_csrf': csrf, 'group': rg, 'input': '1', 'strict': '1', 'code': fresh(st['secret'])})
        check('the group is recorded, with keystrokes, refusing privilege without the recorder', s == 303 and 'recording-on' in hd.get('Location', ''))
        s, h, _ = call('/recordings')
        check('and listed so', 'Recorded servers' in h and 'Output and keystrokes' in h and 'Privilege is refused' in h)
        st['recorded_group'] = rg; json.dump(st, open(STATE, 'w'))
    elif cmd == 'recordingcheck':
        s, h, _ = call('/recordings')
        m = re.search(r'href="/recordings/([0-9a-f-]{36})"', h)
        check('the recording is listed, who ran what as whom', s == 200 and m is not None and 'recorded-by-lintune' in h and '>nobody<' in h)
        rid = m.group(1) if m else ''
        s, h, _ = call('/systems/' + sid + '/recordings'); check('and on the system\'s own list', s == 200 and rid in h)
        s, h, hd = call('/recordings/' + rid)
        check('it plays back, with its transcript, and nothing of the environment', s == 200 and 'lt-recording' in h and 'player.js' in h
              and 'recorded-by-lintune' in h and 'LINTUNE_E2E_SECRET' not in h and hd.get('Cache-Control') == 'no-store')
        r = op.open(BASE + '/recordings/' + rid + '/download'); body = r.read()
        check('it downloads for sudoreplay', r.status == 200 and r.headers.get('Content-Type') == 'application/gzip' and body[:2] == b'\x1f\x8b')
        s, h, _ = call('/audit'); check('viewing and downloading are in the audit record', 'recording.viewed' in h and 'recording.downloaded' in h and 'recording.enabled' in h)
    elif cmd == 'recordingoff':
        s, h, _ = call('/recordings'); csrf = field(h, '_csrf')
        s, h, hd = call('/recordings/groups/' + st['recorded_group'] + '/stop', {'_csrf': csrf, 'code': fresh(st['secret'])})
        check('recording is stopped for the group', s == 303 and 'recording-off' in hd.get('Location', ''))
        s, h, _ = call('/recordings'); check('and the recordings are kept', 'No group is recorded' in h and 'recorded-by-lintune' in h)
    elif cmd == 'roles':
        s, h, _ = call('/roles')
        check('the roles are listed', s == 200 and all(n in h for n in ('Office workstation', 'Penetration testing workstation', 'SOC workstation', 'Key issuing station', 'Cracking server')))
        s, h, _ = call('/roles/office'); csrf = field(h, '_csrf')
        check('a role shows what adopting it would do, item by item', s == 200 and 'nextcloud-desktop' in h and 'to add and assign' in h and 'waits for its repository' in h
              and 'packages.element.io' in h and 'listed' in h and 'Office desktop and applications' in h)
        s, h, _ = call('/roles/office/adopt', {'_csrf': csrf}); check('adopting needs a fresh second factor', s == 400 and 'authenticator code' in h)
        s, h, _ = call('/roles/office/adopt', {'_csrf': csrf, 'code': fresh(st['secret'])})
        check('the office role is adopted', s == 200 and 'The role has been adopted' in h and 'Made the system group Office workstations' in h
              and 'Let allstaff log in to the group' in h and 'waits for its publisher' in h, h[:0])
        s, h, _ = call('/roles/office')
        check('afterwards only what waits for its repository is left', s == 200 and 'to add and assign' not in h and 'in place' in h and 'waits for its repository' in h)
        s, h, _ = call('/roles/office/adopt', {'_csrf': csrf, 'code': fresh(st['secret'])})
        check('adopting again makes nothing twice', s == 200 and 'Made the' not in h and 'Added' not in h)
        s, h, _ = call('/roles/pentest/adopt', {'_csrf': csrf, 'code': fresh(st['secret'])})
        check('the penetration testing role is adopted, on top of the office tooling', s == 200 and 'Made the system group Penetration testing workstations' in h
              and 'Assigned the profile Office desktop and applications' in h and 'Made the profile' not in h)
        s, h, _ = call('/roles'); check('the list shows the roles adopted', 'Adopted as' in h and 'Office workstations' in h)
    elif cmd == 'printers':
        s, h, _ = call('/printers'); csrf = field(h, '_csrf')
        check('the printers page invites the first printer', s == 200 and 'No printers yet' in h and 'Add a printer' in h)
        base = {'_csrf': csrf, 'name': 'Reception', 'description': 'Reception desk', 'location': 'Duxford', 'uri': 'socket://127.0.0.1:9100', 'driver': 'drv:///sample.drv/generic.ppd'}
        s, h, _ = call('/printers', {**base, 'uri': 'http://127.0.0.1/ipp/print'}); check('an address CUPS should not be given is refused', s == 400 and 'alert-danger' in h)
        s, h, _ = call('/printers', {**base, 'uri': 'socket://127.0.0.1:9100', 'driver': 'everywhere'}); check('a driverless printer must speak IPP', s == 400)
        s, h, _ = call('/printers', {**base, 'driver': '../../etc/shadow'}); check('a driver that climbs out of its folder is refused', s == 400)
        s, h, hd = call('/printers', base)
        rid = hd.get('Location', '').split('/')[2].split('?')[0]; check('a printer is added', s == 303 and len(rid) == 36)
        s, h, _ = call('/printers', {**base, 'name': 'reception'}); check('a second printer of the same name is refused', s == 409)
        s, h, hd = call('/printers', {'_csrf': csrf, 'name': 'Boardroom', 'description': '', 'location': '', 'uri': 'ipp://127.0.0.1:8631/ipp/print', 'driver': 'everywhere'})
        bid = hd.get('Location', '').split('/')[2].split('?')[0]; check('a driverless printer is added', s == 303 and len(bid) == 36)
        check('the reception printer is offered to every system, as the default', call('/printers/' + rid + '/assignments', {'_csrf': csrf, 'target_type': 'tenant', 'is_default': '1'})[0] == 303)
        check('offering it there twice is refused', call('/printers/' + rid + '/assignments', {'_csrf': csrf, 'target_type': 'tenant'})[0] == 409)
        check('the boardroom printer is offered to this system', call('/printers/' + bid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid})[0] == 303)
        s, h, _ = call('/systems/' + sid + '/printers')
        check('the system shows both queues, the reception printer its default', s == 200 and 'Reception' in h and 'Boardroom' in h and 'default</span>' in h and 'not yet reported' in h)
        s, h, _ = call('/configuration'); csrf = field(h, '_csrf')
        s, h, hd = call('/configuration/profiles', {'_csrf': csrf, 'name': 'E2E printing', 'description': 'Printers and the sync client'})
        pid = hd.get('Location', '').split('/')[3].split('?')[0]
        form = {'_csrf': csrf, 'name': 'E2E printing', 'note': '', 'action': 'save', 'inc[printing.discovered_printers]': '1', 'val[printing.discovered_printers]': 'false',
                'inc[desktop.nextcloud_server]': '1', 'val[desktop.nextcloud_server]': 'https://cloud.e2e.internal'}
        s, h, _ = call('/configuration/profiles/' + pid, {**form, 'val[desktop.nextcloud_server]': 'https://cloud.e2e.internal/ --debug'})
        check('a Nextcloud address with anything after it is refused', s == 400)
        check('the printing profile is saved', call('/configuration/profiles/' + pid, form)[0] == 303)
        check('and enforced on the system', call('/configuration/profiles/' + pid + '/assignments', {'_csrf': csrf, 'target_type': 'system', 'system_id': sid, 'mode': 'enforce', 'action': 'assign'})[0] == 303)
        st['printers'] = {'reception': rid, 'boardroom': bid, 'profile': pid}
    elif cmd == 'printerscheck':
        rid, bid, pid = st['printers']['reception'], st['printers']['boardroom'], st['printers']['profile']
        s, h, _ = call('/systems/' + sid + '/printers')
        check('the system page shows the queue added and the one CUPS refused, with why', s == 200 and 'changed</span>' in h and 'failed</span>' in h and 'Unable to connect' in h)
        s, h, _ = call('/printers/' + rid); csrf = field(h, '_csrf')
        check('the reception printer is moved', call('/printers/' + rid, {'_csrf': csrf, 'name': 'Reception', 'description': 'Reception desk', 'location': 'Penryn',
              'uri': 'socket://127.0.0.1:9100', 'driver': 'drv:///sample.drv/generic.ppd'})[0] == 303)
        s, h, _ = call('/printers/' + bid)
        aid = re.findall(r'action="/printer-assignments/([0-9a-f-]{36})/delete"', h)
        check('the boardroom printer is no longer offered', len(aid) == 1 and call('/printer-assignments/' + aid[0] + '/delete', {'_csrf': csrf})[0] == 303)
        s, h, _ = call('/printers'); check('the list shows where each is offered', '1 place' in h and 'nowhere yet' in h and 'Penryn' in h)
    elif cmd == 'printersgone':
        rid, bid, pid = st['printers']['reception'], st['printers']['boardroom'], st['printers']['profile']
        s, h, _ = call('/printers'); csrf = field(h, '_csrf')
        check('both printers are deleted', call('/printers/' + rid + '/delete', {'_csrf': csrf})[0] == 303 and call('/printers/' + bid + '/delete', {'_csrf': csrf})[0] == 303)
        check('the printing profile is deleted', call('/configuration/profiles/' + pid + '/delete', {'_csrf': csrf})[0] == 303)
    elif cmd == 'companionoffer':
        s, h, _ = call('/applications'); csrf = field(h, '_csrf')
        s, h, _ = call('/applications', {'_csrf': csrf, 'name': 'LinTune companion', 'kind': 'deb', 'package': 'lintune-companion', 'version': '0.1*'})
        check('the desktop companion takes no version of its own', s == 400)
        s, h, hd = call('/applications', {'_csrf': csrf, 'name': 'LinTune companion', 'kind': 'deb', 'package': 'lintune-companion', 'publisher': 'LinTune'})
        cid = hd.get('Location', '').split('/')[2].split('?')[0]
        check('alone of LinTune\'s packages, the desktop companion can be in the catalogue', s == 303 and len(cid) == 36)
        check('and is required on this workstation', call('/applications/' + cid + '/assignments',
              {'_csrf': csrf, 'target_type': 'system', 'system_id': sid, 'intent': 'required'})[0] == 303)
        st['apps']['lintune-companion'] = cid
        aid = st['apps']['e2e-extra']
        check('extra is offered to the workstation group again', call('/applications/' + aid + '/assignments',
              {'_csrf': csrf, 'target_type': 'group', 'group_id': st['gid'], 'intent': 'available'})[0] == 303)
    elif cmd == 'companioncheck':
        s, h, _ = call('/audit')
        check('the audit record shows the choice made through the companion', s == 200 and 'companion.app_installed' in h)
        s, h, _ = call('/systems/' + sid + '/applications')
        check('the system page shows the application as chosen', s == 200 and 'E2E Extra' in h)
    elif cmd == 'companionhelp':
        s, h, _ = call('/help-requests')
        hid = re.findall(r'href="/help-requests/([0-9a-f-]{36})"', h)
        check('the console lists bob\'s request for help', s == 200 and len(hid) == 1 and 'USB headset' in h)
        s, h, _ = call('/help-requests/' + hid[0]); csrf = field(h, '_csrf')
        check('the request shows the person, the computer and what they asked', s == 200 and 'bob' in h and 'My new USB headset is not recognised.' in h)
        s, h, _ = call('/help-requests/' + hid[0], {'_csrf': csrf, 'action': 'reply', 'reply': '   '})
        check('an empty answer is refused', s == 400)
        s, h, hd = call('/help-requests/' + hid[0], {'_csrf': csrf, 'action': 'reply', 'reply': 'Plug it into the left-hand port; the right-hand one is for power only.'})
        check('an administrator answers it', s == 303 and 'm=help.answered' in hd.get('Location', ''))
        s, h, _ = call('/help-requests'); check('nobody is left waiting', 'Nobody is waiting for an answer.' in h)
        st['help_id'] = hid[0]
    elif cmd == 'companionkey':
        check('bob signs in to the portal', psignin('bob', BOB_PW, fresh(st['bob_secret'])))
        s, h, _ = pcall('/'); csrf = field(h, '_csrf')
        eid = re.findall(r'action="/security/enrolments/([0-9a-f-]{36})/confirm"', h)
        check('the portal asks bob to confirm the key enrolled on his computer', len(eid) == 1 and 'A key was enrolled on' in h)
        kid = options(h, 'key_id')
        form = {'_csrf': csrf, **({'key_id': list(kid.values())[0]} if kid else {})}
        s, h, _ = pcall('/security/enrolments/' + eid[0] + '/confirm', {**form, 'code': 'WWWWWW' if sys.argv[4] != 'WWWWWW' else 'XXXXXX'})
        check('a wrong code is refused', s == 400 and 'not the code' in h)
        s, h, hd = pcall('/security/enrolments/' + eid[0] + '/confirm', {**form, 'code': sys.argv[4][:3].lower() + ' ' + sys.argv[4][3:]})
        check('the code from the LinTune app confirms it, however it is typed', s == 303 and 'm=enrolment_confirmed' in hd.get('Location', ''))
    elif cmd == 'companionkeyreject':
        check('bob signs in to the portal', psignin('bob', BOB_PW, fresh(st['bob_secret'])))
        s, h, _ = pcall('/'); csrf = field(h, '_csrf')
        eid = re.findall(r'action="/security/enrolments/([0-9a-f-]{36})/reject"', h)
        s, h, hd = pcall('/security/enrolments/' + eid[0] + '/reject', {'_csrf': csrf})
        check('bob sets aside a key he did not enrol', len(eid) == 1 and s == 303 and 'm=enrolment_rejected' in hd.get('Location', ''))
    elif cmd == 'companionwithdraw':
        for aid in (st['apps']['e2e-extra'], st['apps']['lintune-companion']):
            s, h, _ = call('/applications/' + aid); csrf = field(h, '_csrf')
            for x in re.findall(r'action="/assignments/([0-9a-f-]{36})/delete"', h):
                call('/assignments/' + x + '/delete', {'_csrf': csrf})
    elif cmd == 'vulncheck':
        s, h, _ = call('/vulnerabilities'); csrf = field(h, '_csrf')
        check('the vulnerability page puts the flaw known to be exploited first', s == 200 and 'CVE-2099-0001' in h and 'CVE-2099-0002' in h
              and h.index('CVE-2099-0001') < h.index('CVE-2099-0002') and 'exploited</span>' in h, s)
        s, h, hd = call('/vulnerabilities?q=cve-2099-0001')
        check('looking up a CVE goes straight to it', s == 303 and hd.get('Location') == '/vulnerabilities/CVE-2099-0001')
        s, h, _ = call('/vulnerabilities/CVE-2099-0001')
        check('an advisory lists the systems it affects, the fix and the notice that published it',
              s == 200 and '/systems/' + sid + '/vulnerabilities' in h and '1.0-4' in h and 'USN-9990-1' in h and 'Yes, in CISA' in h)
        s, h, _ = call('/vulnerabilities/CVE-1999-0001'); check('an advisory Ubuntu does not list here says so', s == 200 and 'do not mention' in h)
        s, h, _ = call('/vulnerabilities/not-a-cve'); check('anything else is not found', s == 404)
        s, h, _ = call('/systems/' + sid + '/vulnerabilities')
        check('the system page shows its flaws, support, listeners and software outside the package database',
              s == 200 and 'CVE-2099-0001' in h and 'e2e-unpackaged' in h and 'Listening on the network' in h and 'ends ' in h, s)
        base = {'_csrf': csrf, 'critical': '20', 'high': '14', 'medium': '30', 'low': '90'}
        s, h, _ = call('/vulnerabilities/policy', base); check('more than 14 days for a critical fix is refused', s == 400)
        s, h, _ = call('/vulnerabilities/policy', {**base, 'critical': '7', 'high': '3'}); check('a severe flaw cannot be allowed longer than a lesser one', s == 400)
        s, h, _ = call('/vulnerabilities/policy', {**base, 'critical': '3', 'high': '7'}); check('the time allowed is saved', s == 303)
        s, h, _ = call('/alerts')
        check('a new critical advisory is announced with the number of systems it affects', 'CVE-2099-0002 (critical) affects 1 system' in h)
        check('the release reaching the end of its support is raised', 'whose support ends within 90 days' in h)
    elif cmd == 'staged':
        aid = st['apps']['e2e-extra']
        s, h, _ = call('/applications/' + aid); csrf = field(h, '_csrf')
        s, h, _ = call('/applications/' + aid + '/assignments', {'_csrf': csrf, 'target_type': 'tenant', 'intent': 'required', 'rollout': 'staged'})
        check('a required application is assigned with a staged rollout', s == 303)
        s, h, _ = call('/applications/' + aid); check('the assignment shows it is in the pilot ring', 'pilot ring</span>' in h)
    elif cmd == 'stagedcheck':
        s, h, _ = call('/applications/' + st['apps']['e2e-extra'])
        check('the rollout is shown as released, with why', 'released</span>' in h and 'installed on all 1 pilot systems' in h)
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

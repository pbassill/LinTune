#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Takes the screenshots in docs/images from a throwaway LinTune installation
# left by tests/e2e/run.sh and filled by seed.php, using Playwright and
# Google Chrome. Every name shown is invented.
# Usage: python3 tools/screenshots/capture.py /tmp/lintune-e2e docs/images
import base64, hashlib, hmac, json, re, struct, sys, time
from playwright.sync_api import sync_playwright

WORK, OUT = sys.argv[1], sys.argv[2]
STATE = json.load(open(WORK + '/state.json'))
CONSOLE, PORTAL = 'https://localhost:8444', 'https://localhost:8445'
LAST = dict(STATE.get('last', {}))

def totp_at(secret, counter):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    h = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    o = h[19] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)

def fresh(secret):
    while True:
        now = int(time.time() // 30)
        for c in (now - 1, now, now + 1):
            if c > LAST.get(secret, 0):
                LAST[secret] = c
                return totp_at(secret, c)
        time.sleep(5)

def shot(page, name, full=False):
    page.wait_for_timeout(400)
    page.screenshot(path=f'{OUT}/{name}.png', full_page=full)
    print('captured', name)

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--ignore-certificate-errors'])
    ctx = browser.new_context(viewport={'width': 1440, 'height': 900}, ignore_https_errors=True, color_scheme='light', device_scale_factor=1)
    page = ctx.new_page()

    # The console, as Peter.
    page.goto(CONSOLE + '/login')
    page.fill('#username', 'peter'); page.fill('#password', 'Gantry-Willow-Copper-41'); page.click('button[type=submit]')
    page.fill('#code', fresh(STATE['secret'])); page.click('button[type=submit]')
    def theme(t):
        page.goto(CONSOLE + '/profile')
        page.check('#theme-' + t)
        page.locator('form[action="/profile/theme"] button[type=submit]').click()
    theme('light')
    page.goto(CONSOLE + '/'); shot(page, 'console-overview')
    page.goto(CONSOLE + '/systems'); shot(page, 'console-systems')
    page.goto(CONSOLE + '/users'); shot(page, 'console-people')
    priya = re.search(r'href="/users/([0-9a-f-]{36})">Priya Shah<', page.content()).group(1)
    page.goto(CONSOLE + '/users/' + priya); shot(page, 'console-person')
    page.goto(CONSOLE + '/user-groups'); shot(page, 'console-access')
    sysadmin = re.search(r'href="/user-groups/([0-9a-f-]{36})">sysadmin<', page.content()).group(1)
    page.goto(CONSOLE + '/user-groups/' + sysadmin); shot(page, 'console-sysadmin')
    page.goto(CONSOLE + '/sudo-roles'); shot(page, 'console-sudo-roles')
    page.goto(CONSOLE + '/users/' + priya); page.locator('.card', has_text='Security keys').first.scroll_into_view_if_needed(); shot(page, 'console-person-keys')
    page.goto(CONSOLE + '/security-keys'); shot(page, 'console-security-keys', full=True)
    page.goto(CONSOLE + '/systems')
    web1 = re.search(r'href="/systems/([0-9a-f-]{36})">web-slo-01<', page.content()).group(1)
    page.goto(CONSOLE + '/systems/' + web1); page.wait_for_timeout(400)
    page.locator('.card', has_text='Break-glass account').first.screenshot(path=f'{OUT}/console-breakglass.png'); print('captured console-breakglass')
    page.goto(CONSOLE + '/applications'); shot(page, 'console-applications', full=True)
    page.goto(CONSOLE + '/systems')
    ws = re.search(r'href="/systems/([0-9a-f-]{36})">ws-dux-014<', page.content()).group(1)
    page.goto(CONSOLE + '/systems/' + ws + '/applications'); shot(page, 'console-system-applications')
    page.goto(CONSOLE + '/patching'); shot(page, 'console-patching', full=True)
    page.goto(CONSOLE + '/systems/' + ws + '/patching'); shot(page, 'console-system-patching')
    page.goto(CONSOLE + '/vulnerabilities'); shot(page, 'console-vulnerabilities', full=True)
    page.goto(CONSOLE + '/configuration')
    prof = re.search(r'href="/configuration/profiles/([0-9a-f-]{36})">Web servers<', page.content()).group(1)
    page.goto(CONSOLE + '/configuration/profiles/' + prof)
    page.fill('#v-ssh-max_sessions', '2')  # a proposed change, to show what it would do
    page.click('button[name=action][value=simulate]'); page.wait_for_load_state()
    shot(page, 'console-config-profile')
    page.goto(CONSOLE + '/systems'); web = re.search(r'href="/systems/([0-9a-f-]{36})">web-slo-01<', page.content()).group(1)
    page.goto(CONSOLE + '/systems/' + web + '/configuration'); shot(page, 'console-system-configuration', full=True)
    page.goto(CONSOLE + '/configuration')
    wsp = re.search(r'href="/configuration/profiles/([0-9a-f-]{36})">Workstation desktop and applications<', page.content()).group(1)
    page.goto(CONSOLE + '/configuration/profiles/' + wsp)
    page.locator('summary', has_text='Web browsers').first.evaluate('e => e.scrollIntoView()'); shot(page, 'console-workstation-profile')
    page.goto(CONSOLE + '/systems/' + ws + '/configuration'); shot(page, 'console-workstation-configuration', full=True)
    page.goto(CONSOLE + '/roles'); shot(page, 'console-roles')
    page.goto(CONSOLE + '/roles/soc'); shot(page, 'console-role')
    page.goto(CONSOLE + '/printers'); shot(page, 'console-printers')
    page.goto(CONSOLE + '/systems'); wsp1 = re.search(r'href="/systems/([0-9a-f-]{36})">ws-dux-014<', page.content()).group(1)
    page.goto(CONSOLE + '/systems/' + wsp1 + '/printers'); shot(page, 'console-system-printers')
    page.goto(CONSOLE + '/configuration/standards'); shot(page, 'console-standards')
    l1 = re.search(r'href="/configuration/standard-assignments/([0-9a-f-]{36})"', page.content()).group(1)
    page.goto(CONSOLE + '/configuration/standard-assignments/' + l1)
    shot(page, 'console-standard-readiness', full=True)
    page.goto(CONSOLE + '/configuration/exceptions'); shot(page, 'console-exceptions')
    page.goto(CONSOLE + '/disk-encryption'); shot(page, 'console-disk-encryption')
    page.goto(CONSOLE + '/systems'); wsd = re.search(r'href="/systems/([0-9a-f-]{36})">ws-dux-014<', page.content()).group(1)
    page.goto(CONSOLE + '/systems/' + wsd + '/disks'); shot(page, 'console-system-disks', full=True)
    page.goto(CONSOLE + '/app-config')
    phpp = re.search(r'href="/app-config/([0-9a-f-]{36})">PHP on the web tier<', page.content()).group(1)
    page.goto(CONSOLE + '/app-config/' + phpp); shot(page, 'console-app-profile', full=True)
    page.goto(CONSOLE + '/variables'); shot(page, 'console-variables')
    page.goto(CONSOLE + '/systems/' + web + '/apps'); shot(page, 'console-system-apps', full=True)
    page.goto(CONSOLE + '/systems/' + web + '/support'); shot(page, 'console-system-support')
    page.goto(CONSOLE + '/systems/' + wsd + '/support'); shot(page, 'console-desktop-support', full=True)
    page.goto(CONSOLE + '/recordings'); shot(page, 'console-recordings', full=True)
    rec = re.search(r'href="/recordings/([0-9a-f-]{36})"', page.content()).group(1)
    page.goto(CONSOLE + '/recordings/' + rec); page.wait_for_timeout(500); shot(page, 'console-recording', full=True)
    page.goto(CONSOLE + '/session-profiles'); shot(page, 'console-session-profiles', full=True)
    sp = re.search(r'href="/session-profiles/([0-9a-f-]{36})">Everyone<', page.content()).group(1)
    page.goto(CONSOLE + '/session-profiles/' + sp); shot(page, 'console-session-profile', full=True)
    page.goto(CONSOLE + '/systems/' + ws + '/vulnerabilities'); shot(page, 'console-system-vulnerabilities', full=True)
    page.goto(CONSOLE + '/approvals'); shot(page, 'console-approvals')
    page.goto(CONSOLE + '/alerts'); shot(page, 'console-alerts')
    # The other two themes.
    for t, name in (('dark', 'console-people-dark'), ('vt100', 'console-overview-vt100')):
        theme(t)
        page.goto(CONSOLE + ('/users' if t == 'dark' else '/'))
        shot(page, name)
    theme('auto')

    # The self-service portal, as Bob, who administers systems.
    portal = ctx.new_page()
    portal.goto(PORTAL + '/login'); shot(portal, 'portal-sign-in')
    portal.fill('#username', 'bob'); portal.fill('#password', 'Meadow-Signal-Ember-58'); portal.click('button[type=submit]')
    portal.fill('#code', fresh(STATE['bob_secret'])); portal.click('button[type=submit]')
    portal.goto(PORTAL + '/'); shot(portal, 'portal-home', full=True)
    portal.evaluate("document.getElementById('applications').scrollIntoView()"); shot(portal, 'portal-applications')
    portal.locator('#security').scroll_into_view_if_needed(); portal.evaluate("document.getElementById('security').scrollIntoView()"); shot(portal, 'portal-security-keys')
    browser.close()

STATE['last'] = LAST
json.dump(STATE, open(WORK + '/state.json', 'w'))

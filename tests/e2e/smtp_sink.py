#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# A minimal SMTP server for the end-to-end test: accepts every message and
# writes it to a file in the directory given. Never use it for anything else.
import os, socket, sys, threading

out = sys.argv[1]
port = int(sys.argv[2]) if len(sys.argv) > 2 else 2525
os.makedirs(out, exist_ok=True)

def serve(conn, n):
    f = conn.makefile('rwb')
    def say(s):
        f.write(s.encode() + b'\r\n'); f.flush()
    say('220 sink ESMTP')
    rcpt, data = [], None
    while True:
        line = f.readline()
        if not line:
            break
        cmd = line.decode(errors='replace').strip()
        u = cmd.upper()
        if u.startswith('EHLO') or u.startswith('HELO'):
            say('250 sink')
        elif u.startswith('MAIL FROM'):
            say('250 ok')
        elif u.startswith('RCPT TO'):
            rcpt.append(cmd[8:]); say('250 ok')
        elif u == 'DATA':
            say('354 go'); lines = []
            while True:
                l = f.readline()
                if l in (b'.\r\n', b'.\n', b''):
                    break
                lines.append(l)
            with open(os.path.join(out, 'msg-%04d.eml' % n), 'wb') as m:
                m.write(b'X-Rcpt: ' + ','.join(rcpt).encode() + b'\r\n' + b''.join(lines))
            say('250 queued')
        elif u == 'QUIT':
            say('221 bye'); break
        else:
            say('250 ok')
    conn.close()

s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', port)); s.listen(5)
n = 0
while True:
    c, _ = s.accept(); n += 1
    threading.Thread(target=serve, args=(c, n), daemon=True).start()

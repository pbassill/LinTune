# SPDX-License-Identifier: Apache-2.0
"""lintune-companion at the command line: the same service, in words.

Without arguments, or with --background, the desktop application starts.
The options below answer in the terminal and need no display, which suits
people who work in a terminal and the end-to-end tests alike.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

import os

from . import VERSION, client, keys
from .schedule import when

USAGE = """lintune-companion                 open the LinTune window
lintune-companion --background    start in the system tray, as at login
lintune-companion --status        this computer, and any restart it needs
lintune-companion --apps          the applications you can install here
lintune-companion --install ID    ask to install one of them
lintune-companion --remove ID     ask to remove one you installed
lintune-companion --restart WHEN  choose when to restart: now, or a time
                                  such as 2026-12-15T17:30 (local time)
lintune-companion --ask-help TOPIC  ask for help, with the message on
                                  standard input or in --message; TOPIC is
                                  working, software, access, device or other
lintune-companion --requests      your requests for help, and their answers
lintune-companion --enrol-key     enrol your security key for signing in"""


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="lintune-companion", usage=USAGE, add_help=True)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--background", action="store_true")
    g.add_argument("--status", action="store_true")
    g.add_argument("--apps", action="store_true")
    g.add_argument("--install", metavar="ID")
    g.add_argument("--remove", metavar="ID")
    g.add_argument("--restart", metavar="WHEN")
    g.add_argument("--version", action="store_true")
    g.add_argument("--ask-help", metavar="TOPIC", choices=sorted(keys.TOPICS))
    g.add_argument("--requests", action="store_true")
    g.add_argument("--enrol-key", action="store_true")
    g.add_argument("--support", action="store_true")
    g.add_argument("--refuse-support", metavar="SESSION")
    g.add_argument("--end-support", metavar="SESSION")
    p.add_argument("--message", metavar="TEXT")
    p.add_argument("--json", action="store_true", help="answer as JSON")
    return p


def wants_terminal(args: argparse.Namespace) -> bool:
    return bool(args.status or args.apps or args.install or args.remove or args.restart or args.version
                or args.ask_help or args.requests or args.enrol_key or args.support or args.refuse_support or args.end_support)


def describe_status(st: dict, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    lines = [f"Computer:   {st.get('hostname') or 'this computer'}"]
    if st.get("managed"):
        lines.append(f"Managed by: LinTune ({st.get('tenant') or 'your organisation'})")
        checkin = client.parse_time(st.get("last_checkin"))
        if checkin:
            lines.append(f"In touch:   {when(checkin, now)}")
    lines.append("Health:     " + ("all is well" if st.get("healthy") else (st.get("note") or "unknown")))
    r = st.get("restart")
    if r and r.get("needed"):
        due = client.parse_time(r.get("due"))
        chosen = client.parse_time(r.get("chosen"))
        line = "Restart:    needed to finish installing security updates"
        if due:
            line += f", by {when(due, now)}"
        lines.append(line)
        if r.get("planned"):
            lines.append("            a restart is scheduled now: save your work")
        elif chosen:
            lines.append(f"            you chose {when(chosen, now)}")
    return "\n".join(lines)


def describe_apps(apps: list[dict]) -> str:
    if not apps:
        return "Your organisation offers no further applications on this computer."
    out = []
    for a in apps:
        state = {"install": "waiting to install", "remove": "waiting to remove"}.get(a.get("pending", ""))
        if not state:
            state = "installed" if a.get("state") == "installed" else "available"
        line = f"{a['id']}  {a['name']}: {state}"
        if a.get("refused"):
            line += f" (not done: {a['refused']})"
        out.append(line)
    return "\n".join(out)


STATES = {"sending": "waiting to be sent", "open": "waiting for an answer", "answered": "answered", "closed": "closed",
          "refused": "not sent"}
KEY_STATES = {"sending": "waiting to be sent", "pending": "waiting for you to confirm it in the portal", "confirmed": "confirmed",
              "rejected": "set aside", "expired": "expired before it was confirmed", "refused": "not accepted"}


def describe_requests(r: dict, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    out = []
    for h in r.get("help", []):
        asked = client.parse_time(h.get("created_at"))
        out.append(f"{keys.TOPICS.get(h.get('topic', ''), 'Request')}, asked {when(asked, now) if asked else 'just now'}: "
                   f"{STATES.get(h.get('status', ''), h.get('status', ''))}")
        if h.get("message"):
            out.extend("    " + line for line in h["message"].splitlines())
        if h.get("reply"):
            out.append(f"  Answer{' from ' + h['replied_by'] if h.get('replied_by') else ''}:")
            out.extend("    " + line for line in h["reply"].splitlines())
    for k in r.get("keys", []):
        line = f"Security key, enrolled {when(client.parse_time(k.get('created_at')) or now, now)}: {KEY_STATES.get(k.get('state', ''), k.get('state', ''))}"
        if k.get("state") in ("sending", "pending") and k.get("code"):
            line += f" (code {keys.spaced(k['code'])})"
        out.append(line)
    return "\n".join(out) if out else "You have no requests."


def describe_support(items: list[dict]) -> str:
    out = []
    for s in items:
        state = ("ended" if s.get("ended") else "refused" if s.get("answer") == "refused"
                 else "your screen is shared, with control" if s.get("control")
                 else "your screen is shared, view-only" if s.get("answer") == "view" else "waiting for your answer")
        out.append(f"{s.get('admin')} asks to see your screen ({state}), session {s.get('session')}:")
        out.append("    " + (s.get("reason") or ""))
    if not out:
        return "Nobody is asking to see your screen."
    out.append("Allow it in the LinTune window; refuse or end it here with --refuse-support or --end-support.")
    return "\n".join(out)


def parse_when(value: str):
    if value == "now":
        return "now"
    t = datetime.fromisoformat(value)
    return t.astimezone() if t.tzinfo is None else t


def run(args: argparse.Namespace) -> int:
    try:
        if args.version:
            print(VERSION)
            return 0
        if args.status:
            st = client.status()
            print(json.dumps(st, indent=2) if args.json else describe_status(st))
        elif args.apps:
            apps = client.applications()
            print(json.dumps(apps, indent=2) if args.json else describe_apps(apps))
        elif args.install or args.remove:
            app = args.install or args.remove
            (client.install if args.install else client.remove)(app)
            print("Asked. LinTune hears of it at this computer's next check-in, usually within a minute.")
        elif args.ask_help:
            message = args.message if args.message is not None else sys.stdin.read()
            client.ask_for_help(args.ask_help, message)
            print("Sent. Your IT team hears of it at this computer's next check-in, usually within a minute.")
        elif args.requests:
            r = client.requests()
            print(json.dumps(r, indent=2) if args.json else describe_requests(r))
        elif args.enrol_key:
            if os.isatty(sys.stdout.fileno()):
                print("Touch your security key when it flashes.", flush=True)
            try:
                credential = keys.make_credential()
            except keys.EnrolmentError as e:
                print(f"lintune-companion: {e}", file=sys.stderr)
                return 1
            got = client.enrol_key(credential)
            where = got["portal"] or "the LinTune portal"
            print(f"Now sign in to {where} and confirm your key with the code {keys.spaced(got['code'])} within two hours.")
        elif args.support:
            items = client.support()
            print(json.dumps(items, indent=2) if args.json else describe_support(items))
        elif args.refuse_support:
            client.refuse_support(args.refuse_support)
            print("Refused. Nothing was shared.")
        elif args.end_support:
            # Ending what the window shared switches the sharing off there,
            # within seconds; ending before answering refuses.
            client.end_support(args.end_support)
            print("Ended.")
        elif args.restart:
            try:
                at = parse_when(args.restart)
            except ValueError:
                print("lintune-companion: give now, or a time such as 2026-12-15T17:30", file=sys.stderr)
                return 2
            st = client.restart(at)
            chosen = client.parse_time((st.get("restart") or {}).get("chosen"))
            now = datetime.now(timezone.utc)
            print(f"This computer will restart {when(chosen, now)}." if chosen else "Chosen.")
    except client.CompanionError as e:
        print(f"lintune-companion: {e}", file=sys.stderr)
        return 1
    return 0

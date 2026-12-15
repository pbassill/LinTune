# SPDX-License-Identifier: Apache-2.0
"""Tests of attended support at the desktop: sharing through a stand-in for
grdctl and openssl, and the watch that asks the person first."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone

from lintune_companion import client
from lintune_companion.remote import RemoteDesktop, RemoteError, rdp_status
from lintune_companion.support import SupportWatch

STATUS = """Overall:
\tUnit status: active
RDP:
\tStatus: {status}
\tPort: {port}
\tTLS certificate: /home/alice/.local/state/lintune-companion/remote-desktop/tls.crt
\tView-only: {view}
\tUsername: {user}
\tPassword: {password}
VNC:
\tStatus: disabled
\tPort: 5900
"""
FINGERPRINT = ":".join(["AB"] * 32)


class FakeTools:
    """grdctl, openssl and systemctl, as far as the companion uses them."""

    def __init__(self, prompts: bool = True, enabled: bool = False, port: int = 3389):
        self.calls: list[list[str]] = []
        self.inputs: list[str | None] = []
        self.prompts = prompts
        self.state = {"status": "enabled" if enabled else "disabled", "port": port, "view": "yes", "user": "", "password": ""}

    def __call__(self, argv, input=None, capture_output=True, text=True, timeout=None):
        self.calls.append(list(argv))
        self.inputs.append(input)
        ok = lambda out="": subprocess.CompletedProcess(argv, 0, out, "")  # noqa: E731
        if argv[0] == "openssl" and argv[1] == "req":
            for path in (argv[argv.index("-keyout") + 1], argv[argv.index("-out") + 1]):
                with open(path, "w") as f:
                    f.write("x")
            return ok()
        if argv[0] == "openssl":
            return ok(f"sha256 Fingerprint={FINGERPRINT}\n")
        if argv[0] == "systemctl":
            return ok()
        sub = argv[1:]
        if sub[0] == "status":
            st = dict(self.state)
            if "--show-credentials" not in sub:
                st["user"] = st["password"] = "(hidden)"
            return ok(STATUS.format(**st))
        action = sub[1]
        if action == "set-credentials":
            if len(sub) == 4:
                self.state["user"], self.state["password"] = sub[2], sub[3]
            elif self.prompts and input:
                self.state["user"], self.state["password"] = input.splitlines()[:2]
            else:
                return subprocess.CompletedProcess(argv, 1, "", "Usage: grdctl rdp set-credentials USERNAME PASSWORD")
        elif action == "clear-credentials":
            self.state["user"] = self.state["password"] = ""
        elif action == "enable":
            self.state["status"] = "enabled"
        elif action == "disable":
            self.state["status"] = "disabled"
        elif action == "enable-view-only":
            self.state["view"] = "yes"
        elif action == "disable-view-only":
            self.state["view"] = "no"
        return ok()


class RemoteDesktopTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.folder = os.path.join(self.dir.name, "rd")

    def tearDown(self):
        self.dir.cleanup()

    def remote(self, tools: FakeTools) -> RemoteDesktop:
        return RemoteDesktop(run=tools, which=lambda _t: "/usr/bin/x", sleep=lambda _s: None, folder=self.folder)

    def test_status(self):
        st = rdp_status(STATUS.format(status="enabled", port=3390, view="yes", user="(hidden)", password="(hidden)"))
        self.assertEqual(st["status"], "enabled")
        self.assertEqual(st["port"], "3390")
        self.assertEqual(st["view-only"], "yes")

    def test_start_view_only_then_control_then_stop(self):
        tools = FakeTools(port=3390)
        r = self.remote(tools)
        creds = r.start("s1")
        self.assertEqual(creds["port"], 3390)
        self.assertEqual(creds["fingerprint"], FINGERPRINT.lower())
        self.assertEqual(creds["username"], "lintune")
        self.assertRegex(creds["password"], r"^[A-Za-z0-9_-]{24}$")
        self.assertEqual(tools.state["view"], "yes", "sharing begins view-only")
        self.assertEqual(tools.state["status"], "enabled")
        # The password was typed to grdctl, never on its command line.
        self.assertFalse(any(creds["password"] in " ".join(c) for c in tools.calls))
        self.assertEqual(oct(os.stat(self.folder).st_mode & 0o777), "0o700")
        r.give_control()
        self.assertEqual(tools.state["view"], "no")
        r.stop()
        self.assertEqual((tools.state["status"], tools.state["view"], tools.state["password"]), ("disabled", "yes", ""))
        self.assertEqual(os.listdir(self.folder), [])

    def test_older_grdctl_takes_the_credentials_as_arguments(self):
        tools = FakeTools(prompts=False)
        creds = self.remote(tools).start("s1")
        self.assertEqual(tools.state["password"], creds["password"])

    def test_sharing_already_on_is_left_alone(self):
        tools = FakeTools(enabled=True)
        with self.assertRaisesRegex(RemoteError, "already switched on"):
            self.remote(tools).start("s1")
        self.assertEqual(tools.state["status"], "enabled")

    def test_a_port_outside_the_range_is_refused(self):
        tools = FakeTools(port=4000)
        with self.assertRaisesRegex(RemoteError, "4000"):
            self.remote(tools).start("s1")
        self.assertEqual(tools.state["status"], "disabled", "a failed start switches sharing off")

    def test_missing_tools(self):
        r = RemoteDesktop(run=FakeTools(), which=lambda t: None if t == "grdctl" else "/usr/bin/x", folder=self.folder)
        self.assertIn("gnome-remote-desktop", r.available())


class FakeApi:
    def __init__(self):
        self.items: list[dict] = []
        self.calls: list[tuple] = []
        self.down = False

    def support(self):
        if self.down:
            raise client.CompanionError("down")
        return self.items

    def allow_support(self, sid, creds):
        self.calls.append(("allow", sid, creds["port"]))
        for i in self.items:
            if i["session"] == sid:
                i["answer"] = "view"
        return self.items

    def refuse_support(self, sid):
        self.calls.append(("refuse", sid))

    def support_control(self, sid):
        self.calls.append(("control", sid))

    def end_support(self, sid):
        self.calls.append(("end", sid))


class FakeUi:
    def __init__(self):
        self.asked: list[dict] = []
        self.ended: list[str] = []
        self.changed: list[dict] = []

    def support_ask(self, item):
        self.asked.append(item)

    def support_changed(self, sharing):
        self.changed.append(dict(sharing))

    def support_ended(self, message):
        self.ended.append(message)


class FakeRemote:
    def __init__(self, fail: str | None = None):
        self.fail = fail
        self.on = False
        self.control = False

    def start(self, sid):
        if self.fail:
            raise RemoteError(self.fail)
        self.on = True
        return {"port": 3389, "fingerprint": FINGERPRINT.lower(), "username": "lintune", "password": "x" * 24}

    def give_control(self):
        self.control = True

    def stop(self):
        self.on = self.control = False


class SupportWatchTest(unittest.TestCase):
    def setUp(self):
        self.api, self.ui, self.remote = FakeApi(), FakeUi(), FakeRemote()
        self.now = datetime(2026, 12, 15, 14, 0, tzinfo=timezone.utc)
        self.watch = SupportWatch(self.ui, remote=self.remote, api=self.api, now=lambda: self.now)
        self.ask = {"session": "s1", "admin": "peter", "reason": "The printer", "user": "alice", "remaining_seconds": 3600}

    def test_asks_once_and_shares_only_when_allowed(self):
        self.watch.poll()
        self.assertEqual(self.ui.asked, [])
        self.api.items = [dict(self.ask)]
        self.watch.poll()
        self.watch.poll()
        self.assertEqual(len(self.ui.asked), 1, "the person is asked once")
        self.assertFalse(self.remote.on, "nothing is shared before they answer")
        self.assertIsNone(self.watch.allow(self.ui.asked[0]))
        self.assertTrue(self.remote.on)
        self.assertEqual(self.api.calls, [("allow", "s1", 3389)])
        self.api.items[0]["connected"] = True
        self.watch.poll()
        self.assertTrue(self.ui.changed[-1]["connected"])
        self.assertTrue(self.remote.on)
        self.assertIsNone(self.watch.give_control())
        self.assertTrue(self.remote.control)
        self.watch.end()
        self.assertFalse(self.remote.on)
        self.assertEqual(self.api.calls[-2:], [("control", "s1"), ("end", "s1")])

    def test_refused(self):
        self.api.items = [dict(self.ask)]
        self.watch.poll()
        self.watch.refuse(self.ui.asked[0])
        self.assertEqual(self.api.calls, [("refuse", "s1")])
        self.assertFalse(self.remote.on)

    def test_sharing_stops_when_the_session_goes(self):
        self.api.items = [dict(self.ask)]
        self.watch.poll()
        self.watch.allow(self.ui.asked[0])
        self.api.items = []
        self.watch.poll()
        self.assertFalse(self.remote.on)
        self.assertIsNone(self.watch.sharing)
        self.assertEqual(len(self.ui.ended), 1)

    def test_sharing_stops_on_time_without_the_service(self):
        self.api.items = [dict(self.ask)]
        self.watch.poll()
        self.watch.allow(self.ui.asked[0])
        self.api.down = True
        self.watch.poll()
        self.assertTrue(self.remote.on)
        self.now = self.now.replace(hour=15, minute=1)
        self.watch.poll()
        self.assertFalse(self.remote.on)

    def test_a_failure_to_share_tells_the_sysadmin(self):
        self.watch.remote = FakeRemote(fail="Screen sharing needs gnome-remote-desktop")
        self.api.items = [dict(self.ask)]
        self.watch.poll()
        self.assertIn("gnome-remote-desktop", self.watch.allow(self.ui.asked[0]))
        self.assertEqual(self.api.calls, [("refuse", "s1")])
        self.assertIsNone(self.watch.sharing)

    def test_a_session_from_before_a_restart_is_ended(self):
        self.api.items = [dict(self.ask, answer="view")]
        self.remote.on = True
        self.watch.poll()
        self.assertFalse(self.remote.on)
        self.assertEqual(self.api.calls, [("end", "s1")])


if __name__ == "__main__":
    unittest.main()

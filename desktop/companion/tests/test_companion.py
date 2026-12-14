# SPDX-License-Identifier: Apache-2.0
"""Tests of the companion's parts that need no display."""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from lintune_companion import cli, client
from lintune_companion.schedule import restart_choices, when


class FakeService:
    """A stand-in for the companion service on a local socket."""

    def __init__(self, answer):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "c.sock")
        self.answer = answer
        self.asked: list[dict] = []
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(self.path)
        self.sock.listen()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                req = json.loads(data)
                self.asked.append(req)
                conn.sendall(json.dumps(self.answer(req)).encode() + b"\n")

    def close(self):
        self.sock.close()
        self.dir.cleanup()


class ClientTest(unittest.TestCase):
    def setUp(self):
        def answer(req):
            if req["op"] == "status":
                return {"ok": True, "status": {"user": "alice", "managed": True, "healthy": True, "hostname": "ws-1",
                                               "tenant": "acme", "last_checkin": "2026-12-14T12:00:00Z"}}
            if req["op"] == "install":
                return {"ok": True, "queued": "ab" * 12}
            if req["op"] == "restart":
                return {"ok": True, "status": {"restart": {"needed": True, "chosen": req["at"]}}}
            return {"ok": False, "error": "unknown request"}

        self.service = FakeService(answer)
        self.env = mock.patch.dict(os.environ, {"LINTUNE_COMPANION_SOCKET": self.service.path})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.service.close()

    def test_status(self):
        st = client.status()
        self.assertEqual(st["user"], "alice")
        self.assertEqual(client.parse_time(st["last_checkin"]), datetime(2026, 12, 14, 12, tzinfo=timezone.utc))

    def test_requests_say_nothing_of_who_asks(self):
        client.install("app-1")
        self.assertEqual(self.service.asked[-1], {"op": "install", "application_id": "app-1"})

    def test_restart_times_are_sent_in_utc(self):
        at = datetime(2026, 12, 14, 18, 30, tzinfo=timezone(timedelta(hours=1)))
        st = client.restart(at)
        self.assertEqual(self.service.asked[-1]["at"], "2026-12-14T17:30:00Z")
        self.assertEqual(st["restart"]["chosen"], "2026-12-14T17:30:00Z")
        client.restart("now")
        self.assertEqual(self.service.asked[-1]["at"], "now")

    def test_refusals_are_raised(self):
        with self.assertRaisesRegex(client.CompanionError, "unknown request"):
            client.ask("explode")

    def test_a_missing_service_is_explained(self):
        with mock.patch.dict(os.environ, {"LINTUNE_COMPANION_SOCKET": "/nonexistent/c.sock"}):
            with self.assertRaisesRegex(client.CompanionError, "not running"):
                client.status()

    def test_zero_times_are_none(self):
        self.assertIsNone(client.parse_time("0001-01-01T00:00:00Z"))
        self.assertIsNone(client.parse_time(""))
        self.assertIsNone(client.parse_time("yesterday"))


class ScheduleTest(unittest.TestCase):
    def setUp(self):
        # Local time is UTC here, so that the labels are known.
        self.tz = mock.patch.dict(os.environ, {"TZ": "UTC"})
        self.tz.start()
        import time
        time.tzset()

    def tearDown(self):
        self.tz.stop()
        import time
        time.tzset()

    def test_choices_stop_at_the_limit(self):
        now = datetime(2026, 12, 14, 9, 10, tzinfo=timezone.utc)  # a Monday
        due = datetime(2026, 12, 15, 13, 0, tzinfo=timezone.utc)
        labels = [label for label, _ in restart_choices(now, due)]
        self.assertEqual(labels, ["Now", "In an hour, at 10:10", "Today at lunchtime, at 12:30", "Today at the end of the day, at 17:30",
                                  "Tomorrow first thing, at 08:00", "Tomorrow at lunchtime, at 12:30"])
        for _, value in restart_choices(now, due)[1:]:
            self.assertLessEqual(value, due)

    def test_late_in_the_day(self):
        now = datetime(2026, 12, 14, 17, 0, tzinfo=timezone.utc)
        due = datetime(2026, 12, 18, 17, 0, tzinfo=timezone.utc)
        choices = restart_choices(now, due)
        self.assertEqual(choices[1][0], "In an hour, at 18:00")
        self.assertEqual(choices[2][0], "Tomorrow first thing, at 08:00", "17:30 is within the hour already offered")
        self.assertLessEqual(len(choices), 8)
        self.assertEqual(choices[-1][0], "Wednesday at the end of the day, at 17:30")

    def test_due_within_the_hour(self):
        now = datetime(2026, 12, 14, 17, 0, tzinfo=timezone.utc)
        self.assertEqual(restart_choices(now, now + timedelta(minutes=20)), [("Now", "now")])

    def test_when(self):
        now = datetime(2026, 12, 14, 9, 0, tzinfo=timezone.utc)
        self.assertEqual(when(now.replace(hour=17, minute=30), now), "today at 17:30")
        self.assertEqual(when(now + timedelta(days=1), now), "tomorrow at 09:00")
        self.assertEqual(when(now + timedelta(days=3), now), "Thursday 17 December at 09:00")


class CommandLineTest(unittest.TestCase):
    def test_status_in_words(self):
        now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
        text = cli.describe_status({"hostname": "ws-1", "managed": True, "tenant": "acme", "healthy": True,
                                    "last_checkin": "2026-12-14T11:59:00Z",
                                    "restart": {"needed": True, "due": "2026-12-16T12:00:00Z", "chosen": "2026-12-14T17:30:00Z"}}, now)
        self.assertIn("Health:     all is well", text)
        self.assertIn("needed to finish installing security updates, by ", text)
        self.assertIn("you chose", text)

    def test_applications_in_words(self):
        text = cli.describe_apps([{"id": "a1", "name": "GIMP", "pending": "install"},
                                  {"id": "a2", "name": "Inkscape", "state": "installed"},
                                  {"id": "a3", "name": "Krita", "refused": "no longer offered"}])
        self.assertEqual(text.splitlines(), ["a1  GIMP: waiting to install", "a2  Inkscape: installed",
                                             "a3  Krita: available (not done: no longer offered)"])
        self.assertIn("no further applications", cli.describe_apps([]))

    def test_terminal_questions_need_no_display(self):
        self.assertTrue(cli.wants_terminal(cli.parser().parse_args(["--status"])))
        self.assertFalse(cli.wants_terminal(cli.parser().parse_args(["--background"])))
        self.assertFalse(cli.wants_terminal(cli.parser().parse_args([])))
        self.assertEqual(cli.parse_when("now"), "now")
        self.assertIsNotNone(cli.parse_when("2026-12-15T17:30").tzinfo)


if __name__ == "__main__":
    unittest.main()

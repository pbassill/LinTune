# SPDX-License-Identifier: Apache-2.0
"""Attended support at the person's desktop.

When a sysadmin opens a support session for this person's screen, the
service holds the ask; this watches for it, asks the person, and shares
their screen only if they allow it. The person may let the sysadmin take
control, which they agree to separately, and may end the session at any
moment. However the session ends (by the person, the sysadmin, the time
limit, or the companion finding it gone), sharing is switched off and the
session's credentials are cleared.

This holds the logic; the window and notifications are the caller's.
"""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone

from . import client
from .remote import RemoteDesktop, RemoteError


class SupportWatch:
    def __init__(self, ui, remote: RemoteDesktop | None = None, api=client, now=None):
        self.ui = ui
        self.remote = remote or RemoteDesktop()
        self.api = api
        self.now = now or (lambda: datetime.now(timezone.utc))
        self.asked: set[str] = set()
        self.sharing: dict | None = None
        self.pending: str | None = None
        self.busy = threading.Lock()

    def until(self, item: dict) -> datetime:
        return self.now() + timedelta(seconds=int(item.get("remaining_seconds") or 0))

    def poll(self) -> None:
        try:
            items = self.api.support()
        except client.CompanionError:
            # Out of touch with the service: sharing still ends on time.
            if self.sharing and self.now() >= self.sharing["until"]:
                self.stop("The support session's time is up. Your screen is no longer shared.")
            return
        self.observe(items)

    def observe(self, items: list[dict]) -> None:
        by_id = {i["session"]: i for i in items if i.get("session")}
        if self.sharing:
            s = by_id.get(self.sharing["session"])
            if s is None or s.get("ended") or int(s.get("remaining_seconds") or 0) <= 0:
                self.stop("The support session has ended. Your screen is no longer shared.")
            else:
                self.sharing.update(connected=bool(s.get("connected")), control=bool(s.get("control")), until=self.until(s))
                self.ui.support_changed(self.sharing)
        for i in items:
            sid = i.get("session")
            if not sid:
                continue
            if not i.get("answer") and sid not in self.asked and not self.sharing:
                self.asked.add(sid)
                self.ui.support_ask(i)
            elif (i.get("answer") == "view" and not i.get("ended") and sid != self.pending
                  and (not self.sharing or self.sharing["session"] != sid)):
                # Allowed before the companion last started, so it no longer
                # knows the sharing it switched on: end that session.
                self.remote.stop()
                try:
                    self.api.end_support(sid)
                except client.CompanionError:
                    pass
                self.ui.support_ended("A support session from before was ended, as LinTune restarted in the meantime.")

    def allow(self, item: dict) -> str | None:
        """Switches sharing on and hands over what the sysadmin connects
        with. Returns why it could not, or None. Slow: run it in a thread."""
        with self.busy:
            sid = item["session"]
            self.pending = sid
            try:
                return self._allow(sid, item)
            finally:
                self.pending = None

    def _allow(self, sid: str, item: dict) -> str | None:
        try:
            creds = self.remote.start(sid)
        except (RemoteError, OSError) as e:
            self.remote.stop()
            self._refuse(sid)
            return str(e)
        try:
            self.api.allow_support(sid, creds)
        except client.CompanionError as e:
            self.remote.stop()
            return str(e)
        self.sharing = {"session": sid, "admin": item.get("admin") or "Your IT team", "reason": item.get("reason") or "",
                        "until": self.until(item), "control": False, "connected": False}
        return None

    def refuse(self, item: dict) -> None:
        self._refuse(item["session"])

    def _refuse(self, sid: str) -> None:
        try:
            self.api.refuse_support(sid)
        except client.CompanionError:
            pass

    def give_control(self) -> str | None:
        if not self.sharing:
            return "Your screen is not being shared."
        try:
            self.remote.give_control()
            self.api.support_control(self.sharing["session"])
        except (RemoteError, client.CompanionError) as e:
            return str(e)
        self.sharing["control"] = True
        return None

    def end(self) -> None:
        """The person ends the session."""
        if not self.sharing:
            return
        sid = self.sharing["session"]
        self.remote.stop()
        try:
            self.api.end_support(sid)
        except client.CompanionError:
            pass
        self.sharing = None
        self.ui.support_ended("You ended the support session. Your screen is no longer shared.")

    def stop(self, message: str) -> None:
        self.remote.stop()
        self.sharing = None
        self.ui.support_ended(message)

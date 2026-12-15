# SPDX-License-Identifier: Apache-2.0
"""Sharing the person's own screen through GNOME Remote Desktop.

Only ever at the person's word, for one support session at a time. Each
session gets a certificate and credentials of its own, made here and kept
in the person's own folder, readable by them alone. Sharing begins
view-only; control is given only when the person agrees to it, and takes
effect at once. When the session ends, sharing is switched off, the
credentials are cleared and the certificate is deleted.

GNOME shows its own indicator in the top bar while the screen is shared.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import socket
import subprocess
import time

USERNAME = "lintune"
PORT_LOW, PORT_HIGH = 3389, 3399


class RemoteError(Exception):
    """Sharing could not be switched on, or off."""


def state_dir() -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "lintune-companion", "remote-desktop")


def rdp_status(text: str) -> dict:
    """Reads the RDP part of `grdctl status`."""
    out: dict = {}
    section = None
    for line in text.splitlines():
        if line and not line[0].isspace():
            section = line.strip().rstrip(":").lower()
            continue
        if section != "rdp" or ":" not in line:
            continue
        key, _, value = line.strip().partition(":")
        out[key.strip().lower()] = value.strip()
    return out


class RemoteDesktop:
    def __init__(self, run=subprocess.run, which=shutil.which, sleep=time.sleep, folder: str | None = None):
        self.run = run
        self.which = which
        self.sleep = sleep
        self.folder = folder or state_dir()
        self.session: str | None = None

    def available(self) -> str | None:
        """Why sharing cannot be offered here, or None if it can."""
        for tool, package in (("grdctl", "gnome-remote-desktop"), ("openssl", "openssl")):
            if not self.which(tool):
                return f"Screen sharing needs {package}, which is not installed on this computer."
        return None

    def _grdctl(self, *args, input: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
        try:
            r = self.run(["grdctl", *args], input=input, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise RemoteError(f"GNOME Remote Desktop did not answer: {e}") from None
        if check and r.returncode != 0:
            raise RemoteError("GNOME Remote Desktop refused: " + ((r.stderr or r.stdout or "").strip().splitlines() or ["no reason given"])[-1])
        return r

    def status(self) -> dict:
        return rdp_status(self._grdctl("status", check=False).stdout or "")

    def start(self, session: str) -> dict:
        """Switches sharing on, view-only, and returns what the sysadmin
        connects with."""
        why = self.available()
        if why:
            raise RemoteError(why)
        if self.status().get("status") == "enabled" and self.session is None:
            raise RemoteError("Remote desktop is already switched on in Settings for your own use. "
                              "Switch it off there first, so that this session's settings do not replace yours.")
        os.makedirs(self.folder, mode=0o700, exist_ok=True)
        os.chmod(self.folder, 0o700)
        cert, key = os.path.join(self.folder, "tls.crt"), os.path.join(self.folder, "tls.key")
        old = os.umask(0o077)
        try:
            r = self.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes", "-days", "1",
                          "-subj", "/CN=" + (socket.gethostname()[:60] or "workstation"), "-keyout", key, "-out", cert],
                         capture_output=True, text=True, timeout=60)
        finally:
            os.umask(old)
        if r.returncode != 0:
            raise RemoteError("A certificate for the session could not be made.")
        fp = self.run(["openssl", "x509", "-in", cert, "-noout", "-fingerprint", "-sha256"], capture_output=True, text=True, timeout=15)
        m = re.search(r"=\s*((?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})", fp.stdout or "")
        if fp.returncode != 0 or not m:
            raise RemoteError("The session's certificate could not be read.")
        password = secrets.token_urlsafe(18)
        self.session = session
        try:
            self._grdctl("rdp", "disable", check=False)
            self._grdctl("rdp", "set-tls-cert", cert)
            self._grdctl("rdp", "set-tls-key", key)
            self._set_credentials(USERNAME, password)
            self._grdctl("rdp", "enable-view-only")
            self._grdctl("rdp", "enable")
            self.run(["systemctl", "--user", "start", "gnome-remote-desktop.service"], capture_output=True, text=True, timeout=30)
            port = self._port()
        except RemoteError:
            self.stop()
            raise
        return {"port": port, "fingerprint": m.group(1).lower(), "username": USERNAME, "password": password}

    def _set_credentials(self, username: str, password: str) -> None:
        # Where grdctl asks for them, they are typed to it, so that they never
        # appear on a command line; older versions take them as arguments.
        r = self._grdctl("rdp", "set-credentials", input=f"{username}\n{password}\n", check=False)
        if r.returncode == 0:
            shown = rdp_status(self._grdctl("status", "--show-credentials", check=False).stdout or "")
            if shown.get("username") == username and shown.get("password") == password:
                return
        self._grdctl("rdp", "set-credentials", username, password)

    def _port(self) -> int:
        for _ in range(10):
            st = self.status()
            if st.get("status") == "enabled" and (st.get("port") or "").isdigit():
                port = int(st["port"])
                if PORT_LOW <= port <= PORT_HIGH:
                    return port
                raise RemoteError(f"GNOME Remote Desktop listens on port {port}, outside {PORT_LOW} to {PORT_HIGH}.")
            self.sleep(1)
        return PORT_LOW

    def give_control(self) -> None:
        self._grdctl("rdp", "disable-view-only")

    def stop(self) -> None:
        """Switches sharing off and forgets the session's secrets, whatever
        fails along the way."""
        for args in (("rdp", "disable"), ("rdp", "clear-credentials"), ("rdp", "enable-view-only")):
            try:
                self._grdctl(*args, check=False)
            except RemoteError:
                pass
        for name in ("tls.crt", "tls.key"):
            try:
                os.remove(os.path.join(self.folder, name))
            except OSError:
                pass
        self.session = None

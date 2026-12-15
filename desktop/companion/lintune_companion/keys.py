# SPDX-License-Identifier: Apache-2.0
"""Enrolling a security key for signing in to LinTune computers.

pamu2fcfg, run as the person with their key plugged in, makes the
credential that pam_u2f checks at sign-in. The companion sends it to the
LinTune service with a code, and it counts only once the person has typed
that code in the portal, so that nobody can add a key for them from a
computer alone.
"""

from __future__ import annotations

import os
import subprocess

PAMU2FCFG = "/usr/bin/pamu2fcfg"
ORIGIN = "pam://lintune"
TOPICS = {"working": "Something is not working", "software": "Software", "access": "Access or passwords",
          "device": "A device or accessory", "other": "Something else"}


class EnrolmentError(Exception):
    """The key could not be enrolled."""


def available() -> bool:
    return os.access(PAMU2FCFG, os.X_OK)


def make_credential(timeout: float = 90.0) -> str:
    """Asks the plugged-in key for a credential; the person touches it."""
    if not available():
        raise EnrolmentError("The tool for enrolling security keys is not installed on this computer. Ask for help, and your IT team can add it.")
    try:
        done = subprocess.run([PAMU2FCFG, "-o", ORIGIN, "-i", ORIGIN], capture_output=True, text=True, timeout=timeout,
                              env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    except subprocess.TimeoutExpired:
        raise EnrolmentError("The key was not touched in time. Try again, and touch it when it flashes.") from None
    if done.returncode != 0:
        said = (done.stderr or done.stdout or "").strip().splitlines()
        if said and "no device" in said[-1].lower():
            raise EnrolmentError("No security key was found. Plug it in and try again.")
        raise EnrolmentError("The key could not be enrolled" + (f": {said[-1]}" if said else "."))
    line = done.stdout.strip().splitlines()
    if not line:
        raise EnrolmentError("The key gave no credential. Try again.")
    return line[-1]


def spaced(code: str) -> str:
    """'ACDEFH' as 'ACD EFH', to read and type."""
    return f"{code[:3]} {code[3:]}" if len(code) == 6 else code

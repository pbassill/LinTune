# SPDX-License-Identifier: Apache-2.0
"""Talks to the LinTune companion service on this computer.

The service listens on a local socket and learns who is asking from the
kernel, so nothing here says who the person is. Each request is one line of
JSON, and so is each answer. This module needs nothing beyond the standard
library, so that the command line and the tests can use it without GTK.
"""

from __future__ import annotations

import json
import os
import socket
from datetime import datetime, timezone

SOCKET = "/run/lintune-companion.sock"
MAX_ANSWER = 1 << 20


class CompanionError(Exception):
    """The service could not be reached, or refused what was asked."""


def socket_path() -> str:
    return os.environ.get("LINTUNE_COMPANION_SOCKET", SOCKET)


def ask(op: str, timeout: float = 5.0, **fields) -> dict:
    """Sends one request and returns the answer, or raises CompanionError."""
    request = {"op": op}
    request.update({k: v for k, v in fields.items() if v is not None})
    data = b""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(socket_path())
            s.sendall(json.dumps(request).encode() + b"\n")
            while not data.endswith(b"\n") and len(data) < MAX_ANSWER:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
    except (FileNotFoundError, ConnectionRefusedError):
        raise CompanionError("The LinTune service is not running on this computer.") from None
    except (socket.timeout, OSError) as e:
        raise CompanionError(f"The LinTune service did not answer: {e}") from None
    try:
        answer = json.loads(data)
    except ValueError:
        raise CompanionError("The LinTune service's answer could not be read.") from None
    if not isinstance(answer, dict):
        raise CompanionError("The LinTune service's answer could not be read.")
    if not answer.get("ok"):
        raise CompanionError(answer.get("error") or "The LinTune service refused the request.")
    return answer


def parse_time(value) -> datetime | None:
    """Reads one of the service's RFC 3339 times; a zero time is none."""
    if not value or not isinstance(value, str) or value.startswith("0001-01-01"):
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def status() -> dict:
    return ask("status")["status"]


def applications() -> list[dict]:
    return ask("applications").get("applications") or []


def install(application_id: str) -> str:
    return ask("install", application_id=application_id)["queued"]


def remove(application_id: str) -> str:
    return ask("remove", application_id=application_id)["queued"]


def restart(at) -> dict:
    """Chooses the moment for a pending restart: "now" or a datetime."""
    if isinstance(at, datetime):
        at = at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ask("restart", at=at)["status"]


def ask_for_help(topic: str, message: str) -> str:
    return ask("help", topic=topic, message=message)["queued"]


def requests() -> dict:
    """The person's requests for help and keys' enrolments, and the portal."""
    a = ask("requests")
    return {"help": a.get("help") or [], "keys": a.get("keys") or [], "portal": a.get("portal") or ""}


def enrol_key(credential: str) -> dict:
    """Sends a key's credential; returns the code to confirm it with."""
    a = ask("enrol-key", credential=credential)
    return {"code": a["code"], "portal": a.get("portal") or ""}


def support() -> list[dict]:
    """The support sessions asking for, or under way on, the person's screen."""
    return ask("support").get("support") or []


def allow_support(session: str, creds: dict) -> list[dict]:
    """Allows viewing, handing over what the session connects with."""
    return ask("support-answer", session=session, answer="view", port=creds["port"], fingerprint=creds["fingerprint"],
               username=creds["username"], password=creds["password"]).get("support") or []


def refuse_support(session: str) -> list[dict]:
    return ask("support-answer", session=session, answer="refused").get("support") or []


def support_control(session: str) -> list[dict]:
    return ask("support-control", session=session).get("support") or []


def end_support(session: str) -> list[dict]:
    return ask("support-end", session=session).get("support") or []

# SPDX-License-Identifier: Apache-2.0
"""The moments a person may choose for a pending restart, in words.

People think in their own day, so the choices are in the computer's local
time: now, in an hour, at lunchtime, at the end of the day and the next
mornings, up to the moment the restart is due and no later.
"""

from __future__ import annotations

from datetime import datetime, time, timedelta

# Times of day offered, with how they are described.
MOMENTS = ((time(8, 0), "first thing"), (time(12, 30), "at lunchtime"), (time(17, 30), "at the end of the day"))
MAX_CHOICES = 8


def day_name(day: datetime, now: datetime) -> str:
    days = (day.date() - now.date()).days
    if days == 0:
        return "Today"
    if days == 1:
        return "Tomorrow"
    return day.strftime("%A")


def clock(t: datetime) -> str:
    return t.strftime("%H:%M")


def when(t: datetime, now: datetime) -> str:
    """'today at 17:30', 'tomorrow at 08:00', 'Thursday 17 December at 12:00'."""
    t, now = t.astimezone(), now.astimezone()
    days = (t.date() - now.date()).days
    if days == 0:
        return f"today at {clock(t)}"
    if days == 1:
        return f"tomorrow at {clock(t)}"
    return f"{t.strftime('%A')} {t.day} {t.strftime('%B')} at {clock(t)}"


def restart_choices(now: datetime, due: datetime) -> list[tuple[str, object]]:
    """Returns (label, value) pairs, where value is "now" or a datetime."""
    now, due = now.astimezone(), due.astimezone()
    choices: list[tuple[str, object]] = [("Now", "now")]
    hour = now + timedelta(hours=1)
    if hour <= due:
        choices.append((f"In an hour, at {clock(hour)}", hour.replace(second=0, microsecond=0)))
    day = now.date()
    while len(choices) < MAX_CHOICES and day <= due.date():
        for at, words in MOMENTS:
            # A local wall-clock time, with that day's offset from UTC.
            t = datetime.combine(day, at).astimezone()
            # Not within the hour already offered, and never past the limit.
            if t <= now + timedelta(minutes=75) or t > due:
                continue
            choices.append((f"{day_name(t, now)} {words}, at {clock(t)}", t))
            if len(choices) >= MAX_CHOICES:
                break
        day += timedelta(days=1)
    return choices

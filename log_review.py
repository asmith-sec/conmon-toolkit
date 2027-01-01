#!/usr/bin/env python3
"""
log_review.py: pull the handful of events worth a person's time out of a security log.

    python log_review.py security.csv
    python log_review.py auth.log --threshold 5 --window 10

Reads two formats:
  Windows Security log saved as CSV, from Event Viewer or Get-WinEvent | Export-Csv
  Linux auth.log or /var/log/secure

Looks for:
  password guessing    many failures from one address in a short window
  password spraying    the same, but spread across many accounts
  likely compromise    a login that succeeds from an address that was just guessing
  account changes      new accounts, new group members, audit log cleared

Writes log_review.md. Nothing is sent anywhere. Python 3.9+, standard library only.
"""

import argparse
import csv
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

FAIL, LOGIN, CHANGE = "fail", "login", "change"

# MITRE ATT&CK techniques, so each alert can be looked up.
TECHNIQUE = {
    "guessing": "T1110.001 Password Guessing",
    "spraying": "T1110.003 Password Spraying",
    "compromise": "T1078 Valid Accounts",
    "created": "T1136 Create Account",
    "group": "T1098 Account Manipulation",
    "cleared": "T1070.001 Clear Windows Event Logs",
}


@dataclass
class Event:
    """A log line boiled down to what the checks need, whatever system it came from."""
    time: datetime
    kind: str
    user: str
    source: str = ""
    what: str = ""
    technique: str = ""


@dataclass
class Alert:
    priority: int      # 1 is look now
    time: datetime
    title: str
    detail: str
    technique: str
    next_step: str


# ---------------------------------------------------------------- reading Linux logs

LINUX = [
    (FAIL, re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<source>\S+)")),
    (LOGIN, re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<source>\S+)")),
]
LINUX_CHANGE = [
    (re.compile(r"useradd\S*: new user: name=(?P<user>[^,]+)"), "account created", "created"),
    (re.compile(r"usermod\S*: add '(?P<user>[^']+)' to group '(?P<group>[^']+)'"), "added to group {group}", "group"),
    (re.compile(r"gpasswd\S*: user (?P<user>\S+) added by \S+ to group (?P<group>\S+)"), "added to group {group}", "group"),
]


def linux_time(line, year):
    """Newer systems log 2026-12-01T03:09:01; older ones log 'Dec  1 03:09:01' with no year."""
    try:
        return datetime.fromisoformat(line[:19])
    except ValueError:
        pass
    try:
        return datetime.strptime(f"{year} {line[:15]}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def read_linux(path, year):
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            time = linux_time(line, year)
            if time is None:
                continue
            # syslog collapses duplicates into "message repeated 5 times: [...]". Count them all.
            repeated = re.search(r"message repeated (\d+) times", line)
            for kind, pattern in LINUX:
                match = pattern.search(line)
                if match:
                    for _ in range(int(repeated[1]) if repeated else 1):
                        yield Event(time, kind, match["user"], match["source"])
            for pattern, what, technique in LINUX_CHANGE:
                match = pattern.search(line)
                if match:
                    yield Event(time, CHANGE, match["user"], what=what.format(**match.groupdict()), technique=technique)


# ---------------------------------------------------------------- reading Windows logs

def read_windows(path):
    """
    Event Viewer's CSV has five named columns, and the message sits in a sixth with no
    name. Get-WinEvent calls them TimeCreated, Id and Message. Handle both.
    """
    csv.field_size_limit(50_000_000)
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as handle:
        for row in csv.DictReader(handle, restkey="extra"):
            event_id = (row.get("Event ID") or row.get("Id") or "").strip()
            message = row.get("Message") or " ".join(row.get("extra") or [])
            time = windows_time(row.get("Date and Time") or row.get("TimeCreated") or "")
            if time is None:
                continue
            event = windows_event(event_id, message, time)
            if event:
                yield event


def windows_time(text):
    """US format, as Event Viewer writes it, or ISO 8601."""
    for layout in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S"):
        try:
            return datetime.strptime(text.strip(), layout)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text.strip()[:19])
    except ValueError:
        return None


def windows_event(event_id, message, time):
    def after(heading, label):
        """Windows repeats labels like 'Account Name:', so start reading at the right heading."""
        _, found, rest = message.partition(heading)
        match = re.search(re.escape(label) + r"[ \t]*(\S[^\r\n]*)", rest) if found else None
        return match[1].strip() if match else ""

    source = after("Network Information:", "Source Network Address:")
    if event_id == "4625":
        return Event(time, FAIL, after("Account For Which Logon Failed:", "Account Name:"), source)
    if event_id == "4624":
        return Event(time, LOGIN, after("New Logon:", "Account Name:"), source)
    if event_id == "4720":
        return Event(time, CHANGE, after("New Account:", "Account Name:"), what="account created", technique="created")
    if event_id in ("4728", "4732", "4756"):
        name = after("Group:", "Group Name:") or after("Group:", "Account Name:")
        member = after("Member:", "Account Name:")
        member = member if member not in ("", "-") else after("Member:", "Security ID:")
        return Event(time, CHANGE, member, what=f"added to group {name}", technique="group")
    if event_id == "1102":
        return Event(time, CHANGE, after("Subject:", "Account Name:"), what="audit log cleared", technique="cleared")
    return None


# ---------------------------------------------------------------- the checks

def bursts(fails, threshold, window):
    """
    Yield (source, events) for each address with enough failures close together.

    Slides a window along the sorted failures, so 5 failures spread over a month is
    somebody forgetting a password and 5 in ten minutes is not.
    """
    by_source = defaultdict(list)
    for event in fails:
        if event.source not in ("", "-", "127.0.0.1", "::1"):
            by_source[event.source].append(event)
    for source, events in by_source.items():
        events.sort(key=lambda event: event.time)
        start, hit = 0, set()
        for end in range(len(events)):
            while events[end].time - events[start].time > window:
                start += 1
            if end - start + 1 >= threshold:
                hit.update(range(start, end + 1))
        if hit:
            yield source, [events[i] for i in sorted(hit)]


def review(events, threshold, window):
    fails = [event for event in events if event.kind == FAIL]
    logins = [event for event in events if event.kind == LOGIN]
    alerts = []

    for source, burst in bursts(fails, threshold, window):
        first, last = burst[0].time, burst[-1].time
        users = {event.user for event in burst}
        spraying = len(users) >= threshold
        kind = "spraying" if spraying else "guessing"
        alerts.append(Alert(
            2, first, f"Password {kind} from {source}",
            f"{len(burst)} failures against {len(users)} account(s), {first:%b %d %H:%M} to {last:%H:%M}",
            TECHNIQUE[kind], "Block the address and check whether those accounts exist.",
        ))
        # A success from the same address after the guessing started is the one that matters.
        seen = set()
        for login in sorted(logins, key=lambda event: event.time):
            in_range = first <= login.time <= last + timedelta(hours=24)
            if login.source == source and in_range and login.user not in seen:
                seen.add(login.user)
                alerts.append(Alert(
                    1, login.time, f"{login.user} logged in from {source} after password {kind}",
                    f"Login at {login.time:%b %d %H:%M}, following {len(burst)} failures from the same address",
                    TECHNIQUE["compromise"], "Treat as compromised: disable the account, end its sessions, review what it did.",
                ))

    for event in events:
        if event.kind == CHANGE:
            cleared = event.technique == "cleared"
            alerts.append(Alert(
                1 if cleared else 3, event.time, f"{event.user or 'unknown'}: {event.what}", "",
                TECHNIQUE[event.technique],
                "Find out who cleared it and why." if cleared else "Match it to an approved request.",
            ))
    return sorted(alerts, key=lambda alert: (alert.priority, alert.time))


# ---------------------------------------------------------------- writing the output

def write_report(path, name, events, alerts, threshold, window):
    fails = [event for event in events if event.kind == FAIL]
    minutes = int(window.total_seconds() // 60)
    lines = [
        "# Log review", "",
        f"{name}: {len(events)} relevant events, {len(fails)} failed logins, {len(alerts)} alerts. "
        f"Flagging {threshold} or more failures from one address within {minutes} minutes.", "",
    ]
    for priority, title in ((1, "Look now"), (2, "Look today"), (3, "Confirm")):
        chosen = [alert for alert in alerts if alert.priority == priority]
        if chosen:
            lines += [f"## {title} ({len(chosen)})", ""]
            for alert in chosen:
                detail = f" {alert.detail}." if alert.detail else ""
                lines.append(f"- **{alert.title}** ({alert.time:%Y-%m-%d %H:%M}).{detail} {alert.next_step} `{alert.technique}`")
            lines.append("")
    lines += [
        "## How the threshold changes the result", "",
        "| Failures needed | Addresses flagged |", "|---|---|",
        *[f"| {n}{' (used here)' if n == threshold else ''} | {len(list(bursts(fails, n, window)))} |"
          for n in sorted({3, 5, 10, 20, threshold})],
        "",
    ]
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Find the events worth reviewing in a security log.")
    parser.add_argument("log", help="Windows Security log as .csv, or a Linux auth log")
    parser.add_argument("--threshold", type=int, default=5, help="failures needed to raise an alert (default: 5)")
    parser.add_argument("--window", type=int, default=10, help="minutes those failures must fall within (default: 10)")
    parser.add_argument("--year", type=int, default=date.today().year, help="year, for Linux logs that leave it out")
    parser.add_argument("--out", default="out", help="output folder (default: out)")
    args = parser.parse_args()

    window = timedelta(minutes=args.window)
    is_windows = args.log.lower().endswith(".csv")
    events = list(read_windows(args.log) if is_windows else read_linux(args.log, args.year))
    if not events:
        sys.exit("No login or account events found. Is this a Windows Security log CSV or a Linux auth log?")
    alerts = review(events, args.threshold, window)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_report(out / "log_review.md", Path(args.log).name, events, alerts, args.threshold, window)

    print(f"{len(events)} relevant events -> {len(alerts)} alerts\n")
    for alert in alerts:
        print(f"  P{alert.priority}  {alert.time:%b %d %H:%M}  {alert.title}")
    print(f"\nWrote {out / 'log_review.md'}")


if __name__ == "__main__":
    main()

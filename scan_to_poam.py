#!/usr/bin/env python3
"""
scan_to_poam.py: turn a Nessus / ACAS scan export into a ranked, draft POA&M.

    python scan_to_poam.py scan.csv --kev kev.json --ssvc ssvc.csv --exposed hosts.txt

Findings are ranked by the four questions in CISA BOD 26-04, Table 1:
  1. Is the host reachable from the internet?
  2. Is the CVE on CISA's Known Exploited Vulnerabilities (KEV) list?
  3. Can an attacker automate the exploit?
  4. Does the exploit give total control of the host?
CVSS is only used to break ties.

Writes two files:
  poam_draft.csv   one row per weakness and deadline, ready for a person to review
  scan_report.md   the short version: what is due, what is late, what was assumed

Everything is read from local files and nothing is sent anywhere, so it works on a
disconnected network. Python 3.9+, standard library only.
"""

import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Optional

# CISA BOD 26-04, Table 1: Remediation Timelines.
# Key: (publicly exposed, in the KEV, automatable, total control)
TABLE_1 = {
    (True, True, True, True): "3DF",
    (True, True, True, False): "3D",
    (True, True, False, True): "3DF",
    (True, True, False, False): "14D",
    (True, False, True, True): "3D",
    (True, False, True, False): "14D",
    (True, False, False, True): "14D",
    (True, False, False, False): "60D",
    (False, True, True, True): "3DF",
    (False, True, True, False): "14D",
    (False, True, False, True): "14D",
    (False, True, False, False): "14D",
    (False, False, True, True): "60D",
    (False, False, True, False): "60D",
    (False, False, False, True): "FSU",
    (False, False, False, False): "FSU",
}

# Agencies had 180 days from June 10, 2026 to start meeting Table 1, so no deadline falls
# before this date, even for a CVE that has been on the KEV for years.
TABLE_1_STARTS = date(2026, 12, 7)

# Table 1 only covers CVEs. A finding without one (a weak setting, for example) gets a
# deadline by severity instead. Change these to match your own program's policy.
NO_CVE = {"Critical": "30D", "High": "30D", "Medium": "90D", "Low": "180D"}

# Every possible deadline, most urgent first: days allowed and the label people read.
TIERS = {
    "3DF": (3, "3 days + forensic triage"),
    "3D": (3, "3 days"),
    "14D": (14, "14 days"),
    "30D": (30, "30 days (no CVE)"),
    "60D": (60, "60 days"),
    "90D": (90, "90 days (no CVE)"),
    "180D": (180, "180 days (no CVE)"),
    "FSU": (None, "Next system upgrade"),
}
RANK = {tier: position for position, tier in enumerate(TIERS)}

# Nessus and Security Center name the same columns differently. First match wins.
COLUMNS = {
    "plugin": ("Plugin ID", "Plugin"),
    "name": ("Name", "Plugin Name"),
    "severity": ("Risk", "Severity"),
    "host": ("Host", "IP Address"),
    "port": ("Port",),
    "cve": ("CVE",),
    "cvss3": ("CVSS v3.0 Base Score", "CVSS V3 Base Score"),
    "cvss2": ("CVSS v2.0 Base Score", "CVSS V2 Base Score"),
    "solution": ("Solution",),
    "first_seen": ("First Discovered",),
}
REQUIRED = ("plugin", "name", "severity", "host")

RAW_SEVERITY = {"Critical": "Very High", "High": "High", "Medium": "Moderate", "Low": "Low"}


@dataclass
class Finding:
    """One plugin on one host and port."""
    plugin: str
    name: str
    severity: str
    host: str
    port: str
    solution: str = ""
    cvss: float = 0.0
    cves: set = field(default_factory=set)
    first_seen: Optional[date] = None
    # Filled in by decide()
    tier: str = ""
    due: Optional[date] = None
    why: str = ""
    assumed: set = field(default_factory=set)


# ---------------------------------------------------------------- reading the inputs

def match_columns(header):
    """Map our short names to whatever this export calls each column."""
    actual = {name.strip().lower(): name for name in header if name}
    found = {}
    for key, options in COLUMNS.items():
        for option in options:
            if option.lower() in actual:
                found[key] = actual[option.lower()]
                break
    missing = [COLUMNS[key][0] for key in REQUIRED if key not in found]
    if missing:
        sys.exit(f"This does not look like a Nessus or Security Center export. Missing: {', '.join(missing)}")
    return found


def parse_date(text):
    """Security Center writes dates like 'Nov 18, 2026 07:11:12 EST'. Only the day matters here."""
    match = re.match(r"[A-Z][a-z]{2} \d{1,2}, \d{4}", text or "")
    if match:
        return datetime.strptime(match.group(), "%b %d, %Y").date()
    try:
        return date.fromisoformat((text or "")[:10])
    except ValueError:
        return None


def to_float(text):
    try:
        return float(text)
    except (TypeError, ValueError):
        return 0.0


def load_scan(path):
    """
    Read the export and merge duplicate rows.

    Nessus writes one row per CVE, so a plugin with six CVEs appears six times for the
    same host and port. Counting rows would overstate the work sixfold.
    """
    csv.field_size_limit(50_000_000)  # plugin output can be very long
    findings = {}
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as handle:
        reader = csv.DictReader(handle)
        column = match_columns(reader.fieldnames or [])
        for row in reader:
            def get(key):
                return (row.get(column.get(key, "")) or "").strip()

            severity = get("severity").capitalize()
            if severity not in RAW_SEVERITY:
                continue  # informational
            key = (get("plugin"), get("host"), get("port"))
            item = findings.setdefault(key, Finding(get("plugin"), get("name"), severity, get("host"), get("port")))
            item.cves.update(re.findall(r"CVE-\d{4}-\d{4,}", get("cve").upper()))
            item.cvss = max(item.cvss, to_float(get("cvss3")) or to_float(get("cvss2")))
            item.solution = item.solution or " ".join(get("solution").split())
            item.first_seen = item.first_seen or parse_date(get("first_seen"))
    return list(findings.values())


def load_kev(path):
    """CVE -> the date CISA added it to the KEV catalog."""
    with open(path, encoding="utf-8-sig") as handle:
        catalog = json.load(handle)
    return {entry["cveID"]: date.fromisoformat(entry["dateAdded"]) for entry in catalog["vulnerabilities"]}


def load_ssvc(path, cves):
    """
    CVE -> (automatable, total control), as published by CISA's Vulnrichment program.

    Accepts a local clone of github.com/cisagov/vulnrichment, or a small CSV with the
    columns cve, automatable, technical_impact.
    """
    path = Path(path)
    if path.is_dir():
        answers = {cve: read_vulnrichment(path, cve) for cve in cves}
        return {cve: answer for cve, answer in answers.items() if answer}
    with open(path, newline="", encoding="utf-8-sig") as handle:
        return {
            row["cve"].strip().upper(): (
                row["automatable"].strip().lower() == "yes",
                row["technical_impact"].strip().lower() == "total",
            )
            for row in csv.DictReader(handle)
        }


def read_vulnrichment(root, cve):
    """CVE-2021-44228 lives in 2021/44xxx/CVE-2021-44228.json."""
    _, year, number = cve.split("-")
    file = root / year / f"{number[:-3]}xxx" / f"{cve}.json"
    if not file.exists():
        return None
    record = json.loads(file.read_text(encoding="utf-8"))
    for container in record.get("containers", {}).get("adp", []):
        for metric in container.get("metrics", []):
            other = metric.get("other", {})
            if other.get("type") == "ssvc":
                options = {k: v for option in other["content"]["options"] for k, v in option.items()}
                return options.get("Automatable") == "yes", options.get("Technical Impact") == "total"
    return None


def load_exposed(path):
    """Hosts and networks reachable from the internet, one per line. # starts a comment."""
    names, networks = set(), []
    for line in Path(path).read_text(encoding="utf-8-sig").splitlines():
        entry = line.split("#")[0].strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            names.add(entry.lower())
    return names, networks


def is_exposed(host, exposed):
    names, networks = exposed
    if host.lower() in names:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in network for network in networks)


# ---------------------------------------------------------------- deciding

def decide(finding, exposed, kev, ssvc, scan_date):
    """
    Set the deadline for one finding and record why.

    The clock starts on the day CISA added the CVE to the KEV or the day the scan first
    found it, whichever came first. So an old KEV found today is already late.
    """
    found = finding.first_seen or scan_date
    if not finding.cves:
        finding.tier = NO_CVE[finding.severity]
        finding.due = found + timedelta(days=TIERS[finding.tier][0])
        finding.why = "No CVE, so the deadline comes from severity"
        return

    options = []
    for cve in finding.cves:
        in_kev = cve in kev
        if cve not in ssvc:
            finding.assumed.add(cve)
        # No published answer yet: assume the worst and flag it, never guess low.
        automatable, total = ssvc.get(cve, (True, True))
        tier = TABLE_1[(exposed, in_kev, automatable, total)]
        days = TIERS[tier][0]
        start = min(found, kev[cve]) if in_kev else found
        due = max(start + timedelta(days=days), TABLE_1_STARTS) if days else None
        why = (
            f"{cve}: exposed {yes_no(exposed)}, KEV {yes_no(in_kev)}, "
            f"automatable {yes_no(automatable)}, control {'total' if total else 'partial'}"
        )
        options.append((RANK[tier], due or date.max, cve, tier, due, why))

    # A plugin is as urgent as its worst CVE.
    _, _, _, finding.tier, finding.due, finding.why = min(options)


def yes_no(value):
    return "yes" if value else "no"


def group(findings):
    """
    One POA&M row per plugin and deadline. The same weakness can be due in 3 days on an
    exposed server and in 14 on an internal one, so those become separate rows.
    """
    rows = defaultdict(list)
    for finding in findings:
        rows[(finding.plugin, finding.tier)].append(finding)
    return sorted(
        rows.values(),
        key=lambda items: (RANK[items[0].tier], -top_score(items), -len(items), items[0].plugin),
    )


def earliest_due(items):
    return min((item.due for item in items if item.due), default=None)


def top_score(items):
    return max(item.cvss for item in items)


def hosts_in(items):
    return sorted({item.host for item in items})


# ---------------------------------------------------------------- writing the outputs

def safe_cell(text):
    """Stop a scan value that starts with = + - or @ from running as a spreadsheet formula."""
    text = str(text)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def poam_row(items, scan_date):
    first = items[0]
    due = earliest_due(items)
    late = due is not None and due < scan_date
    comments = [first.why + "."]
    if late:
        comments.append(f"Deadline was {due}. Agree a recovery date with the system owner.")
    if first.tier == "3DF":
        comments.append("Check the host for compromise as well as patching it.")
    assumed = sorted(set().union(*(item.assumed for item in items)))
    if assumed:
        comments.append(f"CISA has not rated {', '.join(assumed)}; worst case assumed.")
    return {
        "Control Vulnerability Description": first.name,
        "Controls / APs": "RA-5, SI-2" if first.cves else "RA-5, CM-6",
        "Source Identifying Vulnerability": f"Nessus plugin {first.plugin}",
        "Raw Severity": RAW_SEVERITY[first.severity],
        "Devices Affected": "; ".join(hosts_in(items)),
        # A late item needs a date a person commits to, so the script leaves it blank.
        "Scheduled Completion Date": "" if late or due is None else due.isoformat(),
        "Status": "Ongoing",
        "Recommendations": first.solution,
        "Comments": " ".join(comments),
        "CVE": ", ".join(sorted(set().union(*(item.cves for item in items)))),
        "Timeline": TIERS[first.tier][1],
    }


def write_poam(groups, path, scan_date):
    rows = [poam_row(items, scan_date) for items in groups]
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        for row in rows:
            writer.writerow({key: safe_cell(value) for key, value in row.items()})


def write_report(groups, findings, path, scan_date, have_exposure):
    def table(rows):
        lines = ["| Finding | CVSS | Hosts | Timeline | Due | Why |", "|---|---|---|---|---|---|"]
        for items in rows:
            first, due = items[0], earliest_due(items)
            when = "at next upgrade" if due is None else f"**late** ({due})" if due < scan_date else str(due)
            lines.append(
                f"| {first.name.replace('|', '/')} | {top_score(items) or 'n/a'} | {len(hosts_in(items))} "
                f"| {TIERS[first.tier][1]} | {when} | {first.why} |"
            )
        return lines

    counts = Counter(items[0].tier for items in groups)
    late = [items for items in groups if earliest_due(items) and earliest_due(items) < scan_date]
    sooner = [g for g in groups if g[0].cves and g[0].tier in ("3DF", "3D", "14D") and 0 < top_score(g) < 9]
    later = [g for g in groups if g[0].cves and g[0].tier in ("60D", "FSU") and top_score(g) >= 7]
    assumed = sorted(set().union(*(finding.assumed for finding in findings)))

    lines = [
        "# Scan review",
        "",
        f"Scan date {scan_date}. {len(findings)} findings on {len({f.host for f in findings})} hosts, "
        f"grouped into {len(groups)} POA&M items. {len(late)} of them are already past their deadline.",
        "",
        "| Timeline | Items |",
        "|---|---|",
        *[f"| {label} | {counts[tier]} |" for tier, (_, label) in TIERS.items() if counts[tier]],
        "",
        "## Everything, most urgent first",
        "",
        *table(groups),
        "",
        "## Where CVSS alone would mislead",
        "",
        "Rated below 9.0, but due within 14 days:",
        "",
        *([f"- {g[0].name} (CVSS {top_score(g)})" for g in sooner] or ["- none"]),
        "",
        "Rated 7.0 or higher, but can wait:",
        "",
        *([f"- {g[0].name} (CVSS {top_score(g)}): {TIERS[g[0].tier][1].lower()}" for g in later] or ["- none"]),
        "",
        "## Check before you rely on this",
        "",
        "- " + ("Hosts not on the exposure list were treated as internal." if have_exposure
                else "**No exposure list was given, so every host was treated as internal.** Use --exposed."),
        "- " + (f"CISA has not rated {', '.join(assumed)}. Worst case assumed." if assumed
                else "CISA had a rating for every CVE in this scan."),
        "- False positives, compensating controls and points of contact still need a person.",
        "",
    ]
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Turn a Nessus / ACAS scan export into a ranked, draft POA&M.")
    parser.add_argument("scan", help="Nessus or Security Center CSV export")
    parser.add_argument("--kev", required=True, help="CISA KEV catalog (known_exploited_vulnerabilities.json)")
    parser.add_argument("--ssvc", help="Vulnrichment clone, or CSV with cve,automatable,technical_impact")
    parser.add_argument("--exposed", help="text file of hosts or networks reachable from the internet")
    parser.add_argument("--scan-date", type=date.fromisoformat, default=date.today(), help="YYYY-MM-DD (default: today)")
    parser.add_argument("--out", default="out", help="output folder (default: out)")
    args = parser.parse_args()

    findings = load_scan(args.scan)
    if not findings:
        sys.exit("No findings above informational in this export.")
    kev = load_kev(args.kev)
    ssvc = load_ssvc(args.ssvc, set().union(*(f.cves for f in findings))) if args.ssvc else {}
    exposed = load_exposed(args.exposed) if args.exposed else (set(), [])
    for finding in findings:
        decide(finding, is_exposed(finding.host, exposed), kev, ssvc, args.scan_date)
    groups = group(findings)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_poam(groups, out / "poam_draft.csv", args.scan_date)
    write_report(groups, findings, out / "scan_report.md", args.scan_date, bool(args.exposed))

    print(f"{len(findings)} findings -> {len(groups)} POA&M items\n")
    for items in groups:
        due = earliest_due(items)
        when = "upgrade" if due is None else "LATE" if due < args.scan_date else str(due)
        print(f"  {when:<11} {TIERS[items[0].tier][1]:<25} {len(hosts_in(items)):>2} host(s)  {items[0].name[:58]}")
    if not args.exposed:
        print("\n  No --exposed list given: every host was treated as internal.")
    print(f"\nWrote {out / 'poam_draft.csv'} and {out / 'scan_report.md'}")


if __name__ == "__main__":
    main()

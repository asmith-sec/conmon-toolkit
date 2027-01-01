#!/usr/bin/env python3
"""
stig_tracker.py: score a STIG checklist, show what changed since last time, and catch
the gaps an assessor would send back.

    python stig_tracker.py now.cklb
    python stig_tracker.py now.cklb --before last_month.cklb

Reads STIG Viewer 3 (.cklb) and STIG Viewer 2 (.ckl) checklists.

Writes two files:
  stig_report.md   score, what was fixed, what slipped back, and evidence gaps
  open_items.csv   every open finding, worst category first, with its CCIs

The score is the CORA weighted average: the percentage of rules that are open or not
reviewed, weighted 10 / 4 / 1 for CAT I / II / III. Lower is better.

Everything is read from local files and nothing is sent anywhere. Python 3.9+, standard
library only.
"""

import argparse
import csv
import json
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

CAT = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}
WEIGHT = {"CAT I": 10, "CAT II": 4, "CAT III": 1}

OPEN, PASS, NA, TODO = "Open", "Not a Finding", "Not Applicable", "Not Reviewed"
STATUS = {
    "open": OPEN,
    "not_a_finding": PASS, "notafinding": PASS,
    "not_applicable": NA,
    "not_reviewed": TODO,
}


@dataclass
class Rule:
    """One STIG requirement and how it was answered."""
    stig: str
    vuln_id: str      # V-254238. Stays the same between STIG releases; the rule ID does not.
    title: str
    cat: str
    status: str
    details: str = ""
    comments: str = ""
    ccis: str = ""
    fix: str = ""
    lowered: bool = False  # someone overrode the severity downward
    reason: str = ""       # and why

    @property
    def key(self):
        return self.stig, self.vuln_id


# ---------------------------------------------------------------- reading checklists

def load(path):
    """Return (host name, list of rules) from a .cklb or .ckl file."""
    text = Path(path).read_text(encoding="utf-8-sig")
    return load_ckl(text) if text.lstrip().startswith("<") else load_cklb(text)


def load_cklb(text):
    data = json.loads(text)
    rules = []
    for stig in data["stigs"]:
        for item in stig["rules"]:
            override = (item.get("overrides") or {}).get("severity") or {}
            rules.append(make_rule(
                stig["stig_id"], item["group_id"], item["rule_title"], item["severity"].lower(),
                override.get("severity"), override.get("reason"), item["status"], item.get("finding_details"),
                item.get("comments"), item.get("ccis"), item.get("fix_text"),
            ))
    return (data.get("target_data") or {}).get("host_name", ""), rules


def load_ckl(text):
    # A checklist never needs a DTD. Refusing one blocks XML entity attacks from a bad file.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        sys.exit("Refusing to open a checklist that contains a DTD.")
    root = ET.fromstring(text)
    rules = []
    for stig in root.iter("iSTIG"):
        info = {d.findtext("SID_NAME"): d.findtext("SID_DATA") for d in stig.iter("SI_DATA")}
        for vuln in stig.iter("VULN"):
            fields, ccis = {}, []
            for entry in vuln.iter("STIG_DATA"):
                name, value = entry.findtext("VULN_ATTRIBUTE"), entry.findtext("ATTRIBUTE_DATA")
                if name == "CCI_REF":
                    ccis.append(value)
                else:
                    fields[name] = value
            rules.append(make_rule(
                info.get("stigid", ""), fields["Vuln_Num"], fields["Rule_Title"], fields["Severity"].lower(),
                vuln.findtext("SEVERITY_OVERRIDE"), vuln.findtext("SEVERITY_JUSTIFICATION"), vuln.findtext("STATUS"),
                vuln.findtext("FINDING_DETAILS"), vuln.findtext("COMMENTS"), ccis, fields.get("Fix_Text"),
            ))
    return root.findtext("ASSET/HOST_NAME") or "", rules


def make_rule(stig, vuln_id, title, severity, override, reason, status, details, comments, ccis, fix):
    override = (override or "").lower()
    order = list(CAT)
    return Rule(
        stig=stig,
        vuln_id=vuln_id,
        title=" ".join((title or "").split()),
        cat=CAT[override if override in CAT else severity],
        status=STATUS.get(status.lower(), TODO),
        details=(details or "").strip(),
        comments=(comments or "").strip(),
        ccis=", ".join(ccis or []),
        fix=" ".join((fix or "").split()),
        lowered=override in CAT and order.index(override) > order.index(severity),
        reason=(reason or "").strip(),
    )


# ---------------------------------------------------------------- scoring and comparing

def cora(rules):
    """
    Return (weighted average, rating, {category: percent open or not reviewed}).

    Same formula as the DoD Cyber Operational Readiness Assessment (CORA), as implemented
    in STIG Manager. A rule nobody checked counts against you exactly like an open one.
    """
    percent = {}
    for cat in WEIGHT:
        in_cat = [rule for rule in rules if rule.cat == cat]
        bad = [rule for rule in in_cat if rule.status in (OPEN, TODO)]
        percent[cat] = 100 * len(bad) / len(in_cat) if in_cat else 0.0
    score = sum(percent[cat] * WEIGHT[cat] for cat in WEIGHT) / sum(WEIGHT.values())

    if score == 0:
        rating = "Very Low"
    elif score >= 20:
        rating = "Very High"
    elif score >= 10:
        rating = "High"
    elif percent["CAT I"] == 0 and percent["CAT II"] < 5 and percent["CAT III"] < 5:
        rating = "Low"
    else:
        rating = "Moderate"
    return score, rating, percent


def pass_rate(rules):
    """Passed / (passed + open). Ignores anything not applicable or not reviewed."""
    passed = sum(rule.status == PASS for rule in rules)
    opened = sum(rule.status == OPEN for rule in rules)
    return 100 * passed / (passed + opened) if passed + opened else 0.0


def compare(before, now):
    """Sort every rule into what changed between two checklists."""
    old = {rule.key: rule for rule in before}
    changes = {"fixed": [], "slipped": [], "still open": [], "new to this release": []}
    for rule in now:
        past = old.get(rule.key)
        if past is None:
            changes["new to this release"].append(rule)
        elif rule.status == OPEN:
            changes["still open" if past.status == OPEN else "slipped"].append(rule)
        elif past.status == OPEN and rule.status in (PASS, NA):
            changes["fixed"].append(rule)
    return changes


def evidence_gaps(rules):
    """What an assessor is likely to send back."""
    return {
        "Marked Not Applicable with no explanation":
            [r for r in rules if r.status == NA and not r.comments and not r.details],
        "Marked Not a Finding with no evidence":
            [r for r in rules if r.status == PASS and not r.comments and not r.details],
        "Severity lowered with no reason given":
            [r for r in rules if r.lowered and not r.reason],
        "Never reviewed":
            [r for r in rules if r.status == TODO],
    }


# ---------------------------------------------------------------- writing the outputs

def by_severity(rules):
    return sorted(rules, key=lambda rule: (-WEIGHT[rule.cat], rule.vuln_id))


def bullet(rule):
    return f"- **{rule.vuln_id}** ({rule.cat}) {rule.title}"


def write_report(path, host, now, before, limit=15):
    score, rating, percent = cora(now)
    lines = ["# STIG checklist review", "", f"Host: {host or 'not recorded'}. {len(now)} rules.", ""]

    header, divider = "| | Now |", "|---|---|"
    rows = [["CORA score (lower is better)", f"{score:.1f}% ({rating})"], ["Pass rate", f"{pass_rate(now):.1f}%"]]
    for cat in WEIGHT:
        rows.append([f"{cat} open or not reviewed", f"{percent[cat]:.1f}%"])
    for status in (OPEN, PASS, NA, TODO):
        rows.append([status, str(sum(rule.status == status for rule in now))])
    if before:
        header, divider = "| | Before | Now |", "|---|---|---|"
        old_score, old_rating, old_percent = cora(before)
        old = [f"{old_score:.1f}% ({old_rating})", f"{pass_rate(before):.1f}%"]
        old += [f"{old_percent[cat]:.1f}%" for cat in WEIGHT]
        old += [str(sum(rule.status == status for rule in before)) for status in (OPEN, PASS, NA, TODO)]
        rows = [[name, past, current] for (name, current), past in zip(rows, old)]
    lines += [header, divider, *("| " + " | ".join(row) + " |" for row in rows), ""]

    if before:
        changes = compare(before, now)
        for title, key in (("Slipped back open", "slipped"), ("Fixed since last time", "fixed"),
                           ("New to this STIG release", "new to this release")):
            lines += [f"## {title} ({len(changes[key])})", ""]
            lines += [bullet(rule) for rule in by_severity(changes[key])[:limit]] or ["None."]
            lines.append("")

    worst = [rule for rule in now if rule.status == OPEN and rule.cat == "CAT I"]
    lines += [f"## Open CAT I ({len(worst)})", ""] + ([bullet(rule) for rule in worst] or ["None."]) + [""]

    lines += ["## What an assessor would send back", ""]
    for title, rules in evidence_gaps(now).items():
        lines.append(f"- {title}: {len(rules)}")
        lines += [f"  - {rule.vuln_id} ({rule.cat}) {rule.title}" for rule in by_severity(rules)[:5]]
    lines.append("")
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def write_open_items(path, rules):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Vuln ID", "Category", "Requirement", "CCIs", "STIG", "Fix"])
        for rule in by_severity(rule for rule in rules if rule.status == OPEN):
            writer.writerow([rule.vuln_id, rule.cat, rule.title, rule.ccis, rule.stig, rule.fix])


def main():
    parser = argparse.ArgumentParser(description="Score a STIG checklist and show what changed.")
    parser.add_argument("checklist", help=".cklb or .ckl file")
    parser.add_argument("--before", help="an earlier checklist for the same host")
    parser.add_argument("--out", default="out", help="output folder (default: out)")
    parser.add_argument("--redact", action="store_true", help="leave the host name out of the report")
    args = parser.parse_args()

    host, now = load(args.checklist)
    before = load(args.before)[1] if args.before else []
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_report(out / "stig_report.md", "redacted" if args.redact else host, now, before)
    write_open_items(out / "open_items.csv", now)

    score, rating, _ = cora(now)
    counts = Counter(rule.status for rule in now)
    print(f"{len(now)} rules: " + ", ".join(f"{counts[s]} {s.lower()}" for s in (OPEN, PASS, NA, TODO)))
    if before:
        old_score, old_rating, _ = cora(before)
        changes = compare(before, now)
        print(f"CORA {old_score:.1f}% ({old_rating}) -> {score:.1f}% ({rating})")
        print(f"{len(changes['fixed'])} fixed, {len(changes['slipped'])} slipped back, "
              f"{len(changes['still open'])} still open")
    else:
        print(f"CORA {score:.1f}% ({rating})")
    for title, rules in evidence_gaps(now).items():
        if rules:
            print(f"  ! {title}: {len(rules)}")
    print(f"\nWrote {out / 'stig_report.md'} and {out / 'open_items.csv'}")


if __name__ == "__main__":
    main()

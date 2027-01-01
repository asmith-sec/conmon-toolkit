# conmon-toolkit

[![tests](https://github.com/asmith-sec/conmon-toolkit/actions/workflows/tests.yml/badge.svg)](https://github.com/asmith-sec/conmon-toolkit/actions/workflows/tests.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776ab)
![No dependencies](https://img.shields.io/badge/dependencies-none-2ea44f)
![Runs offline](https://img.shields.io/badge/network%20calls-none-2ea44f)

Three Python tools for the monthly continuous monitoring cycle. Each one takes a raw export and hands back the part a person has to act on.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img src="docs/demo-light.svg" alt="scan_to_poam.py turns 15 scan findings into 12 POA&M items with deadlines. A Tomcat finding that Nessus rated Medium, 5.3, is due in 3 days.">
</picture>

| Tool | Reads | Gives you | NIST 800-53 |
|---|---|---|---|
| [`scan_to_poam.py`](scan_to_poam.py) | Nessus or ACAS scan export | A ranked, draft POA&M with a deadline for every item | RA-5, SI-2, CA-5 |
| [`stig_tracker.py`](stig_tracker.py) | STIG Viewer checklist, `.cklb` or `.ckl` | A CORA score, what changed since last time, and evidence gaps | CM-6, CA-7 |
| [`log_review.py`](log_review.py) | Windows Security log or Linux auth log | The few events worth a person's time | AU-6, AC-7, AC-2 |

Nothing to install and no network calls, so they run on a disconnected network with the Python that ships with RHEL 9.

## Try it

```
git clone https://github.com/asmith-sec/conmon-toolkit
cd conmon-toolkit
python scan_to_poam.py samples/scan.csv --kev samples/kev.json --ssvc samples/ssvc.csv --exposed samples/exposed_hosts.txt --scan-date 2026-12-28
python stig_tracker.py samples/checklist_now.cklb --before samples/checklist_before.cklb
python log_review.py samples/auth.log --year 2026
```

Reports land in `out/`. Each tool explains its options with `--help`.

## Scans: Nessus says Medium, and it's due in 3 days

The sample scan has a Tomcat finding that Nessus rates **Medium, 5.3**. Sort by severity and it lands near the bottom of the list. Two of its CVEs are on CISA's known-exploited list. On an internet-facing server, that makes it due in **3 days**, ahead of a 9.8.

In June 2026, CISA's [BOD 26-04](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk) replaced fixed patch deadlines with four questions. This tool asks them for every finding:

```mermaid
flowchart LR
    A[Scan export] --> B[Merge duplicate rows]
    B --> C{Exposed to<br>the internet?}
    C --> D{On the<br>KEV list?}
    D --> E{Can the exploit<br>be automated?}
    E --> F{Total control<br>of the host?}
    F --> G[3 days, 14 days,<br>60 days or next upgrade]
    G --> H[Draft POA&M]
```

If CISA hasn't rated a CVE yet, the tool assumes the worst and says so. If a deadline has already passed, it leaves the completion date blank, because that's a commitment a person has to make.

**Checked against CISA's own dates.** CISA added 266 CVEs to the known-exploited list between June 10 and December 31, 2026, and has rated 265 of them. For all 265, the deadline in this repo matches the one CISA published: 233 as an exposed host, 32 as an internal one. [`check_against_cisa.py`](tests/check_against_cisa.py) repeats the comparison.

Output: [sample report](examples/scan_report.md), [draft POA&M](examples/poam_draft.csv)

## STIGs: what changed, and what an assessor would send back

```
40 rules: 6 open, 27 not a finding, 6 not applicable, 1 not reviewed
CORA 64.9% (Very High) -> 13.2% (High)
17 fixed, 1 slipped back, 5 still open
  ! Marked Not Applicable with no explanation: 1
  ! Marked Not a Finding with no evidence: 1
  ! Severity lowered with no reason given: 1
  ! Never reviewed: 1
```

The score uses the CORA weighting (10 / 4 / 1 for CAT I / II / III), where a rule nobody reviewed counts the same as an open one. Rules are matched on the V- number, so comparing two STIG releases still works.

Output: [sample report](examples/stig_report.md), [open items](examples/open_items.csv)

## Logs: five alerts from 44 events

```
44 relevant events -> 5 alerts

  P1  Dec 03 02:16  backup logged in from 203.0.113.77 after password guessing
  P2  Dec 03 02:14  Password guessing from 203.0.113.77
  P2  Dec 03 11:40  Password spraying from 198.51.100.23
  P3  Dec 03 02:19  svc_update: account created
  P3  Dec 03 02:20  svc_update: added to group sudo
```

One mistyped password followed by a login is not an incident, so it isn't flagged. The report also shows how many addresses would be flagged at other thresholds, so you can tune it.

Output: [sample report](examples/log_review.md)

## Using your own data

| Input | Where it comes from |
|---|---|
| Scan | Nessus or Security Center, exported as CSV. Include the CVE, CVSS and First Discovered columns if you can. |
| `--kev` | `known_exploited_vulnerabilities.json` from [cisagov/kev-data](https://github.com/cisagov/kev-data) |
| `--ssvc` | A clone of [cisagov/vulnrichment](https://github.com/cisagov/vulnrichment) |
| `--exposed` | A text file of the hosts or networks reachable from the internet, one per line |

Real scans and checklists are a map of what's weak, and on DoD systems they may be CUI. Keep them off public repos.

## Limits

- The POA&M is a draft. False positives, compensating controls and points of contact need a person.
- BOD 26-04 binds federal civilian agencies. It doesn't apply to national security systems, so on a DoD network treat it as a way to rank work and use your own program's deadlines.
- POA&M column names follow common eMASS fields. eMASS templates change between versions, so check yours before importing.
- `stig_tracker.py` scores one checklist at a time. A real CORA covers a whole site.
- `log_review.py` is for a quick look at an exported log. It does not replace a SIEM.

## Sample data and tests

Hosts, scan results, checklist answers and logs are made up. CVE ratings come from CISA's public [KEV](https://github.com/cisagov/kev-data) and [Vulnrichment](https://github.com/cisagov/vulnrichment) data, and rule text comes from DISA's public Windows Server 2022 STIG. Addresses use documentation and private ranges.

Run the tests with `python -m unittest discover -s tests`. They also run on every push, on Python 3.9, 3.12 and 3.14.

Case studies for all three are on [asmith-sec.github.io](https://asmith-sec.github.io/pages/projects.html).

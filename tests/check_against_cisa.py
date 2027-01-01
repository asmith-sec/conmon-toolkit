"""
Compare our copy of Table 1 with the due dates CISA publishes.

    git clone --depth 1 https://github.com/cisagov/vulnrichment
    python tests/check_against_cisa.py known_exploited_vulnerabilities.json vulnrichment

CISA sets a due date for every CVE it adds to the KEV. Each one should match our deadline
for an exposed host or for an internal one.
"""

import json
import sys
from collections import Counter
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scan_to_poam import TABLE_1, TIERS, load_ssvc  # noqa: E402

DIRECTIVE_ISSUED = date(2026, 6, 10)


def main(kev_file, vulnrichment):
    with open(kev_file, encoding="utf-8") as handle:
        entries = json.load(handle)["vulnerabilities"]
    entries = [e for e in entries if date.fromisoformat(e["dateAdded"]) >= DIRECTIVE_ISSUED]
    ratings = load_ssvc(vulnrichment, [e["cveID"] for e in entries])

    result = Counter()
    for entry in entries:
        if entry["cveID"] not in ratings:
            result["not rated by CISA yet"] += 1
            continue
        allowed = (date.fromisoformat(entry["dueDate"]) - date.fromisoformat(entry["dateAdded"])).days
        ours = {exposed: TIERS[TABLE_1[(exposed, True, *ratings[entry["cveID"]])]][0] for exposed in (True, False)}
        if allowed == ours[True]:
            result["matches, exposed host"] += 1
        elif allowed == ours[False]:
            result["matches, internal host"] += 1
        else:
            result["DOES NOT MATCH"] += 1
            print(f"{entry['cveID']}: CISA allows {allowed} days, we allow {ours}")

    print(f"{len(entries)} CVEs added to the KEV since {DIRECTIVE_ISSUED}")
    for name, count in result.most_common():
        print(f"  {count:>4}  {name}")
    return 1 if result["DOES NOT MATCH"] else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))

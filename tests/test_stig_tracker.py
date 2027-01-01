import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import stig_tracker as tool  # noqa: E402


def rule(number, cat="CAT II", status=tool.PASS, **extra):
    return tool.Rule("TEST_STIG", f"V-{number}", "Title", cat, status, **extra)


CKL = """<?xml version="1.0"?><CHECKLIST><ASSET><HOST_NAME>LAB01</HOST_NAME></ASSET><STIGS><iSTIG>
<STIG_INFO><SI_DATA><SID_NAME>stigid</SID_NAME><SID_DATA>TEST_STIG</SID_DATA></SI_DATA></STIG_INFO>
<VULN><STIG_DATA><VULN_ATTRIBUTE>Vuln_Num</VULN_ATTRIBUTE><ATTRIBUTE_DATA>V-1</ATTRIBUTE_DATA></STIG_DATA>
<STIG_DATA><VULN_ATTRIBUTE>Severity</VULN_ATTRIBUTE><ATTRIBUTE_DATA>high</ATTRIBUTE_DATA></STIG_DATA>
<STIG_DATA><VULN_ATTRIBUTE>Rule_Title</VULN_ATTRIBUTE><ATTRIBUTE_DATA>Title</ATTRIBUTE_DATA></STIG_DATA>
<STIG_DATA><VULN_ATTRIBUTE>CCI_REF</VULN_ATTRIBUTE><ATTRIBUTE_DATA>CCI-000366</ATTRIBUTE_DATA></STIG_DATA>
<STATUS>NotAFinding</STATUS><FINDING_DETAILS>Checked.</FINDING_DETAILS><COMMENTS></COMMENTS>
<SEVERITY_OVERRIDE></SEVERITY_OVERRIDE><SEVERITY_JUSTIFICATION></SEVERITY_JUSTIFICATION></VULN>
</iSTIG></STIGS></CHECKLIST>"""

CKLB = json.dumps({"target_data": {"host_name": "LAB01"}, "stigs": [{"stig_id": "TEST_STIG", "rules": [{
    "group_id": "V-1", "severity": "high", "rule_title": "Title", "status": "not_a_finding", "overrides": {},
    "finding_details": "Checked.", "comments": "", "ccis": ["CCI-000366"], "fix_text": ""}]}]})


class Reading(unittest.TestCase):
    def read(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "checklist"
            path.write_text(text, encoding="utf-8")
            return tool.load(path)

    def test_old_and_new_formats_read_the_same(self):
        self.assertEqual(self.read(CKL), self.read(CKLB))

    def test_checklist_with_a_dtd_is_refused(self):
        with self.assertRaises(SystemExit):
            self.read('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><CHECKLIST/>')

    def test_lowered_severity_moves_the_rule_and_is_flagged(self):
        data = json.loads(CKLB)
        data["stigs"][0]["rules"][0]["overrides"] = {"severity": {"severity": "low", "reason": ""}}
        _, rules = self.read(json.dumps(data))
        self.assertEqual(rules[0].cat, "CAT III")
        self.assertEqual(len(tool.evidence_gaps(rules)["Severity lowered with no reason given"]), 1)


class Scoring(unittest.TestCase):
    def test_worked_example(self):
        # CAT I 1 of 4 = 25%, CAT II 1 of 10 = 10%, CAT III 0 of 2 = 0%
        # (25 x 10 + 10 x 4 + 0 x 1) / 15 = 19.33
        rules = [rule(n, "CAT I", tool.OPEN if n == 0 else tool.PASS) for n in range(4)]
        rules += [rule(10 + n, "CAT II", tool.TODO if n == 0 else tool.PASS) for n in range(10)]
        rules += [rule(30 + n, "CAT III") for n in range(2)]
        score, rating, _ = tool.cora(rules)
        self.assertAlmostEqual(score, 19.33, places=2)
        self.assertEqual(rating, "High")

    def test_low_needs_no_open_cat_1(self):
        clean = [rule(n, "CAT I") for n in range(5)]
        few = [rule(100 + n, "CAT II", tool.OPEN if n == 0 else tool.PASS) for n in range(50)]
        self.assertEqual(tool.cora(clean + few)[1], "Low")
        one_bad = [rule(n, "CAT I", tool.OPEN if n == 0 else tool.PASS) for n in range(100)]
        self.assertEqual(tool.cora(one_bad + few)[1], "Moderate")

    def test_nothing_open_is_very_low(self):
        self.assertEqual(tool.cora([rule(1), rule(2, status=tool.NA)])[1], "Very Low")

    def test_unreviewed_counts_the_same_as_open(self):
        self.assertEqual(tool.cora([rule(1, status=tool.TODO)])[0], tool.cora([rule(1, status=tool.OPEN)])[0])


class Comparing(unittest.TestCase):
    def test_every_kind_of_change(self):
        before = [rule(1, status=tool.OPEN), rule(2), rule(3, status=tool.OPEN)]
        now = [rule(1), rule(2, status=tool.OPEN), rule(3, status=tool.OPEN), rule(4)]
        counts = {name: [r.vuln_id for r in rules] for name, rules in tool.compare(before, now).items()}
        self.assertEqual(counts, {"fixed": ["V-1"], "slipped": ["V-2"], "still open": ["V-3"],
                                  "new to this release": ["V-4"]})

    def test_not_applicable_needs_an_explanation(self):
        gaps = tool.evidence_gaps([rule(1, status=tool.NA), rule(2, status=tool.NA, comments="No FTP here.")])
        self.assertEqual([r.vuln_id for r in gaps["Marked Not Applicable with no explanation"]], ["V-1"])


if __name__ == "__main__":
    unittest.main()

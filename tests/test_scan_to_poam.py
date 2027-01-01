import csv
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import scan_to_poam as tool  # noqa: E402

NESSUS = ["Plugin ID", "CVE", "CVSS v2.0 Base Score", "Risk", "Host", "Port", "Name", "Solution", "CVSS v3.0 Base Score"]
SCAN_DAY = date(2026, 12, 28)


def finding(cves=(), severity="High", first_seen=None):
    return tool.Finding("1", "Test", severity, "10.0.0.1", "445", cves=set(cves), first_seen=first_seen)


class ScanFile(unittest.TestCase):
    """Writes a small export so the real reader is tested, not a stand-in."""

    def load(self, header, *rows):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scan.csv"
            with open(path, "w", newline="", encoding="utf-8") as handle:
                csv.writer(handle).writerows([header, *rows])
            return tool.load_scan(path)

    def test_one_row_per_cve_becomes_one_finding(self):
        rows = [["97833", f"CVE-2017-014{n}", "9.3", "High", "10.0.0.1", "445", "MS17-010", "Patch", "8.8"] for n in range(3, 9)]
        found = self.load(NESSUS, *rows)
        self.assertEqual(len(found), 1)
        self.assertEqual(len(found[0].cves), 6)

    def test_finding_scored_only_in_cvss_v3_is_kept(self):
        found = self.load(NESSUS, ["1", "CVE-2099-0001", "", "Critical", "10.0.0.1", "443", "New flaw", "Patch", "9.8"])
        self.assertEqual(found[0].cvss, 9.8)

    def test_informational_rows_are_dropped(self):
        self.assertEqual(self.load(NESSUS, ["19506", "", "", "None", "10.0.0.1", "0", "Scan info", "", ""]), [])

    def test_security_center_column_names(self):
        header = ["Plugin", "Plugin Name", "Severity", "IP Address", "Port", "CVE", "CVSS V3 Base Score", "First Discovered"]
        found = self.load(header, ["97833", "MS17-010", "High", "10.0.0.1", "445", "CVE-2017-0143,CVE-2017-0144", "8.8",
                                   "Nov 18, 2026 07:11:12 EST"])
        self.assertEqual(found[0].cves, {"CVE-2017-0143", "CVE-2017-0144"})
        self.assertEqual(found[0].first_seen, date(2026, 11, 18))

    def test_wrong_file_is_refused(self):
        with self.assertRaises(SystemExit):
            self.load(["Name", "Email"], ["a", "b"])


class Deadlines(unittest.TestCase):
    def test_table_1_matches_the_directive(self):
        # Rows 1 to 16 exactly as printed in BOD 26-04, Table 1.
        printed = ["3DF", "3D", "3DF", "14D", "3D", "14D", "14D", "60D",
                   "3DF", "14D", "14D", "14D", "60D", "60D", "FSU", "FSU"]
        yes_no = (True, False)
        rows = [(e, k, a, t) for e in yes_no for k in yes_no for a in yes_no for t in yes_no]
        self.assertEqual([tool.TABLE_1[row] for row in rows], printed)

    def decide(self, item, exposed=False, kev=None, ssvc=None):
        tool.decide(item, exposed, kev or {}, ssvc or {}, SCAN_DAY)
        return item

    def test_matches_the_date_cisa_published(self):
        # CISA added CVE-2023-45648 on 2026-12-16 with a due date of 2026-12-19.
        item = self.decide(finding(["CVE-2023-45648"]), exposed=True,
                           kev={"CVE-2023-45648": date(2026, 12, 16)}, ssvc={"CVE-2023-45648": (True, False)})
        self.assertEqual((item.tier, item.due), ("3D", date(2026, 12, 19)))

    def test_old_kev_is_late_but_not_before_the_rule_started(self):
        item = self.decide(finding(["CVE-2017-0144"]), kev={"CVE-2017-0144": date(2022, 2, 10)},
                           ssvc={"CVE-2017-0144": (False, True)})
        self.assertEqual((item.tier, item.due), ("14D", date(2026, 12, 7)))

    def test_clock_starts_when_the_scan_first_saw_it(self):
        item = self.decide(finding(["CVE-2099-1"], first_seen=date(2026, 12, 20)), exposed=True,
                           ssvc={"CVE-2099-1": (False, True)})
        self.assertEqual(item.due, date(2027, 1, 3))

    def test_a_plugin_is_as_urgent_as_its_worst_cve(self):
        item = self.decide(finding(["CVE-A", "CVE-B"]), kev={"CVE-B": date(2026, 12, 20)},
                           ssvc={"CVE-A": (True, True), "CVE-B": (False, True)})
        self.assertEqual(item.tier, "14D")
        self.assertIn("CVE-B", item.why)

    def test_unrated_cve_assumes_the_worst_and_says_so(self):
        item = self.decide(finding(["CVE-2099-2"]), exposed=True)
        self.assertEqual(item.tier, "3D")
        self.assertEqual(item.assumed, {"CVE-2099-2"})

    def test_no_cve_falls_back_to_severity(self):
        self.assertEqual(self.decide(finding(severity="Medium")).tier, "90D")


class Output(unittest.TestCase):
    def test_same_weakness_splits_when_deadlines_differ(self):
        inside, outside = finding(["CVE-X"]), finding(["CVE-X"])
        outside.host = "203.0.113.9"
        tool.decide(inside, False, {}, {"CVE-X": (False, True)}, SCAN_DAY)
        tool.decide(outside, True, {}, {"CVE-X": (False, True)}, SCAN_DAY)
        self.assertEqual([items[0].tier for items in tool.group([inside, outside])], ["14D", "FSU"])

    def test_late_item_has_no_invented_date(self):
        item = finding(["CVE-X"])
        tool.decide(item, True, {"CVE-X": date(2026, 12, 1)}, {"CVE-X": (True, True)}, SCAN_DAY)
        row = tool.poam_row([item], SCAN_DAY)
        self.assertEqual(row["Scheduled Completion Date"], "")
        self.assertIn("Deadline was 2026-12-07", row["Comments"])

    def test_spreadsheet_formulas_are_defused(self):
        self.assertEqual(tool.safe_cell("=HYPERLINK(1)"), "'=HYPERLINK(1)")
        self.assertEqual(tool.safe_cell("OpenSSH"), "OpenSSH")

    def test_exposure_by_network_and_name(self):
        exposed = ({"web01"}, [tool.ipaddress.ip_network("203.0.113.0/24")])
        self.assertTrue(tool.is_exposed("203.0.113.10", exposed))
        self.assertTrue(tool.is_exposed("WEB01", exposed))
        self.assertFalse(tool.is_exposed("10.0.0.1", exposed))


if __name__ == "__main__":
    unittest.main()

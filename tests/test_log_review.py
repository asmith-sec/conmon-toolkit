import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import log_review as tool  # noqa: E402

START = datetime(2026, 12, 3, 2, 0)
WINDOW = timedelta(minutes=10)


def fail(minute, user="root", source="203.0.113.7"):
    return tool.Event(START + timedelta(minutes=minute), tool.FAIL, user, source)


def login(minute, user="root", source="203.0.113.7"):
    return tool.Event(START + timedelta(minutes=minute), tool.LOGIN, user, source)


class Checks(unittest.TestCase):
    def titles(self, events, threshold=5):
        return [alert.title for alert in tool.review(events, threshold, WINDOW)]

    def test_burst_is_flagged(self):
        self.assertEqual(self.titles([fail(n) for n in range(5)]), ["Password guessing from 203.0.113.7"])

    def test_slow_failures_are_not(self):
        self.assertEqual(self.titles([fail(n * 60) for n in range(5)]), [])

    def test_one_typo_then_a_login_is_not_an_incident(self):
        self.assertEqual(self.titles([fail(0, "mlee", "10.0.0.5"), login(1, "mlee", "10.0.0.5")]), [])

    def test_login_after_a_burst_comes_first(self):
        alerts = tool.review([fail(n) for n in range(5)] + [login(6)], 5, WINDOW)
        self.assertEqual(alerts[0].priority, 1)
        self.assertIn("logged in", alerts[0].title)

    def test_login_from_somewhere_else_is_ignored(self):
        events = [fail(n) for n in range(5)] + [login(6, source="10.0.0.9")]
        self.assertEqual(len(self.titles(events)), 1)

    def test_many_accounts_is_spraying(self):
        self.assertIn("spraying", self.titles([fail(0, f"user{n}") for n in range(5)])[0])


class Reading(unittest.TestCase):
    def read(self, reader, text, *args):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "log"
            path.write_text(text, encoding="utf-8")
            return list(reader(path, *args))

    def test_repeated_lines_are_counted(self):
        line = "Dec  3 02:00:00 host sshd[1]: message repeated 5 times: [ Failed password for root from 203.0.113.7 port 1 ssh2]\n"
        self.assertEqual(len(self.read(tool.read_linux, line, 2026)), 5)

    def test_old_and_new_linux_timestamps(self):
        text = ("Dec  3 02:00:00 host sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2\n"
                "2026-12-03T02:00:00.123456+00:00 host sshd[1]: Failed password for invalid user bob from 203.0.113.7 port 1 ssh2\n")
        events = self.read(tool.read_linux, text, 2026)
        self.assertEqual(events[0].time, events[1].time)
        self.assertEqual(events[1].user, "bob")

    MESSAGE = ("An account failed to log on.\n\nSubject:\n\tAccount Name:\t\t-\n\nAccount For Which Logon Failed:\n"
               "\tAccount Name:\t\tjsmith\n\nNetwork Information:\n\tSource Network Address:\t10.0.0.88\n")

    def test_event_viewer_export(self):
        text = ("Keywords,Date and Time,Source,Event ID,Task Category\n"
                f'Audit Failure,12/7/2026 11:41:02 PM,Security,4625,Logon,"{self.MESSAGE}"\n')
        event = self.read(tool.read_windows, text)[0]
        self.assertEqual((event.kind, event.user, event.source), (tool.FAIL, "jsmith", "10.0.0.88"))
        self.assertEqual(event.time, datetime(2026, 12, 7, 23, 41, 2))

    def test_powershell_export(self):
        text = f'"TimeCreated","Id","Message"\n"2026-12-07T23:41:02","4625","{self.MESSAGE}"\n'
        self.assertEqual(self.read(tool.read_windows, text)[0].user, "jsmith")

    def test_cleared_audit_log_is_priority_one(self):
        event = tool.windows_event("1102", "The audit log was cleared.\nSubject:\n\tAccount Name:\tadmin\n", START)
        self.assertEqual(tool.review([event], 5, WINDOW)[0].priority, 1)


if __name__ == "__main__":
    unittest.main()

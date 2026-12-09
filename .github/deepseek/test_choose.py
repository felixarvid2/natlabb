"""Offline-tester för choose.py."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import choose  # noqa: E402

BACKLOG = """# Agentens backlog

- [x] Klar sak.
- [ ] Visa MTU i inspektorn för kablar.
  Fortsättning på uppgiften.
- [ ] Nästa sak.
"""


class ChooseTest(unittest.TestCase):
    def test_first_open_task(self):
        self.assertEqual(choose.first_open_task(BACKLOG), "Visa MTU i inspektorn för kablar.")

    def test_claimed_tasks_are_skipped(self):
        backlog = BACKLOG.replace("- [ ] Visa", "- [ ] (claimed: claude) Visa")
        self.assertEqual(choose.first_open_task(backlog), "Nästa sak.")
        both = backlog.replace("- [ ] Nästa", "- [ ] (claimed: claude) Nästa")
        self.assertIsNone(choose.first_open_task(both))

    def test_empty_backlog_has_no_task(self):
        self.assertIsNone(choose.first_open_task(""))
        self.assertIsNone(choose.first_open_task(None))
        self.assertIsNone(choose.first_open_task("# Rubrik\n\n- [x] Klart.\n"))

    def test_commented_example_is_not_a_task(self):
        backlog = "# B\n\n<!--\nExempel:\n- [ ] Så här ser en uppgift ut.\n-->\n"
        self.assertIsNone(choose.first_open_task(backlog))
        self.assertEqual(choose.first_open_task(backlog + "- [ ] Riktig.\n"), "Riktig.")

    def test_cli_writes_empty_task_for_empty_backlog(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "BACKLOG.md")
            with open(path, "w", encoding="utf-8") as f:
                f.write("# B\n\n<!-- - [ ] exempel -->\n")
            out = os.path.join(d, "out")
            os.environ["GITHUB_OUTPUT"] = out
            try:
                self.assertEqual(choose.main(["decide", "--backlog", path]), 0)
            finally:
                del os.environ["GITHUB_OUTPUT"]
            with open(out, encoding="utf-8") as f:
                self.assertEqual(f.read(), "task=\n")

    def test_missing_backlog_file_is_harmless(self):
        self.assertEqual(choose.main(["decide", "--backlog", "/nonexistent/BACKLOG.md"]), 0)


if __name__ == "__main__":
    unittest.main()

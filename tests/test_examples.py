"""Each example project of this repository passes `detproof check`."""

import os
import unittest

from detproof import cli

EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples")


class Examples(unittest.TestCase):
    def check(self, example):
        lines = []
        code = cli.check(os.path.join(EXAMPLES, example, "detproof.toml"), out=lines.append)
        return code, "\n".join(lines)

    def test_each_example_folder_is_a_project_that_passes(self):
        found = sorted(os.listdir(EXAMPLES))
        self.assertEqual(found, ["cloud-minimal", "linux-minimal", "waiver"])
        for example in found:
            with self.subTest(example):
                code, text = self.check(example)
                self.assertEqual(code, 0, text)

    def test_the_full_examples_run_each_gate(self):
        for example in ("cloud-minimal", "linux-minimal"):
            with self.subTest(example):
                _, text = self.check(example)
                self.assertNotIn("Gates not run", text)
                self.assertIn("the benign score snapshot is current", text)
                self.assertIn("benign file quiet", text)

    def test_the_linux_example_proves_each_part_of_its_rule(self):
        _, text = self.check("linux-minimal")
        for line in ("positive   useradd-by-admin-session: fires",
                     "near-miss  useradd-failed: near-miss on selection.success",
                     "near-miss  usermod-by-admin-session: near-miss on selection.exe",
                     "filtered   useradd-at-boot-provisioning: filtered on "
                     "filter_no_login_session.auid",
                     "1/3 attack record(s) match; benign file quiet"):
            self.assertIn(line, text)

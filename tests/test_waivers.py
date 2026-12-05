"""Waivers: the schema asks for an owner and an expiry date, and `detproof check
--base-ref` reports each waiver that differs from a base ref of git."""

import contextlib
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from detproof import cli, project, waivers
from detproof.gates import sufficiency

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "examples", "cloud-minimal")
STEM = "console_login_without_mfa"
PROOF = f"rules/{STEM}.proof.yml"
WAIVER = """waivers:
  - check: presence
    owner: detection-team
    reason: planted reason
    expires: {expires}
    digest: "{digest}"
"""


def waiver(expires="2999-01-01", digest="0" * 64, extra=""):
    return WAIVER.format(expires=expires, digest=digest) + extra


class Planted(unittest.TestCase):
    """A copy of the example project in a git repository of its own."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.repo = os.path.realpath(self._dir.name)
        self.root = os.path.join(self.repo, "detections")
        shutil.copytree(EXAMPLE, self.root)
        self.config = os.path.join(self.root, "detproof.toml")
        self.git("init", "-q", "-b", "main")
        self.commit("base")

    def git(self, *args):
        subprocess.run(["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@t",
                        "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def write(self, text, relative=PROOF):
        with open(os.path.join(self.root, relative), "w", encoding="utf-8") as fh:
            fh.write(text)

    def changes(self, ref="main"):
        return [(kind, path, differ) for kind, path, _, differ
                in waivers.changes(project.load(self.config), ref)]


class Schema(Planted):
    def refused(self, text, reason):
        self.write(text)
        with self.assertRaises(project.ProjectError) as raised:
            project.load(self.config)
        self.assertIn(reason, str(raised.exception))

    def test_a_waiver_needs_an_owner_a_reason_and_an_expiry_date(self):
        for field in ("owner", "reason", "expires", "digest"):
            lines = [ln for ln in waiver().splitlines() if not ln.strip().startswith(field)]
            self.refused("\n".join(lines) + "\n", f"'{field}' is a required property")
        self.refused(waiver().replace("detection-team", '""'), "waivers/0/owner")

    def test_expires_is_a_date_of_the_calendar(self):
        self.refused(waiver(expires="next year"), "waivers/0/expires")
        self.refused(waiver(expires='"2027-02-30"'), "is no date of the calendar")
        for text in ("2027-02-28", '"2027-02-28"'):  # YAML reads the first as a date
            self.write(waiver(expires=text))
            loaded = project.load(self.config).rules[0].proof
            self.assertEqual(loaded["waivers"][0]["expires"], "2027-02-28")


class Report(Planted):
    def test_no_waiver_no_change(self):
        self.assertEqual(self.changes(), [])

    def test_a_new_waiver_is_reported(self):
        self.write(waiver())
        self.assertEqual(self.changes(), [("added", PROOF, ())])

    def test_a_waiver_of_the_base_is_not_reported_until_it_changes(self):
        self.write(waiver())
        self.commit("waiver")
        self.assertEqual(self.changes("HEAD"), [])
        self.assertEqual(self.changes("HEAD~1"), [("added", PROOF, ())])
        self.write(waiver(expires="2999-06-01", digest="1" * 64))
        self.assertEqual(self.changes("HEAD"), [("changed", PROOF, ("expires", "digest"))])

    def test_a_second_waiver_is_new_and_the_first_is_not(self):
        self.write(waiver())
        self.commit("waiver")
        self.write(waiver(extra=waiver().split("\n", 1)[1].replace("presence", "chokepoint")))
        found = waivers.changes(project.load(self.config), "HEAD")
        self.assertEqual([(kind, w["check"]) for kind, _, w, _ in found],
                         [("added", "chokepoint")])

    def test_a_base_sidecar_of_an_older_shape_is_still_read(self):
        self.write("waivers:\n  - check: presence\n    reason: planted reason\n"
                   f"    digest: \"{'0' * 64}\"\n")
        self.commit("old shape")
        self.write(waiver())
        self.assertEqual(self.changes("HEAD"), [("changed", PROOF, ("owner", "expires"))])

    def test_a_ref_that_git_cannot_read(self):
        with self.assertRaises(waivers.BaseError) as raised:
            self.changes("origin/nope")
        self.assertIn("fetch-depth: 0", str(raised.exception))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = cli.check(self.config, out=lambda line: None, base_ref="origin/nope")
        self.assertEqual(code, 2)
        self.assertIn("origin/nope", err.getvalue())

    def test_check_prints_the_report_and_does_not_fail_on_it(self):
        # The base names no evidence either, so the rule loses no proof (the ratchet).
        self.write("budget:\n  max_hits: 0\n")
        self.commit("no evidence")
        rule = os.path.join(self.root, "rules", f"{STEM}.yml")
        self.write(waiver(digest=sufficiency.detection_digest(rule)))
        lines = []
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            code = cli.check(self.config, out=lines.append, base_ref="main")
        text = "\n".join(lines)
        self.assertEqual(code, 0, text)
        self.assertIn("== waivers and budgets (compared with main)", text)
        self.assertIn(f"ADDED   {PROOF}: presence waiver, owner detection-team, expires "
                      "2999-01-01: planted reason", text)
        self.assertIn(f"::warning file=detections/{PROOF},title=detproof%3A waiver added::",
                      text)
        self.assertIn("1 waiver(s) added or changed", text)

    def test_no_annotation_outside_github_actions_and_no_report_without_a_ref(self):
        self.write(waiver())
        lines = []
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": ""}):
            cli.check(self.config, out=lines.append, base_ref="main")
        self.assertFalse(any(line.startswith("::") for line in lines))
        lines = []
        cli.check(self.config, out=lines.append)
        self.assertFalse(any("== waivers" in line for line in lines))

    def test_main_takes_base_ref(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(["check", "--config", self.config, "--base-ref", "main"])
        self.assertEqual(code, 0)
        self.assertIn("No waiver was added or changed.", out.getvalue())


class Budgets(Planted):
    """The report also lists each budget that accepts something and that differs."""

    BUDGET = ("budget:\n  max_hits: {hits}\n  why: the nightly backup\n"
              "  owner: detection-team\n  expires: {expires}\n")

    def budgets(self, ref="main"):
        return [(kind, path, differ) for kind, path, _, differ
                in waivers.budget_changes(project.load(self.config), ref)]

    def test_a_budget_of_zero_is_not_reported(self):
        self.assertEqual(self.budgets(), [])

    def test_a_raised_budget_is_reported_until_the_base_holds_it(self):
        self.write(self.BUDGET.format(hits=2, expires="2999-01-01"))
        self.assertEqual(self.budgets(), [("added", PROOF, ())])
        self.commit("budget")
        self.assertEqual(self.budgets(), [])
        self.write(self.BUDGET.format(hits=5, expires="2999-06-01"))
        self.assertEqual(self.budgets(), [("changed", PROOF, ("max_hits", "expires"))])

    def test_check_prints_the_budget_and_does_not_fail_on_it(self):
        # The base names no evidence either, so the rule loses no proof (the ratchet).
        self.write("budget:\n  max_hits: 0\n")
        self.commit("no evidence")
        self.write(self.BUDGET.format(hits=2, expires="2999-01-01"))
        lines = []
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            code = cli.check(self.config, out=lines.append, base_ref="main")
        text = "\n".join(lines)
        self.assertEqual(code, 0, text)
        self.assertIn(f"ADDED   {PROOF}: budget, 2 hit(s) accepted, owner detection-team, expires "
                      "2999-01-01: the nightly backup", text)
        self.assertIn(f"::warning file=detections/{PROOF},title=detproof%3A budget added::", text)
        self.assertIn("1 budget(s) added or changed", text)
        self.assertIn("No waiver was added or changed.", text)

    def test_a_budget_with_no_date_says_so(self):
        with open(self.config, encoding="utf-8") as fh:
            config = fh.read()
        self.write('budget_expiry = "optional"\n' + config, "detproof.toml")
        self.write("budget:\n  unscored: no such records\n  owner: detection-team\n")
        lines = []
        waivers.report(project.load(self.config), "main", out=lines.append, annotate=False)
        self.assertIn(f"ADDED   {PROOF}: budget, not scored, owner detection-team, no expiry "
                      "date: no such records", lines)


if __name__ == "__main__":
    unittest.main()

"""The benign score snapshot: stale fails the check, `detproof scores --write`
rewrites it, and `--base-ref` reports each rule that got noisier or quieter."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from detproof import cli, project, scores

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "examples", "cloud-minimal")
STEM = "console_login_without_mfa"
RULE = f"rules/{STEM}.yml"
SNAPSHOT = "benign/scores.json"
LOGIN = {"eventName": "ConsoleLogin", "responseElements": {"ConsoleLogin": "Success"},
         "additionalEventData": {"MFAUsed": "No"}, "userIdentity": {"userName": "dave"}}
BUDGET = "budget:\n  max_hits: 5\n  why: planted\n  owner: o\n  expires: 2999-01-01\n"


class Planted(unittest.TestCase):
    """A copy of the example project in a git repository of its own."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.repo = os.path.realpath(self._dir.name)
        self.root = os.path.join(self.repo, "detections")
        shutil.copytree(EXAMPLE, self.root)
        self.config = os.path.join(self.root, "detproof.toml")
        # The rule may raise hits, so that only the snapshot decides in these tests.
        with open(os.path.join(self.root, "rules", f"{STEM}.proof.yml"), encoding="utf-8") as fh:
            proof = fh.read()
        start = proof.index("budget:")
        self.write(f"rules/{STEM}.proof.yml", proof[:start] + BUDGET)
        self.git("init", "-q", "-b", "main")
        self.commit("base")

    def git(self, *args):
        subprocess.run(["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@t",
                        "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def write(self, relative, text):
        with open(os.path.join(self.root, relative), "w", encoding="utf-8") as fh:
            fh.write(text)

    def read(self, relative=SNAPSHOT):
        with open(os.path.join(self.root, relative), encoding="utf-8") as fh:
            return fh.read()

    def add_logins(self, count=1):
        with open(os.path.join(self.root, "benign", "aws-console-day.jsonl"), "a",
                  encoding="utf-8") as fh:
            for _ in range(count):
                fh.write(json.dumps(LOGIN) + "\n")

    def check(self, **kwargs):
        lines = []
        return cli.check(self.config, out=lines.append, **kwargs), "\n".join(lines)

    def rewrite(self):
        lines = []
        self.assertEqual(cli.write_scores(self.config, write=True, out=lines.append), 0)
        return "\n".join(lines)


class Snapshot(Planted):
    def test_the_snapshot_of_the_example_is_current(self):
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn(f"PASS  {SNAPSHOT}: the benign score snapshot is current", text)

    def test_what_the_snapshot_holds(self):
        snap = json.loads(self.read())
        self.assertEqual(snap["schema"], 1)
        self.assertEqual(snap["rules"], {RULE: {"records": 8, "hits": 0, "rate_per_10k": 0.0,
                                                "slices": {"aws-console-day": 0}}})
        entry = snap["slices"]["aws-console-day"]
        self.assertEqual((entry["records"], entry["logsource"], len(entry["sha256"])),
                         (8, {"product": "aws", "service": "cloudtrail"}, 64))

    def test_a_rule_that_got_noisier_makes_the_snapshot_stale(self):
        self.add_logins(2)
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn(f"FAIL  {SNAPSHOT}: the benign score snapshot is stale", text)
        self.assertIn("Run `detproof scores --write` and commit the file", text)
        self.assertIn("slice aws-console-day: its records or its log source changed", text)
        self.assertIn(f"{RULE}: 2 hit(s) now, 0 hit(s) in the snapshot", text)
        self.assertIn("FAILED: benign", text)

    def test_write_makes_it_current_again(self):
        self.add_logins(2)
        self.assertIn(f"Wrote {SNAPSHOT}: 1 rule(s) on 1 slice(s).", self.rewrite())
        code, text = self.check()
        self.assertEqual(code, 0, text)
        entry = json.loads(self.read())["rules"][RULE]
        self.assertEqual((entry["hits"], entry["records"], entry["rate_per_10k"]),
                         (2, 10, 2000.0))
        self.assertEqual(entry["slices"], {"aws-console-day": 2})

    def test_a_snapshot_edited_by_hand_is_stale(self):
        self.write(SNAPSHOT, self.read().replace('"hits": 0', '"hits": 7'))
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn(f"{RULE}: 0 hit(s) now, 7 hit(s) in the snapshot", text)

    def test_a_snapshot_that_is_missing_or_no_json_fails(self):
        os.remove(os.path.join(self.root, SNAPSHOT))
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn("the benign score snapshot does not exist", text)
        self.write(SNAPSHOT, "{")
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn("the benign score snapshot is not JSON", text)
        self.write(SNAPSHOT, "[]")
        self.assertIn("is no snapshot", self.check()[1])

    def test_a_rule_that_is_new_or_gone_makes_it_stale(self):
        shutil.copy(os.path.join(self.root, RULE), os.path.join(self.root, "rules", "second.yml"))
        text = self.check()[1]
        self.assertIn("rules/second.yml: not in the snapshot", text)
        self.rewrite()
        os.remove(os.path.join(self.root, "rules", "second.yml"))
        text = self.check()[1]
        self.assertIn("rules/second.yml: in the snapshot, and no longer a rule of the project",
                      text)

    def test_the_stale_snapshot_is_a_result_of_the_report(self):
        self.add_logins()
        path = os.path.join(self.repo, "r.json")
        self.check(reports={"json": path})
        with open(path, encoding="utf-8") as fh:
            rows = [r for r in json.load(fh)["results"] if r["file"] == SNAPSHOT]
        self.assertEqual((rows[0]["gate"], rows[0]["status"], rows[0]["findings"][0]["check"]),
                         ("benign", "fail", "snapshot"))

    def test_scores_prints_the_snapshot_and_writes_nothing(self):
        self.add_logins()
        before = self.read()
        lines = []
        self.assertEqual(cli.write_scores(self.config, out=lines.append), 0)
        self.assertEqual(json.loads("\n".join(lines))["rules"][RULE]["hits"], 1)
        self.assertEqual(self.read(), before)

    def test_paths_lists_the_snapshot(self):
        self.assertIn(SNAPSHOT, project.load(self.config).paths())


class Config(Planted):
    def refused(self, text, reason):
        self.write("detproof.toml", text)
        with self.assertRaises(project.ProjectError) as raised:
            project.load(self.config)
        self.assertIn(reason, str(raised.exception))

    def test_the_snapshot_needs_a_corpus(self):
        self.refused('rules = ["rules/*.yml"]\nbenign_scores = "scores.json"\n',
                     "names no `benign_corpus` folder to score the rules on")

    def test_the_snapshot_stays_in_the_project(self):
        self.refused('rules = ["rules/*.yml"]\nbenign_corpus = "benign"\n'
                     'benign_scores = "../scores.json"\n', "leaves the directory")

    def test_with_no_snapshot_in_the_config_nothing_is_checked(self):
        self.write("detproof.toml", 'rules = ["rules/*.yml"]\nbenign_corpus = "benign"\n')
        self.add_logins()
        code, text = self.check(base_ref="main")
        self.assertEqual(code, 0, text)
        self.assertNotIn("snapshot", text)
        self.assertNotIn("== benign scores", text)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["scores", "--config", self.config]), 2)
        self.assertIn("names no `benign_scores` file", err.getvalue())


class Base(Planted):
    """`--base-ref` compares the scores with the snapshot of the base."""

    def test_no_change(self):
        code, text = self.check(base_ref="main")
        self.assertEqual(code, 0, text)
        self.assertIn("== benign scores (compared with main)", text)
        self.assertIn("No rule changed its hits.", text)

    def test_a_noisier_rule_fails_also_inside_its_budget(self):
        self.add_logins(2)
        self.rewrite()
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            code, text = self.check(base_ref="main")
        self.assertEqual(code, 1)
        self.assertIn("PASS  rules/console_login_without_mfa.yml: 2 hit(s) on 10 record(s) of "
                      "1 slice(s), budget 5", text)
        self.assertIn(f"FAIL  {RULE}: 2 hit(s) on the benign corpus, 0 on main: the rule got "
                      "noisier", text)
        self.assertIn(f"`rules/{STEM}.proof.yml`", text)
        self.assertIn(f"::error file=detections/{RULE},title=detproof%3A rule got noisier::",
                      text)
        self.assertIn("FAILED: 1 rule(s) raise more hits than on main.", text)
        self.assertIn("FAILED: benign", text)

    def test_without_a_base_ref_the_same_change_passes(self):
        self.add_logins(2)
        self.rewrite()
        code, text = self.check()
        self.assertEqual(code, 0, text)

    def test_a_person_accepts_the_noise_by_a_change_to_the_budget(self):
        self.add_logins(2)
        self.rewrite()
        self.write(f"rules/{STEM}.proof.yml",
                   self.read(f"rules/{STEM}.proof.yml").replace(
                       "why: planted", "why: the new login job, accepted"))
        code, text = self.check(base_ref="main")
        self.assertEqual(code, 0, text)
        self.assertIn(f"NOISIER {RULE}: 2 hit(s) on the benign corpus, 0 on main (accepted: "
                      "the budget of the rule changed in this change)", text)
        self.assertIn("budget, 5 hit(s) accepted, owner o, expires 2999-01-01 (why changed)",
                      text)

    def test_the_failure_is_a_result_of_the_report(self):
        self.add_logins(2)
        self.rewrite()
        path = os.path.join(self.repo, "r.json")
        self.check(base_ref="main", reports={"json": path})
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        rows = [r for r in doc["results"] if r["findings"]]
        self.assertEqual((rows[0]["file"], rows[0]["findings"][0]["check"]), (RULE, "noisier"))
        self.assertEqual(doc["gates"]["benign"], "failed")

    def test_the_config_can_make_it_a_report_only(self):
        self.add_logins(2)
        self.rewrite()
        self.write("detproof.toml", 'benign_noisier = "report"\n' + self.read("detproof.toml"))
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            code, text = self.check(base_ref="main")
        self.assertEqual(code, 0, text)
        self.assertIn(f"NOISIER {RULE}: 2 hit(s) on the benign corpus, 0 on main", text)
        self.assertIn(f"::warning file=detections/{RULE},title=detproof%3A rule got noisier::",
                      text)
        self.assertIn("a person decides in review", text)

    def test_a_quieter_rule_is_reported_without_an_annotation(self):
        self.add_logins(2)
        self.rewrite()
        self.commit("noisy")
        self.git("checkout", "-q", "HEAD~1", "--", "detections/benign")
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            code, text = self.check(base_ref="main")
        self.assertEqual(code, 0, text)
        self.assertIn(f"QUIETER {RULE}: 0 hit(s) on the benign corpus, 2 on main", text)
        self.assertNotIn("rule got noisier", text)

    def test_a_base_with_no_snapshot(self):
        self.git("rm", "-q", "--cached", "detections/" + SNAPSHOT)
        self.git("commit", "-q", "-m", "no snapshot")
        code, text = self.check(base_ref="main")
        self.assertEqual(code, 0, text)
        self.assertIn(f"main holds no snapshot at {SNAPSHOT}: nothing to compare with.", text)

    def test_a_new_rule_is_no_move(self):
        base = scores.parse(self.read())
        new = json.loads(self.read())
        new["rules"]["rules/new.yml"] = {"hits": 3, "records": 8}
        new["rules"][RULE] = {"scored": False}
        self.assertEqual(scores.moves(base, new), [])


if __name__ == "__main__":
    unittest.main()

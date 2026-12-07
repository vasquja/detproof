"""The sufficiency ratchet: `detproof check --base-ref` fails a rule that has less
proof than at the base ref, and passes a change that only adds proof."""

import json
import os
import shutil
import unittest
from unittest import mock

from detproof import cli, ratchet

from .test_scores import Planted, RULE, STEM

CASES = f"rules/{STEM}.cases.jsonl"
BENIGN = f"evidence/{STEM}/benign.json"


class Ratchet(Planted):
    def cases(self):
        return [json.loads(line) for line in self.read(CASES).splitlines() if line.strip()]

    def write_cases(self, cases):
        self.write(CASES, "".join(json.dumps(c) + "\n" for c in cases))

    def check(self, ref="HEAD", **kwargs):
        return super().check(base_ref=ref, **kwargs)

    def decrease(self, text):
        """The line of the ratchet for the rule."""
        lines = [line for line in text.splitlines() if line.startswith(f"FAIL  {RULE}: ")
                 and "== sufficiency ratchet" in text[:text.index(line)]]
        self.assertEqual(len(lines), 1, text)
        return lines[0]

    def test_no_change_passes(self):
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("== sufficiency ratchet (compared with HEAD)", text)
        self.assertIn("No rule has less proof than on HEAD (1 rule(s) compared).", text)

    def test_a_new_case_passes(self):
        cases = self.cases()
        extra = dict(cases[1], name="login-with-mfa-again")
        self.write_cases(cases + [extra])
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("No rule has less proof", text)

    def test_a_changed_why_passes(self):
        cases = self.cases()
        cases[1]["why"] = "other words for the same case"
        self.write_cases(cases)
        self.assertEqual(self.check()[0], 0)

    def test_a_deleted_near_miss_fails(self):
        self.write_cases([c for c in self.cases() if c["name"] != "failed-login-no-mfa"])
        code, text = self.check()
        self.assertEqual(code, 1, text)
        line = self.decrease(text)
        self.assertIn("case(s) gone: failed-login-no-mfa", line)
        self.assertIn("(gone: case:failed-login-no-mfa)", line)
        self.assertIn("FAILED: 1 rule(s) have less proof than on HEAD", text)
        self.assertIn("FAILED: sufficiency", text)

    def test_the_last_negative_of_an_item_names_the_item(self):
        # Without the evidence, each case is the only negative of its item.
        proof = self.read(f"rules/{STEM}.proof.yml")
        self.write(f"rules/{STEM}.proof.yml", proof[proof.index("budget:"):])
        self.commit("no evidence")
        self.write_cases([c for c in self.cases() if c["name"] != "failed-login-no-mfa"])
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("item(s) that its negatives exercised, now untested: "
                      "selection.responseElements.ConsoleLogin", self.decrease(text))

    def test_a_deleted_benign_case_fails(self):
        self.write_cases([c for c in self.cases() if c["name"] != "list-buckets"])
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("case(s) gone: list-buckets", self.decrease(text))

    def test_changed_events_fail(self):
        cases = self.cases()
        cases[1]["events"][0]["sourceIPAddress"] = "192.0.2.99"
        self.write_cases(cases)
        code, text = self.check()
        self.assertEqual(code, 1, text)
        line = self.decrease(text)
        self.assertIn("case(s) changed (kind, breaks or events): login-with-mfa", line)
        self.assertNotIn("verified negative(s) changed", line)  # said once

    def test_a_relabeled_case_names_both_kinds(self):
        cases = self.cases()
        cases[3]["kind"] = "benign"
        del cases[3]["breaks"]
        self.write_cases(cases)
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("break-glass-login (filtered -> benign)", self.decrease(text))

    def test_fewer_positives_fail(self):
        cases = self.cases()
        self.write_cases(cases + [dict(cases[0], name="login-no-mfa-again")])
        self.commit("two positives")
        self.write_cases(cases)
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("passing positive cases 2 -> 1", self.decrease(text))

    def test_a_deleted_sidecar_fails(self):
        os.remove(os.path.join(self.root, CASES))
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("its cases sidecar is gone", self.decrease(text))

    def test_a_deleted_rule_fails(self):
        shutil.copy(os.path.join(self.root, RULE), os.path.join(self.root, "rules", "other.yml"))
        shutil.copy(os.path.join(self.root, CASES),
                    os.path.join(self.root, "rules", "other.cases.jsonl"))
        self.write("rules/other.proof.yml", "budget:\n  max_hits: 0\n")
        self.rewrite()
        self.commit("two rules")
        for name in ("other.yml", "other.cases.jsonl", "other.proof.yml"):
            os.remove(os.path.join(self.root, "rules", name))
        self.rewrite()
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("FAIL  rules/other.yml: the rule is on the base and not here: deleted "
                      "or renamed, so its 5 case(s) and 3 verified negative(s) are not "
                      "compared", text)

    def test_a_removed_evidence_record_fails(self):
        records = json.loads(self.read(BENIGN))
        graded = [n for n in ratchet.summary(self.report()).get("negatives") if n["file"]]
        self.assertEqual(len(graded), 2)
        index = int(graded[0]["source"].rsplit("#", 1)[1])
        self.write(BENIGN, json.dumps(records[:index] + records[index + 1:]))
        code, text = self.check()
        line = self.decrease(text)
        self.assertIn(f"verified negatives 5 -> 4 (gone: {graded[0]['source']})", line)

    def test_a_record_above_an_evidence_negative_is_no_change(self):
        records = json.loads(self.read(BENIGN))
        self.write(BENIGN, json.dumps([{"eventName": "ListBuckets"}] + records))
        code, text = self.check()
        self.assertIn("No rule has less proof", text)

    def test_a_changed_logsource_fails(self):
        rule = self.read(RULE)
        self.write(RULE, rule.replace("service: cloudtrail", "service: other"))
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("log source changed (product: aws/service: cloudtrail -> "
                      "product: aws/service: other)", self.decrease(text))

    PROOF = f"rules/{STEM}.proof.yml"

    def accept(self, digest, owner="detection-team"):
        self.write(self.PROOF, self.read(self.PROOF) + "accepted_decreases:\n"
                   f"  - owner: {owner}\n    reason: the case tested nothing real\n"
                   f"    digest: \"{digest}\"\n")

    def lose_a_case(self):
        self.write_cases([c for c in self.cases() if c["name"] != "failed-login-no-mfa"])
        code, text = self.check()
        self.assertEqual(code, 1, text)
        line = self.decrease(text)
        self.assertIn("a human adds an entry to `accepted_decreases` in "
                      f"`rules/{STEM}.proof.yml` with an `owner`, a `reason` and the digest",
                      line)
        return line.rsplit('"', 2)[1]

    def test_an_accepted_decrease_passes_and_is_listed(self):
        self.accept(self.lose_a_case())
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn(f"ACCEPTED {RULE}: case(s) gone: failed-login-no-mfa", text)
        self.assertIn("(accepted by detection-team: the case tested nothing real)", text)
        self.assertIn("1 rule(s) have less proof than on HEAD, each accepted by a person", text)

    def test_an_entry_accepts_no_other_decrease(self):
        self.accept(self.lose_a_case())
        self.write_cases([c for c in self.cases() if c["name"] != "login-with-mfa"])
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("login-with-mfa", self.decrease(text))

    def test_an_entry_needs_an_owner_a_reason_and_a_digest(self):
        from detproof import project
        for field in ("owner", "reason", "digest"):
            lines = ["accepted_decreases:", "  - owner: o", "    reason: r",
                     '    digest: "0123456789abcdef"']
            text = "\n".join(ln for ln in lines if not ln.strip(" -").startswith(field))
            self.write(self.PROOF, text.replace("    reason", "  - reason", 1)
                       if field == "owner" else text)
            with self.assertRaises(project.ProjectError) as raised:
                project.load(self.config)
            self.assertIn(f"'{field}' is a required property", str(raised.exception))

    def two_rules(self):
        shutil.copy(os.path.join(self.root, RULE), os.path.join(self.root, "rules", "other.yml"))
        shutil.copy(os.path.join(self.root, CASES),
                    os.path.join(self.root, "rules", "other.cases.jsonl"))
        self.write("rules/other.proof.yml", "budget:\n  max_hits: 0\n")
        self.rewrite()
        self.commit("two rules")
        for name in ("other.yml", "other.cases.jsonl", "other.proof.yml"):
            os.remove(os.path.join(self.root, "rules", name))
        self.rewrite()

    def test_a_retired_rule_passes_and_is_listed(self):
        self.two_rules()
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("a human adds it to `retired_rules` in `detproof.toml` "
                      '(`rule = "rules/other.yml"`, an `owner` and a `reason`)', text)
        config = self.read("detproof.toml")
        at = config.index("[gates]")
        self.write("detproof.toml", config[:at] + 'retired_rules = [{rule = "rules/other.yml", '
                   'owner = "detection-team", reason = "merged into the first rule"}]\n'
                   + config[at:])
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("ACCEPTED rules/other.yml: the rule is on the base and not here", text)
        self.assertIn("(accepted by detection-team: merged into the first rule)", text)

    def test_report_mode_lists_and_passes(self):
        self.write("detproof.toml",
                   'sufficiency_ratchet = "report"\n' + self.read("detproof.toml"))
        self.commit("report mode")
        self.write_cases([c for c in self.cases() if c["name"] != "failed-login-no-mfa"])
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn(f"LESS  {RULE}: case(s) gone: failed-login-no-mfa", text)
        self.assertIn("1 rule(s) have less proof than on HEAD: a person decides", text)

    def test_the_decrease_is_in_the_report(self):
        self.write_cases([c for c in self.cases() if c["name"] != "failed-login-no-mfa"])
        path = os.path.join(self.repo, "report.json")
        code, _ = self.check(reports={"json": path})
        self.assertEqual(code, 1)
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        found = [f for r in doc["results"] if r["gate"] == "sufficiency"
                 for f in r["findings"] if f["check"] == "ratchet"]
        self.assertEqual(len(found), 1)
        self.assertIn("Only a human accepts a decrease", found[0]["message"])

    def test_annotations(self):
        self.write_cases([c for c in self.cases() if c["name"] != "failed-login-no-mfa"])
        lines = []
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            cli.check(self.config, out=lines.append, base_ref="HEAD")
        self.assertTrue(any(line.startswith(f"::error file=detections/{RULE},"
                                            "title=detproof%3A rule lost proof::")
                            for line in lines), lines)

    def test_a_base_with_no_project(self):
        self.git("checkout", "-q", "--orphan", "empty")
        self.git("rm", "-rq", "--cached", ".")
        self.git("commit", "-q", "--allow-empty", "-m", "empty")
        self.git("checkout", "-q", "-f", "main")
        code, text = self.check(ref="empty")
        self.assertEqual(code, 0, text)
        self.assertIn("empty holds no detproof.toml: nothing to compare with.", text)

    def test_a_base_that_does_not_load(self):
        self.write("detproof.toml", self.read("detproof.toml") + "\nunknown_key = 1\n")
        self.commit("bad config")
        self.git("checkout", "-q", "HEAD~1", "--", "detections/detproof.toml")
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("this version of detproof cannot load the project at HEAD (", text)
        self.assertIn("nothing was compared.", text)
        self.assertNotIn(os.sep + "detproof-base-", text)

    def test_an_unreadable_ref(self):
        code, _ = self.check(ref="no-such-ref")
        self.assertEqual(code, 2)

    def report(self):
        from detproof import project
        from detproof.gates import sufficiency
        loaded = project.load(self.config)
        _, reports = sufficiency.run([(r.path, r.proof) for r in loaded.rules],
                                     out=lambda *_: None, name=loaded.relative,
                                     root=loaded.root)
        return reports[0]


if __name__ == "__main__":
    unittest.main()

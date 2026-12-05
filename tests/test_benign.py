"""The benign gate on planted corpora: noise over the budget fails, and so does a rule
that no slice reads."""

import datetime
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import yaml

from detproof import cli, project
from detproof.gates import benign, sufficiency

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "examples", "cloud-minimal")
STEM = "console_login_without_mfa"
LOGIN = {"eventName": "ConsoleLogin", "responseElements": {"ConsoleLogin": "Success"},
         "additionalEventData": {"MFAUsed": "No"}, "userIdentity": {"userName": "dave"}}
QUIET = {"eventName": "ListBuckets", "userIdentity": {"userName": "dave"}}
AWS = {"product": "aws", "service": "cloudtrail"}


class Planted(unittest.TestCase):
    """A copy of the example project whose corpus a test replaces."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.root = os.path.join(os.path.realpath(self._dir.name), "project")
        shutil.copytree(EXAMPLE, self.root)
        self.config = os.path.join(self.root, "detproof.toml")
        self.corpus = os.path.join(self.root, "benign")
        shutil.rmtree(self.corpus)
        os.makedirs(self.corpus)
        with open(self.config, encoding="utf-8") as fh:  # tests/test_scores.py has the snapshot
            config = fh.read().replace('benign_scores = "benign/scores.json"\n', "")
        with open(self.config, "w", encoding="utf-8") as fh:
            fh.write(config)
        self.rule = os.path.join(self.root, "rules", f"{STEM}.yml")

    def write(self, relative, text):
        path = os.path.join(self.root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def slice(self, id, records, logsource=AWS, name=None):
        name = name or id
        self.write(f"benign/{name}.json", json.dumps(records))
        self.write(f"benign/{name}.slice.yml", yaml.safe_dump(
            {"id": id, "logsource": logsource, "records": os.path.basename(name) + ".json"}))

    def score(self, budget=None):
        slices = benign.load_corpus(self.corpus)
        proof = {"budget": budget} if budget else None
        return benign.check_rule(self.rule, proof, slices, f"rules/{STEM}.yml")

    def failures(self, s, check):
        return " | ".join(m for c, m in s.failures if c == check)

    def refused(self, reason):
        with self.assertRaises(benign.CorpusError) as raised:
            benign.load_corpus(self.corpus, lambda p: os.path.relpath(p, self.root))
        self.assertIn(reason, str(raised.exception))


class Budget(Planted):
    def test_a_quiet_rule_passes_with_no_budget(self):
        self.slice("a", [QUIET, QUIET])
        s = self.score()
        self.assertEqual(("PASS", 0, 2, {"a": 0}), (s.status, s.hits, s.events, s.slices))

    def test_a_hit_with_no_budget_fails_and_names_the_record(self):
        self.slice("a", [QUIET, LOGIN])
        s = self.score()
        message = self.failures(s, "budget")
        self.assertIn("1 hit(s) on 2 benign record(s), over its budget of 0", message)
        self.assertIn("Do not edit the corpus", message)
        self.assertIn("slice a, record(s) #1", s.lines[0])

    def test_hits_add_up_over_the_slices_of_the_logsource(self):
        self.slice("a", [LOGIN, QUIET])
        self.slice("b", [LOGIN, LOGIN])
        self.slice("other", [LOGIN], {"product": "azure", "service": "signinlogs"})
        s = self.score({"max_hits": 3, "why": "w"})
        self.assertEqual(("PASS", 3, {"a": 1, "b": 2}), (s.status, s.hits, s.slices))
        s = self.score({"max_hits": 2, "why": "w"})
        self.assertIn("3 hit(s) on 4 benign record(s), over its budget of 2",
                      self.failures(s, "budget"))

    def test_a_budget_is_a_ceiling(self):
        self.slice("a", [QUIET])
        self.assertEqual("PASS", self.score({"max_hits": 5, "why": "w"}).status)

    def test_shadow_mode_warns_and_does_not_fail(self):
        self.slice("a", [LOGIN])
        s = self.score({"mode": "shadow", "why": "w"})
        self.assertEqual("WARN", s.status)
        self.assertIn("shadow mode", s.warnings[0][1])

    def test_many_hits_print_three_and_the_count_of_the_others(self):
        self.slice("a", [LOGIN] * 5)
        s = self.score()
        self.assertEqual(4, len(s.lines))
        self.assertEqual("... and 2 more", s.lines[-1])


class Expiry(Planted):
    """A budget that accepts something holds until its `expires` date."""

    TODAY = datetime.date(2027, 6, 15)

    def score_on(self, budget, expires):
        budget = dict(budget, owner="detection-team", expires=expires)
        with mock.patch.object(sufficiency, "today", return_value=self.TODAY):
            return self.score(budget)

    def test_a_budget_holds_on_its_last_day(self):
        self.slice("a", [LOGIN])
        s = self.score_on({"max_hits": 1, "why": "w"}, "2027-06-15")
        self.assertEqual("WARN", s.status)
        self.assertEqual([], s.failures)
        self.assertIn("expires on 2027-06-15 (in 0 day(s))", s.warnings[0][1])

    def test_a_budget_warns_in_its_last_30_days(self):
        self.slice("a", [LOGIN])
        s = self.score_on({"max_hits": 1, "why": "w"}, "2027-07-15")
        self.assertEqual("WARN", s.status)
        self.assertIn("(in 30 day(s)); after that day it accepts nothing until detection-team "
                      "reviews it", s.warnings[0][1])
        self.assertEqual("PASS", self.score_on({"max_hits": 1, "why": "w"}, "2027-07-16").status)

    def test_a_far_date_is_accepted(self):
        self.slice("a", [LOGIN])
        self.assertEqual("PASS", self.score_on({"max_hits": 1, "why": "w"}, "2029-06-15").status)

    def test_an_expired_budget_accepts_no_hit(self):
        self.slice("a", [LOGIN])
        s = self.score_on({"max_hits": 1, "why": "w"}, "2027-06-14")
        self.assertEqual("FAIL", s.status)
        self.assertTrue(s.expired)
        message = self.failures(s, "budget")
        self.assertIn("1 hit(s) on 1 benign record(s), over its budget of 0", message)
        self.assertIn("expired on 2027-06-14 (owner: detection-team), so it accepts nothing now",
                      message)

    def test_an_expired_shadow_budget_fails(self):
        self.slice("a", [LOGIN])
        s = self.score_on({"mode": "shadow", "why": "w"}, "2027-06-14")
        self.assertEqual("FAIL", s.status)

    def test_an_expired_unscored_fails(self):
        self.slice("other", [LOGIN], {"product": "azure", "service": "signinlogs"})
        self.assertEqual("WARN", self.score_on({"unscored": "none yet"}, "2028-01-01").status)
        s = self.score_on({"unscored": "none yet"}, "2027-06-14")
        self.assertEqual("FAIL", s.status)
        self.assertIn("expired on 2027-06-14", self.failures(s, "scored"))

    def test_an_expired_budget_that_is_not_needed_is_stale(self):
        self.slice("a", [QUIET])
        s = self.score_on({"max_hits": 1, "why": "w"}, "2027-06-14")
        self.assertEqual("WARN", s.status)
        self.assertIn("remove the stale budget", s.warnings[0][1])

    def test_the_run_line_says_that_the_budget_expired(self):
        self.slice("a", [LOGIN])
        lines = []
        proof = {"budget": {"max_hits": 1, "why": "w", "owner": "o", "expires": "2027-06-14"}}
        with mock.patch.object(sufficiency, "today", return_value=self.TODAY):
            code, _ = benign.run([(self.rule, proof)], benign.load_corpus(self.corpus),
                                 out=lines.append)
        self.assertEqual(code, 1)
        self.assertIn("budget 0 (its budget expired)", lines[0])


class Scored(Planted):
    def test_a_rule_that_no_slice_reads_fails(self):
        self.slice("other", [LOGIN], {"product": "azure", "service": "signinlogs"})
        s = self.score()
        self.assertFalse(s.scored)
        message = self.failures(s, "scored")
        self.assertIn("no slice of the corpus has the rule's log source (aws/cloudtrail)", message)
        self.assertIn("`unscored: <reason>`", message)

    def test_unscored_with_a_reason_is_a_warning(self):
        self.slice("other", [LOGIN], {"product": "azure", "service": "signinlogs"})
        s = self.score({"unscored": "no benign records of this log exist yet"})
        self.assertEqual("WARN", s.status)
        self.assertIn("Accepted: no benign records", s.warnings[0][1])

    def test_a_stale_unscored_warns(self):
        self.slice("a", [QUIET])
        s = self.score({"unscored": "old reason"})
        self.assertEqual("WARN", s.status)
        self.assertIn("remove the stale `unscored`", s.warnings[0][1])

    def test_reads(self):
        cat = {"product": "linux", "category": "file_event"}
        self.assertTrue(benign.reads(AWS, {**AWS, "category": "x"}))
        self.assertFalse(benign.reads(AWS, {"product": "aws", "service": "guardduty"}))
        self.assertFalse(benign.reads(AWS, {"product": "aws"}))
        self.assertTrue(benign.reads(cat, cat))
        self.assertFalse(benign.reads(cat, {"product": "linux", "category": "process_creation"}))


class Corpus(Planted):
    def test_slices_are_found_at_any_depth_and_sorted_by_id(self):
        self.slice("b", [QUIET])
        self.slice("a", [QUIET, QUIET], name="deep/dir/a")
        self.assertEqual([("a", 2), ("b", 1)],
                         [(s.id, len(s.events)) for s in benign.load_corpus(self.corpus)])

    def test_a_corpus_that_proves_nothing_is_refused(self):
        self.refused("holds no slice")
        shutil.rmtree(self.corpus)
        self.refused("is no folder")

    def test_bad_slices_are_refused(self):
        self.slice("a", [])
        self.refused("benign/a.json: the slice 'a' holds no record")
        self.slice("a", [QUIET])
        self.slice("a", [QUIET], name="again")
        self.refused("the slice id 'a' is also the id of")
        os.remove(os.path.join(self.corpus, "again.slice.yml"))
        os.remove(os.path.join(self.corpus, "a.json"))
        self.refused("no such records file: benign/a.json")
        self.write("benign/a.json", '[{"k": 1, "k": 2}]')
        self.refused("benign/a.json, element 1 of the array")
        self.write("benign/a.slice.yml", "id: a\nlogsource: {service: s}\nrecords: a.json\n")
        self.refused("'product' is a required property")
        self.write("benign/a.slice.yml", "id: a\nlogsource: {product: aws}\nrecords: ../x.json\n")
        self.refused("must be a relative path that stays in the folder of the slice")
        self.write("benign/a.slice.yml", "id: [\n")
        self.refused("not YAML")


class Check(Planted):
    def check(self):
        lines = []
        return cli.check(self.config, out=lines.append), "\n".join(lines)

    def test_the_example_corpus_passes(self):
        shutil.rmtree(self.corpus)
        shutil.copytree(os.path.join(EXAMPLE, "benign"), self.corpus)
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn(f"PASS  rules/{STEM}.yml: 0 hit(s) on 8 record(s) of 1 slice(s), budget 0",
                      text)
        self.assertIn("PASSED: cases, sufficiency, evidence, benign", text)

    def test_noise_fails_the_check(self):
        self.slice("a", [LOGIN])
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn("FAILED: 1 of 1 rule(s) are over their benign budget", text)
        self.assertIn("FAILED: benign", text)

    def test_a_corpus_that_cannot_be_loaded_fails_the_check(self):
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn("ERROR benign: the benign corpus holds no slice", text)

    def test_with_no_corpus_the_gate_is_off_and_asking_for_it_is_an_error(self):
        self.write("detproof.toml", 'rules = ["rules/*.yml"]\n')
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("benign (the config names no benign_corpus)", text)
        self.write("detproof.toml", 'rules = ["rules/*.yml"]\n[gates]\nbenign = true\n')
        with self.assertRaises(project.ProjectError) as raised:
            project.load(self.config)
        self.assertIn("names no `benign_corpus` folder", str(raised.exception))

    def test_a_budget_above_zero_needs_a_why(self):
        proof = f"rules/{STEM}.proof.yml"
        for text in ("budget:\n  max_hits: 1\n", "budget:\n  mode: shadow\n"):
            self.write(proof, text)
            with self.assertRaises(project.ProjectError) as raised:
                project.load(self.config)
            self.assertIn("needs a `why`", str(raised.exception))
        self.write(proof, "budget:\n  max_hits: 1\n  why: the nightly backup\n"
                          "  owner: detection-team\n  expires: 2999-01-01\n")
        self.slice("a", [QUIET])
        self.assertEqual(project.load(self.config).rules[0].proof["budget"]["max_hits"], 1)

    def test_a_budget_that_accepts_something_needs_an_owner_and_an_expiry_date(self):
        proof = f"rules/{STEM}.proof.yml"
        self.slice("a", [QUIET])
        for text in ("budget:\n  max_hits: 1\n  why: w\n", "budget:\n  mode: shadow\n  why: w\n",
                     "budget:\n  unscored: no such records\n"):
            self.write(proof, text)
            with self.assertRaises(project.ProjectError) as raised:
                project.load(self.config)
            self.assertIn("it needs `owner` and `expires`", str(raised.exception))
            self.write(proof, text + "  owner: detection-team\n")
            with self.assertRaises(project.ProjectError) as raised:
                project.load(self.config)
            self.assertIn("it needs `expires`", str(raised.exception))
            # YAML reads the date without quotes as a date: it is kept as text.
            self.write(proof, text + "  owner: detection-team\n  expires: 2999-01-01\n")
            self.assertEqual(project.load(self.config).rules[0].proof["budget"]["expires"],
                             "2999-01-01")
        self.write(proof, "budget:\n  max_hits: 1\n  why: w\n  owner: o\n  expires: '2027-02-30'\n")
        with self.assertRaises(project.ProjectError) as raised:
            project.load(self.config)
        self.assertIn("'2027-02-30' is no date of the calendar", str(raised.exception))

    def test_the_config_can_make_the_expiry_date_optional(self):
        proof = f"rules/{STEM}.proof.yml"
        self.slice("a", [LOGIN])
        with open(self.config, encoding="utf-8") as fh:
            config = fh.read()
        self.write("detproof.toml", 'budget_expiry = "optional"\n' + config)
        self.write(proof, "budget:\n  max_hits: 1\n  why: w\n")
        with self.assertRaises(project.ProjectError) as raised:
            project.load(self.config)
        self.assertIn("it needs `owner`: who accepted it", str(raised.exception))
        self.write(proof, "budget:\n  max_hits: 1\n  why: w\n  owner: detection-team\n")
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("1 hit(s) on 1 record(s) of 1 slice(s), budget 1", text)
        # A date that is there is still enforced.
        self.write(proof, "budget:\n  max_hits: 1\n  why: w\n  owner: detection-team\n"
                          "  expires: 2020-01-01\n")
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn("expired on 2020-01-01", text)
        self.write("detproof.toml", 'budget_expiry = "never"\n' + config)
        with self.assertRaises(project.ProjectError):
            project.load(self.config)

    def test_a_budget_of_zero_needs_no_owner(self):
        self.slice("a", [QUIET])
        self.write(f"rules/{STEM}.proof.yml", "budget:\n  max_hits: 0\n  mode: enforce\n")
        self.assertEqual(project.load(self.config).rules[0].proof["budget"]["max_hits"], 0)

    def test_paths_lists_the_corpus(self):
        self.slice("a", [QUIET])
        self.assertTrue({"benign/a.json", "benign/a.slice.yml"}
                        <= set(project.load(self.config).paths()))


if __name__ == "__main__":
    unittest.main()

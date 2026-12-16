"""Planted-artifact tests: each gate rejects its planted bad artifacts.

Each plant is one small, wrong change to a copy of the Linux example project (a made-up
rule and made-up data). The whole of `detproof check` then runs on the copy, as a person
or CI runs it. A plant passes its test when the check fails, when the gates that fail are
the gates that the plant names, and when the output holds the reason that the plant names.

The tests of each gate (test_cases.py and the others) call the gate alone. These tests
prove the other half: with all gates on, a bad artifact does not get through, and the gate
that owns the problem is the one that reports it.
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from detproof import cli, project as project_module
from detproof.explain import core
from detproof.gates import sufficiency

EXAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "examples", "linux-minimal")
RULE = "rules/local_user_added.yml"
CASES = "rules/local_user_added.cases.jsonl"
PROOF = "rules/local_user_added.proof.yml"
ATTACK = "evidence/local_user_added/attack.json"
BENIGN = "evidence/local_user_added/benign.json"
CORPUS = "benign/linux-admin-day.jsonl"
SCORES = "benign/scores.json"
CONFIG = "detproof.toml"

LOGIN = {"time": "2026-02-05T09:30:00Z", "host": "web-02", "type": "SYSCALL",
         "syscall": "execve", "success": "yes", "exe": "/usr/sbin/useradd", "comm": "useradd",
         "pid": 5120, "auid": "1000", "uid": "0", "proctitle": "useradd -m contractor1"}


class Copy:
    """A copy of the example that a plant edits."""

    def __init__(self, root):
        self.root = root

    def path(self, relative):
        return os.path.join(self.root, relative)

    def read(self, relative):
        with open(self.path(relative), encoding="utf-8") as fh:
            return fh.read()

    def write(self, relative, text):
        with open(self.path(relative), "w", encoding="utf-8") as fh:
            fh.write(text)

    def replace(self, relative, old, new):
        text = self.read(relative)
        if text.count(old) != 1:
            raise AssertionError(f"{relative}: {old!r} is there {text.count(old)} time(s)")
        self.write(relative, text.replace(old, new))

    def remove(self, relative):
        os.remove(self.path(relative))

    def cases(self):
        return [json.loads(line) for line in self.read(CASES).splitlines() if line.strip()]

    def write_cases(self, cases):
        self.write(CASES, "".join(json.dumps(c) + "\n" for c in cases))

    def edit_case(self, name, **fields):
        """Change fields of the first event of one case. A value of None removes the field."""
        cases = self.cases()
        (case,) = [c for c in cases if c["name"] == name]
        for field, value in fields.items():
            if value is None:
                del case["events"][0][field]
            else:
                case["events"][0][field] = value
        self.write_cases(cases)

    def drop_cases(self, *names):
        cases = self.cases()
        left = [c for c in cases if c["name"] not in names]
        if len(left) != len(cases) - len(names):
            raise AssertionError(f"not each of {names} is a case")
        self.write_cases(left)

    def records(self, relative):
        return json.loads(self.read(relative))

    def write_records(self, relative, records):
        self.write(relative, json.dumps(records, indent=2) + "\n")

    def git(self, *args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
                        "-c", "commit.gpgsign=false", *args], cwd=self.root, check=True,
                       capture_output=True)

    def commit(self):
        """Make the present state the base that `--base-ref HEAD` compares with."""
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")

    def rewrite_scores(self):
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["scores", "--config", self.path(CONFIG), "--write"])
        if code != 0:
            raise AssertionError("the score snapshot cannot be written")


WAIVER = ("waivers:\n  - check: presence\n    owner: detection-team\n"
          "    reason: the cases come next week\n    expires: {expires}\n"
          "    digest: \"{digest}\"\n")


# --- the plants ---------------------------------------------------------------------
# Each function makes one wrong change. Its name says what is wrong.

def positive_that_does_not_fire(c):
    c.edit_case("useradd-by-admin-session", exe="/usr/sbin/usermod")


def benign_case_that_fires(c):
    c.edit_case("ls-by-admin-session", exe="/usr/sbin/useradd")


def near_miss_that_breaks_another_item(c):
    cases = c.cases()
    (case,) = [x for x in cases if x["name"] == "useradd-failed"]
    case["breaks"] = ["selection.exe"]
    c.write_cases(cases)


def no_negative_at_all(c):
    c.drop_cases("useradd-failed", "usermod-by-admin-session", "useradd-at-boot-provisioning")
    proof = c.read(PROOF)
    c.write(PROOF, proof[proof.index("# How many hits"):])


def waiver_for_another_version_of_the_rule(c):
    no_negative_at_all(c)
    c.write(PROOF, c.read(PROOF) + WAIVER.format(expires="2999-01-01", digest="0" * 64))


def expired_waiver(c):
    no_negative_at_all(c)
    digest = sufficiency.detection_digest(c.path(RULE))
    c.write(PROOF, c.read(PROOF) + WAIVER.format(expires="2020-01-01", digest=digest))


def rule_keys_on_the_emulation_name(c):
    c.replace(RULE, "    success: 'yes'\n",
              "    success: 'yes'\n    proctitle|contains: demo-svc-user\n")
    for name in ("useradd-by-admin-session", "useradd-failed", "usermod-by-admin-session",
                 "useradd-at-boot-provisioning"):
        c.edit_case(name, proctitle="useradd -M demo-svc-user")


def attack_file_that_the_rule_misses(c):
    records = c.records(ATTACK)
    for record in records:
        if record["exe"].endswith("/useradd"):
            record["exe"] = "/usr/sbin/adduser"
    c.write_records(ATTACK, records)


def attack_hit_without_the_marker(c):
    records = c.records(ATTACK)
    for record in records:
        record["proctitle"] = record["proctitle"].replace("demo-svc-user", "someone")
    c.write_records(ATTACK, records)


def benign_evidence_that_fires(c):
    c.write_records(BENIGN, c.records(BENIGN) + [LOGIN])


def evidence_file_gone(c):
    c.remove(ATTACK)


def empty_benign_evidence(c):
    c.write_records(BENIGN, [])


def corpus_hit_over_the_budget(c):
    c.write(CORPUS, c.read(CORPUS) + json.dumps(LOGIN) + "\n")
    c.rewrite_scores()


def raised_budget_with_no_owner(c):
    c.write(CORPUS, c.read(CORPUS) + json.dumps(LOGIN) + "\n")
    c.replace(PROOF, "  max_hits: 0\n", "  max_hits: 1\n  why: contractors get accounts\n")


def score_snapshot_edited_by_hand(c):
    c.replace(SCORES, '"records": 9,\n      "slices"', '"records": 8,\n      "slices"')


def corpus_changed_without_the_snapshot(c):
    quiet = dict(LOGIN, exe="/usr/bin/ls", proctitle="ls")
    c.write(CORPUS, c.read(CORPUS) + json.dumps(quiet) + "\n")


def regex_outside_the_portable_subset(c):
    c.replace(RULE, "    exe|endswith: /useradd\n", "    exe|re: '/user\\w+dd$'\n")


def match_that_depends_on_letter_case(c):
    c.replace(RULE, "    exe|endswith: /useradd\n", "    exe|endswith: /UserAdd\n")


def filter_on_a_field_that_a_positive_lacks(c):
    c.edit_case("useradd-by-admin-session", auid=None)


def unknown_key_in_the_config(c):
    c.write(CONFIG, 'rulez = ["rules/*.yml"]\n' + c.read(CONFIG))


def rule_that_is_no_sigma(c):
    c.write(RULE, "title: broken\ndetection:\n  condition: selection\n")


# Plants that need a base to compare with. The copy is committed first.

def near_miss_removed_since_the_base(c):
    c.commit()
    c.drop_cases("useradd-failed")


def logic_change_that_no_test_tells_apart(c):
    c.commit()
    c.replace(RULE, "    exe|endswith: /useradd\n",
              "    exe|endswith:\n      - /useradd\n      - /adduser\n")


def rule_noisier_than_the_base(c):
    c.replace(PROOF, "  max_hits: 0\n",
              "  max_hits: 5\n  why: contractors get accounts\n  owner: detection-team\n"
              "  expires: 2999-01-01\n")
    c.commit()
    c.write(CORPUS, c.read(CORPUS) + json.dumps(LOGIN) + "\n")
    c.rewrite_scores()




# (plant, the gates that fail, text that the output holds, compare with a base)
PLANTS = [
    (positive_that_does_not_fire, ["cases", "sufficiency"],
     "positive   useradd-by-admin-session: expected a match, got near-miss", False),
    (benign_case_that_fires, ["cases", "sufficiency"],
     "benign     ls-by-admin-session: expected no match, but the rule fires", False),
    (near_miss_that_breaks_another_item, ["cases", "sufficiency"],
     "useradd-failed: declared to break ['selection.exe'], but flipping that alone does "
     "not fire the rule", False),
    (rule_that_is_no_sigma,
     ["cases", "sufficiency", "evidence", "benign", "variants", "null_safety"],
     f"ERROR {RULE}: the rule does not load: SigmaLogsourceError", False),
    (no_negative_at_all, ["sufficiency"],
     "FAIL negatives: no verified near-miss or filtered negative", False),
    (rule_keys_on_the_emulation_name, ["sufficiency"],
     "FAIL names: the detection spells the emulation name(s) 'demo-'", False),
    (waiver_for_another_version_of_the_rule, ["sufficiency"],
     "the rule changed since a human approved the waiver", False),
    (expired_waiver, ["sufficiency"],
     "expired on 2020-01-01 (owner: detection-team), so it no longer excuses the rule", False),
    (attack_file_that_the_rule_misses, ["evidence"],
     f"FAIL fires: the rule does not fire on the 3 record(s) of {ATTACK}", False),
    (attack_hit_without_the_marker, ["evidence"],
     "none carries the marker: one of proctitle must contain 'demo-svc-user'", False),
    (benign_evidence_that_fires, ["evidence"],
     f"FAIL quiet: the rule fires on 1 record(s) of the benign file {BENIGN}", False),
    (empty_benign_evidence, ["evidence"],
     "holds no record, so the negative control cannot fail", False),
    (evidence_file_gone, ["evidence", "variants", "null_safety"],
     f"FAIL files: the attack file: {ATTACK}: no such file", False),
    (corpus_hit_over_the_budget, ["benign"],
     "FAIL budget: 1 hit(s) on 10 benign record(s), over its budget of 0", False),
    (score_snapshot_edited_by_hand, ["benign"],
     f"FAIL  {SCORES}: the benign score snapshot is stale", False),
    (corpus_changed_without_the_snapshot, ["benign"],
     f"FAIL  {SCORES}: the benign score snapshot is stale", False),
    (regex_outside_the_portable_subset, ["regex_lint"],
     "FAIL portable: detection.selection.exe|re: shorthand \\w", False),
    (match_that_depends_on_letter_case, ["variants"],
     "[cs_like] loss: fires by default, quiet as cs_like", False),
    (filter_on_a_field_that_a_positive_lacks, ["null_safety"],
     "FAIL lost: case positive useradd-by-admin-session: fires in two-valued logic, not in "
     "three-valued logic", False),
    (near_miss_removed_since_the_base, ["sufficiency"],
     "case(s) gone: useradd-failed; verified negatives 4 -> 3", True),
    (logic_change_that_no_test_tells_apart, ["change_proof"],
     'change not proven: sel-value:selection.exe="/adduser"', True),
    (rule_noisier_than_the_base, ["benign"],
     "1 hit(s) on the benign corpus, 0 on HEAD: the rule got noisier", True),
    # The project does not load: the check stops with exit code 2 before any gate.
    (raised_budget_with_no_owner, None,
     "is a decision of a person, so it needs `owner` and `expires`", False),
    (unknown_key_in_the_config, None, "'rulez' was unexpected", False),
]


class PlantedArtifacts(unittest.TestCase):
    def run_plant(self, plant, base):
        core._CACHE.clear()
        tmp = tempfile.mkdtemp(prefix="detproof-planted-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        root = os.path.join(tmp, "project")
        shutil.copytree(EXAMPLE, root)
        plant(Copy(root))
        core._CACHE.clear()
        lines, errors = [], io.StringIO()
        with contextlib.redirect_stderr(errors):
            code = cli.check(os.path.join(root, CONFIG), out=lines.append,
                             base_ref="HEAD" if base else None)
        return code, "\n".join(lines) + errors.getvalue()

    def test_the_copy_with_no_plant_passes(self):
        for base in (False, True):
            with self.subTest(base=base):
                code, text = self.run_plant(lambda c: c.commit() if base else None, base)
                self.assertEqual(code, 0, text)

    def test_each_plant_is_rejected_by_its_gate(self):
        for plant, gates, reason, base in PLANTS:
            with self.subTest(plant.__name__):
                code, text = self.run_plant(plant, base)
                self.assertIn(reason, text)
                if gates is None:
                    self.assertEqual(code, 2, text)
                    self.assertNotIn("== ", text)
                    continue
                self.assertEqual(code, 1, text)
                self.assertEqual(text.splitlines()[-1], "FAILED: " + ", ".join(gates), text)

    def test_each_gate_has_a_plant(self):
        # A case that fails also fails the sufficiency gate, which counts only cases
        # that hold. Each other gate has a plant that it alone rejects.
        alone = {gates[0] for _, gates, _, _ in PLANTS if gates and len(gates) == 1}
        self.assertEqual(alone, (set(project_module.GATES) | {"change_proof"}) - {"cases"})
        self.assertIn(["cases", "sufficiency"], [gates for _, gates, _, _ in PLANTS])

    def test_each_plant_function_is_in_the_table(self):
        listed = {plant.__name__ for plant, _, _, _ in PLANTS}
        defined = {name for name, value in globals().items()
                   if callable(value) and getattr(value, "__module__", "") == __name__
                   and name[0].islower()}
        self.assertEqual(defined, listed)
        self.assertEqual(len(listed), len(PLANTS))

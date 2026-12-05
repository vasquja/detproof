"""The rename test of the sufficiency gate: a rule that keys on the names of its test
data, or on the environment that the data was recorded in, fails the check `names`."""

import json
import os
import shutil
import tempfile
import unittest

import yaml

from detproof.gates import names, sufficiency

LOGSOURCE = {"product": "aws", "service": "cloudtrail"}
ATTACK = {"eventName": "AttachRolePolicy", "recipientAccountId": "123456789012",
          "requestParameters": {"roleName": "emu-0042-role-xkqd",
                                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}}
EMULATION = ["emu-"]
ACCOUNT = ["123456789012"]


def rule(selection, filter_=None):
    detection = {"selection": {"eventName": "AttachRolePolicy", **selection},
                 "condition": "selection"}
    if filter_:
        detection.update(filter=filter_, condition="selection and not filter")
    return {"title": "Toy admin policy attached", "logsource": LOGSOURCE,
            "id": "88888888-8888-4888-8888-888888888888", "detection": detection}


def case(name, kind, event, breaks=None):
    out = {"name": name, "kind": kind, "why": "w", "events": [event]}
    if breaks:
        out["breaks"] = breaks
    return out


def changed(**request):
    return {**ATTACK, "requestParameters": {**ATTACK["requestParameters"], **request}}


GOOD = rule({"requestParameters.policyArn|endswith": "/AdministratorAccess"})
NEAR = case("read-only", "near-miss", changed(policyArn="arn:aws:iam::aws:policy/ReadOnlyAccess"),
            ["selection.requestParameters.policyArn"])
POSITIVE = case("p", "positive", ATTACK)


class Planted(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.path = os.path.join(self._dir.name, "rule.yml")

    def write(self, doc, cases):
        """A new rule file for each call: the loader keeps a rule by its path."""
        self.count = getattr(self, "count", 0) + 1
        self.path = os.path.join(self._dir.name, f"rule{self.count}.yml")
        with open(self.path, "w", encoding="utf-8") as fh:
            yaml.safe_dump(doc, fh, sort_keys=False)
        with open(self.path[:-len(".yml")] + ".cases.jsonl", "w", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(c) + "\n" for c in cases))

    def check(self, doc, cases, proof=None, emulation=EMULATION, constants=ACCOUNT):
        """`proof` may be a function of the test that makes the proof for the file."""
        self.write(doc, cases)
        return sufficiency.check_rule(self.path, proof() if callable(proof) else proof,
                                      name="rule.yml", names=emulation, constants=constants)

    def failures(self, report):
        return [m for c, m in report.failures if c == "names"]

    def waiver(self, keep, check="naming"):
        out = {"check": check, "owner": "o", "reason": "the platform writes it",
               "expires": "2999-01-01", "digest": sufficiency.detection_digest(self.path)}
        return {"waivers": [dict(out, keep=keep) if keep else out]}


class Rename(Planted):
    def test_a_rule_keyed_on_the_technique_passes(self):
        r = self.check(GOOD, [POSITIVE, NEAR])
        self.assertEqual(r.status, "PASS", r.failures)
        self.assertEqual((r.renames["units"], r.renames["renamed"]), (1, 1))
        self.assertEqual(r.renames["constants"]["units"], 1)
        self.assertEqual(r.renames["together"]["units"], 1)

    def test_a_rule_keyed_on_a_part_of_the_name_fails(self):
        for selection in ({"requestParameters.roleName|contains": "0042"},
                          {"requestParameters.roleName|re": "^[a-z]{2}u-.*-role"},
                          {"requestParameters.roleName|endswith": "-role-xkqd"}):
            with self.subTest(selection=selection):
                r = self.check(rule({**GOOD["detection"]["selection"], **selection}),
                               [POSITIVE, NEAR])
                found = self.failures(r)
                self.assertEqual(len(found), 1, found)
                self.assertIn("the positive case 'p' stops firing when its emulation name(s) "
                              "'emu-0042-role-xkqd' are renamed", found[0])
                self.assertIn("selection.requestParameters.roleName", found[0])
                self.assertIn("may a human add a `naming` waiver", found[0])

    def test_a_rule_keyed_on_the_shape_of_the_name_fails_by_the_neutral_rename(self):
        r = self.check(rule({**GOOD["detection"]["selection"],
                             "requestParameters.roleName|re": "-[a-z]{4}$"}), [POSITIVE, NEAR])
        found = self.failures(r)
        self.assertEqual(len(found), 1, found)
        self.assertIn("(neutral rename)", found[0])

    def test_what_stands_before_the_name_is_kept(self):
        event = changed(roleName="svc-emu-0042-role")
        r = self.check(rule({**GOOD["detection"]["selection"],
                             "requestParameters.roleName|startswith": "svc-"}),
                       [case("p", "positive", event), NEAR])
        self.assertEqual(self.failures(r), [])

    def test_the_failure_does_not_print_the_replacement(self):
        r = self.check(rule({"requestParameters.roleName|contains": "0042"}), [POSITIVE])
        renamed = names._rename_identity("emu-0042-role-xkqd", "same-shape")
        for message in self.failures(r):
            self.assertNotIn(renamed, message)
            self.assertNotIn(names._neutral("emu-0042-role-xkqd"), message)

    def test_a_rule_whose_detection_spells_the_name_fails(self):
        r = self.check(rule({**GOOD["detection"]["selection"]},
                            {"requestParameters.roleName|startswith": "EMU-"}), [POSITIVE, NEAR])
        self.assertIn("the detection spells the emulation name(s) 'emu-'", self.failures(r)[0])

    def test_a_unit_with_no_name_shows_nothing(self):
        event = changed(roleName="web")
        r = self.check(GOOD, [case("p", "positive", event), NEAR])
        self.assertEqual(r.status, "PASS", r.failures)
        self.assertEqual(r.renames["renamed"], 0)

    def test_with_no_names_and_no_constants_nothing_is_renamed(self):
        r = self.check(rule({"requestParameters.roleName|contains": "0042"}), [POSITIVE],
                       emulation=(), constants=())
        self.assertEqual(self.failures(r), [])
        self.assertEqual(r.renames["renamed"], 0)


class Negatives(Planted):
    def test_a_negative_of_the_technique_beside_one_of_the_name_passes(self):
        doc = rule({**GOOD["detection"]["selection"]},
                   {"requestParameters.roleName|endswith": "-xkqd"})
        positive = case("p", "positive", changed(roleName="emu-0042-role"))
        r = self.check(doc, [positive, NEAR])
        self.assertEqual(self.failures(r), [])

    def test_every_negative_on_a_name_keyed_item_fails(self):
        # The filter reads the name, so the positive survives the rename only by
        # chance of the replacement; the negatives break nothing else.
        doc = rule({**GOOD["detection"]["selection"]},
                   {"requestParameters.roleName|endswith": "-role-xkqd-ok"})
        result = {"stopped": [], "name_keyed": {"filter.requestParameters.roleName"},
                  "constants": {"units": 0, "stopped": []},
                  "together": {"units": 0, "stopped": []}, "units": 1, "renamed": 1}
        r = self.check(doc, [POSITIVE, NEAR])
        report = sufficiency.Report("rule.yml")
        report.negatives = [{"source": "case:f", "kind": "filtered",
                             "atoms": ["filter.requestParameters.roleName"]}]
        original, names.rename_test = names.rename_test, lambda *a, **k: result
        try:
            names.judge(report, r.rule, self.path, [], EMULATION)
        finally:
            names.rename_test = original
        self.assertIn("every verified negative breaks only item(s) that depend on an "
                      "emulation name", report.failures[0][1])


class Constants(Planted):
    def test_a_rule_that_needs_the_account_of_the_test_data_fails(self):
        r = self.check(rule({**GOOD["detection"]["selection"],
                             "recipientAccountId": "123456789012"}), [POSITIVE, NEAR])
        found = self.failures(r)
        self.assertEqual(len(found), 1, found)
        self.assertIn("stops firing when the environment constant(s) '123456789012' are "
                      "renamed", found[0])
        self.assertIn("selection.recipientAccountId", found[0])

    def test_a_constant_matches_as_a_whole_value_only(self):
        pattern = names.constant_pattern(ACCOUNT)
        self.assertTrue(pattern.search("arn:aws:iam::123456789012:role/x"))
        self.assertIsNone(pattern.search("1123456789012"))
        self.assertIsNone(pattern.search("123456789012a"))

    def test_a_rule_that_needs_the_name_or_the_constant_fails_together(self):
        doc = {"title": "t", "logsource": LOGSOURCE, "detection": {
            "selection": {"eventName": "AttachRolePolicy"},
            "by_name": {"requestParameters.roleName|contains": "0042"},
            "by_account": {"recipientAccountId": "123456789012"},
            "condition": "selection and (by_name or by_account)"}}
        r = self.check(doc, [POSITIVE])
        found = self.failures(r)
        self.assertEqual(len(found), 1, found)
        self.assertIn("still fires when its emulation name(s) or its environment constant(s) "
                      "are renamed, and stops when both are", found[0])


class Waiver(Planted):
    CONVENTION = rule({**GOOD["detection"]["selection"],
                       "requestParameters.roleName|contains": "-role-"})

    def test_a_naming_waiver_keeps_the_part_that_the_platform_writes(self):
        self.assertEqual(len(self.failures(self.check(self.CONVENTION, [POSITIVE, NEAR]))), 1)
        r = self.check(self.CONVENTION, [POSITIVE, NEAR], lambda: self.waiver(["-role-"]))
        self.assertEqual(r.status, "PASS", r.failures + r.warnings)

    def test_the_waiver_does_not_excuse_another_part_of_the_name(self):
        doc = rule({**GOOD["detection"]["selection"],
                    "requestParameters.roleName|contains": "0042-role-"})
        r = self.check(doc, [POSITIVE, NEAR], lambda: self.waiver(["-role-"]))
        found = self.failures(r)
        self.assertEqual(len(found), 1, found)
        self.assertIn("keeping '-role-'", found[0])

    def test_a_waiver_that_is_not_needed_is_stale(self):
        r = self.check(GOOD, [POSITIVE, NEAR], lambda: self.waiver(["-role-"]))
        self.assertEqual(r.status, "WARN")
        self.assertIn("remove the stale waiver", r.warnings[0][1])

    def test_a_naming_waiver_needs_keep(self):
        r = self.check(self.CONVENTION, [POSITIVE, NEAR], lambda: self.waiver(None))
        self.assertTrue(any("has no `keep`" in m for m in self.failures(r)))


class Evidence(unittest.TestCase):
    """The marker of an evidence entry is an identity, and each marked attack record
    is a unit."""

    def test_the_example_renames_its_marker(self):
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "examples", "cloud-minimal")
        path = os.path.join(root, "rules", "console_login_without_mfa.yml")
        with open(path[:-len(".yml")] + ".proof.yml", encoding="utf-8") as fh:
            proof = yaml.safe_load(fh)
        r = sufficiency.check_rule(path, proof, root=root)
        self.assertEqual(r.status, "PASS", r.failures)
        self.assertEqual((r.renames["units"], r.renames["renamed"]), (2, 1))

    def test_a_rule_keyed_on_the_marker_fails(self):
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "examples", "cloud-minimal")
        with tempfile.TemporaryDirectory() as tmp:
            project = os.path.join(tmp, "p")
            shutil.copytree(root, project)
            path = os.path.join(project, "rules", "console_login_without_mfa.yml")
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text.replace("    additionalEventData.MFAUsed: 'No'",
                                      "    additionalEventData.MFAUsed: 'No'\n"
                                      "    userIdentity.userName|contains: nomfa"))
            with open(path[:-len(".yml")] + ".proof.yml", encoding="utf-8") as fh:
                proof = yaml.safe_load(fh)
            r = sufficiency.check_rule(path, proof, root=project)
            found = [m for c, m in r.failures if c == "names"]
            self.assertTrue(any("record #1 of the attack file" in m
                                and "'demo-nomfa-user'" in m for m in found), found)

if __name__ == "__main__":
    unittest.main()

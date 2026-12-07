"""The sufficiency gate on planted rules: each weak set of checks fails with its reason."""

import datetime
import json
import os
import tempfile
import unittest

import yaml

from detproof import cli
from detproof.gates import sufficiency

RULE = {
    "title": "Toy raw socket", "id": "77777777-7777-4777-8777-777777777777",
    "status": "experimental", "logsource": {"product": "linux", "service": "auditd"},
    "detection": {"selection": {"type": "SYSCALL", "syscall": "socket", "a0": "11", "a1": "3"},
                  "filter": {"comm": "tcpdump"}, "condition": "selection and not filter"},
}
ATTACK = {"type": "SYSCALL", "syscall": "socket", "a0": "11", "a1": "3", "comm": "x"}
POSITIVE = {"name": "p", "kind": "positive", "why": "w", "events": [ATTACK]}


def case(name, kind, event, breaks=None):
    out = {"name": name, "kind": kind, "why": "w", "events": [event]}
    if breaks:
        out["breaks"] = breaks
    return out


NEAR_A0 = case("n-a0", "near-miss", {**ATTACK, "a0": "2"}, ["selection.a0"])
NEAR_SYSCALL = case("n-syscall", "near-miss", {**ATTACK, "syscall": "bind"}, ["selection.syscall"])
FILTERED = case("f", "filtered", {**ATTACK, "comm": "tcpdump"}, ["filter.comm"])
BENIGN = case("b", "benign", {"type": "PATH"})


def base(name, syscall, extra=None):
    return {"title": name, "name": name, "logsource": RULE["logsource"],
            "detection": {"sel": {"type": "SYSCALL", "syscall": syscall, **(extra or {})},
                          "condition": "sel"}}


def stamp(second):
    return f"2026-01-01 00:00:{second:02d}.000"


class Planted(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.path = os.path.join(self._dir.name, "rule.yml")

    def write(self, docs, cases=None):
        with open(self.path, "w", encoding="utf-8") as fh:
            yaml.safe_dump_all(docs if isinstance(docs, list) else [docs], fh, sort_keys=False)
        sidecar = self.path[:-len(".yml")] + ".cases.jsonl"
        if cases is None:
            if os.path.exists(sidecar):
                os.remove(sidecar)
            return
        with open(sidecar, "w", encoding="utf-8") as fh:
            for line in cases:
                fh.write(json.dumps(line) + "\n")

    def report(self, waivers=None, surface=sufficiency.SURFACE_FIELDS):
        proof = {"waivers": waivers} if waivers else None
        return sufficiency.check_rule(self.path, proof, surface, "rule.yml")

    def failures(self, r, check):
        return " | ".join(m for c, m in r.failures if c == check)

    def waiver(self, check, digest=None, **extra):
        return {"check": check, "owner": "detection-team", "reason": "planted reason",
                "expires": "2999-01-01",
                "digest": digest or sufficiency.detection_digest(self.path), **extra}


class PlainRule(Planted):
    def test_a_negative_on_a_discriminating_item_passes(self):
        self.write(RULE, [POSITIVE, NEAR_A0, BENIGN])
        r = self.report()
        self.assertEqual(r.status, "PASS", r.failures + r.warnings)
        self.assertEqual(r.exercised, ["selection.a0"])

    def test_no_sidecar(self):
        self.write(RULE)
        r = self.report()
        self.assertIn("no passing positive case", self.failures(r, "positive"))
        self.assertIn("no `rule.cases.jsonl`", self.failures(r, "negatives"))

    def test_only_a_benign_negative(self):
        self.write(RULE, [POSITIVE, BENIGN])
        r = self.report()
        self.assertIn("no verified near-miss or filtered negative", self.failures(r, "negatives"))
        self.assertIn("`selection.a0`", self.failures(r, "negatives"))

    def test_only_a_surface_negative(self):
        self.write(RULE, [POSITIVE, NEAR_SYSCALL])
        self.assertIn("breaks only the surface (selection.syscall)",
                      self.failures(self.report(), "negatives"))

    def test_a_project_surface_field_counts_as_surface(self):
        self.write(RULE, [POSITIVE, NEAR_A0])
        surface = sufficiency.SURFACE_FIELDS | {"a0"}
        self.assertIn("breaks only the surface (selection.a0)",
                      self.failures(self.report(surface=surface), "negatives"))

    def test_only_a_filtered_negative_passes_with_a_thin_warning(self):
        self.write(RULE, [POSITIVE, FILTERED])
        r = self.report()
        sufficiency.thin_checks([r])
        self.assertEqual(r.status, "WARN", r.failures)
        self.assertIn("break only filters (filter.comm)", r.warnings[0][1])

    def test_a_negative_declared_benign_is_not_counted_and_the_message_says_so(self):
        self.write(RULE, [POSITIVE, case("b", "benign", {**ATTACK, "a0": "2"})])
        message = self.failures(self.report(), "negatives")
        self.assertIn("is declared benign but already grades near-miss on selection.a0", message)

    def test_a_failing_case_fails_and_does_not_count(self):
        wrong = case("n", "near-miss", {**ATTACK, "a0": "2"}, ["selection.a1"])
        self.write(RULE, [POSITIVE, wrong])
        r = self.report()
        self.assertIn("case 'n' (near-miss, `rule.cases.jsonl` line 2) fails",
                      self.failures(r, "cases"))
        self.assertTrue(self.failures(r, "negatives"))

    def test_a_rule_that_does_not_load(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("title: broken\ndetection:\n  condition: nothing\n")
        r = self.report()
        self.assertIn("the rule does not load", self.failures(r, "loads"))


class Waivers(Planted):
    SURFACE_ONLY = {**RULE, "detection": {"selection": {"type": "SYSCALL", "syscall": "socket"},
                                          "condition": "selection"}}
    ONE_ITEM = {**RULE, "detection": {"selection": {"a0": "11"}, "condition": "selection"}}

    def surface_cases(self):
        event = {"type": "SYSCALL", "syscall": "socket"}
        return [{**POSITIVE, "events": [event]},
                case("n", "near-miss", {**event, "syscall": "bind"}, ["selection.syscall"])]

    def test_a_pure_surface_rule_fails(self):
        self.write(self.SURFACE_ONLY, self.surface_cases())
        message = self.failures(self.report(), "negatives")
        self.assertIn("every positive item reads a surface field (type, syscall)", message)
        self.assertIn(sufficiency.detection_digest(self.path), message)

    def test_a_chokepoint_waiver_excuses_it(self):
        self.write(self.SURFACE_ONLY, self.surface_cases())
        self.assertEqual(self.report([self.waiver("chokepoint")]).status, "PASS")

    def test_a_waived_pure_surface_rule_still_needs_a_negative(self):
        self.write(self.SURFACE_ONLY, self.surface_cases()[:1])
        r = self.report([self.waiver("chokepoint")])
        self.assertIn("no verified near-miss or filtered negative", self.failures(r, "negatives"))

    def test_a_waiver_stops_when_the_rule_changes(self):
        self.write(self.SURFACE_ONLY, self.surface_cases())
        waiver = self.waiver("chokepoint")
        changed = {**self.SURFACE_ONLY, "detection": {
            "selection": {"type": "SYSCALL", "syscall": ["socket", "bind"]},
            "condition": "selection"}}
        self.write(changed, self.surface_cases()[:1])
        message = self.failures(self.report([waiver]), "negatives")
        self.assertIn("the rule changed since a human approved the waiver (planted reason)",
                      message)
        self.assertIn(sufficiency.detection_digest(self.path), message)
        self.assertIn("every positive item reads a surface field", message)

    def test_the_digest_ignores_comments_and_metadata(self):
        self.write(self.SURFACE_ONLY)
        before = sufficiency.detection_digest(self.path)
        self.write({**self.SURFACE_ONLY, "title": "Another title", "description": "more"})
        self.assertEqual(sufficiency.detection_digest(self.path), before)

    def test_a_waiver_that_expired_excuses_nothing(self):
        self.write(self.SURFACE_ONLY, self.surface_cases())
        day = sufficiency.today()
        one = datetime.timedelta(days=1)
        r = self.report([self.waiver("chokepoint", expires=(day - one).isoformat())])
        message = self.failures(r, "negatives")
        self.assertIn(f"expired on {day - one} (owner: detection-team)", message)
        self.assertIn("sets a new `expires` date", message)
        self.assertIn("every positive item reads a surface field", message)

    def test_a_waiver_holds_on_its_last_day_and_warns_before_it(self):
        self.write(self.SURFACE_ONLY, self.surface_cases())
        day = sufficiency.today()
        for days, warns in ((0, True), (sufficiency.EXPIRES_SOON, True),
                            (sufficiency.EXPIRES_SOON + 1, False)):
            expires = (day + datetime.timedelta(days=days)).isoformat()
            r = self.report([self.waiver("chokepoint", expires=expires)])
            self.assertEqual(r.failures, [])
            self.assertEqual(any(f"expires on {expires}" in m for _, m in r.warnings), warns)

    def test_days_left(self):
        waiver = {"expires": "2027-03-10"}
        self.assertEqual(sufficiency.days_left(waiver, datetime.date(2027, 3, 10)), 0)
        self.assertEqual(sufficiency.days_left(waiver, datetime.date(2027, 3, 11)), -1)

    def test_a_stale_chokepoint_waiver_warns(self):
        self.write(RULE, [POSITIVE, NEAR_A0])
        r = self.report([self.waiver("chokepoint")])
        self.assertEqual(r.status, "WARN")
        self.assertIn("the rule has discriminating items", r.warnings[0][1])

    def test_a_presence_rule(self):
        self.write(self.ONE_ITEM, [{**POSITIVE, "events": [{"a0": "11"}]}])
        self.assertIn("no verified near-miss or filtered negative",
                      self.failures(self.report(), "negatives"))
        r = self.report([self.waiver("presence")])
        self.assertEqual(r.status, "WARN", r.failures)
        self.assertIn("presence rule (waived)", r.warnings[0][1])

    def test_a_presence_waiver_does_not_cover_a_rule_with_two_items(self):
        self.write(RULE, [POSITIVE])
        r = self.report([self.waiver("presence")])
        self.assertTrue(self.failures(r, "negatives"))
        self.assertIn("the waiver does not cover it", r.warnings[0][1])

    def test_a_waiver_for_a_base_the_rule_does_not_have(self):
        self.write(RULE, [POSITIVE, NEAR_A0])
        r = self.report([self.waiver("chokepoint", base="nope")])
        self.assertIn("no correlation base named 'nope'", self.failures(r, "negatives"))


class Correlation(Planted):
    def docs(self, open_extra=None):
        return [base("toy_open", "open", open_extra), base("toy_send", "sendto", {"a2": "40"}),
                {"title": "Toy open then send", "correlation": {
                    "type": "temporal", "rules": ["toy_open", "toy_send"],
                    "group-by": ["pid"], "timespan": "10s"}}]

    def event(self, syscall, second, **extra):
        return {"type": "SYSCALL", "syscall": syscall, "pid": 7, "timestamp": stamp(second),
                **extra}

    def positive(self):
        return {"name": "p", "kind": "positive", "why": "w", "events": [
            self.event("open", 1, a1="1"), self.event("sendto", 2, a2="40")]}

    def test_a_pure_surface_base_fails_without_a_waiver(self):
        self.write(self.docs(), [self.positive()])
        r = self.report()
        self.assertIn("base:toy_open: every positive item of the base reads a surface field",
                      self.failures(r, "negatives"))
        r = self.report([self.waiver("chokepoint", base="toy_open")])
        self.assertNotIn("base:toy_open: every", self.failures(r, "negatives"))

    def test_dropping_a_base_event_does_not_count_for_the_base(self):
        dropped = {"name": "n", "kind": "near-miss", "why": "w", "breaks": ["base:toy_send"],
                   "events": [self.event("open", 1, a1="1")]}
        self.write(self.docs(), [self.positive(), dropped])
        r = self.report([self.waiver("chokepoint", base="toy_open")])
        self.assertIn("no verified negative breaks a discriminating item of base:toy_send",
                      self.failures(r, "negatives"))

    def test_a_negative_that_breaks_the_base_in_place_counts(self):
        in_place = {"name": "n", "kind": "near-miss", "why": "w", "breaks": ["base:toy_send"],
                    "events": [self.event("open", 1, a1="1"), self.event("sendto", 2, a2="8")]}
        self.write(self.docs(), [self.positive(), in_place])
        r = self.report([self.waiver("chokepoint", base="toy_open")])
        self.assertEqual(r.failures, [])
        self.assertEqual(r.base_exercised, ["base:toy_send/sel.a2"])


class Run(unittest.TestCase):
    def test_the_example_project_passes(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        lines = []
        code = cli.check(os.path.join(root, "examples", "cloud-minimal", "detproof.toml"),
                         out=lines.append)
        self.assertEqual(code, 0, "\n".join(lines))
        self.assertIn("PASSED: cases, sufficiency, evidence, benign, regex_lint, variants, null_safety", lines)


if __name__ == "__main__":
    unittest.main()

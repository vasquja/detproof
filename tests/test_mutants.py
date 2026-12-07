"""The change proof: the undo builder, the pairs, and `detproof check --base-ref`
on a project whose rule changed with and without the test that proves the change."""

import copy
import json
import os

from detproof import cli
from detproof.mutants import ALWAYS, NEVER, Builder, Undo, logic, pair_rules, tautology

from .test_scores import Planted, RULE, STEM

CASES = f"rules/{STEM}.cases.jsonl"
PROOF = f"rules/{STEM}.proof.yml"


class Build(Planted):
    def test_the_undo_builder_and_the_pairs(self):
        failures = []

        def check(name, cond, detail=""):
            if not cond:
                failures.append(f"{name}: {detail}")

        def plain(detection, **extra):
            return dict({"title": "t", "id": "11111111-1111-1111-1111-111111111111",
                         "logsource": {"product": "linux", "service": "auditd"},
                         "detection": detection}, **extra)

        def build(base_docs, head_docs):
            return Builder(base_docs if isinstance(base_docs, list) else [base_docs],
                           head_docs if isinstance(head_docs, list) else [head_docs]).build()

        def kinds(b):
            return [(u.kind, u.target, None if u.value is Undo._NO_VALUE else u.value)
                    for u in b.undos]

        def det(b, k=0):
            return b.undos[k].docs[0]["detection"]

        base = plain({"sel": {"syscall": "socket", "a0": ["2", "a"]},
                      "flt": {"comm": ["ping", "ping6"]},
                      "condition": "sel and not flt"})

        def head(change):
            doc = copy.deepcopy(base)
            change(doc["detection"])
            return doc

        # -- the undo builder --------------------------------------------------------
        b = build(base, copy.deepcopy(base))
        check("an equal rule has no undo and no fault", not b.undos and not b.faults, kinds(b))
        b = build(base, dict(base, title="other", description="other", tags=["x"]))
        check("a reworded title, description or tag is no change",
              logic([base]) == logic([dict(base, title="other", description="other")])
              and not b.undos and not b.faults, kinds(b))
        check("a new id or name of a plain rule is no change of its logic",
              logic([base]) == logic([dict(base, id="22222222-2222-2222-2222-222222222222",
                                           name="other")]))
        b = build(base, head(lambda d: d["flt"].__setitem__("comm", ["ping6", "ping"])))
        check("a reordered list is no change", not b.undos and not b.faults, kinds(b))
        b = build(base, head(lambda d: d["flt"]["comm"].append("nc")))
        check("an added list value is dropped", kinds(b) == [("value", "flt.comm", "nc")]
              and det(b)["flt"]["comm"] == ["ping", "ping6"], kinds(b))
        b = build(base, head(lambda d: d["flt"]["comm"].remove("ping6")))
        check("a removed list value is added back",
              kinds(b) == [("removed-value", "flt.comm", "ping6")]
              and det(b)["flt"]["comm"] == ["ping", "ping6"], kinds(b))
        b = build(base, head(lambda d: d["flt"].__setitem__("comm", ["ping*", "ping6"])))
        check("a list that gains and loses values is a changed item, set back in place",
              kinds(b) == [("changed", "flt.comm", None)]
              and det(b)["flt"]["comm"] == ["ping", "ping6"], kinds(b))
        b = build(base, head(lambda d: d.__setitem__("flt", {"comm|re": "^(ping|ping6|nc)$"})))
        check("changed modifiers are a changed item, set back with the base key",
              kinds(b) == [("changed", "flt.comm", None)]
              and det(b)["flt"] == {"comm": ["ping", "ping6"]}, kinds(b))
        b = build(base, head(lambda d: d["sel"].__setitem__("success", "yes")))
        check("an added item is dropped", kinds(b) == [("item", "sel.success", None)]
              and "success" not in det(b)["sel"], kinds(b))
        b = build(plain({"sel": {"a": "1"}, "condition": "sel"}),
                  plain({"sel": {"b": "2"}, "condition": "sel"}))
        check("an item replaced by an item on another field: the new one is dropped (the "
              "empty map then holds on every record) and the old one comes back",
              kinds(b) == [("item", "sel.b", None), ("removed", "sel.a", None)]
              and det(b)["sel"] == tautology("b") and det(b, 1)["sel"] == {"b": "2", "a": "1"},
              kinds(b))
        b = build(base, head(lambda d: d["sel"].pop("a0")))
        check("a removed item is added back", kinds(b) == [("removed", "sel.a0", None)]
              and det(b)["sel"]["a0"] == ["2", "a"], kinds(b))
        b = build(base, head(lambda d: d.__setitem__("sel", [d["sel"], {"syscall": "socketpair"}])))
        check("an added map is dropped", kinds(b) == [("map", "sel[1]", None)]
              and det(b)["sel"] == [base["detection"]["sel"]], kinds(b))
        two = plain({"sel": [{"a": "1"}, {"b": "2"}], "condition": "sel"})
        b = build(two, plain({"sel": [{"b": "2"}], "condition": "sel"}))
        check("a removed map is added back in its place",
              kinds(b) == [("removed-map", "sel[0]", None)]
              and det(b)["sel"] == [{"a": "1"}, {"b": "2"}], kinds(b))
        b = build(two, plain({"sel": [{"b": "2"}, {"a": "1"}], "condition": "sel"}))
        check("maps that are only reordered are no change", not b.undos and not b.faults, kinds(b))
        three = plain({"sel": [{"a": "1"}, {"b": "2"}, {"c": "3"}], "condition": "sel"})
        b = build(three, plain({"sel": [{"b": "2"}, {"a": "1"}, {"c": "3"}, {"d": "4"}],
                                "condition": "sel"}))
        check("maps that moved fail closed", not b.undos and b.faults == ["maps of sel moved"],
              (kinds(b), b.faults))
        b = build(three, plain({"sel": [{"a": "1"}, {"b": "5"}, {"e": "6"}], "condition": "sel"}))
        check("maps changed in place are paired in order, item by item",
              kinds(b) == [("changed", "sel[1].b", None), ("item", "sel[2].e", None),
                           ("removed", "sel[2].c", None)], (kinds(b), b.faults))
        b = build(two, plain({"sel": [{"a": "1"}, {"b": "2", "c": "3"}], "condition": "sel"}))
        check("an item added to map 1 of a list is named block[1].field",
              kinds(b) == [("item", "sel[1].c", None)], kinds(b))
        b = build(base, head(lambda d: (d.__setitem__("sel_b", {"exe": "/x"}),
                                        d.__setitem__("condition", "1 of sel* and not flt"))))
        check("an added block never holds, and a changed condition gets the base condition",
              kinds(b) == [("block", "sel_b", None), ("condition", "", None)]
              and det(b)["sel_b"] == NEVER and det(b, 1)["condition"] == "sel and not flt", kinds(b))
        b = build(base, head(lambda d: (d.__setitem__("sel_ok", {"success": "yes"}),
                                        d.__setitem__("condition", "sel and sel_ok and not flt"))))
        check("an added block under an and always holds (an undo that never held would stop "
              "every positive)", kinds(b) == [("block", "sel_ok", None), ("condition", "", None)]
              and det(b)["sel_ok"] == ALWAYS, kinds(b))
        b = build(base, head(lambda d: (d.__setitem__("flt_b", {"exe": "/x"}),
                                        d.__setitem__("condition", "sel and not all of flt*"))))
        check("an added block under `not all of` always holds",
              kinds(b)[0] == ("block", "flt_b", None) and det(b)["flt_b"] == ALWAYS, kinds(b))
        b = build(base, head(lambda d: (d.__setitem__("flt_b", {"exe": "/x"}),
                                        d.__setitem__("condition", "sel and not (flt or flt_b)"))))
        check("an added block under `not (... or ...)` never holds",
              kinds(b)[0] == ("block", "flt_b", None) and det(b)["flt_b"] == NEVER, kinds(b))
        b = build(base, head(lambda d: (d.__setitem__("x", {"exe": "/x"}),
                                        d.__setitem__("condition", "(sel and x) or (flt and not x)"))))
        check("an added block that must hold in one place and must not in another fails closed",
              [k for k, _, _ in kinds(b)] == ["condition"] and len(b.faults) == 1
              and "block x must hold in one place" in b.faults[0], (kinds(b), b.faults))
        b = build(base, head(lambda d: (d.__setitem__("only", {"exe": "/x"}),
                                        d.__setitem__("condition", "only"))))
        check("an added block that is the whole condition has no undo of its own (the undo of "
              "the condition holds it)", [k for k, _, _ in kinds(b)] == ["condition"]
              and not b.faults, (kinds(b), b.faults))
        b = build(base, head(lambda d: (d.__setitem__("allowed", d.pop("flt")),
                                        d.__setitem__("condition", "sel and not allowed"))))
        check("a renamed block fails closed, and its condition is not undone alone",
              not b.undos and b.faults == ["block flt renamed to allowed"], (kinds(b), b.faults))
        b = build(base, head(lambda d: (d.pop("flt"), d.__setitem__("condition", "sel"))))
        check("a removed block comes back, also with the base condition",
              [k for k, _, _ in kinds(b)] == ["removed-block", "condition"]
              and det(b, 1)["flt"] == base["detection"]["flt"]
              and det(b, 1)["condition"] == "sel and not flt", kinds(b))
        b = build(base, dict(base, logsource={"product": "linux", "category": "process_creation"}))
        check("a changed logsource has no undo (the sufficiency ratchet reports it)",
              not b.undos and not b.faults, kinds(b))
        b = build(plain({"kw": ["a", "b"], "condition": "kw"}),
                  plain({"kw": ["a", "b", "c"], "condition": "kw"}))
        check("a value added to a keyword block is dropped", kinds(b) == [("value", "kw", "c")]
              and det(b)["kw"] == ["a", "b"], kinds(b))

        corr = {"title": "c", "id": "c", "correlation": {"type": "temporal", "rules": ["x", "y"],
                                                         "group-by": ["pid", "ppid"],
                                                         "timespan": "5s"}}
        bx = plain({"s": {"syscall": "socket"}, "condition": "s"}, name="x", id="x1")
        by = plain({"s": {"syscall": "splice"}, "f": {"comm": ["a"]}, "condition": "s and not f"},
                   name="y", id="y1")
        cdocs = [corr, bx, by]

        def changed(edit):
            docs = copy.deepcopy(cdocs)
            edit(docs)
            return docs

        b = build(cdocs, changed(lambda d: d[0]["correlation"].__setitem__("timespan", "50s")))
        check("a changed timespan gets its base value", kinds(b) == [("corr-timespan", "", None)]
              and b.undos[0].docs[0]["correlation"]["timespan"] == "5s", kinds(b))
        b = build(cdocs, changed(lambda d: d[0]["correlation"].__setitem__("group-by", ["ppid", "pid"])))
        check("a reordered group-by is no change", not b.undos, kinds(b))
        b = build(cdocs, changed(lambda d: d[0]["correlation"].__setitem__("rules", ["y", "x"])))
        check("reordered `rules` of a temporal correlation are no change", not b.undos, kinds(b))
        ordered = changed(lambda d: d[0]["correlation"].__setitem__("type", "temporal_ordered"))
        b = build(ordered, changed(lambda d: d[0]["correlation"].update(type="temporal_ordered",
                                                                         rules=["y", "x"])))
        check("reordered `rules` of a temporal_ordered correlation are a change (it reads the "
              "order)", kinds(b) == [("corr-rules", "", None)], kinds(b))

        def rename_y(d, name="y2", ident="y2id"):
            d[2].update(name=name, id=ident)
            d[0]["correlation"]["rules"] = ["x", name]
        b = build(cdocs, changed(rename_y))
        check("a base rule with a new name and id and the same logic is no change",
              not b.undos and not b.faults, (kinds(b), b.faults))
        b = build(cdocs, changed(lambda d: (rename_y(d), d[2]["detection"]["f"]["comm"].append("b"))))
        check("a base rule with a new name and id is paired with the one base rule left: its "
              "changes are undone one by one", kinds(b) == [("value", "y2/f.comm", "b")]
              and not b.faults, (kinds(b), b.faults))
        b = build(cdocs, changed(lambda d: (rename_y(d), d[1].update(name="x2", id="x2id"),
                                            d[0]["correlation"].__setitem__("rules", ["x2", "y2"]))))
        check("two base rules with new names and ids fail closed",
              len(b.faults) == 1 and "x2, y2 of the head have no pair among base rule(s) x, y"
              in b.faults[0], (kinds(b), b.faults))
        b = build(cdocs, changed(lambda d: d[2]["detection"]["f"]["comm"].append("b")))
        check("an added value in a base rule is named after the base rule",
              kinds(b) == [("value", "y/f.comm", "b")]
              and b.undos[0].docs[2]["detection"]["f"]["comm"] == ["a"], kinds(b))
        bz = plain({"s": {"syscall": "bind"}, "condition": "s"}, name="z", id="z1")
        b = build(cdocs, changed(lambda d: (d.append(bz), d[0]["correlation"]["rules"].append("z"))))
        check("an added base rule goes with the base `rules`",
              kinds(b) == [("corr-rules", "", None)]
              and [d.get("name") for d in b.undos[0].docs] == [None, "x", "y"], kinds(b))
        b = build(cdocs, changed(lambda d: d.append(bz)))
        check("a base rule added while `rules` did not change fails closed",
              not b.undos and len(b.faults) == 1, (kinds(b), b.faults))

        # -- pairs ---------------------------------------------------------------------
        rule = plain({"condition": "s", "s": {"a": 1}})
        check("the id pairs a renamed file, and the path pairs a file whose id changed",
              pair_rules({"T1/new.yml": [rule], "T1/same.yml": [dict(rule, id="z")]},
                         {"T1/old.yml": [rule], "T1/same.yml": [dict(rule, id="y")]})
              == {"T1/new.yml": ("T1/old.yml", "id"), "T1/same.yml": ("T1/same.yml", "path")})
        check("a path that an id already paired is not paired again (the head file is new)",
              pair_rules({"T1/a.yml": [dict(rule, id="q")], "T1/b.yml": [dict(rule, id="p")]},
                         {"T1/a.yml": [dict(rule, id="p")]}) == {"T1/b.yml": ("T1/a.yml", "id")})

        self.assertEqual(failures, [])


class Project(Planted):
    def edit_rule(self, old, new):
        text = self.read(RULE)
        self.assertIn(old, text)
        self.write(RULE, text.replace(old, new))

    def add_case(self, case):
        self.write(CASES, self.read(CASES) + json.dumps(case) + "\n")

    def case(self, name):
        return next(json.loads(line) for line in self.read(CASES).splitlines()
                    if json.loads(line)["name"] == name)

    def check(self, ref="HEAD", **kwargs):
        code, text = super().check(base_ref=ref, **kwargs)
        return code, text, text[text.index("== change proof"):text.index("== benign scores")]

    def allow_svc(self):
        self.edit_rule("userIdentity.userName|startswith: 'break-glass-'",
                       "userIdentity.userName|startswith: ['break-glass-', 'svc-']")

    KEY = 'flt-value:filter_break_glass.userIdentity.userName="svc-"'


class ChangeProof(Project):

    def test_no_change(self):
        code, text, section = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("0 changed rule(s): 0 change(s) proven", section)

    def test_a_reworded_description_is_no_change(self):
        self.edit_rule("description: A toy rule", "description: Another toy rule")
        code, text, section = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("0 changed rule(s)", section)

    def test_an_allowlist_value_with_no_case_fails(self):
        self.allow_svc()
        code, text, section = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn(f"FAIL  {RULE}: change not proven: {self.KEY}. Add the test", section)
        self.assertIn("FAILED: 1 rule(s) have a change that no test proves.", section)
        self.assertIn("FAILED: change_proof", text)

    def test_the_case_for_the_value_proves_it(self):
        self.allow_svc()
        case = self.case("break-glass-login")
        case["name"] = "service-login"
        case["events"][0]["userIdentity"]["userName"] = "svc-backup"
        self.add_case(case)
        code, text, section = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn(f"ok    {RULE}: {self.KEY}: proven by the filtered case 'service-login'",
                      section)
        self.assertIn("1 changed rule(s): 1 change(s) proven", section)

    def test_a_removed_item_is_proven_by_the_near_miss_that_now_fires(self):
        # The base lacks the item, so the change adds it, and the near-miss proves it.
        self.edit_rule("    additionalEventData.MFAUsed: 'No'\n", "")
        self.write(CASES, "".join(line + "\n" for line in self.read(CASES).splitlines()
                                  if json.loads(line)["name"] != "login-with-mfa"))
        proof = self.read(PROOF)
        self.write(PROOF, proof[proof.index("budget:"):])
        self.commit("no mfa item")
        self.git("checkout", "-q", "HEAD~1", "--", "detections/rules")
        code, text, section = self.check()
        self.assertIn(f"ok    {RULE}: sel-item:selection.additionalEventData.MFAUsed: proven by "
                      "the near-miss case 'login-with-mfa'", section)

    def test_an_equivalent_change(self):
        self.edit_rule("condition: selection and not filter_break_glass",
                       "condition: not filter_break_glass and selection")
        code, text, section = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn(f"same  {RULE}: condition: equivalent", section)

    def digest(self, section):
        return section.rsplit('the digest "', 1)[1].split('"')[0]

    def test_an_accepted_change_passes_and_is_listed(self):
        self.allow_svc()
        _, _, section = self.check()
        self.write(PROOF, self.read(PROOF) + "accepted_changes:\n  - owner: detection-team\n"
                   f"    reason: no record of a service login exists yet\n"
                   f"    digest: \"{self.digest(section)}\"\n")
        code, text, section = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn(f"ACCEPTED {RULE}: change not proven: {self.KEY} (accepted by "
                      "detection-team: no record of a service login exists yet)", section)
        # One more change that is not proven is not accepted.
        self.edit_rule("['break-glass-', 'svc-']", "['break-glass-', 'svc-', 'bot-']")
        code, text, section = self.check()
        self.assertEqual(code, 1, text)

    def test_report_mode(self):
        self.write("detproof.toml", 'change_proof = "report"\n' + self.read("detproof.toml"))
        self.commit("report mode")
        self.allow_svc()
        code, text, section = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn(f"OPEN  {RULE}: change not proven: {self.KEY}", section)
        self.assertIn("1 rule(s) open", section)

    def test_a_new_rule_is_for_information(self):
        os.rename(os.path.join(self.root, RULE), os.path.join(self.root, "rules", "new.yml"))
        text = self.read("rules/new.yml").replace("6f0d7a52", "7f0d7a52")
        self.write("rules/new.yml", text)
        for suffix in (".cases.jsonl", ".proof.yml"):
            os.rename(os.path.join(self.root, "rules", STEM + suffix),
                      os.path.join(self.root, "rules", "new" + suffix))
        lines = []
        cli.check(self.config, out=lines.append, base_ref="HEAD")
        self.assertTrue(any(line.startswith("new   rules/new.yml: no rule of HEAD has its id "
                                            "or its path") and line.endswith(": none")
                            for line in lines), lines)

    def test_a_renamed_file_is_paired_by_its_id(self):
        os.rename(os.path.join(self.root, RULE), os.path.join(self.root, "rules", "new.yml"))
        for suffix in (".cases.jsonl", ".proof.yml"):
            os.rename(os.path.join(self.root, "rules", STEM + suffix),
                      os.path.join(self.root, "rules", "new" + suffix))
        lines = []
        cli.check(self.config, out=lines.append, base_ref="HEAD")
        self.assertIn(f"pair  rules/new.yml: the rule {RULE} of HEAD has its id", lines)

    def test_the_failure_is_in_the_report(self):
        self.allow_svc()
        path = os.path.join(self.repo, "report.json")
        code, _ = Planted.check(self, base_ref="HEAD", reports={"json": path})
        self.assertEqual(code, 1)
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        found = [r for r in doc["results"] if r["gate"] == "change_proof"]
        self.assertEqual([(r["file"], r["status"]) for r in found], [(RULE, "fail")])


class Representations(Project):
    """A change that only a variant can show is proven under that variant."""

    UPPER = 'flt-value:filter_break_glass.userIdentity.userName="BREAK-GLASS-"'

    def upper_value(self):
        self.edit_rule("userIdentity.userName|startswith: 'break-glass-'",
                       "userIdentity.userName|startswith: ['break-glass-', 'BREAK-GLASS-']")

    def upper_case(self):
        case = self.case("break-glass-login")
        case["name"] = "break-glass-upper"
        case["events"][0]["userIdentity"]["userName"] = "BREAK-GLASS-root"
        self.add_case(case)

    def test_a_letter_case_value_with_no_case_fails(self):
        self.upper_value()
        code, text, section = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn(f"FAIL  {RULE}: change not proven: {self.UPPER}", section)

    def test_a_case_proves_it_as_cs_like_only(self):
        # By default LIKE folds letter case: the rule without the value filters the
        # case too. A LIKE that does not fold tells the two apart.
        self.upper_value()
        self.upper_case()
        code, text, section = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn(f"ok    {RULE}: {self.UPPER}: proven by the filtered case "
                      "'break-glass-upper', as cs_like (LIKE does not fold letter case)", section)

    def test_the_default_representation_is_named_by_no_suffix(self):
        self.allow_svc()
        case = self.case("break-glass-login")
        case["name"] = "service-login"
        case["events"][0]["userIdentity"]["userName"] = "svc-backup"
        self.add_case(case)
        _, _, section = self.check()
        line = next(l for l in section.splitlines() if l.startswith("ok "))
        self.assertTrue(line.endswith("proven by the filtered case 'service-login'"), line)

    def test_a_variant_that_does_not_run_is_named(self):
        from unittest import mock
        from detproof import mutants
        from detproof.gates import variants

        def without_cs_like():
            ctx = variants.Context()
            ctx.variants = [v for v in ctx.variants if v != "cs_like"]
            return ctx, {"cs_like": "it is not in force: planted"}

        self.upper_value()
        self.upper_case()
        with mock.patch.object(mutants, "context", without_cs_like):
            code, text, section = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("NOT RUN: variant cs_like: it is not in force: planted. No change is "
                      "judged under it.", section)
        self.assertIn(f"FAIL  {RULE}: change not proven: {self.UPPER}", section)


class Shared(Planted):
    """The shared store gives the hits of the variants gate, and an undo pays only
    for the items that it changes."""

    RECORDS = [
        {"verb": "create", "user": {"name": "alice", "groups": ["admins", "dev"]}},
        {"verb": "Create", "user": {"name": "bob", "groups": ["dev"]}},
        {"verb": "create", "user": {"name": "carol", "groups": []}},
        {"verb": "delete", "user": {"name": "dave"},
         "rules": [{"verbs": ["*"], "apiGroups": [""]}]},
        {"verb": "create", "user": {"name": "erin", "groups": ["x\"admins\"y"]}},
    ]
    DETECTIONS = [
        {"s": {"verb": "create", "user.groups|contains": '"admins"'}, "condition": "s"},
        {"s": {"verb|startswith": "CRE"}, "f": {"user.groups|re": "^dev$"},
         "condition": "s and not f"},
        {"s": {"user.groups|contains": '"admins", "dev"'},
         "t": {"rules|re": '\\"verbs\\":\\s*\\[[^\\]]*\\],\\s*\\"apiGroups\\"'},
         "condition": "s or t"},
        {"s": {"user.groups": None}, "t": {"user.name|endswith": "E"}, "condition": "1 of them"},
    ]

    def rule(self, detection):
        from detproof import explain
        return explain.from_docs([{"title": "t", "logsource": {"product": "made-up"},
                                   "detection": copy.deepcopy(detection)}])

    def test_the_shared_run_gives_the_hits_of_the_variants_gate(self):
        from detproof import mutants
        from detproof.gates import variants
        ctx = variants.Context()
        differs = set()
        for detection in self.DETECTIONS:
            rule = self.rule(detection)
            plain = variants.Run(rule, rule.sql, self.RECORDS, ctx)
            store = mutants.Store(self.RECORDS, ctx)
            shared = mutants.SharedRun(rule, rule.sql, store)
            self.assertEqual(shared.hits, plain.hits)
            for variant in ctx.variants:
                self.assertEqual(shared.variant_hits(variant), plain.variant_hits(variant),
                                 (detection, variant))
                if plain.variant_hits(variant) != plain.hits:
                    differs.add(variant)
        # The records tell each variant of the records and of LIKE apart from the default.
        self.assertLessEqual({"compact", "sorted", "multi", "cs_like"}, differs)

    def test_an_undo_pays_only_for_the_item_that_it_changes(self):
        from detproof import mutants
        from detproof.gates import variants
        ctx = variants.Context()
        head = self.rule({"s": {"verb": "create", "user.groups|contains": "admins"},
                          "condition": "s"})
        undo = self.rule({"s": {"verb": "create", "user.groups|contains": "dev"},
                          "condition": "s"})
        store = mutants.Store(self.RECORDS, ctx)
        mutants.SharedRun(head, head.sql, store).variant_hits("multi")
        paid = store.computed
        mutants.SharedRun(undo, undo.sql, store).variant_hits("multi")
        # Two inputs (the default records and the rows of the elements), one changed item.
        self.assertEqual(store.computed - paid, 2)

    def test_a_set_that_one_representation_cannot_judge_is_skipped_there(self):
        from detproof import mutants
        from detproof.gates import variants
        ctx = variants.Context()
        rule = self.rule({"s": {"user.groups|neq": "dev"}, "condition": "s"})
        evidence = mutants.Evidence("case", "c", "positive", self.RECORDS)
        verdicts = mutants.Verdicts(rule, rule.sql, evidence, ctx, mutants.LazyStore(evidence, ctx))
        self.assertIsNone(verdicts.get("multi"))
        self.assertIsNotNone(verdicts.get("default"))
        self.assertIsNotNone(verdicts.get("cs_like"))

"""The project loader, `detproof check` and `detproof paths`, on planted projects."""

import os
import shutil
import tempfile
import unittest
from unittest import mock

from detproof import cli, project
from detproof.project import loader

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "examples", "cloud-minimal")
STEM = "console_login_without_mfa"


class Planted(unittest.TestCase):
    """A copy of the example project that a test changes."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.root = os.path.join(os.path.realpath(self._dir.name), "project")
        shutil.copytree(EXAMPLE, self.root)
        self.config = os.path.join(self.root, "detproof.toml")

    def write(self, relative, text):
        path = os.path.join(self.root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def refused(self, reason):
        with self.assertRaises(project.ProjectError) as raised:
            project.load(self.config)
        self.assertIn(reason, str(raised.exception))
        self.assertEqual(cli.check(self.config, out=lambda line: None), 2)

    def check(self):
        lines = []
        return cli.check(self.config, out=lines.append), "\n".join(lines)


class Load(Planted):
    def test_the_example(self):
        loaded = project.load(self.config)
        self.assertEqual([loaded.relative(r.path) for r in loaded.rules],
                         [f"rules/{STEM}.yml"])
        rule = loaded.rules[0]
        self.assertTrue(rule.has_cases)
        self.assertEqual(rule.proof["budget"], {"max_hits": 0, "mode": "enforce"})
        self.assertEqual(len(rule.proof["evidence"]), 1)
        self.assertEqual(loaded.gates, {"cases": True, "sufficiency": True, "evidence": True,
                                        "benign": True, "regex_lint": True, "variants": True,
                                        "null_safety": True})
        self.assertEqual(loaded.orphans, ())

    def test_paths_are_relative_to_the_config_not_the_working_directory(self):
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        os.chdir(self._dir.name)
        loaded = project.load(os.path.join("project", "detproof.toml"))
        self.assertEqual(loaded.paths(), ["benign/aws-console-day.jsonl",
                                          "benign/aws-console-day.slice.yml",
                                          "benign/scores.json", "detproof.toml", f"evidence/{STEM}/attack.json",
                                          f"evidence/{STEM}/benign.json",
                                          f"rules/{STEM}.cases.jsonl",
                                          f"rules/{STEM}.proof.yml", f"rules/{STEM}.yml"])

    def test_a_proof_sidecar_is_no_rule(self):
        self.write("detproof.toml", 'rules = ["rules/**/*.yml"]\n')
        self.assertEqual(len(project.load(self.config).rules), 1)

    def test_a_recursive_pattern_finds_nested_rules(self):
        shutil.copy(os.path.join(self.root, "rules", f"{STEM}.yml"),
                    self.write("rules/deep/er/other.yml", ""))
        self.write("detproof.toml", 'rules = ["rules/**/*.yml"]\n')
        loaded = project.load(self.config)
        self.assertEqual([loaded.relative(r.path) for r in loaded.rules],
                         [f"rules/{STEM}.yml", "rules/deep/er/other.yml"])

    def test_no_config(self):
        os.remove(self.config)
        self.refused("no such config file")

    def test_a_config_that_is_not_toml(self):
        self.write("detproof.toml", "rules = [\n")
        self.refused("not TOML")

    def test_a_config_that_does_not_fit_the_schema(self):
        self.write("detproof.toml", "")
        self.refused("'rules' is a required property")
        self.write("detproof.toml", 'rules = ["rules/*.yml"]\nrulez = 1\n')
        self.refused("rulez")
        self.write("detproof.toml", 'rules = ["rules/*.yml"]\n[gates]\ncases = "yes"\n')
        self.refused("gates/cases")

    def test_a_pattern_that_matches_nothing(self):
        self.write("detproof.toml", 'rules = ["rules/*.yml", "nothing/*.yml"]\n')
        self.refused("'nothing/*.yml' matches no rule file")

    def test_a_pattern_that_leaves_the_root(self):
        self.write("detproof.toml", 'rules = ["../project/rules/*.yml"]\n')
        self.refused("leaves the directory of the config file")

    def test_a_pattern_that_matches_another_kind_of_file(self):
        self.write("detproof.toml", 'rules = ["rules/*"]\n')
        self.refused("matches a file that is not *.yml")

    def test_a_gate_that_is_on_and_not_implemented(self):
        self.write("detproof.toml", 'rules = ["rules/*.yml"]\n[gates]\nregex_lint = true\n')
        with mock.patch.object(loader, "IMPLEMENTED", ("cases", "sufficiency")):
            self.refused("regex_lint are on, and this version does not implement them")

    def test_a_proof_sidecar_that_does_not_fit_the_schema(self):
        self.write(f"rules/{STEM}.proof.yml", "budget:\n  max_hits: -1\n")
        self.refused("budget/max_hits")
        self.write(f"rules/{STEM}.proof.yml", "evidence:\n  - attack: a.json\n")
        self.refused("'benign' is a required property")
        self.write(f"rules/{STEM}.proof.yml", "budget: [\n")
        self.refused("not YAML")


class Check(Planted):
    def test_the_example_passes(self):
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn(f"ok    rules/{STEM}.yml :: positive", text)
        self.assertIn("PASSED: cases, sufficiency, evidence, benign, regex_lint, variants, null_safety", text)
        self.assertNotIn("Gates not run", text)

    def test_a_failing_case_fails_the_check(self):
        path = os.path.join(self.root, "rules", f"{STEM}.cases.jsonl")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.write(f"rules/{STEM}.cases.jsonl", text.replace('"MFAUsed": "Yes"', '"MFAUsed": "No"'))
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn("expected no match, but the rule fires", text)
        self.assertIn("FAILED: cases, sufficiency", text)

    def test_a_sidecar_without_its_rule_fails_the_check(self):
        self.write("rules/renamed_rule.cases.jsonl", "")
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn("ERROR rules/renamed_rule.cases.jsonl: a sidecar with no rule file", text)

    def test_a_gate_turned_off_is_reported(self):
        self.write("detproof.toml", 'rules = ["rules/*.yml"]\n[gates]\ncases = false\nsufficiency = false\n'
                                    'evidence = false\nregex_lint = false\nvariants = false\nnull_safety = false\n')
        code, text = self.check()
        self.assertEqual(code, 0)
        self.assertIn("Gates not run: cases, sufficiency, evidence, benign (the config names no "
                      "benign_corpus), regex_lint, variants, null_safety", text)
        self.assertIn("PASSED: no gate is on", text)

    def test_paths(self):
        lines = []
        self.assertEqual(cli.paths(self.config, out=lines.append), 0)
        self.assertIn("detproof.toml", lines)
        self.assertEqual(len(lines), 9)


class Schemas(unittest.TestCase):
    def test_each_schema_ships_with_the_package(self):
        for name in ("config", "cases", "proof"):
            self.assertEqual(project.schema(name)["$id"], f"{name}.schema.json")

    def test_the_gates_of_the_schema_are_the_gates_of_the_loader(self):
        self.assertEqual(tuple(project.schema("config")["properties"]["gates"]["properties"]),
                         project.GATES)


if __name__ == "__main__":
    unittest.main()

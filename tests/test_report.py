"""The JSON, JUnit and SARIF reports of `detproof check` hold what the text prints."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from xml.etree import ElementTree

from detproof import cli, report

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "examples", "cloud-minimal")
STEM = "console_login_without_mfa"
RULE = f"rules/{STEM}.yml"


class Planted(unittest.TestCase):
    """A copy of the example project that a test changes, and a folder for reports."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.top = os.path.realpath(self._dir.name)
        self.root = os.path.join(self.top, "detections")
        shutil.copytree(EXAMPLE, self.root)
        self.config = os.path.join(self.root, "detproof.toml")

    def edit(self, relative, old, new):
        path = os.path.join(self.root, relative)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn(old, text)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace(old, new))

    def break_two_gates(self):
        """A case that fails, and a pattern outside the portable subset."""
        self.edit(f"rules/{STEM}.cases.jsonl", '"MFAUsed": "Yes"', '"MFAUsed": "No"')
        self.edit(RULE, "eventName: ConsoleLogin", "eventName|re: '^Console(?:Login)$'")

    def run_check(self, *kinds):
        paths = {kind: os.path.join(self.top, f"report.{kind}") for kind in kinds}
        lines = []
        code = cli.check(self.config, out=lines.append, reports=paths)
        texts = {}
        for kind, path in paths.items():
            with open(path, encoding="utf-8") as fh:
                texts[kind] = fh.read()
        return code, "\n".join(lines), texts


class Json(Planted):
    def test_a_run_that_passes(self):
        code, text, texts = self.run_check("json")
        doc = json.loads(texts["json"])
        self.assertEqual(code, 0, text)
        self.assertEqual(doc["schema"], 1)
        self.assertTrue(doc["passed"])
        self.assertEqual(doc["failed"], [])
        self.assertEqual(doc["gates"], {gate: "passed" for gate in (
            "cases", "sufficiency", "evidence", "benign", "regex_lint", "variants", "null_safety")})
        self.assertEqual(doc["gates_not_run"], [])
        self.assertEqual(doc["counts"], {"pass": 7, "warn": 0, "fail": 0, "skip": 0})
        self.assertEqual({r["file"] for r in doc["results"]}, {RULE})
        self.assertTrue(all(r["findings"] == [] for r in doc["results"]))

    def test_each_failure_of_the_text_is_a_finding(self):
        self.break_two_gates()
        code, text, texts = self.run_check("json")
        doc = json.loads(texts["json"])
        self.assertEqual(code, 1)
        self.assertFalse(doc["passed"])
        self.assertIn("FAILED: " + ", ".join(doc["failed"]), text)
        self.assertEqual(doc["gates"]["cases"], "failed")
        self.assertEqual(doc["gates"]["regex_lint"], "failed")
        by_gate = {r["gate"]: r for r in doc["results"]}
        self.assertEqual(by_gate["cases"]["status"], "fail")
        self.assertEqual(by_gate["cases"]["findings"][0]["check"], "case")
        self.assertIn("near-miss case 'login-with-mfa'", by_gate["cases"]["findings"][0]["message"])
        lint = by_gate["regex_lint"]["findings"]
        self.assertEqual([f["check"] for f in lint], ["portable"])
        self.assertIn("non-capturing group (?:", lint[0]["message"])
        for r in doc["results"]:
            for f in r["findings"]:
                self.assertIn(f["message"].split(": ", 1)[-1][:40], text)

    def test_a_warning_a_skip_and_a_gate_that_is_off(self):
        self.edit("detproof.toml", "regex_lint = true", "regex_lint = false")
        os.remove(os.path.join(self.root, "rules", f"{STEM}.proof.yml"))
        with open(os.path.join(self.root, "rules", f"{STEM}.proof.yml"), "w",
                  encoding="utf-8") as fh:
            fh.write("budget:\n  unscored: planted\n  owner: o\n  expires: 2999-01-01\n")
        code, text, texts = self.run_check("json")
        doc = json.loads(texts["json"])
        by_gate = {r["gate"]: r for r in doc["results"]}
        self.assertEqual(doc["gates_not_run"], ["regex_lint"])
        self.assertNotIn("regex_lint", by_gate)
        self.assertEqual(by_gate["evidence"]["status"], "skip")
        self.assertEqual(by_gate["benign"]["status"], "warn")
        self.assertEqual(by_gate["benign"]["findings"][0]["level"], "warn")

    def test_a_sidecar_without_its_rule_is_a_project_result(self):
        with open(os.path.join(self.root, "rules", "renamed.cases.jsonl"), "w") as fh:
            fh.write("")
        code, _, texts = self.run_check("json")
        doc = json.loads(texts["json"])
        self.assertEqual(code, 1)
        self.assertEqual(doc["results"][0], {
            "gate": "project", "file": "rules/renamed.cases.jsonl", "status": "fail",
            "findings": [{"level": "fail", "check": "orphan",
                          "message": "a sidecar with no rule file beside it"}]})
        self.assertEqual(doc["failed"][0], "project")

    def test_a_corpus_that_cannot_be_loaded_is_a_result_on_the_config(self):
        shutil.rmtree(os.path.join(self.root, "benign"))
        code, _, texts = self.run_check("json")
        row = [r for r in json.loads(texts["json"])["results"] if r["gate"] == "benign"]
        self.assertEqual(code, 1)
        self.assertEqual((row[0]["file"], row[0]["findings"][0]["check"]),
                         ("detproof.toml", "corpus"))


class Junit(Planted):
    def test_a_suite_for_each_gate_and_a_case_for_each_rule(self):
        self.break_two_gates()
        _, _, texts = self.run_check("junit")
        root = ElementTree.fromstring(texts["junit"])
        self.assertEqual(root.tag, "testsuites")
        self.assertEqual([s.get("name") for s in root],
                         ["cases", "sufficiency", "evidence", "benign", "regex_lint", "variants",
                          "null_safety"])
        self.assertEqual(root.get("tests"), "7")
        self.assertEqual(int(root.get("failures")),
                         sum(int(s.get("failures")) for s in root))
        lint = root.find("testsuite[@name='regex_lint']/testcase")
        self.assertEqual((lint.get("name"), lint.get("classname")),
                         (RULE, "detproof.regex_lint"))
        failure = lint.find("failure")
        self.assertEqual(failure.get("type"), "portable")
        self.assertIn("FAIL portable: detection.selection.eventName|re", failure.text)

    def test_a_passing_run_has_no_failure(self):
        _, _, texts = self.run_check("junit")
        root = ElementTree.fromstring(texts["junit"])
        self.assertEqual(root.get("failures"), "0")
        self.assertIsNone(root.find(".//failure"))

    def test_a_warning_is_output_and_a_skip_is_skipped(self):
        doc = report.document([
            report.result("benign", "rules/a.yml", warnings=[("budget", "soon")]),
            report.result("evidence", "rules/a.yml", skip=True)], ["benign", "evidence"], [], [])
        root = ElementTree.fromstring(report.to_junit(doc))
        self.assertEqual(root.find(".//system-out").text, "warn budget: soon")
        self.assertIsNotNone(root.find("testsuite[@name='evidence']/testcase/skipped"))
        self.assertEqual(root.get("skipped"), "1")

    def test_a_control_character_does_not_break_the_xml(self):
        doc = report.document([report.result("cases", "rules/a.yml", [("case", "a\x00b\x1bc")])],
                              ["cases"], ["cases"], [])
        root = ElementTree.fromstring(report.to_junit(doc))
        self.assertIn("a�b�c", root.find(".//failure").text)


class Sarif(Planted):
    def test_a_result_for_each_finding_with_the_path_in_the_repository(self):
        self.break_two_gates()
        subprocess.run(["git", "-C", self.top, "init", "-q"], check=True, capture_output=True)
        _, _, texts = self.run_check("sarif", "json")
        sarif = json.loads(texts["sarif"])
        doc = json.loads(texts["json"])
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "detproof")
        self.assertEqual(len(run["results"]), sum(len(r["findings"]) for r in doc["results"]))
        ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
        self.assertIn("regex_lint/portable", ids)
        self.assertIn("cases/case", ids)
        for row in run["results"]:
            self.assertEqual(ids[row["ruleIndex"]], row["ruleId"])
            self.assertEqual(row["level"], "error")
            location = row["locations"][0]["physicalLocation"]
            self.assertEqual(location["artifactLocation"]["uri"], "detections/" + RULE)
            self.assertEqual(location["region"], {"startLine": 1})

    def test_a_warning_has_the_level_warning_and_a_passing_run_has_no_result(self):
        doc = report.document([report.result("benign", "rules/a.yml",
                                             warnings=[("budget", "soon")])], ["benign"], [], [])
        row = json.loads(report.to_sarif(doc))["runs"][0]["results"][0]
        self.assertEqual((row["level"], row["message"]["text"]), ("warning", "soon"))
        _, _, texts = self.run_check("sarif")
        self.assertEqual(json.loads(texts["sarif"])["runs"][0]["results"], [])


class Cli(Planted):
    def test_main_writes_each_report_that_it_is_given(self):
        paths = {kind: os.path.join(self.top, f"out.{kind}") for kind in ("json", "junit", "sarif")}
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["check", "--config", self.config, "--report-json", paths["json"],
                             "--report-junit", paths["junit"], "--report-sarif", paths["sarif"]])
        self.assertEqual(code, 0)
        for path in paths.values():
            self.assertTrue(os.path.getsize(path) > 0)

    def test_no_report_without_the_option(self):
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(["check", "--config", self.config])
        self.assertEqual(os.listdir(self.top), ["detections"])

    def test_a_report_that_cannot_be_written_exits_2(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = cli.check(self.config, out=lambda line: None,
                             reports={"json": os.path.join(self.top, "no", "such", "r.json")})
        self.assertEqual(code, 2)
        self.assertIn("the json report cannot be written", err.getvalue())


if __name__ == "__main__":
    unittest.main()

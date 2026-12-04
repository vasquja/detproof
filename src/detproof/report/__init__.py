"""
Reports of a `detproof check` run for other tools.

The text that `detproof check` prints is for a person. A report holds the same
results in a format that a tool reads:

  JSON    one document with each result. Its shape is stable within `schema` 1.
  JUnit   XML that CI systems show as test results: one test suite for each gate,
          one test case for each rule.
  SARIF   2.1.0, the format of code scanning: one result for each failure and each
          warning, on the rule file. GitHub shows them on the pull request.

A RESULT is what one gate found for one file:

  gate      the gate, or `project` for a problem of the project itself
  file      the file, relative to the project root (a rule file, as a rule)
  status    pass, warn, fail, or skip (the gate had nothing to check for the file)
  findings  [{level: fail|warn, check, message}]

A report writes nothing that the text does not print.
"""

import json
import subprocess
from xml.etree import ElementTree

from .. import __version__

SCHEMA = 1
HELP = "https://github.com/vasquja/detproof/blob/main/docs/definition-of-done.md"


def result(gate, file, failures=(), warnings=(), skip=False):
    """One result. `failures` and `warnings` are (check, message) pairs."""
    findings = [{"level": "fail", "check": c, "message": m} for c, m in failures] \
        + [{"level": "warn", "check": c, "message": m} for c, m in warnings]
    status = "fail" if failures else "warn" if warnings else "skip" if skip else "pass"
    return {"gate": gate, "file": file, "status": status, "findings": findings}


def document(results, gates, failed, not_run):
    """The JSON report as a dict. `gates` are the gates that ran, `failed` the names
    that the FAILED line prints, `not_run` the gates that are off."""
    return {
        "schema": SCHEMA,
        "detproof": __version__,
        "passed": not failed,
        "gates": {g: ("failed" if g in failed else "passed") for g in gates},
        "gates_not_run": list(not_run),
        "failed": list(failed),
        "counts": {s: sum(1 for r in results if r["status"] == s)
                   for s in ("pass", "warn", "fail", "skip")},
        "results": results,
    }


def to_json(doc):
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def _clean(text):
    """Text that XML 1.0 can hold: control characters become U+FFFD."""
    return "".join(c if c in "\t\n\r" or ord(c) >= 0x20 else "�" for c in str(text))


def to_junit(doc):
    """JUnit XML: a test suite for each gate, a test case for each result."""
    root = ElementTree.Element("testsuites", name="detproof")
    suites = {}
    for r in doc["results"]:
        suites.setdefault(r["gate"], []).append(r)
    total = failures = skipped = 0
    for gate, rows in suites.items():
        suite = ElementTree.SubElement(
            root, "testsuite", name=gate, tests=str(len(rows)),
            failures=str(sum(1 for r in rows if r["status"] == "fail")), errors="0",
            skipped=str(sum(1 for r in rows if r["status"] == "skip")))
        for r in rows:
            case = ElementTree.SubElement(suite, "testcase", classname=f"detproof.{gate}",
                                          name=r["file"], file=r["file"])
            fails = [f for f in r["findings"] if f["level"] == "fail"]
            warns = [f for f in r["findings"] if f["level"] == "warn"]
            if fails:
                node = ElementTree.SubElement(
                    case, "failure", type=fails[0]["check"],
                    message=_clean(f"{len(fails)} check(s) fail: "
                                   + ", ".join(dict.fromkeys(f["check"] for f in fails))))
                node.text = _clean("\n".join(f"FAIL {f['check']}: {f['message']}"
                                             for f in fails))
            elif r["status"] == "skip":
                ElementTree.SubElement(case, "skipped")
            if warns:
                ElementTree.SubElement(case, "system-out").text = _clean(
                    "\n".join(f"warn {f['check']}: {f['message']}" for f in warns))
        total += len(rows)
        failures += int(suite.get("failures"))
        skipped += int(suite.get("skipped"))
    root.set("tests", str(total))
    root.set("failures", str(failures))
    root.set("errors", "0")
    root.set("skipped", str(skipped))
    ElementTree.indent(root)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' \
        + ElementTree.tostring(root, encoding="unicode") + "\n"


def repository_prefix(root):
    """The path of the project root in its git repository, with a slash at the end
    ("" at the top, or when the root is in no repository). Code scanning wants
    paths from the top of the repository."""
    try:
        shown = subprocess.run(["git", "-C", root, "rev-parse", "--show-prefix"],
                               capture_output=True, text=True, check=False)
    except OSError:
        return ""
    return shown.stdout.strip() if shown.returncode == 0 else ""


def to_sarif(doc, prefix=""):
    """SARIF 2.1.0: a result for each failure (error) and each warning."""
    rules, results = {}, []
    for r in doc["results"]:
        for f in r["findings"]:
            rule_id = f"{r['gate']}/{f['check']}"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": "".join(w.capitalize() for w in
                                    rule_id.replace("/", "_").split("_")),
                    "shortDescription": {
                        "text": f"The check `{f['check']}` of the {r['gate']} gate"},
                    "helpUri": HELP,
                }
            results.append({
                "ruleId": rule_id,
                "ruleIndex": list(rules).index(rule_id),
                "level": "error" if f["level"] == "fail" else "warning",
                "message": {"text": f["message"]},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": prefix + r["file"]},
                    "region": {"startLine": 1}}}],
            })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "detproof", "version": __version__,
                                "informationUri": "https://github.com/vasquja/detproof",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def write(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)

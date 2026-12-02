"""The regex lint gate: each planted pattern outside the portable subset is refused."""

import os
import shutil
import tempfile
import unittest

from detproof import cli
from detproof.gates import regex_lint

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "examples", "cloud-minimal")

RULE = """title: Shell reads a key file
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: EXECVE
    {key}: {value}
  condition: selection
"""

# pattern, a part of the finding
REFUSED = [
    (r"cat(?=\s)", "lookahead (?="),
    (r"(?<=x)cat", "lookbehind (?<="),
    (r"(?<!x)cat", "negative lookbehind (?<!"),
    (r"(?:cat|tac)", "non-capturing group (?:"),
    (r"(?P<tool>cat)", "named group (?P<"),
    (r"(?i)cat", "inline flags (?i)"),
    (r"(cat)\1", "backreference or octal escape \\1"),
    (r"\bcat\b", "word boundary \\b"),
    (r"id_\d+", "shorthand \\d"),
    (r"\w+\.pem", "shorthand \\w"),
    (r"cat\tkey", "character escape \\t"),
    (r"\x41", "hex escape \\x"),
    (r"\p{Lu}", "Unicode class \\p{..}"),
    (r"cat.*?key", "lazy quantifier *?"),
    (r"cat.++key", "possessive quantifier ++"),
    (r"a{2}{3}", "repeated quantifier {3}"),
    (r"a{2000}", "repetition count 2000 > 1000"),
    ('say "key"', 'bare " (a Lucene operator'),
    (r"user@host", "bare @ (a Lucene operator"),
    (r"a<b", "bare < (Lucene interval operator"),
    (r"a\<b", "escape \\< (a word boundary in KQL"),
    (r"a{b", "bare { (write \\{)"),
    (r"a}b", "bare } (write \\})"),
    (r"a]b", "bare ] (write \\])"),
    (r"a^b", "^ not at the start"),
    (r"a$b", "$ not at the end"),
    (r"[[:alpha:]]+", "[ inside a class"),
    (r"[-a]", "bare - at the start or end of a class"),
    (r"[a-]", "bare - at the start or end of a class"),
    (r"[a&&b]", "class set operator &&"),
    (r"[\d]", "shorthand \\d (write [0-9]: Python and KQL read \\d as any Unicode digit) in a class"),
    ("a\tb", "raw control character U+0009"),
    ("[a\tb]", "raw control character U+0009 in a class"),
    ("a" * 1001, "the pattern has 1001 characters"),
    ("cat\\", "trailing backslash"),
    (r"[abc", "unterminated class ["),
    (r"(cat", "does not compile with Python re"),
]

ALLOWED = [
    r"^cat\s+/etc/[a-z]+\.pem$",
    r"(cat|tac)\s\S+",
    r"[^A-Za-z0-9_]key[0-9]{1,3}",
    r"a\{b\}\[c\]\"d\#e\@f\&g\~",
    r"[<]script[>]",
    r"x{2,}y{3}z?",
    r"[a\-z]+",
    r"café".encode().decode("unicode_escape"),
]


def texts(pattern, submods=(), re2mod=None):
    return [text for _, text in regex_lint.check_value(pattern, list(submods), re2mod)]


class Subset(unittest.TestCase):
    def test_each_planted_construct_is_refused(self):
        for pattern, part in REFUSED:
            with self.subTest(pattern=pattern[:30]):
                found = texts(pattern)
                self.assertTrue(any(part in text for text in found), (part, found))

    def test_the_portable_subset_passes(self):
        for pattern in ALLOWED:
            with self.subTest(pattern=pattern):
                self.assertEqual(texts(pattern, ["i"]), [])

    def test_a_finding_names_the_offset_and_the_place(self):
        self.assertEqual(texts(r"find /etc -name id_\d+"),
                         ["shorthand \\d (write [0-9]: Python and KQL read \\d as any Unicode "
                          "digit) at offset 19: ...tc -name id_\\d+..."])

    def test_only_the_sub_modifiers_i_and_s_are_portable(self):
        self.assertEqual(texts("cat", ["i", "s"]), [])
        found = texts("cat", ["m"])
        self.assertEqual(len(found), 1)
        self.assertIn("sub-modifier |m", found[0])

    def test_a_pattern_of_the_limit_passes(self):
        self.assertEqual(texts("a" * 1000), [])
        self.assertEqual(texts("a{1000}"), [])


class Values(unittest.TestCase):
    def found(self, doc):
        return list(regex_lint.iter_re_values(doc, ""))

    def test_each_re_value_is_found(self):
        doc = {"detection": {
            "selection": {"a|re": "x", "b|re|i": ["y", "z"], "c|contains": "(?=no)"},
            "other": [{"d|re|i|s": "w"}],
            "condition": "selection or other"}}
        self.assertEqual(self.found(doc), [
            ("detection.selection.a|re", [], "x"),
            ("detection.selection.b|re|i[0]", ["i"], "y"),
            ("detection.selection.b|re|i[1]", ["i"], "z"),
            ("detection.other[0].d|re|i|s", ["i", "s"], "w")])

    def test_a_field_named_re_is_no_re_value(self):
        self.assertEqual(self.found({"detection": {"selection": {"re": "(?=x)"}}}), [])


class FakeRe2:
    """A stand-in for google-re2 that refuses one pattern."""

    class Options:
        pass

    seen = []

    @classmethod
    def compile(cls, pattern, options):
        cls.seen.append((pattern, options.case_sensitive, options.dot_nl))
        if pattern == "refused":
            raise ValueError("bad pattern")


class Gate(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.root = os.path.realpath(self._dir.name)

    def rule(self, name, key, value):
        path = os.path.join(self.root, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(RULE.format(key=key, value=value))
        return path

    def run_gate(self, paths, **kwargs):
        lines = []
        kwargs.setdefault("re2mod", None)
        code, results = regex_lint.run(paths, out=lines.append, name=os.path.basename, **kwargs)
        return code, "\n".join(lines), results

    def test_a_portable_rule_passes(self):
        path = self.rule("good.yml", "a0|re", r"'^cat\s+/etc/[a-z]+\.pem$'")
        plain = self.rule("plain.yml", "a0", "cat")
        code, text, _ = self.run_gate([path, plain])
        self.assertEqual(code, 0, text)
        self.assertIn("PASS  good.yml: 1 `re` value(s)", text)
        self.assertIn("PASS  plain.yml: no `re` value", text)
        self.assertIn("Each `re` value is portable (1 value(s) in 2 rule file(s), compiled with Python re only", text)

    def test_a_rule_outside_the_subset_fails(self):
        path = self.rule("bad.yml", "a0|re", r"'cat(?=\s)\d'")
        code, text, _ = self.run_gate([path])
        self.assertEqual(code, 1)
        self.assertIn("FAIL  bad.yml: 2 problem(s) in 1 `re` value(s)", text)
        self.assertIn("FAIL portable: detection.selection.a0|re: lookahead (?= at offset 3", text)
        self.assertIn("FAIL portable: detection.selection.a0|re: shorthand \\d", text)
        self.assertIn("1 of 1 rule file(s) hold a `re` value outside the portable subset", text)

    def test_a_pattern_that_does_not_compile_fails(self):
        path = self.rule("bad.yml", "a0|re", "'(cat'")
        code, text, _ = self.run_gate([path])
        self.assertEqual(code, 1)
        self.assertIn("FAIL compiles: detection.selection.a0|re: does not compile with Python re",
                      text)

    def test_a_value_that_is_no_text_fails(self):
        path = self.rule("bad.yml", "a0|re", "42")
        code, text, _ = self.run_gate([path])
        self.assertEqual(code, 1)
        self.assertIn("the value 42 is no text", text)

    def test_a_file_that_is_not_yaml_fails(self):
        path = os.path.join(self.root, "bad.yml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("detection: [\n")
        code, text, _ = self.run_gate([path])
        self.assertEqual(code, 1)
        self.assertIn("FAIL loads: the file is not YAML", text)

    def test_each_document_of_a_file_is_read(self):
        path = os.path.join(self.root, "two.yml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(RULE.format(key="a0|re", value="cat") + "---\n"
                     + RULE.format(key="a0|re", value=r"'\bcat'"))
        code, text, _ = self.run_gate([path])
        self.assertEqual(code, 1)
        self.assertIn("FAIL portable: document 2: detection.selection.a0|re: word boundary", text)

    def test_re2_compiles_each_pattern_with_the_sub_modifiers(self):
        FakeRe2.seen = []
        good = self.rule("good.yml", "a0|re|i|s", "cat")
        bad = self.rule("bad.yml", "a0|re", "refused")
        code, text, _ = self.run_gate([good, bad], re2mod=FakeRe2)
        self.assertEqual(code, 1)
        self.assertEqual(FakeRe2.seen, [("cat", False, True), ("refused", True, False)])
        self.assertIn("FAIL compiles: detection.selection.a0|re: does not compile with RE2", text)
        self.assertIn("compiled with Python re and RE2", text)

    def test_require_re2_fails_when_the_module_is_missing(self):
        path = self.rule("good.yml", "a0|re", "cat")
        code, text, _ = self.run_gate([path], require_re2=True)
        self.assertEqual(code, 1)
        self.assertIn("the re2 module is missing", text)
        code, text, _ = self.run_gate([path], require_re2=True, re2mod=FakeRe2)
        self.assertEqual(code, 0, text)


class Check(unittest.TestCase):
    """`detproof check` runs the gate on the rules of the project."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.root = os.path.join(os.path.realpath(self._dir.name), "project")
        shutil.copytree(EXAMPLE, self.root)
        self.config = os.path.join(self.root, "detproof.toml")

    def check(self):
        lines = []
        return cli.check(self.config, out=lines.append), "\n".join(lines)

    def plant(self):
        path = os.path.join(self.root, "rules", "console_login_without_mfa.yml")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("eventName: ConsoleLogin", text)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace("eventName: ConsoleLogin", "eventName|re: '^Console(?:Login)$'"))

    def test_the_example_passes(self):
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("== regex_lint (1 rule file(s))", text)

    def test_a_planted_pattern_fails_the_check(self):
        self.plant()
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn("non-capturing group (?:", text)
        self.assertIn("FAILED: regex_lint", text)

    def test_the_gate_can_be_turned_off(self):
        self.plant()
        with open(self.config, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("regex_lint = true", text)
        with open(self.config, "w", encoding="utf-8") as fh:
            fh.write(text.replace("regex_lint = true", "regex_lint = false"))
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("Gates not run: regex_lint", text)


if __name__ == "__main__":
    unittest.main()

"""
Load a detection project.

A project is a config file (`detproof.toml`) plus the files it points to. The config
says where the rule files are; everything that proves one rule is beside the rule:

  <stem>.yml           the Sigma rule
  <stem>.cases.jsonl   its test cases (schemas/cases.schema.json)
  <stem>.proof.yml     its evidence, budget, waivers and defects (schemas/proof.schema.json)

Each path of the config is relative to the config file. Nothing is read from the
location of this package or from the working directory.
"""

import datetime
import glob
import json
import os
import tomllib
from dataclasses import dataclass, field
from importlib import resources

import jsonschema
import yaml

CONFIG_NAME = "detproof.toml"
CASES_SUFFIX = ".cases.jsonl"
PROOF_SUFFIX = ".proof.yml"

# Each gate of the config schema, and the gates that this version implements.
GATES = ("cases", "sufficiency", "evidence", "benign", "regex_lint", "variants",
         "null_safety")
IMPLEMENTED = GATES


class ProjectError(Exception):
    """A project that cannot be loaded. The message names the file and the problem."""


def schema(name):
    """The JSON schema `name` (config, cases or proof) that ships with the package."""
    text = resources.files("detproof").joinpath("schemas", f"{name}.schema.json").read_text(
        encoding="utf-8")
    return json.loads(text)


def _problems(value, name):
    """The problems of `value` against the schema `name`, one text for each, sorted by
    their place in the value."""
    validator = jsonschema.Draft202012Validator(schema(name))
    errors = sorted(validator.iter_errors(value), key=lambda e: [str(p) for p in e.absolute_path])
    return [("/".join(str(p) for p in e.absolute_path) or "(top level)") + ": " + e.message
            for e in errors]


@dataclass(frozen=True)
class Rule:
    """One rule file and the sidecars beside it. `proof` is the parsed proof sidecar,
    or None when the rule has none."""

    path: str
    proof: dict | None = None

    @property
    def stem(self):
        return self.path[:-len(".yml")]

    @property
    def cases_path(self):
        return self.stem + CASES_SUFFIX

    @property
    def proof_path(self):
        return self.stem + PROOF_SUFFIX

    @property
    def has_cases(self):
        return os.path.isfile(self.cases_path)


@dataclass(frozen=True)
class Project:
    """A loaded project. `root` is the directory of the config file. `gates` maps each
    gate that is on to True. `orphans` are sidecars with no rule file beside them."""

    config_path: str
    root: str
    rules: tuple
    gates: dict
    benign_corpus: str | None = None
    benign_scores: str | None = None
    benign_noisier: str = "fail"
    sufficiency_ratchet: str = "fail"
    null_safety_untested: str = "list"
    retired_rules: tuple = ()
    change_proof: str = "fail"
    pipelines: tuple = ()
    surface_fields: tuple = ()
    emulation_names: tuple = ()
    environment_constants: tuple = ()
    require_re2: bool = False
    budget_expiry: str = "required"
    orphans: tuple = field(default=())

    def relative(self, path):
        """`path` relative to the project root, with forward slashes."""
        return os.path.relpath(path, self.root).replace(os.sep, "/")

    def paths(self):
        """Each file the gates read, relative to the root, sorted: the config, the rule
        files and the sidecars that exist."""
        out = {self.relative(self.config_path)}
        for rule in self.rules:
            out.add(self.relative(rule.path))
            if rule.has_cases:
                out.add(self.relative(rule.cases_path))
            if rule.proof is not None:
                out.add(self.relative(rule.proof_path))
                for entry in rule.proof.get("evidence", ()):
                    for which in ("attack", "benign"):
                        path = os.path.normpath(os.path.join(os.path.dirname(rule.path),
                                                             entry[which]))
                        if os.path.isfile(path):
                            out.add(self.relative(path))
        if self.benign_corpus:
            from ..gates import benign  # the gates import this module
            out.update(self.relative(p) for p in benign.corpus_paths(self.benign_corpus))
        if self.benign_scores and os.path.isfile(self.benign_scores):
            out.add(self.relative(self.benign_scores))
        return sorted(out)


def _is_sidecar(path):
    return path.endswith(PROOF_SUFFIX)


def _discover(root, patterns, config_path):
    """The rule files that the patterns match, sorted, as absolute paths. A proof
    sidecar ends in .yml too and is no rule. A pattern may not leave the root."""
    found = set()
    for pattern in patterns:
        if os.path.isabs(pattern) or ".." in pattern.replace("\\", "/").split("/"):
            raise ProjectError(f"{config_path}: the rules pattern {pattern!r} leaves the "
                               "directory of the config file")
        matches = glob.glob(os.path.join(root, pattern), recursive=True)
        files = [m for m in matches if os.path.isfile(m)]
        not_yml = [m for m in files if not m.endswith(".yml")]
        if not_yml:
            raise ProjectError(f"{config_path}: the rules pattern {pattern!r} matches a file "
                               "that is not *.yml: " + os.path.relpath(sorted(not_yml)[0], root))
        rules = [m for m in files if not _is_sidecar(m)]
        if not rules:
            raise ProjectError(f"{config_path}: the rules pattern {pattern!r} matches no rule "
                               "file")
        found.update(os.path.abspath(m) for m in rules)
    return sorted(found)


def _load_proof(path, budget_expiry="required"):
    try:
        with open(path, encoding="utf-8") as fh:
            proof = yaml.safe_load(fh)
    except (yaml.YAMLError, UnicodeDecodeError) as e:
        raise ProjectError(f"{path}: not YAML ({str(e).splitlines()[0]})") from None
    try:
        return check_proof(proof, budget_expiry)
    except ValueError as e:
        raise ProjectError(f"{path}: {e}") from None


def accepts(budget):
    """Does the budget accept something that a rule with no budget may not do: hits,
    hits that only warn, or no score? Such a budget is a decision of a person."""
    return bool(budget.get("max_hits", 0) > 0 or budget.get("mode") == "shadow"
                or budget.get("unscored"))


def check_proof(proof, budget_expiry="required"):
    """The parsed proof sidecar, checked against the schema; ValueError with the
    problems. YAML reads an unquoted `expires: 2027-01-31` as a date: it is kept as
    the text YYYY-MM-DD, and a text that is no date of the calendar is refused. A
    budget that accepts something needs a `why` (for hits), an `owner` and `expires`.
    With `budget_expiry` "optional" (the config key of that name) it may leave
    `expires` out."""
    if proof is None:
        proof = {}
    if isinstance(proof, dict) and isinstance(proof.get("waivers"), list):
        for waiver in proof["waivers"]:
            if isinstance(waiver, dict) and type(waiver.get("expires")) is datetime.date:
                waiver["expires"] = waiver["expires"].isoformat()
    if isinstance(proof, dict) and isinstance(proof.get("budget"), dict) \
            and type(proof["budget"].get("expires")) is datetime.date:
        proof["budget"]["expires"] = proof["budget"]["expires"].isoformat()
    problems = _problems(proof, "proof")
    if not problems:
        for n, waiver in enumerate(proof.get("waivers", ())):
            try:
                datetime.date.fromisoformat(waiver["expires"])
            except ValueError:
                problems.append(f"waivers/{n}/expires: {waiver['expires']!r} is no date of "
                                "the calendar")
        budget = proof.get("budget") or {}
        if (budget.get("max_hits", 0) > 0 or budget.get("mode") == "shadow") \
                and not budget.get("why"):
            problems.append("budget: a budget above 0 hits or in shadow mode needs a `why`: "
                            "the reason this noise is accepted")
        if accepts(budget):
            needed = ("owner",) if budget_expiry == "optional" else ("owner", "expires")
            missing = [k for k in needed if not budget.get(k)]
            if missing:
                problems.append(
                    "budget: a budget above 0 hits, in shadow mode or with `unscored` is a "
                    "decision of a person, so it needs "
                    + " and ".join(f"`{k}`" for k in missing) + ": "
                    + ("who accepted it" if needed == ("owner",) else
                       "who accepted it, and the last day (YYYY-MM-DD) on which it holds "
                       "before that person reviews it (to make the date optional, set "
                       '`budget_expiry = "optional"` in the config)'))
        if budget.get("expires"):
            try:
                datetime.date.fromisoformat(budget["expires"])
            except ValueError:
                problems.append(f"budget/expires: {budget['expires']!r} is no date of the "
                                "calendar")
    if problems:
        raise ValueError("; ".join(problems))
    return proof


def _orphans(rule_paths):
    """Sidecars in the directories of the rules that have no rule file beside them."""
    rules, out = set(rule_paths), []
    for directory in sorted({os.path.dirname(p) for p in rule_paths}):
        for name in sorted(os.listdir(directory)):
            for suffix in (CASES_SUFFIX, PROOF_SUFFIX):
                if name.endswith(suffix):
                    rule = os.path.join(directory, name[:-len(suffix)] + ".yml")
                    if rule not in rules:
                        out.append(os.path.join(directory, name))
    return out


def load(config_path=CONFIG_NAME):
    """Load the project of a config file. Raises ProjectError with the file and the
    problem: no config, a config that is not TOML or does not fit the schema, a rules
    pattern that matches nothing, a gate that is on and not implemented, a proof
    sidecar that does not fit the schema."""
    config_path = os.path.abspath(config_path)
    try:
        with open(config_path, "rb") as fh:
            config = tomllib.load(fh)
    except FileNotFoundError:
        raise ProjectError(f"{config_path}: no such config file") from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ProjectError(f"{config_path}: not TOML ({e})") from None
    problems = _problems(config, "config")
    if problems:
        raise ProjectError(f"{config_path}: " + "; ".join(problems))
    asked = config.get("gates", {})
    missing = [g for g in GATES if asked.get(g) is True and g not in IMPLEMENTED]
    if missing:
        raise ProjectError(f"{config_path}: the gate(s) {', '.join(missing)} are on, and this "
                           "version does not implement them (implemented: "
                           + ", ".join(IMPLEMENTED) + ")")
    gates = {g: True for g in IMPLEMENTED if asked.get(g, True)}
    # The benign gate needs a corpus: with none it is off, and asking for it is an error.
    if not config.get("benign_corpus"):
        if asked.get("benign") is True:
            raise ProjectError(f"{config_path}: the gate benign is on, and the config names "
                               "no `benign_corpus` folder")
        gates.pop("benign", None)
    scores = config.get("benign_scores")
    if scores:
        if not config.get("benign_corpus"):
            raise ProjectError(f"{config_path}: `benign_scores` is set, and the config names "
                               "no `benign_corpus` folder to score the rules on")
        if os.path.isabs(scores) or ".." in scores.replace("\\", "/").split("/"):
            raise ProjectError(f"{config_path}: the `benign_scores` file {scores!r} leaves "
                               "the directory of the config file")
    root = os.path.dirname(config_path)
    rule_paths = _discover(root, config["rules"], config_path)
    rules = []
    budget_expiry = config.get("budget_expiry", "required")
    for path in rule_paths:
        proof_path = path[:-len(".yml")] + PROOF_SUFFIX
        rules.append(Rule(path, _load_proof(proof_path, budget_expiry)
                          if os.path.isfile(proof_path) else None))
    corpus = config.get("benign_corpus")
    return Project(config_path=config_path, root=root, rules=tuple(rules), gates=gates,
                   benign_corpus=os.path.join(root, corpus) if corpus else None,
                   benign_scores=os.path.join(root, scores) if scores else None,
                   benign_noisier=config.get("benign_noisier", "fail"),
                   sufficiency_ratchet=config.get("sufficiency_ratchet", "fail"),
                   null_safety_untested=config.get("null_safety_untested", "list"),
                   retired_rules=tuple(config.get("retired_rules", ())),
                   change_proof=config.get("change_proof", "fail"),
                   pipelines=tuple(config.get("pipelines", ())),
                   surface_fields=tuple(config.get("surface_fields", ())),
                   emulation_names=tuple(config.get("emulation_names", ())),
                   environment_constants=tuple(config.get("environment_constants", ())),
                   require_re2=bool(config.get("require_re2", False)),
                   budget_expiry=budget_expiry,
                   orphans=tuple(_orphans(rule_paths)))

"""
Report the waivers and the budgets that a change adds or alters.

A waiver is a human decision that excuses a rule from a check. It lives in the
rule's proof sidecar, so a change can add one in the same diff as the rule. This
report compares the waivers of the working tree with those of a base ref of git
(for a pull request: its base branch) and prints each waiver that is new or that
differs, so a reviewer sees them without reading every sidecar. It does the same
for each budget that accepts something: hits on the benign corpus, shadow mode, or
no score. In GitHub Actions
each one is also a warning annotation on its file.

The report fails nothing: a new waiver can be right. To REQUIRE a named reviewer
for each change to a waiver, protect the proof sidecars with your review rules
(CODEOWNERS on `*.proof.yml`, with required code-owner review).
"""

import os
import subprocess

import yaml

from .project import loader

FIELDS = ("owner", "reason", "expires", "digest")
BUDGET_FIELDS = ("max_hits", "mode", "why", "unscored", "owner", "expires")


class BaseError(Exception):
    """The base ref cannot be read."""


def _git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=False)


def _base_proof(root, ref, relative):
    """The proof sidecar at the base ref as a dict; {} when the base does not have
    it or it is no YAML mapping there."""
    shown = _git(root, "show", f"{ref}:./{relative}")
    if shown.returncode:
        return {}
    try:
        proof = loader.check_proof(yaml.safe_load(shown.stdout))
    except (yaml.YAMLError, ValueError):
        # An older sidecar may not fit the schema of today: read what it holds.
        try:
            proof = yaml.safe_load(shown.stdout)
        except yaml.YAMLError:
            return {}
    return proof if isinstance(proof, dict) else {}


def _base_waivers(proof):
    """The waivers of a base sidecar, keyed by (check, base)."""
    waivers = proof.get("waivers")
    out = {}
    for waiver in waivers if isinstance(waivers, list) else ():
        if isinstance(waiver, dict):
            out[(waiver.get("check"), waiver.get("base"))] = waiver
    return out


def _budget_text(budget):
    """The decision of a budget in a few words."""
    parts = []
    if budget.get("unscored"):
        parts.append("not scored")
    if budget.get("max_hits", 0) or not parts:
        parts.append(f"{budget.get('max_hits', 0)} hit(s) accepted")
    if budget.get("mode") == "shadow":
        parts.append("shadow mode")
    return ", ".join(parts)


def budget_changes(project, ref):
    """[(kind, proof path, budget, changed fields)] for each budget of the project
    that accepts something (hits, shadow mode or no score) and that the base ref
    does not hold as it is. A budget that only became stricter is reported too:
    its fields changed, and a person wrote them."""
    out = []
    for rule in project.rules:
        budget = (rule.proof or {}).get("budget") or {}
        if not loader.accepts(budget):
            continue
        relative = project.relative(rule.proof_path)
        old = _base_proof(project.root, ref, relative).get("budget")
        old = old if isinstance(old, dict) else {}
        if not loader.accepts(old):
            out.append(("added", relative, budget, ()))
            continue
        differ = tuple(f for f in BUDGET_FIELDS if str(old.get(f)) != str(budget.get(f)))
        if differ:
            out.append(("changed", relative, budget, differ))
    return out


def expected_changes(project, ref):
    """[(kind, proof path, entry)] for each expected difference of the variants gate
    that the base ref does not hold as it is: kind is "added" or "changed"."""
    out = []
    for rule in project.rules:
        entries = (rule.proof or {}).get("expected_differences")
        if not entries:
            continue
        relative = project.relative(rule.proof_path)
        old = _base_proof(project.root, ref, relative).get("expected_differences")
        old = {(e.get("variant"), e.get("source"), e.get("name")): e
               for e in (old if isinstance(old, list) else ()) if isinstance(e, dict)}
        for entry in entries:
            was = old.get((entry["variant"], entry["source"], entry["name"]))
            if was != entry:
                out.append(("added" if was is None else "changed", relative, entry))
    return out


def changes(project, ref):
    """[(kind, proof path relative to the root, waiver, changed fields)] for each
    waiver of the project that the base ref does not hold as it is: kind is "added"
    or "changed". Raises BaseError when git cannot resolve the ref."""
    resolved = _git(project.root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    if resolved.returncode:
        raise BaseError(f"the base ref {ref!r} is no commit that git can read in "
                        f"{project.root} ({(resolved.stderr.strip() or 'not found')}). In CI, "
                        "fetch the base branch (actions/checkout with `fetch-depth: 0`)")
    out = []
    for rule in project.rules:
        waivers = (rule.proof or {}).get("waivers")
        if not waivers:
            continue
        relative = project.relative(rule.proof_path)
        base = _base_waivers(_base_proof(project.root, ref, relative))
        for waiver in waivers:
            old = base.get((waiver["check"], waiver.get("base")))
            if old is None:
                out.append(("added", relative, waiver, ()))
                continue
            differ = tuple(f for f in FIELDS if str(old.get(f)) != str(waiver[f])) \
                + (("keep",) if old.get("keep") != waiver.get("keep") else ())
            if differ:
                out.append(("changed", relative, waiver, differ))
    return out


def _escape(text, properties=False):
    """Text for a workflow command of GitHub Actions."""
    text = str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if properties else text


def report(project, ref, out=print, annotate=None):
    """Print the waivers that differ from the base ref. Returns their count. With
    `annotate` (default: in GitHub Actions) each is also a warning annotation."""
    if annotate is None:
        annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    found = changes(project, ref)
    budgets = budget_changes(project, ref)
    out(f"== waivers and budgets (compared with {ref})")
    prefix = _git(project.root, "rev-parse", "--show-prefix").stdout.strip()
    lines = []
    for kind, relative, waiver, differ in found:
        what = f"{waiver['check']} waiver" + (f" for base:{waiver['base']}"
                                              if waiver.get("base") else "")
        lines.append(("waiver", kind, relative,
                      f"{what}, owner {waiver['owner']}, expires {waiver['expires']}"
                      + (f" ({', '.join(differ)} changed)" if differ else "")
                      + f": {waiver['reason']}"))
    for kind, relative, budget, differ in budgets:
        reason = "; ".join(str(budget[k]) for k in ("why", "unscored") if budget.get(k))
        lines.append(("budget", kind, relative,
                      f"budget, {_budget_text(budget)}, owner {budget['owner']}, "
                      + (f"expires {budget['expires']}" if budget.get("expires")
                         else "no expiry date")
                      + (f" ({', '.join(differ)} changed)" if differ else "")
                      + f": {reason}"))
    expected = expected_changes(project, ref)
    for kind, relative, entry in expected:
        lines.append(("expected difference", kind, relative,
                      f"expected difference [{entry['variant']}] {entry['source']} "
                      f"{entry['name']}, {entry['fault']}, {entry['reason']}, owner "
                      f"{entry['owner']}: {entry['why']}"))
    for what, kind, relative, detail in lines:
        out(f"{kind.upper():<8}{relative}: {detail}")
        if annotate:
            out(f"::warning file={_escape(prefix + relative, True)},"
                f"title={_escape(f'detproof: {what} {kind}', True)}::{_escape(detail)}")
    if found:
        out(f"{len(found)} waiver(s) added or changed: a waiver is a human decision, so a "
            "person approves each one in review.")
    else:
        out("No waiver was added or changed.")
    if budgets:
        out(f"{len(budgets)} budget(s) added or changed: accepted noise is a human decision, "
            "so a person approves each one in review.")
    else:
        out("No budget was added or changed.")
    if expected:
        out(f"{len(expected)} expected difference(s) of the variants gate added or changed: "
            "each is a human decision, so a person approves each one in review.")
    return len(found) + len(budgets) + len(expected)

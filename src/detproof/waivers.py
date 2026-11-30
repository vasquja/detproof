"""
Report the waivers that a change adds or alters.

A waiver is a human decision that excuses a rule from a check. It lives in the
rule's proof sidecar, so a change can add one in the same diff as the rule. This
report compares the waivers of the working tree with those of a base ref of git
(for a pull request: its base branch) and prints each waiver that is new or that
differs, so a reviewer sees them without reading every sidecar. In GitHub Actions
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


class BaseError(Exception):
    """The base ref cannot be read."""


def _git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=False)


def _base_waivers(root, ref, relative):
    """The waivers of a proof sidecar at the base ref, keyed by (check, base). A
    sidecar that the base does not have, or that is no valid sidecar there, gives
    none: each waiver of the working tree is then new."""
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
    waivers = proof.get("waivers") if isinstance(proof, dict) else None
    out = {}
    for waiver in waivers if isinstance(waivers, list) else ():
        if isinstance(waiver, dict):
            out[(waiver.get("check"), waiver.get("base"))] = waiver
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
        base = _base_waivers(project.root, ref, relative)
        for waiver in waivers:
            old = base.get((waiver["check"], waiver.get("base")))
            if old is None:
                out.append(("added", relative, waiver, ()))
                continue
            differ = tuple(f for f in FIELDS if str(old.get(f)) != str(waiver[f]))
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
    out(f"== waivers (compared with {ref})")
    prefix = _git(project.root, "rev-parse", "--show-prefix").stdout.strip()
    for kind, relative, waiver, differ in found:
        what = f"{waiver['check']} waiver" + (f" for base:{waiver['base']}"
                                              if waiver.get("base") else "")
        detail = (f"{what}, owner {waiver['owner']}, expires {waiver['expires']}"
                  + (f" ({', '.join(differ)} changed)" if differ else "")
                  + f": {waiver['reason']}")
        out(f"{kind.upper():<8}{relative}: {detail}")
        if annotate:
            out(f"::warning file={_escape(prefix + relative, True)},"
                f"title={_escape('detproof: waiver ' + kind, True)}::{_escape(detail)}")
    if found:
        out(f"{len(found)} waiver(s) added or changed: a waiver is a human decision, so a "
            "person approves each one in review.")
    else:
        out("No waiver was added or changed.")
    return len(found)

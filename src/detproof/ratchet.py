"""
The sufficiency ratchet: a change must not take proof away from a rule.

The sufficiency gate says that a rule has enough checks. It does not say that the
rule has as many as before. Without the ratchet, a change can delete a near-miss
case that started to fail, or edit its events until it passes, and each gate stays
green as long as one negative is left. The RATCHET compares each rule with the same
rule at a base ref of git (`detproof check --base-ref REF`) and fails a DECREASE:

  * a rule of the base that is gone (deleted or renamed);
  * a case of the base that is gone, or whose kind, `breaks` or events changed;
  * a verified negative of the base that is gone or changed (a case, or a record of
    a benign evidence file), or fewer verified negatives;
  * an item of the rule that the negatives of the base exercised and that no
    negative exercises now (for a correlation also the items of each base rule);
  * fewer passing positive cases, or a cases sidecar that is gone;
  * a changed log source (the benign gate scores a rule only on the slices of its
    log source, so a move changes which records and which budget apply).

New cases, new negatives and new rules are fine: the ratchet only turns one way.

The base is not read from a report that the base branch wrote. The files of the
project at the ref are put in a temporary directory, and the sufficiency gate of
THIS version runs on them, so both sides are measured in the same way.

A decrease is a human decision. The config key `sufficiency_ratchet = "report"`
makes the ratchet a list that fails nothing.
"""

import io
import os
import subprocess
import tarfile
import tempfile

from . import project as project_module
from .gates import sufficiency
from .waivers import BaseError


def summary(report):
    """What the ratchet compares for one rule, from its sufficiency report."""
    return {
        "cases_file": report.cases_file,
        "cases": dict(report.case_digests),
        "positives": report.positive_cases,
        "negatives": [{"source": n["source"], "file": n.get("file"), "digest": n["digest"]}
                      for n in report.negatives],
        "exercised": list(report.exercised),
        "base_exercised": list(report.base_exercised),
        "logsources": report.logsources,
    }


def summaries(reports):
    return {r.name: summary(r) for r in reports}


def _logsources_text(logsources):
    return "; ".join((f"{k} " if k != "rule" else "")
                     + ("/".join(f"{f}: {v}" for f, v in sorted((ls or {}).items())) or "none")
                     for k, ls in sorted(logsources.items()))


def _negatives(base, head, changed_cases):
    """(gone, changed) negatives of the base. A case negative is found by its name. A
    record of an evidence file is found by its content, so that a new record above
    it in the file does not count as a change."""
    by_source = {n["source"]: n["digest"] for n in head}
    left = {}
    for n in head:
        if n["file"]:
            left[(n["file"], n["digest"])] = left.get((n["file"], n["digest"]), 0) + 1
    gone, changed = [], []
    for n in base:
        if n["file"]:
            key = (n["file"], n["digest"])
            if left.get(key):
                left[key] -= 1
            else:
                gone.append(n["source"])
        elif n["source"] not in by_source:
            gone.append(n["source"])
        elif by_source[n["source"]] != n["digest"] \
                and n["source"][len("case:"):] not in changed_cases:
            changed.append(n["source"])
    return gone, changed


def compare(base, head, exists=lambda rule: False):
    """[(rule, [what the rule lost])] for each rule of `base` that `head` (both from
    summaries()) holds with less proof, or does not hold. `exists(rule)` says that
    the rule file is still there (it is then not checked on the head for another
    reason, and is not called deleted)."""
    decreases = []
    for rule, b in sorted(base.items()):
        h = head.get(rule)
        if h is None:
            if not exists(rule):
                decreases.append((rule, [
                    "the rule is on the base and not here: deleted or renamed, so its "
                    f"{len(b['cases'])} case(s) and {len(b['negatives'])} verified "
                    "negative(s) are not compared"]))
            continue
        lost = []
        gone = [n for n in b["cases"] if n not in h["cases"]]
        changed_cases = [n for n, was in b["cases"].items()
                         if n in h["cases"] and h["cases"][n] != was]
        if b["cases_file"] and not h["cases_file"]:
            lost.append("its cases sidecar is gone")
        elif gone:
            lost.append("case(s) gone: " + ", ".join(gone))
        if changed_cases:
            lost.append("case(s) changed (kind, breaks or events): " + ", ".join(
                n + (f" ({b['cases'][n]['kind']} -> {h['cases'][n]['kind']})"
                     if b["cases"][n]["kind"] != h["cases"][n]["kind"] else "")
                for n in changed_cases))
        gone, changed = _negatives(b["negatives"], h["negatives"], changed_cases)
        if gone or len(h["negatives"]) < len(b["negatives"]):
            lost.append(f"verified negatives {len(b['negatives'])} -> {len(h['negatives'])}"
                        + (f" (gone: {', '.join(gone)})" if gone else ""))
        if changed:
            lost.append("verified negative(s) changed: " + ", ".join(changed))
        for field, label in (("exercised", "item(s)"), ("base_exercised", "base item(s)")):
            gone = [a for a in b[field] if a not in h[field]]
            if gone:
                lost.append(f"{label} that its negatives exercised, now untested: "
                            + ", ".join(gone))
        if h["positives"] < b["positives"]:
            lost.append(f"passing positive cases {b['positives']} -> {h['positives']}")
        if b["logsources"] is not None and h["logsources"] is not None \
                and b["logsources"] != h["logsources"]:
            lost.append(f"log source changed ({_logsources_text(b['logsources'])} -> "
                        f"{_logsources_text(h['logsources'])}): the benign gate scores a "
                        "rule only on the slices of its log source, so other records and "
                        "another budget apply")
        if lost:
            decreases.append((rule, lost))
    return decreases


def _git(root, *args, text=True):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, check=False,
                          **({"text": True, "encoding": "utf-8", "errors": "replace"}
                             if text else {}))


def base_summaries(project, ref):
    """(summaries of the rules of the project at `ref`, note). The summaries are None,
    with the reason in the note, when the ref holds no project that this version can
    load. Raises BaseError when git cannot read the ref."""
    config = project.relative(project.config_path)
    if _git(project.root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").returncode:
        raise BaseError(f"git cannot read the base ref {ref!r} in {project.root} (in a "
                        "shallow clone, fetch the ref first)")
    if _git(project.root, "cat-file", "-e", f"{ref}:./{config}").returncode:
        return None, f"{ref} holds no {config}: nothing to compare with."
    archive = _git(project.root, "archive", "--format=tar", ref, ".", text=False)
    if archive.returncode:
        raise BaseError(f"git cannot read the files of {ref!r} in {project.root}: "
                        + archive.stderr.decode("utf-8", "replace").strip())
    with tempfile.TemporaryDirectory(prefix="detproof-base-") as tmp:
        with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
            tar.extractall(tmp, filter="data")
        try:
            base = project_module.load(os.path.join(tmp, config))
        except project_module.ProjectError as e:
            problem = str(e).replace(tmp + os.sep, "")
            return None, (f"this version of detproof cannot load the project at {ref} "
                          f"({problem}): nothing was compared.")
        surface = sufficiency.SURFACE_FIELDS | set(base.surface_fields)
        _, reports = sufficiency.run([(rule.path, rule.proof) for rule in base.rules],
                                     surface=surface, out=lambda *_: None,
                                     name=base.relative, root=base.root,
                                     names=base.emulation_names,
                                     constants=base.environment_constants)
        return summaries(reports), None


def _escape(text, properties=False):
    text = str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if properties else text


ADVICE = ("Restore what the rule lost. A case that fails is a finding about the rule or "
          "about the case: correct that, and do not delete or edit the case to get a "
          "green check. Only a human accepts a decrease")


def report(project, ref, reports, out=print, annotate=None, enforce=True):
    """Print each rule that has less proof than at the base ref. Returns
    [(rule, message)] for the rules that fail for it (none when `enforce` is off).
    With `annotate` (default: in GitHub Actions) each is an annotation on its file."""
    if annotate is None:
        annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    out(f"== sufficiency ratchet (compared with {ref})")
    base, note = base_summaries(project, ref)
    if base is None:
        out(note)
        return []
    found = compare(base, summaries(reports),
                    exists=lambda rule: os.path.isfile(os.path.join(project.root, rule)))
    prefix = _git(project.root, "rev-parse", "--show-prefix").stdout.strip()
    failed = []
    for rule, lost in found:
        detail = "; ".join(lost)
        if enforce:
            failed.append((rule, f"less proof than on {ref}: {detail}. {ADVICE}"))
        out(f"{'FAIL ' if enforce else 'LESS '} {rule}: {detail}")
        if annotate:
            gone = not os.path.isfile(os.path.join(project.root, rule))
            out(f"::{'error' if enforce else 'warning'} "
                + ("" if gone else f"file={_escape(prefix + rule, True)},")
                + f"title={_escape('detproof: rule lost proof', True)}::"
                + _escape(f"{rule}: {detail}"))
    if failed:
        out(f"FAILED: {len(failed)} rule(s) have less proof than on {ref}. {ADVICE}.")
    elif found:
        out(f"{len(found)} rule(s) have less proof than on {ref}: a person decides in "
            "review whether that is accepted.")
    else:
        out(f"No rule has less proof than on {ref} ({len(base)} rule(s) compared).")
    return failed

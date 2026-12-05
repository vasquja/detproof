"""
The benign score snapshot: a committed file with each rule's hits on the corpus.

The benign gate compares a rule's hits with its budget. A budget leaves room, so a
rule can get noisier inside it and still pass. The SNAPSHOT makes that visible. It
is a JSON file in the repository (`benign_scores` in the config) that records, for
each rule, its hits on the benign corpus:

    {
      "schema": 1,
      "slices": {"aws-console-day": {"records": 8, "sha256": "...", "logsource": {...}}},
      "rules": {"rules/my_rule.yml": {"records": 8, "hits": 0, "rate_per_10k": 0.0,
                                      "slices": {"aws-console-day": 0}}}
    }

  * A change that moves a rule's hits must also change the snapshot, so the change
    shows in the diff of the pull request, and the history of the file is the trend.
  * `detproof check` fails when the snapshot is stale: it does not match the scores
    of the rules and the corpus as they are. `detproof scores --write` rewrites it.
  * `detproof check --base-ref REF` compares the scores with the snapshot at a ref
    of git. A rule that raises more hits than on that ref fails, also inside its
    budget, so the noise is dealt with at once. It passes when a person accepts
    the noise in the same change by a change to the budget of the rule. The config
    key `benign_noisier = "report"` makes this a report only.

Nobody edits the snapshot by hand: the check would call it stale.
"""

import hashlib
import json
import os
import subprocess

SCHEMA = 1
DOC = "Written by `detproof scores --write`. Do not edit by hand."


def _sha256(events):
    """A digest of the records of a slice as the gate reads them. It does not depend
    on the line ends or the layout of the records file."""
    text = json.dumps(events, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def snapshot(scores, slices):
    """The snapshot of a run of the benign gate: `scores` are its Score objects (their
    names are the rule paths relative to the project root), `slices` the corpus."""
    rules = {}
    for s in scores:
        if any(check == "loads" for check, _ in s.failures):
            rules[s.name] = {"error": "the rule does not load"}
        elif not s.scored:
            rules[s.name] = {"scored": False}
        else:
            rules[s.name] = {
                "records": s.events,
                "hits": s.hits,
                "rate_per_10k": round(10000 * s.hits / s.events, 2) if s.events else 0.0,
                "slices": dict(sorted(s.slices.items())),  # each slice that reads the rule
            }
    return {
        "_doc": DOC,
        "schema": SCHEMA,
        "slices": {sl.id: {"records": len(sl.events), "sha256": _sha256(sl.events),
                           "logsource": sl.logsource} for sl in slices},
        "rules": dict(sorted(rules.items())),
    }


def dumps(snap):
    return json.dumps(snap, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def load(path):
    """The committed snapshot; None when the file does not exist. ValueError when
    it is no snapshot."""
    try:
        with open(path, encoding="utf-8") as fh:
            return parse(fh.read())
    except FileNotFoundError:
        return None


def parse(text):
    try:
        snap = json.loads(text)
    except ValueError as e:
        raise ValueError(f"not JSON ({e})") from None
    if not isinstance(snap, dict) or not isinstance(snap.get("rules"), dict) \
            or not isinstance(snap.get("slices"), dict):
        raise ValueError("no snapshot: it needs the objects `rules` and `slices`")
    return snap


def _hits(entry):
    return entry.get("hits") if isinstance(entry, dict) else None


def differences(old, new):
    """What differs between the committed snapshot `old` and the scores `new`, as
    lines of text. No line: the snapshot is current."""
    out = []
    for slice_id in sorted(set(old["slices"]) | set(new["slices"])):
        a, b = old["slices"].get(slice_id), new["slices"].get(slice_id)
        if a is None:
            out.append(f"slice {slice_id}: new in the corpus")
        elif b is None:
            out.append(f"slice {slice_id}: no longer in the corpus")
        elif a != b:
            out.append(f"slice {slice_id}: its records or its log source changed")
    for rule in sorted(set(old["rules"]) | set(new["rules"])):
        a, b = old["rules"].get(rule), new["rules"].get(rule)
        if a is None:
            out.append(f"{rule}: not in the snapshot")
        elif b is None:
            out.append(f"{rule}: in the snapshot, and no longer a rule of the project")
        elif a != b:
            if _hits(a) != _hits(b):
                out.append(f"{rule}: {_text(b)} now, {_text(a)} in the snapshot")
            else:
                out.append(f"{rule}: the same hits on other records or slices")
    return out


def _text(entry):
    if not isinstance(entry, dict):
        return "no score"
    if entry.get("error"):
        return "does not load"
    if entry.get("scored") is False:
        return "not scored"
    return f"{entry.get('hits')} hit(s)"


def base_snapshot(root, ref, relative):
    """The snapshot at a ref of git, or None when the ref does not hold a snapshot
    that can be read."""
    shown = subprocess.run(["git", "-C", root, "show", f"{ref}:./{relative}"],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", check=False)
    if shown.returncode:
        return None
    try:
        return parse(shown.stdout)
    except ValueError:
        return None


def moves(base, new):
    """[(kind, rule, hits on the base, hits now)] for each rule that both hold with a
    score, and whose hits differ: kind is "noisier" or "quieter"."""
    out = []
    for rule in sorted(set(base["rules"]) & set(new["rules"])):
        a, b = _hits(base["rules"][rule]), _hits(new["rules"][rule])
        if isinstance(a, int) and isinstance(b, int) and a != b:
            out.append(("noisier" if b > a else "quieter", rule, a, b))
    return out


def _escape(text, properties=False):
    text = str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if properties else text


def report(project, ref, new, out=print, annotate=None, accepted=(), enforce=True):
    """Print the rules whose hits differ from the snapshot at the base ref. Returns
    [(rule, message)] for each rule that got noisier and that fails for it.

    A rule that raises more hits than on the base FAILS (`enforce`), so that the
    new noise is dealt with in the change that brings it. It does not fail when a
    person accepted the noise in the same change: the rule is in `accepted`, the
    rules whose budget was added or changed compared with the base. With `annotate`
    (default: in GitHub Actions) each noisier rule is an annotation on its file."""
    if annotate is None:
        annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    out(f"== benign scores (compared with {ref})")
    relative = project.relative(project.benign_scores)
    base = base_snapshot(project.root, ref, relative)
    if base is None:
        out(f"{ref} holds no snapshot at {relative}: nothing to compare with.")
        return []
    found = moves(base, new)
    prefix = subprocess.run(["git", "-C", project.root, "rev-parse", "--show-prefix"],
                            capture_output=True, text=True, check=False).stdout.strip()
    failed, noisier = [], 0
    for kind, rule, before, now in found:
        detail = f"{now} hit(s) on the benign corpus, {before} on {ref}"
        if kind != "noisier":
            out(f"QUIETER {rule}: {detail}")
            continue
        noisier += 1
        fails = enforce and rule not in accepted
        if fails:
            proof = rule[:-len(".yml")] + ".proof.yml"
            message = (f"{detail}: the rule got noisier. Narrow the rule, or add an allowlist "
                       "for activity that is known to be normal. Only if this noise is "
                       "accepted may a human add or update the `budget` of the rule in "
                       f"`{proof}` (its `max_hits`, `why`, `owner` or `expires`) in this "
                       "change: that records who accepted it")
            failed.append((rule, message))
            out(f"FAIL  {rule}: {message}")
        else:
            out(f"NOISIER {rule}: {detail}"
                + (" (accepted: the budget of the rule changed in this change)"
                   if rule in accepted else ""))
        if annotate:
            level = "error" if fails else "warning"
            out(f"::{level} file={_escape(prefix + rule, True)},"
                f"title={_escape('detproof: rule got noisier', True)}::{_escape(detail)}")
    if failed:
        out(f"FAILED: {len(failed)} rule(s) raise more hits than on {ref}.")
    elif noisier:
        out(f"{noisier} rule(s) raise more hits than on {ref}"
            + (", each with a budget that a person changed." if enforce else
               ": a person decides in review whether that noise is accepted."))
    elif not found:
        out("No rule changed its hits.")
    return failed

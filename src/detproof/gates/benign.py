"""
The benign gate: run each rule on records of normal activity.

The other gates ask whether a rule finds the attack. This one asks how much noise
the rule makes. The project keeps a BENIGN CORPUS: a folder (`benign_corpus` in the
config) of slices. A slice is a file of records of normal activity from one log
source, with a small descriptor beside it:

    # aws-admin.slice.yml
    id: aws-admin
    logsource: {product: aws, service: cloudtrail}
    records: aws-admin.jsonl          # relative to this file
    description: A week of routine work by the platform team (synthetic).

Each rule is run on every slice of its own log source. Its hits are compared with
its BUDGET, which lives in the rule's proof sidecar:

    budget:
      max_hits: 2                     # default 0
      mode: enforce                   # or: shadow (report only)
      why: The backup job reads this secret each night.
      owner: detection-team           # needed when the budget accepts something
      expires: 2027-12-31

  budget     the rule's hits on the corpus are within `max_hits`. With no budget a
             rule may raise no hit. Over the budget the rule fails, or only warns
             when its mode is `shadow`.
  scored     at least one slice has the rule's log source. A rule that no slice
             reads was not tested for noise at all, and it fails unless its budget
             says so with a reason (`unscored: <reason>`): leaving this check is a
             human decision, like a budget.

A budget above zero and a shadow budget need a `why`: they say "this much noise is
accepted", which is a decision of a person. Such a budget, and one with
`unscored`, also names its `owner` and an `expires` date (YYYY-MM-DD, UTC), like a
waiver. What is normal changes with the environment, so the owner looks at the
budget again, usually each 6 to 12 months. After its `expires` date the budget
accepts nothing: the rule is judged as a rule with no budget until the owner
reviews it and sets a new date. In the last EXPIRES_SOON days the gate warns. A
project can make the date optional (`budget_expiry = "optional"` in the config);
a budget with no date then holds until a person changes it.
Never edit the corpus to silence a rule: fix the rule, or set a budget with the
reason.
"""

import glob
import os

import yaml

from .. import explain
from ..oracle import events as oracle
from ..project import loader
from . import evidence, sufficiency

SLICE_SUFFIX = ".slice.yml"
EXAMPLES = 3  # hits that a failure prints
EXPIRES_SOON = 30  # days before `expires` from which a budget gives a warning


class CorpusError(Exception):
    """A corpus that cannot be loaded. The text names the file and the problem."""


class Slice:
    def __init__(self, id, logsource, path, records_path, events):
        self.id, self.logsource, self.path = id, logsource, path
        self.records_path, self.events = records_path, events
        self._table = None

    @property
    def table(self):
        if self._table is None:
            self._table = oracle.EventTable(self.events)
        return self._table


def reads(slice_logsource, rule_logsource):
    """Is a rule with `rule_logsource` run on a slice with `slice_logsource`? The
    product and the service decide. The category counts only when neither side
    names a service, so a `category` added to a rule does not take it out of the
    check."""
    mine, theirs = slice_logsource or {}, rule_logsource or {}
    if mine.get("product") != theirs.get("product"):
        return False
    if mine.get("service") or theirs.get("service"):
        return mine.get("service") == theirs.get("service")
    return mine.get("category") == theirs.get("category")


def slice_files(corpus):
    """The slice descriptors under the corpus folder, sorted."""
    return sorted(glob.glob(os.path.join(corpus, "**", "*" + SLICE_SUFFIX), recursive=True))


def _descriptor(path, name):
    try:
        with open(path, encoding="utf-8") as fh:
            spec = yaml.safe_load(fh)
    except (OSError, yaml.YAMLError, UnicodeDecodeError) as e:
        raise CorpusError(f"{name(path)}: not YAML ({str(e).splitlines()[0]})") from None
    problems = loader._problems(spec, "slice")
    if problems:
        raise CorpusError(f"{name(path)}: " + "; ".join(problems))
    records = spec["records"]
    if os.path.isabs(records) or os.pardir in records.replace("\\", "/").split("/"):
        raise CorpusError(f"{name(path)}: the records file {records!r} must be a relative "
                          "path that stays in the folder of the slice")
    return spec, os.path.join(os.path.dirname(path), records)


def corpus_paths(corpus):
    """Each file of the corpus that the gate reads (descriptors and their records
    files that exist), as absolute paths. A descriptor that cannot be read is
    listed alone; load_corpus() reports it."""
    out = []
    for path in slice_files(corpus):
        out.append(path)
        try:
            _, records = _descriptor(path, lambda p: p)
        except CorpusError:
            continue
        if os.path.isfile(records):
            out.append(records)
    return out


def load_corpus(corpus, name=None):
    """The slices of the corpus folder, sorted by id. Raises CorpusError for a folder
    that does not exist or holds no slice, a descriptor that does not fit the
    schema, an id that two slices share, and a records file that is missing, cannot
    be read as records, or holds no record."""
    name = name or (lambda p: p)
    if not os.path.isdir(corpus):
        raise CorpusError(f"{name(corpus)}: the benign corpus is no folder")
    files = slice_files(corpus)
    if not files:
        raise CorpusError(f"{name(corpus)}: the benign corpus holds no slice (*{SLICE_SUFFIX})")
    slices, seen = [], {}
    for path in files:
        spec, records = _descriptor(path, name)
        if spec["id"] in seen:
            raise CorpusError(f"{name(path)}: the slice id {spec['id']!r} is also the id of "
                              f"{name(seen[spec['id']])}")
        seen[spec["id"]] = path
        if not os.path.exists(records):
            raise CorpusError(f"{name(path)}: no such records file: {name(records)}")
        try:
            events = evidence.load_events(records, name(records))
        except evidence.EvidenceError as e:
            raise CorpusError(str(e)) from None
        if not events:
            raise CorpusError(f"{name(records)}: the slice {spec['id']!r} holds no record")
        slices.append(Slice(spec["id"], spec["logsource"], path, records, events))
    return sorted(slices, key=lambda s: s.id)


class Score:
    """What the gate found for one rule."""

    def __init__(self, name, budget):
        self.name = name
        self.owner, self.expires = budget.get("owner"), budget.get("expires")
        # The days that the budget still holds; None when it has no expiry date.
        self.left = sufficiency.days_left(budget) if self.expires else None
        self.accepts = loader.accepts(budget)
        self.expired = self.accepts and self.left is not None and self.left < 0
        if self.expired:  # an expired budget accepts nothing
            budget = {}
        self.max_hits = budget.get("max_hits", 0)
        self.mode = budget.get("mode", "enforce")
        self.why = budget.get("why")
        self.unscored = budget.get("unscored")
        self.events = self.hits = 0
        self.slices = {}       # slice id -> hits
        self.examples = []     # (slice id, [record indices of one hit])
        self.failures = []     # (check, message)
        self.warnings = []
        self.lines = []

    @property
    def scored(self):
        return bool(self.slices)

    @property
    def status(self):
        return "FAIL" if self.failures else ("WARN" if self.warnings else "PASS")


def check_rule(path, proof, slices, name=None):
    """Score one rule on the slices of its log source and judge its budget."""
    name = name or path
    s = Score(name, (proof or {}).get("budget") or {})
    proof_name = name[:-len(".yml")] + ".proof.yml"
    try:
        rule = explain.load(path)
        sql, logsource = oracle.compile_rule(path), rule.logsource
    except Exception as e:  # noqa: BLE001
        s.failures.append(("loads", f"the rule does not load: {type(e).__name__}: {e}"))
        return s
    by_id = {}
    for sl in slices:
        if not reads(sl.logsource, logsource):
            continue
        hits = sl.table.hit_indices(sql)
        by_id[sl.id] = sl
        s.slices[sl.id] = len(hits)
        s.events += len(sl.events)
        s.hits += len(hits)
        s.examples += [(sl.id, hit) for hit in hits[:EXAMPLES]]
    source = "/".join(str(logsource.get(k)) for k in ("product", "service", "category")
                      if logsource.get(k)) or "no logsource"
    expiry = ""
    if s.expired:
        expiry = (f". The budget in `{proof_name}` expired on {s.expires} (owner: {s.owner}), "
                  f"so it accepts nothing now: {s.owner} reviews it and, if the reason "
                  "still holds, sets a new `expires` date")
    elif s.accepts and s.left is not None and s.left <= EXPIRES_SOON:
        s.warnings.append(("budget", f"the budget in `{proof_name}` expires on {s.expires} "
                                     f"(in {s.left} day(s)); after that day it accepts "
                                     f"nothing until {s.owner} reviews it"))
    if not s.scored:
        if s.unscored:
            s.warnings.append(("scored", f"not scored: no slice of the corpus has its log "
                                         f"source ({source}). Accepted: {s.unscored}"))
        else:
            s.failures.append(("scored", f"no slice of the corpus has the rule's log source "
                                         f"({source}), so nothing shows how much noise the "
                                         "rule makes. Add a slice of normal activity for "
                                         "that log source. Only if no such records can be "
                                         "had may a human add `unscored: <reason>` to the "
                                         f"`budget` of `{proof_name}`, with an `owner` "
                                         "and an `expires` date" + expiry))
        return s
    if s.unscored:
        s.warnings.append(("scored", f"`{proof_name}` says `unscored`, but "
                                     f"{len(s.slices)} slice(s) have the rule's log source: "
                                     "remove the stale `unscored`"))
    if s.hits > s.max_hits:
        over = (f"{s.hits} hit(s) on {s.events} benign record(s), over its budget of "
                f"{s.max_hits}")
        if s.mode == "shadow":
            s.warnings.append(("budget", f"{over} (shadow mode: reported, not enforced)"))
        else:
            s.failures.append(("budget", f"{over}. Read the hits below: narrow the rule or "
                                         "add an allowlist for activity that is known to "
                                         "be normal. Only if this noise is accepted may a "
                                         f"human raise `budget.max_hits` in `{proof_name}`, "
                                         "with the reason in `why`, an `owner` and an "
                                         "`expires` date. Do not edit the corpus "
                                         "to silence the rule" + expiry))
        for slice_id, hit in s.examples[:EXAMPLES]:
            sl = by_id[slice_id]
            s.lines.append(f"slice {slice_id}, record(s) " + ", ".join(f"#{i}" for i in hit)
                           + f": {evidence._summary(sl.events[hit[0]])}")
        if s.hits > EXAMPLES:
            s.lines.append(f"... and {s.hits - EXAMPLES} more")
    elif s.expired:
        s.warnings.append(("budget", f"the budget in `{proof_name}` expired on {s.expires}, "
                                     "and the rule passes with no budget: remove the "
                                     "stale budget"))
    return s


def run(rules, slices, out=print, name=None):
    """Score each rule of `rules` ((path, proof) pairs) and print one line for each.
    Returns (exit code, scores): 1 when a rule fails."""
    scores = [check_rule(path, proof, slices, name(path) if name else path)
              for path, proof in rules]
    for s in scores:
        if s.scored:
            out(f"{s.status:<4}  {s.name}: {s.hits} hit(s) on {s.events} record(s) of "
                f"{len(s.slices)} slice(s), budget {s.max_hits}"
                + (" (shadow)" if s.mode == "shadow" else "")
                + (" (its budget expired)" if s.expired else ""))
        else:
            out(f"{s.status:<4}  {s.name}: not scored")
        for check, message in s.failures:
            out(f"      FAIL {check}: {message}")
        for check, message in s.warnings:
            out(f"      warn {check}: {message}")
        for line in s.lines:
            out("        " + line)
    failed = sum(1 for s in scores if s.failures)
    warned = sum(1 for s in scores if s.warnings and not s.failures)
    out("")
    if failed:
        out(f"FAILED: {failed} of {len(scores)} rule(s) are over their benign budget or "
            "are not scored" + (f" ({warned} more with warnings)." if warned else "."))
        return 1, scores
    out(f"All {len(scores)} rule(s) are within their benign budget"
        + (f" ({warned} with warnings)." if warned else "."))
    return 0, scores

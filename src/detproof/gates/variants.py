"""
The variants gate: a rule must give the same hits when the same records are
stored, or matched, in another way.

Each gate runs a rule in one way: pySigma's SQLite backend on the table that the
oracle builds. That fixes four things that a real log store or search product
decides in its own way (docs/semantics.md): the JSON text of a list, a list as one
value, the letter case of LIKE, and the dialect of a regular expression. A rule
that holds only for the one way of the oracle passes every other gate, and then
misses the attack on the product that runs it.

The gate runs each rule again on the same records, once for each VARIANT, and
compares the hits with the default run:

  compact  A list is JSON text without blanks (`[{"a":1,"b":2}]`), key order
           kept. The default text has a blank after each `,` and `:`.
  sorted   As compact, and the keys of each object are sorted (a store that does
           not keep the key order of an object).
  multi    A list is not text: the field has one value for each element, and an
           item holds when it holds on one value. An empty list has no value. It
           does not cover a correlation rule on records with a list, or an item
           that negates inside itself (`|neq`) on a list, and it fails such a rule.
  cs_like  LIKE does not fold letter case, so |contains, |startswith, |endswith
           and a wildcard value are case-sensitive.
  re2      RE2's search in place of Python's for `|re`. It needs the module re2
           (google-re2, the extra `detproof[re2]`). Without the module the variant
           does not run, and the gate says so; `require_re2 = true` in the config
           makes that a failure.

The records are each case of the cases sidecar and each attack and benign file of
the evidence entries, from their raw records.

A DIFFERENCE is an event set whose hits are not the hits of the default run. Its
fault is `loss` (a record that fires by default does not fire), `gain` (a record
that is quiet by default fires) or `loss+gain`. Each difference names the items
whose truth changed, and the value they read.

A near-miss or filtered case that stays quiet can still stop being a proof: under
a variant another item can keep it quiet. Such a case is WEAKENED (a warning).

EXPECTED DIFFERENCES. A difference that the rule cannot remove is a decision of a
person: an entry of `expected_differences` in the proof sidecar with the variant,
the event set, the fault, the hits that are lost and gained, the items, a reason
(REASONS), a `why` and an `owner`. The gate fails on
  - a difference that is not listed;
  - an entry whose fault, hits or items are not those of the run;
  - an entry that shows no difference (stale);
  - a reason that is not a reason of the variant, or a KEY_ORDER entry whose
    event set differs as compact text too.
The variants `compact` and `re2` have no reason: correct such a difference in the
rule.

SAME INPUT. A variant that gives a rule the same input as an earlier run of the
same event set is not run again.

IN FORCE. Before a rule runs, each variant must be in force: each golden probe
(PROBES) that names the variant gives the answer that the table declares, and one
of these answers is not the default answer. A variant that changes nothing would
pass every rule. Then the gate fails and names the variant.
"""

import json
import os
import re

import yaml

from .. import explain
from ..explain import core
from ..oracle import events as oracle
from . import cases, evidence

VARIANTS = ("compact", "sorted", "multi", "cs_like", "re2")
HOW = {
    "compact": "a list as JSON text without blanks",
    "sorted": "a list as JSON text without blanks, keys sorted",
    "multi": "a list as one value for each element",
    "cs_like": "LIKE does not fold letter case",
    "re2": "RE2 for |re",
}


# ---- the RE2 matcher ---------------------------------------------------------


def re2_search():
    """search(pattern, text) with RE2, or (None, reason) when the module is missing."""
    try:
        import re2  # google-re2
    except ImportError:
        return None, "the module re2 (google-re2) is not installed"
    if not hasattr(re2, "Options"):
        return None, "the module re2 is not google-re2 (it has no Options)"
    compiled = {}

    def search(pattern, text):
        rx = compiled.get(pattern)
        if rx is None:
            options = re2.Options()
            options.log_errors = False
            # The backend writes |i, |m and |s as a (?i), (?m), (?s) prefix, which
            # RE2 reads itself.
            rx = compiled[pattern] = re2.compile(pattern, options)
        return rx.search(text) is not None

    return search, None


# ---- the multi-valued list model --------------------------------------------


def _scalar(value):
    return value if value is None or isinstance(value, (str, int, float)) else json.dumps(value)


def split_lists(obj, prefix=""):
    """One raw record -> (scalars, lists): the flat scalar fields, and for each list
    field the values of its elements (a scalar as it is, an object or a list as its
    default JSON text). An object recurses, as in the flatten() of the oracle."""
    scalars, lists = {}, {}
    for key, val in obj.items():
        name = f"{prefix}{key}"
        if isinstance(val, dict):
            inner_scalars, inner_lists = split_lists(val, f"{name}.")
            scalars.update(inner_scalars)
            lists.update(inner_lists)
        elif isinstance(val, list):
            lists[name] = [_scalar(v) for v in val]
        else:
            scalars[name] = val
    return scalars, lists


def multi_truth(rule, raw_events):
    """Per record: {atom: bool} in the multi-valued model, for a plain rule.

    One table holds, for each record, a base row (its scalar fields; a list field is
    absent) and one row for each element of each list field (the scalar fields and
    that one value). An item on a list field holds when it holds on one of that
    field's rows; any other item is read on the base row."""
    rows, base, element = [], [], []
    for raw in raw_events:
        scalars, lists = split_lists(raw)
        base.append(len(rows))
        rows.append(scalars)
        ids = {}
        for name, values in lists.items():
            ids[name.lower()] = list(range(len(rows), len(rows) + len(values)))
            rows += [dict(scalars, **{name: v}) for v in values]
        element.append(ids)
    try:
        table = oracle.EventTable(rows)
    except oracle.EventError as e:
        # A row of this table is a record or one element of a list of a record: name
        # the record.
        record = max(i for i, first in enumerate(base) if first <= e.index)
        raise oracle.EventError(record, len(raw_events), e.keys, (
            e.problem + (" (a value of an element of a list, as the multi-valued model "
                         "holds it)" if e.index != base[record] else ""))) from None
    out = [dict() for _ in raw_events]
    list_fields = {name for ids in element for name in ids}
    for atom in rule.items:
        field = (rule.item_field[atom] or "").lower()
        if field in list_fields and rule.item_negates(atom):
            raise ValueError(f"item {atom} negates inside itself (`|neq`) on a list: the "
                             "multi-valued model does not say if one value or every value "
                             "must differ")
        holds = {i for hit in table.hit_indices(rule.item_sql(atom)) for i in hit}
        for i in range(len(raw_events)):
            ids = element[i].get(field)
            out[i][atom] = any(r in holds for r in ids) if ids else base[i] in holds
    return out


def has_list(obj):
    if isinstance(obj, list):
        return True
    return isinstance(obj, dict) and any(has_list(v) for v in obj.values())


# ---- one event set under one variant -----------------------------------------


def _canon(hits):
    return sorted(sorted(h) for h in hits)


def sql_words(rule, sql):
    """Which of the operators that a variant changes (`like`, `regexp`) the queries
    of the rule hold: the compiled rule and each item alone (a correlation: also
    each base). A query without the operator gives the same answer under the
    variant. The search ignores letter case and also finds the word inside a value
    (then the variant runs, which is the safe side)."""
    parts = list(rule.bases.values()) if rule.is_correlation else [rule]
    texts = [sql] + [q for part in parts for q in (part.sql, *part.items.values())]
    return {word for word in ("like", "regexp")
            if any(re.search(rf"(?i)\b{word}\b", text) for text in texts)}


class Context:
    """The matchers of this run: the records of the default run, which variants
    run, and why one does not.

    shortcuts=False runs each variant on its own table, also where its input is
    the input of an earlier run (see SAME INPUT in the module text). Only the
    self-test uses it, to prove that the shortcuts change no answer."""

    WORD = {"cs_like": "like", "re2": "regexp"}

    def __init__(self, variants=VARIANTS, shortcuts=True):
        self.search, self.re2_missing = re2_search()
        self.variants = [v for v in variants if v != "re2" or self.search]
        self.skipped = {"re2": self.re2_missing} if "re2" in variants and not self.search else {}
        self.shortcuts = shortcuts

    @staticmethod
    def default_records(raw_events):
        """The flattened records of the default run: the flatten() of the oracle with its
        defaults, as each validator and gate reads a record. (The self-test
        replaces it to prove the in-force check.)"""
        return [oracle.flatten(e) for e in raw_events]

    @staticmethod
    def records(variant, raw_events):
        """The flattened records of an event transformation (`compact`, `sorted`)."""
        if variant == "compact":
            return [oracle.flatten(e, separators=(",", ":")) for e in raw_events]
        if variant == "sorted":
            return [oracle.flatten(e, separators=(",", ":"), sort_keys=True)
                    for e in raw_events]
        raise ValueError(variant)

    def table(self, variant, flat):
        """The EventTable of a record or table variant (not `multi`). flat: the
        records of the variant for `compact` and `sorted`, else the default ones."""
        if variant in ("compact", "sorted"):
            return oracle.EventTable(flat)
        if variant == "cs_like":
            return oracle.EventTable(flat, case_sensitive_like=True)
        if variant == "re2":
            return oracle.EventTable(flat, regexp=self.search)
        raise ValueError(variant)


class Run:
    """One rule on one event set: the default hits, and the hits of each variant."""

    def __init__(self, rule, sql, raw_events, ctx, words=None):
        self.rule, self.sql, self.raw, self.ctx = rule, sql, raw_events, ctx
        self.flat = ctx.default_records(raw_events)
        self.table = oracle.EventTable(self.flat)
        self.hits = _canon(self.table.hit_indices(sql))
        self.lists = any(has_list(e) for e in raw_events)
        self.words = sql_words(rule, sql) if words is None else words
        self._records = {}  # compact, sorted -> the flattened records
        self._input = {}    # variant -> the run that has the same input (None: default)
        self._tables = {}   # input -> EventTable
        self._hits = {}     # input -> hits
        self._truth = {}    # input -> per record {atom: bool}
        self._flips = {}    # input -> (grade, single flips) of the closest record

    def records(self, variant):
        if variant not in self._records:
            self._records[variant] = self.ctx.records(variant, self.raw)
        return self._records[variant]

    def input_of(self, variant):
        """The run whose input the variant has: None (the default run), an earlier
        variant, or the variant itself (its input is new). See SAME INPUT."""
        if variant is None or not self.ctx.shortcuts:
            return variant
        if variant not in self._input:
            same = variant
            if variant in ("compact", "sorted"):
                if self.records(variant) == self.flat:
                    same = None
                elif variant == "sorted" and self.records("sorted") == self.records("compact"):
                    same = "compact"
            elif variant == "multi":
                same = variant if self.lists else None
            elif self.ctx.WORD[variant] not in self.words:
                same = None
            self._input[variant] = same
        return self._input[variant]

    def variant_table(self, variant):
        key = self.input_of(variant)
        if key is None:
            return self.table
        if key not in self._tables:
            flat = self.records(key) if key in ("compact", "sorted") else self.flat
            self._tables[key] = self.ctx.table(key, flat)
        return self._tables[key]

    def truth(self, variant=None):
        """Per record {atom: bool}; a correlation: {"<base>/<atom>": bool} of its bases."""
        key = self.input_of(variant)
        if key not in self._truth:
            parts = self.rule.bases.items() if self.rule.is_correlation else [(None, self.rule)]
            rows = [dict() for _ in self.raw]
            for ref, part in parts:
                if key == "multi":
                    found = multi_truth(part, self.raw)
                else:
                    found, _ = part.truth_table(self.variant_table(key))
                for i, row in enumerate(found):
                    rows[i].update({(f"{ref}/{a}" if ref else a): v for a, v in row.items()})
            self._truth[key] = rows
        return self._truth[key]

    def variant_hits(self, variant):
        key = self.input_of(variant)
        if key is None:
            return self.hits                # the same input: the same hits
        if key not in self._hits:
            if key == "multi":
                if self.rule.is_correlation:
                    if self.lists:
                        raise ValueError("the multi-valued model does not cover a "
                                         "correlation rule on records with a list")
                    return self.hits        # no list in any record: the same records
                composed = [[i] for i, row in enumerate(self.truth()) if self.rule.evaluate(row)]
                if composed != self.hits:
                    raise ValueError("internal error: the items' default values, composed "
                                     f"through the condition, give hits {composed}; the "
                                     f"compiled rule gives {self.hits} (report it)")
                self._hits[key] = [[i] for i, row in enumerate(self.truth("multi"))
                                   if self.rule.evaluate(row)]
            else:
                self._hits[key] = _canon(self.variant_table(key).hit_indices(self.sql))
        return self._hits[key]

    def changed_items(self, variant, records):
        """[(record, atom, default truth, variant truth)] on the given records."""
        before, after = self.truth(), self.truth(variant)
        return [(i, atom, before[i][atom], after[i][atom])
                for i in records for atom in before[i] if before[i][atom] != after[i][atom]]

    def _item(self, atom):
        if self.rule.is_correlation:
            ref, _, name = atom.partition("/")
            return self.rule.bases[ref], name
        return self.rule, atom

    def item_field(self, atom):
        rule, name = self._item(atom)
        return rule.item_field[name]

    def item_test(self, atom):
        """How the backend tests the item: "like", "regexp" or "other"."""
        rule, name = self._item(atom)
        sql = rule.item_sql(name)
        return "regexp" if " REGEXP " in sql else "like" if " LIKE " in sql else "other"

    def reads_list(self, record, field):
        """Is the field a list in the raw record (not text that looks like one)?"""
        lists = split_lists(self.raw[record])[1]
        return (field or "").lower() in {name.lower() for name in lists}

    def value(self, record, field):
        """What the default run reads in the field (field names: any letter case)."""
        flat = self.flat[record]
        if field in flat:
            return flat[field]
        return next((v for k, v in flat.items() if k.lower() == (field or "").lower()), None)

    def _flips_of(self, key):
        """(grade, single flips) of the closest record, as the cases gate grades a
        negative case, on the table of one input (None: the default)."""
        if key not in self._flips:
            table = self.variant_table(key)
            verdicts = explain.judge_events(self.rule.stripped(), table.events, table)
            best = min(verdicts, key=lambda v: (explain.KIND_RANK[v.kind], -v.closeness))
            self._flips[key] = (best.kind, set(best.atoms))
        return self._flips[key]

    def weakened(self, variant, case):
        """A near-miss or a filtered case that stays quiet under the variant, while an
        item that it declares (`breaks`) is no longer a single flip that fires the
        rule there. Plain rules, record and table variants only. Returns the text, or
        None."""
        if (self.rule.is_correlation or variant == "multi" or self.hits
                or case.get("kind") not in ("near-miss", "filtered")):
            return None
        key = self.input_of(variant)
        if key is None:
            return None                     # the same input: the same grade
        breaks = case.get("breaks") or []
        declared = breaks if isinstance(breaks, list) else [breaks]
        kind0, atoms0 = self._flips_of(None)
        if kind0 not in explain.NON_TRIVIAL or not set(declared) <= atoms0:
            return None                     # the cases gate fails this case by default
        kind, atoms = self._flips_of(key)
        if kind in explain.NON_TRIVIAL and set(declared) <= atoms:
            return None
        return (f"quiet in both, but `breaks` {declared} is no longer one flip from a hit "
                f"(graded {kind}; single flips: {', '.join(sorted(atoms)) or 'none'})")


# ---- differences -------------------------------------------------------------


class Difference:
    def __init__(self, variant, rule, platform, source, name, kind, run, hits):
        self.variant, self.rule, self.platform = variant, rule, platform
        self.source, self.name, self.kind = source, name, kind
        self.default_hits, self.variant_hits = len(run.hits), len(hits)
        self.lost = [h for h in run.hits if h not in hits]
        self.gained = [h for h in hits if h not in run.hits]
        self.fault = "loss+gain" if self.lost and self.gained else "loss" if self.lost else "gain"
        records = sorted({i for h in self.lost + self.gained for i in h})
        self.changes = []
        try:
            for i, atom, before, after in run.changed_items(variant, records):
                field = run.item_field(atom)
                self.changes.append({"record": i, "item": atom, "default": before,
                                     "variant": after, "field": field,
                                     "test": run.item_test(atom),
                                     "list": run.reads_list(i, field),
                                     "value": core._short(run.value(i, field), 160)})
        except Exception as e:  # noqa: BLE001 - the explanation must not hide the difference
            self.changes.append({"record": -1, "item": f"(cannot explain: {e})", "default": None,
                                 "variant": None, "field": None, "value": ""})
        self.items = sorted({c["item"] for c in self.changes})
        self.status, self.entry, self.note = "new", None, ""

    @property
    def key(self):
        return (self.variant, self.source, self.name)

    def text(self):
        if self.default_hits and not self.variant_hits:
            verdict = f"fires by default, quiet as {self.variant}"
        elif self.variant_hits and not self.default_hits:
            verdict = f"quiet by default, fires as {self.variant}"
        else:
            verdict = (f"fires in both, but the hits differ as {self.variant} "
                       f"({self.default_hits} -> {self.variant_hits})")
        # A set that loses one hit and gains another (loss+gain) gets both meanings.
        positive = self.kind in ("positive", "attack")
        meaning = []
        if self.lost:
            meaning.append("the rule misses the technique on that representation"
                           if positive else "a hit is lost")
        if self.gained:
            meaning.append("a record that is quiet by default fires there" if positive
                           else "the item that the case breaks does not hold it there"
                           if self.kind == "near-miss"
                           else "the filter does not apply there" if self.kind == "filtered"
                           else "a false positive there")
        return f"[{self.variant}] {self.fault}: {verdict}; {', and '.join(meaning)}"

    def lines(self):
        out = []
        for c in self.changes:
            if c["record"] < 0:
                out.append(c["item"])
                continue
            out.append(f"record #{c['record']}: {c['item']}: "
                       f"{'yes' if c['default'] else 'no'} -> {'yes' if c['variant'] else 'no'}"
                       f"; {c['field']} = {c['value']}")
        return out


# ---- one rule ----------------------------------------------------------------

# Each reason names the cause of one variant: what that variant changes for an item.
REASONS = {
    "KEY_ORDER": ("sorted", "the item reads a field that is a list, as JSON text; the "
                            "difference shows with sorted keys and not in the compact "
                            "text, so the item needs the key order of the record"),
    "LIKE_CASE": ("cs_like", "the item is a LIKE test (|contains, |startswith, |endswith or a "
                             "wildcard value); a LIKE that does not fold letter case gives "
                             "another answer"),
    "LIST_TEXT": ("multi", "the item reads a field that is a list; a multi-valued field "
                           "gives the item one element at a time"),
}
SUGGESTED = {variant: reason for reason, (variant, _) in REASONS.items()}


def _proof(entry, diff, compact):
    """None when the reason of an entry holds on this run, else the text."""
    changes = [c for c in diff.changes if c["record"] >= 0]
    if not changes or len(changes) != len(diff.changes):
        return f"{entry['reason']} is not proven: the run cannot name the items that changed"
    if entry["reason"] == "KEY_ORDER":
        if diff.key[1:] in compact:
            return ("KEY_ORDER is not proven: the same event set differs in the compact "
                    "text too, where the key order is the record's")
        if not all(c["list"] for c in changes):
            return "KEY_ORDER is not proven: an item that changed does not read a list"
    elif entry["reason"] == "LIKE_CASE":
        if not all(c["test"] == "like" for c in changes):
            return "LIKE_CASE is not proven: an item that changed is not a LIKE test"
    elif entry["reason"] == "LIST_TEXT":
        if not all(c["list"] for c in changes):
            return "LIST_TEXT is not proven: an item that changed does not read a list"
    return None


class Result:
    """What the gate found for one rule."""

    def __init__(self, name):
        self.name = name
        self.sets = 0
        self.differences = []
        self.failures = []      # (check, message)
        self.warnings = []
        self.lines = []         # more lines for the output: the detail of a failure

    def fail(self, check, message, detail=()):
        self.failures.append((check, message))
        self.lines.append(("FAIL", check, message, list(detail)))

    def warn(self, check, message):
        self.warnings.append((check, message))
        self.lines.append(("warn", check, message, []))

    @property
    def status(self):
        return "FAIL" if self.failures else ("WARN" if self.warnings else "PASS")


def event_sets(rule_path, proof, proof_path, root=None, name=None):
    """([(source, name, kind, raw events, case or None)], errors): the cases of the
    sidecar, then the files of the evidence entries."""
    name = name or (lambda p: p)
    sets, errors = [], []
    path = cases.cases_path(rule_path)
    if os.path.exists(path):
        found, errors = cases.load_cases(path)
        errors = [f"`{name(path)}` {e}" for e in errors]
        sets += [("case", c["name"], c["kind"], c["events"], c) for c in found]
    for entry in (proof or {}).get("evidence", ()):
        for which in ("attack", "benign"):
            try:
                file = evidence._resolve(proof_path, entry[which], root)
                if not os.path.exists(file):
                    raise evidence.EvidenceError(f"{name(file)}: no such file")
                sets.append(("evidence", name(file), which,
                             evidence.load_records(file, name(file)), None))
            except evidence.EvidenceError as e:
                errors.append(f"the {which} file: {e}")
    return sets, errors


def proposal(diff, proof_name):
    """The lines of the entry that would list a difference."""
    entry = {"variant": diff.variant, "source": diff.source, "name": diff.name,
             "fault": diff.fault, "lost": diff.lost, "gained": diff.gained,
             "items": diff.items, "reason": SUGGESTED[diff.variant],
             "why": "TODO: what in the rule makes the difference",
             "owner": "TODO: who accepted it"}
    text = yaml.safe_dump([entry], sort_keys=False, default_flow_style=None, width=200)
    return [f"if the rule cannot remove it, a human adds this to `expected_differences` "
            f"in `{proof_name}`:"] + ["  " + line for line in text.rstrip().splitlines()]


def judge_expected(result, entries, ctx, require_re2, proof_name):
    """Mark each listed difference of one rule as expected, and fail the entries that
    do not hold."""
    by_key = {d.key: d for d in result.differences}
    compact = {d.key[1:] for d in result.differences if d.variant == "compact"}
    seen = set()
    for entry in entries:
        key = (entry["variant"], entry["source"], entry["name"])
        label = f"expected [{entry['variant']}] {entry['source']} {entry['name']}"
        if key in seen:
            result.fail("expected", f"{label}: a second entry for this event set and variant")
            continue
        seen.add(key)
        if entry["variant"] in ctx.skipped:
            if require_re2:
                result.fail("expected", f"{label}: the variant did not run")
            continue
        reason = REASONS.get(entry["reason"])
        diff = by_key.get(key)
        if diff is None:
            bad = f"stale: this run shows no such difference; delete the entry from `{proof_name}`"
        elif reason is None or reason[0] != entry["variant"]:
            names = ", ".join(k for k, v in REASONS.items() if v[0] == entry["variant"])
            bad = (f"reason {entry['reason']!r} is not a reason of the variant "
                   f"{entry['variant']} ({names or 'it has none: correct the rule'})")
        elif diff.fault != entry["fault"] or diff.items != sorted(entry["items"]):
            bad = (f"the difference changed: listed {entry['fault']} on "
                   f"{sorted(entry['items'])}, this run shows {diff.fault} on {diff.items}")
        elif diff.lost != _canon(entry["lost"]) or diff.gained != _canon(entry["gained"]):
            bad = (f"the hits changed: listed lost {_canon(entry['lost'])}, gained "
                   f"{_canon(entry['gained'])}; this run shows lost {diff.lost}, gained "
                   f"{diff.gained}")
        elif str(entry["why"]).lstrip().startswith("TODO") \
                or str(entry["owner"]).lstrip().startswith("TODO"):
            bad = "`why` or `owner` starts with TODO (the text that the gate proposes)"
        else:
            bad = _proof(entry, diff, compact)
        if bad:
            result.fail("expected", f"{label}: {bad}")
            if diff is not None:
                diff.note = "listed, but the entry does not hold"
        else:
            diff.status, diff.entry = "expected", entry


def check_rule(rule_path, proof=None, ctx=None, root=None, name=None, require_re2=False):
    """Check one rule file. `proof` is its parsed proof sidecar (or None), `name` the
    function that makes the text of a path for a message."""
    name = name or (lambda p: p)
    ctx = ctx or Context()
    result = Result(name(rule_path))
    stem = rule_path[:-len(".yml")]
    proof_name = name(stem + ".proof.yml")
    try:
        rule = explain.load(rule_path)
        sql = oracle.compile_rule(rule_path)
    except Exception as e:  # noqa: BLE001
        result.fail("loads", f"the rule does not load: {type(e).__name__}: {e}")
        return result
    sets, errors = event_sets(rule_path, proof, stem + ".proof.yml", root, name)
    for error in errors:
        result.fail("loads", error)
    result.sets = len(sets)
    words = sql_words(rule, sql)
    platform = str((rule.logsource or {}).get("product") or "unknown")
    weakened = []
    for source, set_name, kind, raw, case in sets:
        try:
            run = Run(rule, sql, raw, ctx, words)
        except Exception as e:  # noqa: BLE001
            result.fail("loads", f"{source} {kind} {set_name}: cannot check: "
                                 f"{type(e).__name__}: {e}")
            continue
        for variant in ctx.variants:
            try:
                hits = run.variant_hits(variant)
            except Exception as e:  # noqa: BLE001 - one variant must not hide the others
                result.fail("check", f"{source} {kind} {set_name}: [{variant}] cannot check: "
                                     f"{type(e).__name__}: {e}")
                continue
            if hits != run.hits:
                result.differences.append(Difference(variant, result.name, platform, source,
                                                     set_name, kind, run, hits))
            elif case is not None:
                why = run.weakened(variant, case)
                if why:
                    weakened.append(f"{source} {kind} {set_name}: [{variant}] weakened: {why}")
    judge_expected(result, (proof or {}).get("expected_differences", ()), ctx, require_re2,
                   proof_name)
    for d in result.differences:
        if d.status == "expected":
            continue
        note = f" ({d.note})" if d.note else ""
        detail = d.lines()
        if d.note:
            pass
        elif d.variant in SUGGESTED:
            detail += proposal(d, proof_name)
        else:
            detail.append(f"the variant {d.variant} has no reason that an entry can give: "
                          "correct the rule")
        result.fail("difference", f"{d.source} {d.kind} {d.name}: {d.text()}{note}", detail)
    for text in weakened:
        result.warn("weakened", text)
    return result


_IN_FORCE = {}


def not_in_force(ctx):
    """in_force(ctx), kept for the rest of this process: the probes give one answer
    for one process."""
    key = (type(ctx), ctx.default_records, tuple(ctx.variants))
    if key not in _IN_FORCE:
        _IN_FORCE[key] = in_force(ctx)
    return _IN_FORCE[key]


def run(rules, out=print, name=None, root=None, require_re2=False, ctx=None):
    """Check each rule of `rules` ((path, proof) pairs). Returns (exit code, results,
    faults): faults are the (check, message) problems of the gate itself (a variant
    that is not in force, RE2 that is required and missing); the rules are not
    checked then."""
    ctx = ctx or Context()
    faults = []
    if ctx.skipped and require_re2:
        faults.append(("re2", "the config sets `require_re2`, and "
                              + "; ".join(ctx.skipped.values())))
    faults += [("in_force", f"the variant {variant} is not in force: {why}")
               for variant, why in not_in_force(ctx).items()]
    if faults:
        for check, message in faults:
            out(f"ERROR {check}: {message}")
        return 1, [], faults
    ran = ", ".join(ctx.variants)
    results = [check_rule(path, proof, ctx, root, name, require_re2) for path, proof in rules]
    for r in results:
        known = [d for d in r.differences if d.status == "expected"]
        out(f"{r.status:<4}  {r.name}: {r.sets} event set(s)"
            + (f", same hits as {ran}" if not r.failures else "")
            + (f"; {len(known)} expected difference(s)" if known else ""))
        for d in known:
            out(f"      known {d.source} {d.kind} {d.name}: [{d.variant}] {d.fault}, expected "
                f"({d.entry['reason']}, owner {d.entry['owner']}"
                + (f", defect {d.entry['defect']}" if d.entry.get("defect") else "") + ")")
        for level, check, message, detail in r.lines:
            out(f"      {level} {check}: {message}")
            for line in detail:
                out("          " + line)
    out("")
    for variant, why in ctx.skipped.items():
        out(f"NOT RUN: variant {variant}: {why}. Nothing is proven for it "
            "(`require_re2 = true` in the config makes this a failure).")
    failed = sum(1 for r in results if r.failures)
    known = sum(1 for r in results for d in r.differences if d.status == "expected")
    sets = sum(r.sets for r in results)
    if failed:
        out(f"FAILED: {failed} of {len(results)} rule(s) have a new difference under a "
            "variant, or an expected entry that does not hold.")
        return 1, results, []
    out(f"Each rule gives the same hits under {ran} ({len(results)} rule(s), {sets} event "
        f"set(s); {known} expected difference(s)).")
    return 0, results, []


# ---- golden probes (docs/semantics.md) ---------------------------------------

# (id, statement, detection, record, {variant: fires}); "default" is the oracle as
# each gate runs it, and a variant that the row does not name gives the default
# answer. tests/test_variants.py proves each cell.
PROBES = [
    ("eq-case", "equality is case-sensitive (SQL `=`; Sigma's default is not)",
     {"s": {"verb": "Create"}, "condition": "s"}, {"verb": "create"}, {"default": False}),
    ("eq-list-case", "a list of values is an OR of equalities; each one is case-sensitive",
     {"s": {"verb": ["Create", "Update"]}, "condition": "s"}, {"verb": "update"},
     {"default": False}),
    ("contains-case", "|contains ignores ASCII case (LIKE)",
     {"s": {"verb|contains": "Create"}, "condition": "s"}, {"verb": "create"},
     {"default": True, "cs_like": False}),
    ("startswith-case", "|startswith ignores ASCII case (LIKE)",
     {"s": {"verb|startswith": "CRE"}, "condition": "s"}, {"verb": "create"},
     {"default": True, "cs_like": False}),
    ("endswith-case", "|endswith ignores ASCII case (LIKE)",
     {"s": {"verb|endswith": "ATE"}, "condition": "s"}, {"verb": "create"},
     {"default": True, "cs_like": False}),
    ("wildcard-case", "a wildcard value is LIKE, so it ignores ASCII case; the same "
                      "value without the wildcard does not",
     {"s": {"verb": "CRE*"}, "condition": "s"}, {"verb": "create"},
     {"default": True, "cs_like": False}),
    ("contains-non-ascii", "LIKE folds ASCII letters only",
     {"s": {"name|contains": "ÉTÉ"}, "condition": "s"}, {"name": "été"},
     {"default": False}),
    ("cased-case", "|cased is case-sensitive (GLOB)",
     {"s": {"verb|cased": "Create"}, "condition": "s"}, {"verb": "create"}, {"default": False}),
    ("cidr-like", "|cidr matches an address of the network (a LIKE test on its text)",
     {"s": {"ip|cidr": "192.0.2.0/24"}, "condition": "s"}, {"ip": "192.0.2.77"},
     {"default": True}),
    ("list-equality", "equality on a list never matches (the field is the JSON text)",
     {"s": {"user.groups": "system:masters"}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}}, {"default": False, "multi": True}),
    ("list-contains", "|contains matches inside the JSON text of a list",
     {"s": {"user.groups|contains": "system:MASTERS"}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}},
     {"default": True, "cs_like": False}),
    ("list-quotes", "a value with the JSON quotes of an element matches the text only",
     {"s": {"user.groups|contains": '"system:masters"'}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}}, {"default": True, "multi": False}),
    ("list-element-anchored", "an anchored |re value matches one element of a multi-valued "
                              "field only, not the JSON text of the list",
     {"s": {"user.groups|re": "^system:masters$"}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}}, {"default": False, "multi": True}),
    ("list-longer-element", "neither the value with the JSON quotes of an element nor the "
                            "anchored value matches a longer element that has no quote and "
                            "no line break",
     {"s": {"user.groups|re": ['\\"system:masters\\"', "^system:masters$"]}, "condition": "s"},
     {"user": {"groups": ["system:masters-readonly", "dev"]}}, {"default": False}),
    ("list-quotes-in-element", "as multi, a value with the JSON quotes of an element matches a "
                               "longer element that holds the name in quotes",
     {"s": {"user.groups|re": '\\"system:masters\\"'}, "condition": "s"},
     {"user": {"groups": ['x"system:masters"y', "dev"]}}, {"default": False, "multi": True}),
    ("list-escaped-quote", "the JSON text writes a quote inside an element as `\\\"`, so a "
                           "value with the JSON quotes of an element matches a longer element "
                           "that ends with a quote and the name",
     {"s": {"user.groups|re": '\\"system:masters\\"'}, "condition": "s"},
     {"user": {"groups": ['x"system:masters', "dev"]}}, {"default": True, "multi": False}),
    ("list-blank", "the JSON text has a blank after each `,` and `:`",
     {"s": {"user.groups|contains": '"system:masters", "dev"'}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}},
     {"default": True, "compact": False, "sorted": False, "multi": False}),
    ("list-no-blank", "the text without blanks does not match by default",
     {"s": {"user.groups|contains": '"system:masters","dev"'}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}},
     {"default": False, "compact": True, "sorted": True}),
    ("list-key-order", "the JSON text keeps the key order of the record",
     {"s": {"rules|re": '\\"verbs\\":\\s*\\[[^\\]]*\\],\\s*\\"apiGroups\\"'}, "condition": "s"},
     {"rules": [{"verbs": ["*"], "apiGroups": [""]}]},
     {"default": True, "compact": True, "sorted": False}),
    ("list-scalars-text", "a scalar element is as JSON writes it (`true`, `null`, a string "
                          "in quotes)",
     {"s": {"v": '[1, true, null, "x"]'}, "condition": "s"}, {"v": [1, True, None, "x"]},
     {"default": True, "compact": False, "sorted": False, "multi": False}),
    ("list-leaf-no-field", "a name below a list is not a field",
     {"s": {"rules.verbs|exists": True}, "condition": "s"}, {"rules": [{"verbs": ["*"]}]},
     {"default": False}),
    ("list-empty-exists", "an empty list is the text `[]`, so the field exists",
     {"s": {"items|exists": True}, "condition": "s"}, {"items": []},
     {"default": True, "multi": False}),
    ("object-empty-exists", "an empty object leaves no field",
     {"s": {"spec|exists": True}, "condition": "s"}, {"spec": {}}, {"default": False}),
    ("object-no-field", "an object with a leaf has no field of its own",
     {"s": {"spec|exists": True}, "condition": "s"}, {"spec": {"a": 1}}, {"default": False}),
    ("object-leaf", "a leaf of an object is a field with a dotted name",
     {"s": {"spec.a": 1}, "condition": "s"}, {"spec": {"a": 1}}, {"default": True}),
    ("list-non-ascii", "the JSON text escapes a non-ASCII character",
     {"s": {"names|contains": "é"}, "condition": "s"}, {"names": ["café"]},
     {"default": False, "multi": True}),
    ("re-case", "|re is case-sensitive",
     {"s": {"verb|re": "Create"}, "condition": "s"}, {"verb": "create"}, {"default": False}),
    ("re-i", "|re|i ignores case",
     {"s": {"verb|re|i": "Create"}, "condition": "s"}, {"verb": "create"}, {"default": True}),
    ("re-i-non-ascii", "|re|i folds a non-ASCII letter too",
     {"s": {"name|re|i": "ÉTÉ"}, "condition": "s"}, {"name": "été"}, {"default": True}),
    ("re-search", "|re is a search, not a match of the whole value",
     {"s": {"apiVersion|re": "v1"}, "condition": "s"}, {"apiVersion": "apps/v1beta1"},
     {"default": True}),
    ("re-anchored", "with `^` and `$`, |re must match the whole value",
     {"s": {"apiVersion|re": "^v1$"}, "condition": "s"}, {"apiVersion": "apps/v1beta1"},
     {"default": False}),
    ("re-dot-newline", "`.` does not match a line break",
     {"s": {"line|re": "a.b"}, "condition": "s"}, {"line": "a\nb"}, {"default": False}),
    ("re-s", "with |s, `.` matches a line break",
     {"s": {"line|re|s": "a.b"}, "condition": "s"}, {"line": "a\nb"}, {"default": True}),
    ("re-m", "with |m, `^` matches at the start of each line",
     {"s": {"line|re|m": "^b"}, "condition": "s"}, {"line": "a\nb"}, {"default": True}),
    ("re-space-class", "`\\s` matches a no-break space in Python re, not in RE2",
     {"s": {"line|re": "rewrite\\sname"}, "condition": "s"}, {"line": "rewrite name"},
     {"default": True, "re2": False}),
    ("re-dollar-newline", "`$` matches before a final line break in Python re, not in RE2",
     {"s": {"line|re": "end$"}, "condition": "s"}, {"line": "the end\n"},
     {"default": True, "re2": False}),
    ("field-name-case", "a field name matches without regard to letter case (SQLite "
                        "columns)",
     {"s": {"Verb": "create"}, "condition": "s"}, {"verb": "create"}, {"default": True}),
    ("number-text", "the text of a number does not equal the number",
     {"s": {"code": "200"}, "condition": "s"}, {"code": 200}, {"default": False}),
    ("text-number", "a number does not equal the text of the number",
     {"s": {"code": 200}, "condition": "s"}, {"code": "200"}, {"default": False}),
    ("number-number", "a number equals the number",
     {"s": {"code": 200}, "condition": "s"}, {"code": 200}, {"default": True}),
    ("int-float", "an integer equals the float of the same value",
     {"s": {"code": 200}, "condition": "s"}, {"code": 200.0}, {"default": True}),
    ("like-on-number", "LIKE reads a number as its text",
     {"s": {"code|startswith": "2"}, "condition": "s"}, {"code": 200}, {"default": True}),
    ("re-on-number", "|re reads a number as its text",
     {"s": {"code|re": "^2[0-9][0-9]$"}, "condition": "s"}, {"code": 200}, {"default": True}),
    ("gt-text", "|gt puts a text value above each number (the order of SQLite)",
     {"s": {"n|gt": 5}, "condition": "s"}, {"n": "1"}, {"default": True}),
    ("bool-true", "`field: true` holds on a JSON true",
     {"s": {"flag": True}, "condition": "s"}, {"flag": True}, {"default": True}),
    ("bool-on-text", "`field: true` holds on the text `true` too",
     {"s": {"flag": True}, "condition": "s"}, {"flag": "true"}, {"default": True}),
    ("text-on-bool", "the text `true` does not equal a JSON true (the table holds 1)",
     {"s": {"flag": "true"}, "condition": "s"}, {"flag": True}, {"default": False}),
    ("null-absent", "`field: null` holds on a record without the field",
     {"s": {"verb": "delete", "dryRun": None}, "condition": "s"}, {"verb": "delete"},
     {"default": True}),
    ("null-json-null", "`field: null` holds on a JSON null",
     {"s": {"verb": "delete", "dryRun": None}, "condition": "s"},
     {"verb": "delete", "dryRun": None}, {"default": True}),
    ("null-empty", "`field: null` does not hold on an empty string",
     {"s": {"f": None}, "condition": "s"}, {"f": ""}, {"default": False}),
    ("null-empty-list", "`field: null` does not hold on an empty list (the text `[]`); as "
                        "multi the field has no value, and the item holds",
     {"s": {"f": None}, "condition": "s"}, {"f": []}, {"default": False, "multi": True}),
    ("empty-absent", "an empty string does not match a record without the field",
     {"s": {"verb": "get", "f": ""}, "condition": "s"}, {"verb": "get"}, {"default": False}),
    ("exists-json-null", "`|exists: true` does not hold on a JSON null",
     {"s": {"f|exists": True}, "condition": "s"}, {"f": None}, {"default": False}),
    ("exists-false-absent", "`|exists: false` holds on a record without the field",
     {"s": {"verb": "get", "f|exists": False}, "condition": "s"}, {"verb": "get"},
     {"default": True}),
    ("not-absent", "`not filter` keeps a record without the filter's field (two-valued logic)",
     {"s": {"verb": "delete"}, "f": {"dryRun": "All"}, "condition": "s and not f"},
     {"verb": "delete"}, {"default": True}),
]


def _probe_rule(detection, ident="probe"):
    return explain.from_docs([{"title": ident, "logsource": {"product": "probe"},
                                     "detection": detection}])


def probe_results(ctx):
    """[(id, statement, {name: fires}, {name: expected})] for "default" and each variant
    that runs."""
    out = []
    for ident, statement, detection, record, expect in PROBES:
        rule = _probe_rule(detection, ident)
        run = Run(rule, rule.sql, [record], ctx)
        got = {"default": bool(run.hits)}
        want = {"default": expect["default"]}
        for variant in ctx.variants:
            got[variant] = bool(run.variant_hits(variant))
            want[variant] = expect.get(variant, expect["default"])
        out.append((ident, statement, got, want))
    return out


def in_force(ctx):
    """{variant: why} for each variant that runs and is NOT in force (see IN FORCE in
    the module text).

    A variant is in force when each probe that names it (a row of PROBES whose
    answers hold the variant) gives the answer that the row declares for it, and one
    of these answers is not the default answer of its probe. Only the cells of the
    variant count: a fault of one variant does not name another one. A probe that
    does not name the variant is not read here; the self-test proves each cell."""
    named = {ident: expect for ident, _, _, _, expect in PROBES}
    results = probe_results(ctx)
    dead = {}
    for variant in ctx.variants:
        rows = [(ident, got, want) for ident, _, got, want in results if variant in named[ident]]
        wrong = [ident for ident, got, want in rows if got[variant] != want[variant]]
        if wrong:
            dead[variant] = ("as this variant, the probe(s) " + ", ".join(wrong) + " do not give "
                             "the answer that the table PROBES declares")
        elif not any(got[variant] != got["default"] for _, got, _ in rows):
            dead[variant] = "no probe that names it gives another answer than the default run"
    return dead


# ---- the probe table as text -------------------------------------------------


def _rule_value(value):
    """A value of an item as a rule file writes it: text in single quotes (in double
    quotes with escapes when it holds a character that does not print)."""
    if isinstance(value, list):
        return "[" + ", ".join(_rule_value(v) for v in value) + "]"
    if isinstance(value, str) and value.isprintable():
        return "'" + value.replace("'", "''") + "'"
    return json.dumps(value)        # a number, true, false, null; text with escapes


def probe_item(detection):
    """The detection of a probe as text: `field|modifier: value`. With more than one
    selection: the condition, with each selection in brackets in place of its name."""
    def one(selection):
        return ", ".join(f"{field}: {_rule_value(value)}" for field, value in selection.items())
    names = [name for name in detection if name != "condition"]
    if names == [detection["condition"]]:
        return one(detection[names[0]])
    return re.sub(r"\b(" + "|".join(re.escape(name) for name in names) + r")\b",
                  lambda found: "(" + one(detection[found.group(1)]) + ")", detection["condition"])


def probe_record(record):
    """The record of a probe as JSON text; a character that does not print (a
    no-break space) is an escape."""
    text = json.dumps(record, ensure_ascii=False)
    return "".join(ch if ch.isprintable() else f"\\u{ord(ch):04x}" for ch in text)


def _code_cell(text):
    """Text as a code span of a table cell: a `|` is escaped, or it would end the cell."""
    return "`" + text.replace("|", "\\|") + "`"


def probes_table(ctx):
    """(lines, count of cells that are not as PROBES declares): the golden probes as
    a Markdown table: the probe, its statement, its detection, its record, and one
    column for the default run and for each variant of VARIANTS. A cell of those
    columns is the answer of this run. For a variant that does not run here (re2
    without the module) it is the answer that PROBES declares. So the table is the
    same text with and without the module while each answer is as declared."""
    names = ["default"] + list(VARIANTS)
    lines = ["| probe | statement | detection | record | " + " | ".join(names) + " |",
             "|---|---|---|---|" + "---|" * len(names)]
    declared = {ident: expect for ident, _, _, _, expect in PROBES}
    shown = {ident: (_code_cell(probe_item(detection)), _code_cell(probe_record(record)))
             for ident, _, detection, record, _ in PROBES}
    bad = 0
    for ident, statement, got, _ in probe_results(ctx):
        cells = []
        for name in names:
            wanted = declared[ident].get(name, declared[ident]["default"])
            fires = got.get(name, wanted)
            cell = "fires" if fires else "quiet"
            if fires != wanted:
                cell += " (WANT " + ("fires" if wanted else "quiet") + ")"
                bad += 1
            cells.append(cell)
        lines.append(f"| `{ident}` | " + statement.replace("|", "\\|") + " | "
                     + " | ".join(shown[ident] + tuple(cells)) + " |")
    return lines, bad


def print_probes(ctx=None, out=print):
    ctx = ctx or Context()
    lines, bad = probes_table(ctx)
    for line in lines:
        out(line)
    for variant, why in ctx.skipped.items():
        out(f"\nNOT RUN: variant {variant}: {why}. Its column is what the table of the "
            "probes declares.")
    return 1 if bad else 0


# A document holds the table of probes_table() between two marker lines, and its
# text names a probe by its id in a code span. In such a document a code span of
# lower-case words joined by hyphens (`eq-case`) is always the name of a golden
# probe: write any other such text without a code span.
DOC_BEGIN, DOC_END = "<!-- probes:begin -->", "<!-- probes:end -->"
DOC_NOTE = ("<!-- Generated by `detproof probes --write-doc` from the golden probes of "
            "detproof. Do not edit by hand. -->")
_PROBE_NAME = re.compile(r"`([a-z0-9]+(?:-[a-z0-9]+)+)`")


def doc_block(ctx):
    """(the text between the two markers of a document, the count of cells that are
    not as PROBES declares)."""
    lines, bad = probes_table(ctx)
    return "\n" + "\n".join([DOC_NOTE, ""] + lines + [""]) + "\n", bad


def split_doc(text):
    """(text up to and with the begin marker, the block, text from the end marker), or
    None when the text does not hold each marker one time, in that order."""
    if text.count(DOC_BEGIN) != 1 or text.count(DOC_END) != 1 \
            or text.index(DOC_BEGIN) > text.index(DOC_END):
        return None
    head, rest = text.split(DOC_BEGIN, 1)
    block, tail = rest.split(DOC_END, 1)
    return head + DOC_BEGIN, block, DOC_END + tail


def check_doc(path, ctx=None):
    """(problems, count of probe names in the text) of the document at `path`.

    A problem is a line of text: the file or a marker is missing; the block between
    the markers is not the table of this run (STALE); the text outside the block
    names a probe that PROBES does not hold (UNKNOWN); a probe of PROBES has no name
    in the text outside the block (UNUSED: no statement of the document rests on
    that row)."""
    ctx = ctx or Context()
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as e:
        return [f"MISSING: {path}: cannot read: {getattr(e, 'strerror', None) or e}"], 0
    parts = split_doc(text)
    if parts is None:
        return [f"ERROR: {path}: want one line `{DOC_BEGIN}` and, after it, one line "
                f"`{DOC_END}`: the probe table goes between them"], 0
    head, block, tail = parts
    problems = []
    wanted, bad = doc_block(ctx)
    if bad:
        problems.append(f"ERROR: {bad} answer(s) of the golden probes are not as detproof "
                        "declares them (`detproof probes` shows the cells with WANT): this "
                        "installation does not evaluate a rule as detproof expects")
    if block != wanted:
        import difflib
        changed = [line for line in difflib.unified_diff(
            block.splitlines(), wanted.splitlines(), "in the document", "of this run",
            lineterm="", n=0) if not line.startswith(("---", "+++", "@@"))]
        problems.append(f"STALE: the probe table of {path} differs from the golden probes; "
                        f"run `detproof probes --write-doc {path}`\n"
                        + "\n".join("    " + line for line in changed[:12])
                        + (f"\n    ... ({len(changed) - 12} more line(s))"
                           if len(changed) > 12 else ""))
    known = [ident for ident, *_ in PROBES]
    outside = re.sub(r"(?ms)^```.*?^```$", "", head + tail)
    named = _PROBE_NAME.findall(outside)
    for name in sorted(set(named) - set(known)):
        line = 1 + text[:text.index(f"`{name}`")].count("\n")
        problems.append(f"UNKNOWN: {path} line {line} names the probe `{name}`, and there is "
                        "no such golden probe. In this document a code span of lower-case "
                        "words joined by hyphens is the name of a golden probe")
    for name in known:
        if name not in named:
            problems.append(f"UNUSED: the probe `{name}` is a row of the table, and no "
                            f"statement of {path} names it: say what the row proves")
    return problems, len(named)


def print_doc_check(path, ctx=None, out=print):
    ctx = ctx or Context()
    problems, named = check_doc(path, ctx)
    for problem in problems:
        out(problem)
    for variant, why in ctx.skipped.items():
        out(f"NOT RUN: variant {variant}: {why}. Its column was compared with what the "
            "table of the probes declares.")
    if problems:
        out(f"FAILED: {path} does not agree with the golden probes: {len(problems)} "
            "problem(s).")
        return 1
    out(f"OK: {path}: the table of the {len(PROBES)} golden probes is current, and each of "
        f"the {named} probe name(s) in the text is a row of it.")
    return 0


def write_doc(path, ctx=None, out=print):
    """Put the table of this run between the markers of the document, then check it."""
    ctx = ctx or Context()
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as e:
        out(f"MISSING: {path}: cannot read: {getattr(e, 'strerror', None) or e}")
        return 1
    parts = split_doc(text)
    wanted, bad = doc_block(ctx)
    if parts is None or bad:
        # No marker: nothing says where the table goes. A wrong answer: the table
        # would hold a WANT cell.
        return print_doc_check(path, ctx, out)
    new = parts[0] + wanted + parts[2]
    if new != text:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(new)
    out(f"{'wrote' if new != text else 'unchanged:'} the probe table of {path}")
    return print_doc_check(path, ctx, out)

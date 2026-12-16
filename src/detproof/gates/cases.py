"""
Run the offline test cases that ship next to a Sigma rule.

A rule `<stem>.yml` may carry a sidecar file `<stem>.cases.jsonl` beside it: one JSON object per line, each a small
event set with a declared expectation. The cases run through the same pySigma
SQLite backend as every gate (detproof.oracle), and detproof.explain checks that
each negative case really tests what it says it tests.

Case fields:

  name     unique within the file.
  kind     positive    the rule must fire (expect "match").
           near-miss   keeps part of the technique's surface (some selection item
                       holds) but breaks one required part (a wrong argument, a
                       missing field, half a correlation).
           filtered    the selections hold and an allowlist / `not filter` item
                       alone suppresses it (an allowlisted look-alike).
           confounder  a look-alike that must not fire for a reason that is not
                       one atom (e.g. a different provenance); must not be trivial
                       (some positive item must hold).
           benign      ordinary activity that must not fire. Any shape.
  breaks   near-miss / filtered only: the condition atom(s) the case is built to
           flip. For a plain rule an atom is one detection ITEM, named
           `<block>.<field>` (`selection.a1`, `allowed_processes.comm`),
           `<block>[i].<field>` inside a list of maps, or `<block>` for a keyword
           list; when one map holds several items on the same field, each keeps
           its modifiers (`selection.exe|startswith`, `selection.exe|endswith`).
           For a correlation rule it is `base:<ref>` (the base rule's name or id,
           as the correlation's `rules:` lists it), `group-by`, `timespan`,
           `order` (temporal_ordered) or `threshold` (event_count / value_count).
           The runner computes which single flips would fire the rule (for a
           correlation: which single-atom repairs make the compiled rule fire)
           and fails the case unless every declared atom is among them. A case
           where no positive item holds is trivial however few flips away it is,
           and a flip only counts through a branch the event already shares, so
           an unrelated event cannot be passed off as a near-miss. An item of a
           null guard or a null-safe copy (the rule's null_helpers()) only
           makes a `not` null-safe, and no record flips it alone, so a case that
           names one fails: name the filter's item.
           (`detproof cases --atoms RULE` lists a rule's atoms.)
  why      one line: what the case proves.
  events   the event set, as the log source writes it (nested JSON is flattened
           the way the oracle flattens it; flat events stay flat). Each
           event is a JSON object. The events of a case share one SQLite table
           (oracle.EventTable), so no event may hold two keys that differ only
           in the letter case of their ASCII letters (`comm`, `Comm`; in two events
           they share one column), a key `_rowid` or `rowid` in any letter case, or
           a value that SQLite does not hold as it is (an integer outside 64 bits,
           NaN, a lone surrogate); and no two keys of one event may give one
           field (`{"a": {"b": 1}, "a.b": 2}`). Such a case is an ERROR line that
           names the rule, the line and the case.
  source   optional provenance note ("synthetic: ..." or "recorded: ...").

Usage:
    detproof cases RULE.yml [RULE.yml ...]
    detproof cases --explain RULE.yml     # print every case's block table
    detproof cases --atoms RULE.yml       # list the rule's atoms
"""

import json
import os

from .. import explain
from ..oracle import events as oracle
from ..oracle import jsonread

KINDS = {"positive", "near-miss", "filtered", "confounder", "benign"}
REQUIRED = ("name", "kind", "why", "events")


def cases_path(rule_path):
    return rule_path[:-len(".yml")] + ".cases.jsonl"


def load_cases(path):
    """Parse a sidecar file. Returns (cases, errors).

    A line that is not a well-formed case is an error that names the line (and the
    case, when the line has a name that is a string), and it is not judged: it is not
    JSON, or not a JSON object, it lacks a field, its name, kind, events or breaks has
    the wrong type, or its events cannot be put in one event table (event_problem()).
    A line with bytes that are not UTF-8 is such an error too: it names the first such
    byte and its character in the line; and so is a line with JSON that the gate
    cannot read (too deep for json or for flatten(), a number with too many digits),
    a line whose field outside the events holds a lone surrogate (no line of a
    gate can print the name, the `why` or the atom that holds it), and a line with
    an object that holds one key two times (json keeps only the last value, so an
    event of the case would not be the event that the line shows). Such an object in
    the events names the case; the case object itself names only the line (its name
    can be one of the two values)."""
    cases, errors, names = [], [], set()
    with open(path, encoding="utf-8", errors="surrogateescape") as fh:
        for n, text in enumerate(fh, 1):
            line = text.strip()
            if not line:
                continue
            bad = next((i for i, ch in enumerate(text) if 0xDC80 <= ord(ch) <= 0xDCFF), None)
            if bad is not None:
                errors.append(f"line {n}: bytes that are not UTF-8 (the byte "
                              f"0x{ord(text[bad]) - 0xDC00:02x} at character {bad + 1} of the "
                              "line)")
                continue
            try:
                case = json.loads(line, object_pairs_hook=jsonread.pairs)
            except json.JSONDecodeError as e:
                errors.append(f"line {n}: not JSON ({e})")
                continue
            except (ValueError, RecursionError) as e:  # too deep, a number too long
                errors.append(f"line {n}: {_cannot_read(e)}")
                continue
            if not isinstance(case, dict):
                errors.append(f"line {n}: not a JSON object ({_json_type(case)}): each line "
                              "of a sidecar is one case, an object")
                continue
            problem = _surrogate_problem(case)
            if problem:
                errors.append(f"line {n}: {problem}")
                continue
            if "name" in case and not isinstance(case["name"], str):
                errors.append(f"line {n}: the name is {_json_type(case['name'])}, not a string")
                continue
            # From here, an error of a line that has a name names the case.
            of = f"case {case['name']!r}: " if "name" in case else ""
            key = jsonread.key_twice(case)
            if key is not None:
                twice = jsonread.twice_text(key)
                errors.append(f"line {n}: {'' if type(case) is jsonread.Twice else of}{twice}")
                continue
            missing = [k for k in REQUIRED if k not in case]
            if missing:
                errors.append(f"line {n}: {of}missing {', '.join(missing)}")
                continue
            if not isinstance(case["kind"], str) or case["kind"] not in KINDS:
                errors.append(f"line {n}: {of}unknown kind {case['kind']!r}")
                continue
            if case["name"] in names:
                errors.append(f"line {n}: duplicate name {case['name']!r}")
                continue
            if not isinstance(case["events"], list) or not case["events"]:
                errors.append(f"line {n}: {of}events must be a non-empty list")
                continue
            if case["kind"] in ("near-miss", "filtered") and not case.get("breaks"):
                errors.append(f"line {n}: {of}a {case['kind']} case must declare `breaks`")
                continue
            breaks = case.get("breaks")
            if breaks is not None and not (isinstance(breaks, str) or isinstance(breaks, list)
                                           and all(isinstance(a, str) for a in breaks)):
                errors.append(f"line {n}: {of}`breaks` must be an atom name or a list of atom "
                              "names (strings)")
                continue
            try:
                problem = event_problem(case["events"])
            except RecursionError as e:  # an object that json reads and flatten() cannot
                problem = _cannot_read(e)
            if problem:
                errors.append(f"line {n}: {of}{problem}")
                continue
            names.add(case["name"])
            case["_line"] = n
            cases.append(case)
    return cases, errors


def _surrogate_problem(case):
    """The text of the first lone surrogate (U+D800 to U+DFFF) in a field of a case
    outside its events (in a key or a string, at any depth), or None. A JSON escape such
    as \\ud800 gives one. It is not text of UTF-8, so no line of a gate can print the
    name, the `why` or the atom of `breaks` that holds it. event_problem() tests the
    events."""
    for field, value in case.items():
        if field == "events":
            continue
        stack = [field, value]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                stack += [*node.keys(), *node.values()]
            elif isinstance(node, list):
                stack += node
            elif isinstance(node, str):
                ch = oracle._surrogate(node)
                if ch is not None:
                    return (f"the field {field!r} holds the lone surrogate U+{ord(ch):04X}, "
                            "which is not text of UTF-8, so no line of a gate can print it")
    return None


def _cannot_read(error):
    """The text of a problem of JSON that json.loads() or flatten() cannot read."""
    text = str(error).split("\n")[0]
    return (f"JSON that the gate cannot read ({type(error).__name__}: "
            + (text if len(text) <= 100 else text[:100] + "...") + ")")


def _json_type(value):
    """The JSON name of the type of a parsed value (`null`, `a number`, ...)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return {dict: "an object", list: "an array", str: "a string"}.get(type(value), "a number")


def event_problem(events):
    """Why the events of one case cannot be judged, or None.

    run_case() flattens each event (oracle.flatten) and puts all the events of
    the case in one SQLite table (oracle.EventTable). So each event must be a
    JSON object, and the table must hold each flat event: oracle.event_problem()
    is the test of the table itself (no two keys of the event that give one field,
    as {"a.b": 1, "a": {"b": 2}} does: flatten keeps only one value; no key that
    hides a row id that the queries read or that no column name can hold, no two keys
    of one event that differ only in the letter case of their ASCII letters, no value
    that SQLite does not hold as it is).
    Keys of that kind in two events of a case share one column, as a rule field reads
    them. Raises RecursionError for an event too deep to flatten."""
    for i, event in enumerate(events, 1):
        where = f"event {i} of {len(events)}"
        if not isinstance(event, dict):
            return (f"{where} is not a JSON object ({_json_type(event)}): an event is one "
                    "record of the log")
        problem = oracle.event_problem(oracle.flatten(event))
        if problem:
            return f"{where}: {problem[1]} (one event table cannot hold the event)"
    return None


class CaseResult:
    def __init__(self, case, ok, detail, verdict):
        self.case, self.ok, self.detail, self.verdict = case, ok, detail, verdict


def run_case(rule, case):
    """Judge one case. Returns a CaseResult.

    The case is graded on the rule without its null guards and null-safe copies
    (the rule's stripped()): on a real record the verdict is the same, and a
    helper item is no item a case can break."""
    events = [oracle.flatten(e) for e in case["events"]]
    helpers, rule = rule.null_helpers(), rule.stripped()
    verdicts = explain.judge_events(rule, events)
    if rule.is_correlation:
        verdict = verdicts[0]
    else:
        # The case fires if any of its events fires; otherwise it is as close as
        # its closest event.
        verdict = min(verdicts, key=lambda v: (explain.KIND_RANK[v.kind], -v.closeness))
    if any(v.mismatch for v in verdicts):
        return CaseResult(case, False, "the item-by-item verdict disagrees with the "
                          "compiled rule on this case; the grading cannot be trusted (report it)",
                          verdict)
    kind = case["kind"]
    if kind == "positive":
        if verdict.fired:
            return CaseResult(case, True, "fires", verdict)
        return CaseResult(case, False, f"expected a match, got {verdict.kind}"
                          + (f" (one flip would fire it: {', '.join(verdict.atoms)})"
                             if verdict.atoms else ""), verdict)
    if verdict.fired:
        return CaseResult(case, False, f"expected no match, but the rule fires ({kind} case)",
                          verdict)
    if kind in ("near-miss", "filtered"):
        declared = case["breaks"] if isinstance(case["breaks"], list) else [case["breaks"]]
        named = [a for a in declared if a in helpers]
        if named:
            return CaseResult(case, False, "`breaks` names a null-safety item, which only makes "
                              "a `not` null-safe and which no record flips alone: "
                              + "; ".join(_helper_text(a, helpers[a]) for a in named)
                              + ". Name the filter's item instead (for a record that the filter "
                              "alone suppresses, as kind filtered)", verdict)
        unknown = [a for a in declared if a not in rule.atoms]
        if unknown:
            ambiguous = {a: [b for b in rule.atoms if b.startswith(a + "|")] for a in unknown}
            hint = "; ".join(f"{a} is ambiguous, name one of: {', '.join(b)}"
                             for a, b in ambiguous.items() if b)
            return CaseResult(case, False, f"`breaks` names no condition atom: {unknown} "
                              + (f"({hint})" if hint else f"(atoms: {', '.join(rule.atoms)})"),
                              verdict)
        if verdict.kind not in explain.NON_TRIVIAL:
            return CaseResult(case, False, f"declared {kind} on {declared}, but the analysis "
                              f"grades it {verdict.kind}: {_why_not(rule, verdict)}", verdict)
        wrong = [a for a in declared if a not in verdict.atoms]
        if wrong:
            lone = [a for a in wrong if a in verdict.lone]
            if lone:
                return CaseResult(case, False, f"declared to break {lone}: flipping that alone "
                                  "fires the rule, but through a branch the case holds no item "
                                  "of, so it is no closer to firing it than an unrelated event "
                                  f"(single flips that count: {', '.join(verdict.atoms)})",
                                  verdict)
            how = "repairing that alone does not make the compiled correlation fire" \
                if rule.is_correlation else "flipping that alone does not fire the rule"
            return CaseResult(case, False, f"declared to break {wrong}, but {how} "
                              f"(single atoms that do: {', '.join(verdict.atoms)})", verdict)
        if kind == "filtered" and rule.is_correlation is False and not all(
                "-" in rule.polarity[a] for a in declared):
            return CaseResult(case, False, "a filtered case must break a `not` (filter) "
                              f"block; {declared} is a selection, so use kind near-miss",
                              verdict)
        return CaseResult(case, True, f"{verdict.kind} on {', '.join(declared)}", verdict)
    if kind == "confounder" and verdict.kind == "trivial":
        return CaseResult(case, False, "a confounder must share the rule's surface, but no "
                          f"positive {'base' if rule.is_correlation else 'item'} holds (trivial); "
                          "call it benign or make it closer", verdict)
    return CaseResult(case, True, f"no match ({verdict.kind})", verdict)


def _helper_text(atom, role):
    kind, instead = role
    if kind == "guard":
        return (f"{atom} is a null guard of {', '.join(instead)} (a record without that field "
                "also fails the filter's item on it)")
    return (f"{atom} is a null-safe copy of {', '.join(instead)} (it holds exactly where that "
            "item holds)")


def _why_not(rule, verdict):
    """Why a non-matching verdict is not one atom away, in the grader's own terms."""
    if verdict.mismatch:
        return "the item-composed verdict disagrees with the compiled rule"
    if rule.is_correlation:
        if verdict.unseen:
            return (f"event(s) #{', #'.join(str(i) for i in verdict.unseen)} carry no parseable "
                    "timestamp or no group-by value, so the correlation never sees them; a "
                    "near-miss needs every event of the set visible to it")
        if verdict.kind == "trivial":
            return "no base rule matches any event of the set"
        return f"no single-atom repair ({', '.join(rule.atoms)}) makes the compiled " \
               "correlation fire"
    if verdict.kind == "trivial":
        return "no positive item of the rule holds, so it is no closer to firing it than an " \
               "unrelated event" + (f" (a flip of {', '.join(verdict.lone)} alone would fire it, "
                                    "as it would for any event)" if verdict.lone else "")
    return "some positive item holds, but no single item flip fires the rule" \
        + (f" through a branch the case shares (a flip of {', '.join(verdict.lone)} would, "
           "through a branch it holds nothing of)" if verdict.lone else "")


def run_rule(rule_path):
    """Run one rule's sidecar. Returns (rule, results, errors) or None if no sidecar."""
    path = cases_path(rule_path)
    if not os.path.exists(path):
        return None
    rule = explain.load(rule_path)
    cases, errors = load_cases(path)
    return rule, [run_case(rule, c) for c in cases], errors


def summarize(rule, results):
    """What the sidecar proves: positives, verified near-misses, atom coverage."""
    positives = sum(1 for r in results if r.ok and r.case["kind"] == "positive")
    verified = [r for r in results if r.ok and r.case["kind"] in ("near-miss", "filtered")]
    covered = sorted({a for r in verified
                      for a in (r.case["breaks"] if isinstance(r.case["breaks"], list)
                                else [r.case["breaks"]])})
    # A null guard or null-safe copy is not an item of the rule (the sufficiency gate
    # counts the same way).
    return {"positives": positives, "near_misses": len(verified), "covered_atoms": covered,
            "atoms": list(rule.stripped().atoms)}


def atoms(rule_paths, out=print):
    """Print each rule's condition atoms (the names that `breaks` takes)."""
    for rule_path in rule_paths:
        rule = explain.load(rule_path)
        out(rule_path)
        helpers = rule.null_helpers()
        for atom in rule.atoms:
            fields = ", ".join(rule.fields(atom)) or "-"
            negated = not rule.is_correlation and "+" not in rule.polarity[atom]
            role = (f"  ({'null guard' if helpers[atom][0] == 'guard' else 'null-safe copy'}"
                    f" of {', '.join(helpers[atom][1])}: not for `breaks`)") \
                if atom in helpers else ""
            out(f"  {atom:<48} {'filter' if negated else 'select'}  reads: {fields}{role}")
    return 0


def run(rule_paths, explain_all=False, out=print, name=None, collect=None):
    """Run the sidecar of each rule file and print one line for each case. Returns the
    exit code: 1 when a case fails, a line of a sidecar is no case, or a rule file is
    missing; else 0. A rule without a sidecar is a NONE line, not a failure: the
    sufficiency gate decides whether a rule may lack cases. `name` gives the text
    that a line prints for a rule path (default: the path as given). `collect`, a
    dict, gets for each rule path its problems as (check, message) pairs, or None
    for a rule without a sidecar."""
    failures = 0
    for path in rule_paths:
        rule_path = name(path) if name else path
        found = []
        if collect is not None:
            collect[path] = found
        if not os.path.exists(path):
            out(f"ERROR {rule_path}: no such rule file")
            found.append(("loads", "no such rule file"))
            failures += 1
            continue
        try:
            result = run_rule(path)
        except Exception as e:  # noqa: BLE001 - a file that is no rule is a finding, not a crash
            message = f"the rule does not load: {type(e).__name__}: {e}"
            out(f"ERROR {rule_path}: {message}")
            found.append(("loads", message))
            failures += 1
            continue
        if result is None:
            out(f"NONE  {rule_path}: no {os.path.basename(cases_path(path))}")
            if collect is not None:
                collect[path] = None
            continue
        rule, results, errors = result
        for err in errors:
            out(f"ERROR {rule_path}: {err}")
            found.append(("sidecar", err))
            failures += 1
        for r in results:
            status = "ok  " if r.ok else "FAIL"
            out(f"{status}  {rule_path} :: {r.case['kind']:<10} {r.case['name']}: {r.detail}")
            if not r.ok:
                failures += 1
                found.append(("case", f"{r.case['kind']} case {r.case['name']!r}: {r.detail}"))
                out(f"        why: {r.case['why']}")
            if not r.ok or explain_all:
                for line in r.verdict.lines:
                    out("      " + line)
        s = summarize(rule, results)
        out(f"      -> {s['positives']} positive, {s['near_misses']} verified near-miss; "
            f"atoms exercised {len(s['covered_atoms'])}/{len(s['atoms'])}"
            + (f" ({', '.join(s['covered_atoms'])})" if s["covered_atoms"] else ""))
    out("")
    if failures:
        out(f"FAILED: {failures} case problem(s).")
        return 1
    out(f"All cases hold ({len(rule_paths)} rule file(s)).")
    return 0

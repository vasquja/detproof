"""The grading of the explain module and the cases gate, on crafted rules and events."""

import random
import unittest
from datetime import datetime, timezone

from detproof.explain import core, from_docs, judge_events
from detproof.gates import cases
from detproof.oracle import events as oracle


def _ts(seconds):
    """A test timestamp `seconds` after 2026-10-12 13:00:00 UTC."""
    return core._stamp(datetime(2026, 10, 12, 13, tzinfo=timezone.utc).timestamp() + seconds)


def _base(name, syscall, rule_id=None):
    doc = {"title": f"{syscall} base", "name": name,
           "logsource": {"product": "linux", "service": "auditd"},
           "detection": {"sel": {"type": "SYSCALL", "syscall": syscall}, "condition": "sel"},
           "level": "informational"}
    if rule_id:
        doc["id"] = rule_id
    return doc


def _correlation(kind, rules, bases, timespan="5s", condition=None, group_by=("pid",)):
    spec = {"type": kind, "rules": rules, "group-by": list(group_by), "timespan": timespan}
    if condition:
        spec["condition"] = condition
    return from_docs([{"title": f"self-test {kind}", "correlation": spec, "level": "high"}]
                     + bases)


def _plain(detection):
    return from_docs([{"title": "self-test", "level": "high", "detection": detection,
                       "logsource": {"product": "linux", "service": "auditd"}}])


def _ev(syscall, pid, seconds, **extra):
    return dict({"type": "SYSCALL", "syscall": syscall, "pid": pid, "timestamp": _ts(seconds)},
                **extra)


def _drop(event, field):
    return {f: v for f, v in event.items() if f != field}


def _one(rule, event):
    return judge_events(rule, [event])[0]


def _case(rule, kind, events, breaks=None):
    case = {"name": "t", "kind": kind, "why": "self-test", "events": events}
    if breaks:
        case["breaks"] = breaks
    return cases.run_case(rule, case)


PIPE, SPLICE = _ev("pipe", 9401, 0), _ev("splice", 9401, 0.2)


def _test_correlation(check):
    """Every correlation near-miss is verified through the compiled SQL."""
    temporal = _correlation("temporal", ["p_pipe", "p_splice"],
                            [_base("p_pipe", "pipe"), _base("p_splice", "splice")])
    no_ts = [_drop(PIPE, "timestamp"), _drop(SPLICE, "timestamp")]
    audit_ts = [dict(PIPE, timestamp="audit(1760274000.000:1)"),
                dict(SPLICE, timestamp="audit(1760274000.200:2)")]
    for name, events, kind, atoms in [
            ("pipe+splice 200ms apart, same pid", [PIPE, SPLICE], "match", []),
            ("splice has no timestamp", [PIPE, _drop(SPLICE, "timestamp")], "distant", []),
            ("neither has a timestamp", no_ts, "trivial", []),
            ("splice has no pid", [PIPE, _drop(SPLICE, "pid")], "distant", []),
            ("auditd-style timestamps", audit_ts, "trivial", []),
            ("other pid AND 30s later", [PIPE, _ev("splice", 9999, 30)], "distant", []),
            ("other pid, same window", [PIPE, _ev("splice", 9999, 0.2)], "near-miss", ["group-by"]),
            ("same pid, 30s later", [PIPE, _ev("splice", 9401, 30)], "near-miss", ["timespan"]),
            ("pipe only", [PIPE], "near-miss", ["base:p_splice"]),
            ("nothing of the rule", [{"x": 1}], "trivial", [])]:
        v = temporal.verdict_set(events)
        check(f"temporal: {name} -> {kind} {atoms}", v.kind == kind and v.atoms == atoms,
              f"got {v.kind} {v.atoms}")
    lines = temporal.verdict_set([PIPE, _drop(SPLICE, "timestamp")]).lines
    check("temporal: a missing timestamp is named",
          any("no parseable `timestamp`" in ln for ln in lines), "\n".join(lines))
    lines = temporal.verdict_set([PIPE, _drop(SPLICE, "pid")]).lines
    check("temporal: a missing group key is named",
          any("no group-by value for pid" in ln for ln in lines), "\n".join(lines))
    check("cases: `breaks: timespan` on a set with no timestamps fails",
          not _case(temporal, "near-miss", no_ts, "timespan").ok)
    check("cases: `breaks: group-by` on a set that also breaks the window fails",
          not _case(temporal, "near-miss", [PIPE, _ev("splice", 9999, 30)], "group-by").ok)

    # Randomised oracle: perturb the positive's pid / timestamp, then repair ONLY the
    # atom the grade names (one shared pid, one shared instant): the rule must fire.
    rng = random.Random(7)
    claimed = wrong = 0
    for _ in range(150):
        events = [dict(PIPE), dict(SPLICE)]
        for e in events:
            if rng.random() < 0.4:
                e["pid"] = rng.choice([1, 2, "1", None])
            if rng.random() < 0.4:
                e["timestamp"] = rng.choice([_ts(0), _ts(300), None, "bad"])
            for k in [k for k, val in e.items() if val is None]:
                del e[k]
        v = temporal.verdict_set(events)
        for atom in (a for a in v.atoms if a in ("group-by", "timespan")):
            field, value = ("pid", events[0].get("pid")) if atom == "group-by" \
                else ("timestamp", _ts(0))
            claimed += 1
            repaired = [dict(e, **{field: value}) for e in events]
            wrong += not oracle.evaluate(temporal.sql, repaired)
    check(f"temporal: each claimed group-by/timespan near-miss fires once repaired "
          f"({claimed} claims)", claimed and not wrong, f"{wrong} did not")

    counting = _correlation("event_count", ["k_add"], [_base("k_add", "add_key")], "10s",
                            {"gte": 3})
    spread = [_ev("add_key", 1, s) for s in (0, 20, 40, 59)]
    v = counting.verdict_set(spread)
    check("event_count: count reached but spread past the window -> near-miss on timespan",
          v.kind == "near-miss" and "timespan" in v.atoms, f"got {v.kind} {v.atoms}")
    check("cases: `breaks: timespan` on that set holds",
          _case(counting, "near-miss", spread, "timespan").ok)
    v = counting.verdict_set([_ev("add_key", 1, 0)])
    check("event_count: one event -> near-miss on threshold only",
          v.kind == "near-miss" and v.atoms == ["threshold"], f"got {v.kind} {v.atoms}")
    v = counting.verdict_set([_ev("add_key", pid, 0) for pid in (1, 2, 3)])
    check("event_count: three events in three pids -> group-by among the repairs",
          v.kind == "near-miss" and "group-by" in v.atoms, f"got {v.kind} {v.atoms}")

    distinct = _correlation("value_count", ["k_add2"], [_base("k_add2", "add_key")], "10s",
                            {"gte": 3, "field": "a0"})
    v = distinct.verdict_set([_ev("add_key", 1, s, a0="x") for s in (0, 1, 2)])
    check("value_count: three events, one value -> near-miss on threshold, not timespan",
          v.kind == "near-miss" and "threshold" in v.atoms and "timespan" not in v.atoms,
          f"got {v.kind} {v.atoms}")
    v = distinct.verdict_set([_ev("add_key", 1, s, a0=f"k{s}") for s in (0, 1, 2)])
    check("value_count: three distinct values fire", v.kind == "match", v.kind)
    # SQLite reads a key that differs from a field only in the letter case of its ASCII
    # letters as the field (oracle.fold()), and so does the analysis: the counted
    # field spelled `A0` is the field a0.
    v = distinct.verdict_set([_ev("add_key", 1, s, A0="x") for s in (0, 1, 2)])
    check("value_count: the counted field spelled A0, one value -> near-miss on threshold",
          v.kind == "near-miss" and "threshold" in v.atoms and "timespan" not in v.atoms,
          f"got {v.kind} {v.atoms}")
    v = distinct.verdict_set([_ev("add_key", 1, s, A0=f"k{s}") for s in (0, 1, 2)])
    check("value_count: the counted field spelled A0, three distinct values fire",
          v.kind == "match", v.kind)

    # The group-by field `kind` spelled in another letter case of its ASCII letters is
    # the field; spelled with the Kelvin sign (U+212A, which str.lower() maps to `k`)
    # it is another column for SQLite, so the second event has no group-by value.
    by_kind = _correlation("temporal", ["g_pipe", "g_splice"],
                           [_base("g_pipe", "pipe"), _base("g_splice", "splice")],
                           group_by=("kind",))
    for name, key, seconds, kind, atoms in [
            ("`Kind`, 200ms apart", "Kind", 0.2, "match", []),
            ("`Kind`, 30s later", "Kind", 30, "near-miss", ["timespan"]),
            ("the Kelvin sign, 30s later", "\u212aind", 30, "distant", [])]:
        events = [_ev("pipe", 1, 0, kind="x"), _ev("splice", 1, seconds, **{key: "x"})]
        v = by_kind.verdict_set(events)
        check(f"temporal by kind: {name} -> {kind} {atoms}",
              v.kind == kind and v.atoms == atoms, f"got {v.kind} {v.atoms}")
    repaired = [_ev("pipe", 1, 0, kind="x"), _ev("splice", 1, 0.2, **{"\u212aind": "x"})]
    check("temporal by kind: the Kelvin sign is no group-by value of SQLite (the time "
          "repaired does not fire)", not oracle.evaluate(by_kind.sql, repaired))

    ordered = _correlation("temporal_ordered", ["o_pipe", "o_splice"],
                           [_base("o_pipe", "pipe"), _base("o_splice", "splice")])
    check("temporal_ordered: has an `order` atom", "order" in ordered.atoms, str(ordered.atoms))
    for name, events, kind, atoms in [
            ("pipe then splice 1s", [_ev("pipe", 1, 0), _ev("splice", 1, 1)], "match", []),
            ("splice then pipe 1s", [_ev("splice", 1, 0), _ev("pipe", 1, 1)],
             "near-miss", ["order"]),
            ("pipe then splice 30s", [_ev("pipe", 1, 0), _ev("splice", 1, 30)],
             "near-miss", ["timespan"]),
            ("splice then pipe 30s", [_ev("splice", 1, 0), _ev("pipe", 1, 30)], "distant", []),
            ("pipe only", [_ev("pipe", 1, 0)], "near-miss", ["base:o_splice"]),
            ("splice only", [_ev("splice", 1, 0)], "near-miss", ["base:o_pipe"])]:
        v = ordered.verdict_set(events)
        check(f"temporal_ordered: {name} -> {kind} {atoms}",
              v.kind == kind and v.atoms == atoms, f"got {v.kind} {v.atoms}")
    check("temporal_ordered: the `order` grade is real (swap the two times: it fires)",
          bool(oracle.evaluate(ordered.sql, [_ev("splice", 1, 1), _ev("pipe", 1, 0)])))


def _test_correlation_by_id(check):
    """A correlation may name its base rules by id."""
    uid = "4f6c1c1e-0000-4000-8000-000000000001"
    by_id = _correlation("temporal", [uid, "i_splice"],
                         [_base("i_pipe", "pipe", uid), _base("i_splice", "splice")])
    check("correlation by id: loads with a base:<id> atom", f"base:{uid}" in by_id.atoms,
          str(by_id.atoms))
    v = by_id.verdict_set([PIPE, SPLICE])
    check("correlation by id: fires on its positive", v.kind == "match", v.kind)
    v = by_id.verdict_set([SPLICE])
    check("correlation by id: half a correlation is a near-miss on the id base",
          v.atoms == [f"base:{uid}"], f"got {v.kind} {v.atoms}")


def _test_trivial(check):
    """No positive item holds -> trivial, whatever the flip count."""
    one_item = _plain({"sel": {"source": ["file", "http"]}, "condition": "sel"})
    v = _one(one_item, {"source": "api"})
    check("one-item rule: a different value is trivial (no item holds)", v.kind == "trivial",
          f"got {v.kind} {v.atoms}")
    check("cases: that event cannot pass as a near-miss",
          not _case(one_item, "near-miss", [{"source": "api"}], "sel.source").ok)
    branches = _plain({"sel_put": {"eventName": "Put", "flag": False},
                       "sel_delete": {"eventName": "Delete"},
                       "condition": "sel_put or sel_delete"})
    put = {"eventName": "Put", "flag": True}
    v = _one(branches, put)
    check("OR of branches: a flip counts only through a branch the event shares",
          v.kind == "near-miss" and v.atoms == ["sel_put.flag"]
          and v.lone == ["sel_delete.eventName"], f"got {v.kind} {v.atoms} lone {v.lone}")
    res = _case(branches, "near-miss", [put], "sel_delete.eventName")
    check("cases: declaring the lone branch fails, and says why",
          not res.ok and "branch" in res.detail, res.detail)
    check("OR of branches: another rule's record is trivial",
          _one(branches, {"eventName": "PutBucketPolicy"}).kind == "trivial")
    vacuous = _plain({"sel": {"eventName": "X", "errorCode": None}, "condition": "sel"})
    check("an item that holds on an empty event does not make an event close",
          _one(vacuous, {"eventName": "Y"}).kind == "trivial")
    v = _one(vacuous, {"eventName": "X", "errorCode": "AccessDenied"})
    check("... but a real near-miss on that item still grades near-miss",
          v.kind == "near-miss" and v.atoms == ["sel.errorCode"], f"got {v.kind} {v.atoms}")


def _test_same_field_twice(check):
    """One field with two modifiers in one block is two atoms."""
    dup = _plain({"selection": {"type": "SYSCALL", "exe|startswith": "/tmp/",
                                "exe|endswith": "/payload"}, "condition": "selection"})
    check("same field twice: distinct atoms",
          dup.atoms == ["selection.type", "selection.exe|startswith", "selection.exe|endswith"],
          str(dup.atoms))
    near = {"type": "SYSCALL", "exe": "/usr/bin/payload"}
    v = _one(dup, near)
    check("same field twice: only startswith fails -> near-miss on it, no mismatch",
          v.kind == "near-miss" and v.atoms == ["selection.exe|startswith"] and not v.mismatch,
          f"got {v.kind} {v.atoms} mismatch={v.mismatch}")
    v = _one(dup, {"type": "SYSCALL", "exe": "/usr/bin/other"})
    check("same field twice: both fail (two flips) -> distant, no mismatch",
          v.kind == "distant" and not v.mismatch, f"got {v.kind} {v.atoms}")
    res = _case(dup, "near-miss", [near], "selection.exe")
    check("cases: a bare `selection.exe` is rejected as ambiguous",
          not res.ok and "ambiguous" in res.detail, res.detail)
    dup_list = _plain({"sel": [{"exe|startswith": "/tmp/", "exe|endswith": "/p"},
                               {"comm": "x"}], "condition": "sel"})
    check("same field twice in a list of maps: distinct atoms",
          dup_list.atoms == ["sel[0].exe|startswith", "sel[0].exe|endswith", "sel[1].comm"],
          str(dup_list.atoms))
    try:
        dup._compile_item("selection", "selection.type", "type", "x")
        check("an atom name collision raises", False, "no error")
    except ValueError:
        check("an atom name collision raises", True)


def _test_definitions(check):
    """Distant and trivial follow the documented definitions."""
    four = _plain({"sel": {"a": 1, "b": 2, "c": 3, "d": 4}, "f": {"u": 0},
                   "condition": "sel and not f"})
    for name, event, kind in [("three flips away", {"a": 1}, "distant"),
                              ("two flips away", {"a": 1, "b": 2}, "distant"),
                              ("one flip away", {"a": 1, "b": 2, "c": 3}, "near-miss"),
                              ("nothing holds", {"x": 1}, "trivial"),
                              ("allowlisted", {"a": 1, "b": 2, "c": 3, "d": 4, "u": 0},
                               "filtered")]:
        v = _one(four, event)
        check(f"definitions: {name} -> {kind}", v.kind == kind, f"got {v.kind} {v.atoms}")
    check("cases: a confounder three flips away holds (distant, not trivial)",
          _case(four, "confounder", [{"a": 1}]).ok)
    res = _case(four, "confounder", [{"x": 1}])
    check("cases: a confounder where nothing holds fails as trivial",
          not res.ok and "no positive item holds" in res.detail, res.detail)


def _test_filter_labels(check):
    """A matched `not` that decides nothing is not 'suppresses'."""
    or_not = _plain({"sel": {"s": 1}, "alt": {"a": 1}, "f": {"fv": 1},
                     "condition": "sel and (alt or not f)"})
    v = _one(or_not, {"s": 1, "a": 1, "fv": 1})
    label = next((ln for ln in v.lines if " f [" in ln), "")
    check("describe: a matched filter on a firing event is not 'suppresses'",
          v.fired and "suppresses" not in label and "not decisive" in label, label)
    v = _one(or_not, {"s": 1, "fv": 1})
    label = next((ln for ln in v.lines if " f [" in ln), "")
    check("describe: a matched filter that blocks the alert is 'suppresses'",
          not v.fired and "suppresses" in label, label)


class Grading(unittest.TestCase):
    def run_checks(self, test):
        failed = []

        def check(name, cond, detail=""):
            if not cond:
                failed.append(f"{name}: {detail}" if detail else name)

        test(check)
        self.assertEqual(failed, [])

    def test_correlation(self):
        self.run_checks(_test_correlation)

    def test_correlation_by_id(self):
        self.run_checks(_test_correlation_by_id)

    def test_trivial(self):
        self.run_checks(_test_trivial)

    def test_same_field_twice(self):
        self.run_checks(_test_same_field_twice)

    def test_definitions(self):
        self.run_checks(_test_definitions)

    def test_filter_labels(self):
        self.run_checks(_test_filter_labels)


if __name__ == "__main__":
    unittest.main()

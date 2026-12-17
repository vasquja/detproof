"""
The null-safety gate: a rule must give the same hits in two-valued and in
three-valued logic.

Sigma's `not` is null-safe: a record without the field of a filter does not match
the filter, so `selection and not filter` still fires on it. The other gates keep
that meaning: pySigma's SQLite backend writes each negation as
NOT COALESCE(<test>, 0). A backend with SQL semantics (ES|QL and other SQL
backends) uses three-valued logic: a test on a missing field is NULL, NOT NULL is
NULL, and WHERE keeps only true. There, `and not filter` drops each record that
lacks the field of the filter, and no other gate sees it.

This gate runs each rule two times on the same records:

  two-valued    oracle.compile_rule(path) on oracle.EventTable(events), as each
                gate runs it;
  three-valued  oracle.compile_rule(path, three_valued=True) (NOT (<test>) with
                no COALESCE) on EventTable(events, three_valued=True) (a regular
                expression on a missing field is NULL, not false).

The records are each case of the cases sidecar and each attack and benign file of
the evidence entries (one event set for each). The gate fails when the hits of an
event set differ: the record (for a correlation, the alert) that fires in one
logic must fire in the other. For each lost record it names each negation whose
operand is NULL on it (a `not`, or an item that negates inside itself, `|neq`):
the blocks under it, the items that are NULL and the fields they read. A rule
with no case and no evidence file fails too: nothing shows that it is null-safe.

Two null-safe forms (PlainRule.null_helpers() of the explainer defines them; each
has the two-valued verdict of the plain `not`):

  guard  a filter whose every map reads the field that a record can lack: OR it
         with a block that the field is absent.

             sel_no_dry_run:
               dryRun: null
             condition: selection and (sel_no_dry_run or not filter_dry_run)

  copy   a filter whose maps read different fields: repeat each map as a block of
         its own and read each one only where its field is present.

             condition: selection and not (filter and
                 ((filter_uri and not sel_no_uri) or
                  (filter_body and not sel_no_body)))

The gate also fails, whatever the records, on a shape that is one of these forms
but not a correct one (PlainRule.null_guard_issues()): a guard on a near spelling
of a field that the filter reads, a guard on a field that only some maps of its
filter read, a guard on several fields that its filter can leave NULL, and a copy
that does not repeat the maps of its filter exactly.

And the gate fails a rule field (of a correlation also a group-by field, the
counted field and the time) that a record carries in another letter case: SQLite
matches column names without regard to case, so each gate reads the record's
field, but Lucene, Splunk and ES|QL do not.

Three-valued logic can only lose hits, never add them. So a hit that only the
three-valued query has is reported as an internal error. So is a record on which
the three-valued values of the items, composed through the condition in Kleene
logic, disagree with the compiled three-valued query.

LIMIT. The gate proves null safety on the records that the cases and the evidence
files hold. A filter on a field that each positive record carries is never tested
without the field. For a field that a record can lack, add a positive case
without it.
"""

from sigma.collection import SigmaCollection

from .. import explain
from ..explain import core
from ..oracle import events as oracle
from . import variants

Result = variants.Result


# ---- Kleene logic over the condition tree of the explainer ---------------------


def kleene(node, values):
    """Three-valued value of a condition subtree: True, False or None (NULL)."""
    op = node[0]
    if op == "id":
        return values[node[1]]
    if op == "not":
        inner = kleene(node[1], values)
        return None if inner is None else not inner
    results = [kleene(child, values) for child in node[1]]
    if op == "and":
        if False in results:
            return False
        return None if None in results else True
    if True in results:
        return True
    return None if None in results else False


def item_values(rule, table):
    """Per event: {atom: True / False / None}, each item run alone in three-valued
    SQL, so an item that negates inside itself (`|neq`) reads NULL on a record
    without its field, as it does in the three-valued query of the rule."""
    prefix = "SELECT * FROM logs WHERE "
    out = [dict() for _ in table.events]
    for atom in rule.items:
        sql = rule.item_sql(atom, three_valued=True)
        if not sql.startswith(prefix):
            raise ValueError(f"item {atom}: unexpected SQL shape {sql[:60]!r}")
        rows = table._execute(f"SELECT {oracle._ROWID}, ({sql[len(prefix):]}) FROM logs")
        for rowid, value in rows.fetchall():
            out[rowid][atom] = None if value is None else bool(value)
    return out


def _null_leaves(node, values):
    """Atoms under node that are NULL on the path that makes node NULL."""
    if kleene(node, values) is not None:
        return []
    if node[0] == "id":
        return [node[1]]
    if node[0] == "not":
        return _null_leaves(node[1], values)
    return [a for child in node[1] for a in _null_leaves(child, values)]


def null_negations(rule, node, values):
    """The outermost negations whose operand is NULL, on the path that makes the root
    NULL: a `not` node, or an item that negates inside itself (`|neq`). Each is (the
    node, its NULL atoms)."""
    if kleene(node, values) is not None:
        return []
    if node[0] == "not":
        return [(node, _null_leaves(node[1], values))]
    if node[0] == "id":
        # A `|neq` item is NOT <test> inside the item. Any other NULL selection item is
        # false in two-valued logic too, so it loses nothing.
        return [(node, [node[1]])] if rule.item_negates(node[1]) else []
    return [n for child in node[1] for n in null_negations(rule, child, values)]


def explain_lost(rule, event, values):
    """Lines that name each negation whose operand is NULL on a lost record."""
    lines = []
    for node, atoms in null_negations(rule, rule.tree, values):
        blocks = list(dict.fromkeys(rule.block_of[a] for a in atoms))
        what = f"`{core.render(rule, node)}`" if node[0] == "not" else \
            f"the negating item `{node[1]}` (`|neq`)"
        lines.append(f"{what} is NULL (block {', '.join(blocks)}):")
        for atom in dict.fromkeys(atoms):
            field = rule.item_field[atom]
            shown = f"{field} = {core._short(event.get(field))}" if field \
                else "(keyword search)"
            lines.append(f"    {atom} is NULL: {shown}")
    return lines or ["(no negation with a NULL operand was found; report it)"]


# ---- one rule ----------------------------------------------------------------


def _canon(hits):
    return sorted(sorted(h) for h in hits)


def _base_sql(rule, ref, three_valued):
    docs = [rule.base_docs[ref]]
    return oracle.backend(three_valued).convert(SigmaCollection.from_dicts(docs))[0]


def _item_fields(rule):
    """The fields of the items of the rule (of each base of a correlation)."""
    parts = rule.bases.values() if rule.is_correlation else [rule]
    return {f for part in parts for f in part.item_field.values() if f}


def _rule_fields(rule):
    """The fields that the compiled rule reads: the fields of its items (of each base
    of a correlation), and of a correlation also the group-by fields, the counted
    field and the time."""
    fields = _item_fields(rule)
    if rule.is_correlation:
        fields.update(rule.group_by, [core.TS_FIELD])
        if rule.type == "value_count" and rule.threshold.get("field"):
            fields.add(rule.threshold["field"])
    return sorted(fields)


def _field_case(rule, sets):
    """[(where, text)]: a rule field that a record carries in another letter case.
    SQLite reads a key as a field when the two differ only in the letter case of
    their ASCII letters (oracle.fold()), so each gate reads the record's key, but
    Lucene, Splunk and ES|QL do not: there the item never matches that record (a
    guard on it always holds). One problem for each field. The time of a correlation
    is no field of the rule, so its text says to write the time of the records as
    the correlation reads it."""
    problems, seen = [], set()
    fields = _rule_fields(rule)
    time = (core.TS_FIELD if rule.is_correlation
            and core.TS_FIELD not in _item_fields(rule) else None)
    for where, events in sets:
        keys = {k for e in events for k in e}
        for field in fields:
            if field in seen:
                continue
            want = oracle.fold(field)
            other = sorted(k for k in keys if k != field and oracle.fold(k) == want)
            if not other:
                continue
            seen.add(field)
            spelled = ", ".join(f"`{k}`" for k in other)
            if field == time:
                text = (f"the records carry the time as {spelled}, and the correlation reads "
                        f"the time from the key `{field}` (the timestamp field of the SQLite "
                        "backend of pySigma): SQLite matches column names without regard to "
                        "case, so it reads that key. The rule writes no time field, and each "
                        f"other backend reads its own. Write the time of the records as `{field}`")
            else:
                text = (f"the rule reads `{field}`, and the records carry {spelled}: SQLite "
                        "matches column names without regard to case, so the gates read that "
                        "field, but Lucene, Splunk and ES|QL do not. Write the field name as "
                        "the log source writes it")
            problems.append((where, text))
    return problems


def _compare(rule, events, sql2, sql3):
    """None when the two logics give the same hits, else (text, lines)."""
    hits2 = _canon(oracle.EventTable(events).hit_indices(sql2))
    table3 = oracle.EventTable(events, three_valued=True)
    hits3 = _canon(table3.hit_indices(sql3))
    if hits2 == hits3:
        return _composition_error(rule, events, table3, hits3)
    verdict = ("fires in two-valued logic, not in three-valued logic" if hits2 and not hits3
               else "fires in three-valued logic, not in two-valued logic" if hits3 and not hits2
               else "fires in both, but loses or adds hits in three-valued logic")
    gained = [h for h in hits3 if h not in hits2]
    lost = [h for h in hits2 if h not in hits3]
    lines = []
    if gained:
        lines.append(f"internal error: three-valued-only hit(s) {gained}; three-valued logic "
                     "cannot add a hit (report it)")
    if rule.is_correlation:
        lines += _explain_correlation(rule, events, lost)
    else:
        values = item_values(rule, table3)
        for (i,) in lost:
            lines.append(f"record #{i} is lost:")
            lines += ["  " + line for line in explain_lost(rule, events[i], values[i])]
    return verdict, lines


def _composition_error(rule, events, table3, hits3):
    """The three-valued values of the items, composed in Kleene logic, must give the
    hits of the compiled three-valued query (else the explanation cannot be trusted)."""
    if rule.is_correlation:
        return None
    values = item_values(rule, table3)
    composed = [[i] for i in range(len(events)) if kleene(rule.tree, values[i]) is True]
    if composed == hits3:
        return None
    return ("internal error: the items' three-valued values, composed through the condition, "
            f"give hits {composed}; the compiled three-valued query gives {hits3} (report it)"), []


def _explain_correlation(rule, events, lost):
    lines = [f"alert(s) lost: {lost} (event indices of each alert)"]
    t2 = oracle.EventTable(events)
    t3 = oracle.EventTable(events, three_valued=True)
    for ref, base in rule.bases.items():
        h2 = {i for h in t2.hit_indices(_base_sql(rule, ref, False)) for i in h}
        h3 = {i for h in t3.hit_indices(_base_sql(rule, ref, True)) for i in h}
        if h2 == h3:
            continue
        values = item_values(base, t3)
        for i in sorted(h2 - h3):
            lines.append(f"base {ref}: record #{i} is lost:")
            lines += ["  " + line for line in explain_lost(base, events[i], values[i])]
    return lines


def untested_fields(rule, sets, sql2, sql3):
    """The fields whose absence no record tests: [(field, where)]. A field is one that
    a filter item or a negating item (`|neq`) reads. It is listed when a firing record
    of a positive case or an attack file, with the field taken away, still fires in
    two-valued logic and is lost in three-valued logic. `where` names the event set of
    the first such record. (The gate passed, so no record of that shape is in the
    tests: a positive that lacks the field can be there, when the other fields of
    that record keep it and the other fields of this record do not.)"""
    if rule.is_correlation:
        return []
    fields = list(dict.fromkeys(rule.item_field[a] for a in rule.atoms if rule.item_field[a]
                                and ("-" in rule.polarity[a] or rule.item_negates(a))))
    found = {}
    for where, kind, events in sets:
        if kind not in ("positive", "attack"):
            continue
        for i in sorted({i for h in oracle.EventTable(events).hit_indices(sql2) for i in h}):
            for field in fields:
                if field in found or field not in events[i]:
                    continue
                dropped = [{k: v for k, v in events[i].items() if k != field}]
                if (oracle.EventTable(dropped).hit_indices(sql2)
                        and not oracle.EventTable(dropped, three_valued=True).hit_indices(sql3)):
                    found[field] = where
    return [(f, found[f]) for f in fields if f in found]


ADVICE = ("guard the filter: OR the `not` with a block that the field is absent "
          "(`sel_no_x: {field: null}`, `condition: selection and (sel_no_x or not filter)`)")


def check_rule(rule_path, proof=None, root=None, name=None, untested=True):
    """Check one rule file. `proof` is its parsed proof sidecar (or None), `name` the
    function that makes the text of a path for a message. With `untested`, a rule that
    passes also gets `result.untested`, the fields of `untested_fields`."""
    name = name or (lambda p: p)
    result = Result(name(rule_path))
    result.untested = []
    stem = rule_path[:-len(".yml")]
    try:
        rule = explain.load(rule_path)
        sql2 = oracle.compile_rule(rule_path)
        sql3 = oracle.compile_rule(rule_path, three_valued=True)
    except Exception as e:  # noqa: BLE001
        result.fail("loads", f"the rule does not load: {type(e).__name__}: {e}")
        return result
    raw_sets, errors = variants.event_sets(rule_path, proof, stem + ".proof.yml", root, name)
    for error in errors:
        result.fail("loads", error)
    sets = []
    for source, set_name, kind, raw, _case in raw_sets:
        where = f"{source} {kind} {set_name}"
        try:
            sets.append((where, kind, [oracle.flatten(e) for e in raw]))
        except Exception as e:  # noqa: BLE001
            result.fail("loads", f"{where}: cannot check: {type(e).__name__}: {e}")
    result.sets = len(sets)
    if not raw_sets and not errors:
        result.fail("no_records", "no case and no evidence file: nothing shows that the rule "
                                  "is null-safe")
    for issue in rule.null_guard_issues():
        result.fail("structure", issue)
    for where, text in _field_case(rule, [(where, events) for where, _, events in sets]):
        result.fail("field_case", f"{where}: {text}")
    for where, _kind, events in sets:
        try:
            found = _compare(rule, events, sql2, sql3)
        except Exception as e:  # noqa: BLE001 - one event set must not hide the others
            result.fail("check", f"{where}: cannot check: {type(e).__name__}: {e}")
            continue
        if found:
            result.fail("lost", f"{where}: {found[0]}", found[1])
    if untested and not result.failures:
        try:
            result.untested = untested_fields(rule, sets, sql2, sql3)
        except Exception as e:  # noqa: BLE001 - the list is information and fails nothing
            result.untested = [("-", f"cannot list the fields: {type(e).__name__}: {e}")]
    return result


def run(rules, out=print, name=None, root=None, untested=True):
    """Check each rule of `rules` ((path, proof) pairs). Returns (exit code, results).
    With `untested`, each rule that passes also gets a `note` line for each filter field
    whose absence no record tests. A note fails nothing."""
    results = [check_rule(path, proof, root, name, untested) for path, proof in rules]
    for r in results:
        out(f"{r.status:<4}  {r.name}: {r.sets} event set(s)"
            + (", same hits in two- and three-valued logic" if not r.failures else ""))
        for level, check, message, detail in r.lines:
            out(f"      {level} {check}: {message}")
            for line in detail:
                out("          " + line)
        for field, where in r.untested:
            out(f"      note untested: without `{field}`, a record of {where} is lost in "
                f"three-valued logic, and no record tests that. If a real record can lack "
                f"`{field}`, add a positive case without it and guard the filter")
    out("")
    failed = sum(1 for r in results if r.failures)
    sets = sum(r.sets for r in results)
    if failed:
        out(f"FAILED: {failed} of {len(results)} rule(s) are not null-safe. For a lost record, "
            f"{ADVICE}.")
        return 1, results
    notes = sum(len(r.untested) for r in results)
    out(f"Each hit is the same in two- and three-valued logic ({len(results)} rule(s), {sets} "
        "event set(s))." + (f" {notes} filter field(s) are not tested absent (the `note` "
                             "lines)." if notes else ""))
    return 0, results

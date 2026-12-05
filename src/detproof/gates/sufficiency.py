"""
The sufficiency gate: fail a rule whose checks are easy to satisfy.

The cases gate proves that each case of a sidecar holds. It does not ask whether
those cases would catch a plausible WRONG rule. A rule tested only against an
unrelated event passes while its argument constraints, filters and correlation
halves stay untested. This gate asks that question for each rule of the project,
through the same oracle and the same item-by-item grading as the cases gate:

  loads      the rule compiles, and each detection item compiles on its own.
  positive   the sidecar holds at least one positive case that passes.
  cases      every line of the sidecar is a case, and every case passes.
  negatives  at least one VERIFIED negative breaks a DISCRIMINATING item (a
             selection item on a field outside the surface fields: an argument,
             a provenance field, a policy pattern) or a filter. A verified
             negative is a case of kind near-miss or filtered that passes: the
             cases gate checks that it is one item flip from firing, on the
             item it declares. Trivial and distant negatives do not count: they
             would also pass for a rule with a wrong argument or a dead filter.
             Neither does a negative that breaks only the surface (the record's
             kind: a syscall, a verb, an event name): it passes just as well
             for the rule with its argument deleted, the commonest wrong rule.

             A PURE-SURFACE rule (every positive item reads a surface field, so
             the rule matches every record of one kind) has no argument that a
             negative could break, and it is the shape a rule takes when it
             loses its argument. It fails unless a human waives it as a
             `chokepoint`, with the reason the record kind itself is the
             technique. A PRESENCE rule (one positive item, no filter) can
             have no one-flip negative; a human waives it as `presence`.

             A CORRELATION's own items (base presence, group-by, timespan,
             order, threshold) say which events go together, not what makes an
             event the technique: that lives in each base rule, so the check
             runs on each base. A pure-surface base fails unless a `chokepoint`
             waiver names it. Every other base needs a verified negative that
             breaks one of ITS discriminating items (or its filter): a set
             declared `breaks: [base:<name>]` in which one event misses that
             base by exactly such an item and, marked as the base's match,
             makes the compiled correlation fire (so the event is in the right
             group and window). Dropping a base's event, or moving events out
             of the group or the window, does not count for a base.
  thin       (warning only) the negatives exercise under half the items that
             the median rule of the same logsource product exercises, or they
             break only filters and no discriminating selection item.

The rule is graded without its null guards and null-safe copies: they only make a
`not` null-safe and are no item of the rule.

Waivers live in the rule's proof sidecar (<stem>.proof.yml):

    waivers:
      - check: chokepoint          # or: presence
        reason: the record kind itself is the technique, because ...
        owner: <person or team>    # who approved it, and reviews it when it expires
        expires: <YYYY-MM-DD>      # the last day (UTC) on which it holds
        digest: <sha256>           # detection_digest() of the rule that was approved
        base: <name>               # chokepoint only: one base of a correlation

A waiver holds the digest of the rule content that a human approved (the name, id,
logsource, detection and correlation blocks of each YAML document; not comments,
title or description). When the rule changes, the digest no longer matches and the
waiver stops excusing it: the failure prints the new digest, so a human reviews
the changed rule and approves it again. A waiver also stops on the day after its
`expires` date, so each one is looked at again: the rule fails until its owner
reviews it and sets a new date. A waiver within EXPIRES_SOON days of that date
gives a warning.
"""

import datetime
import hashlib
import json
import statistics

import yaml

from .. import explain
from ..explain import core
from ..oracle import events as oracle
from . import cases

# Fields that name WHERE a technique happens (the kind of the log record) or its
# generic outcome, not WHAT makes it the technique. A negative should keep these
# and break a discriminating item. A project adds its own with `surface_fields`
# in the config.
SURFACE_FIELDS = frozenset({
    # auditd
    "type", "syscall", "success",
    # Kubernetes audit
    "verb", "objectRef.resource", "objectRef.subresource", "objectRef.apiGroup", "stage",
    # CloudTrail
    "eventSource", "eventName", "eventType", "userIdentity.type",
    "userIdentity.sessionContext.sessionIssuer.type",
    # GCP Cloud Audit Logs
    "protoPayload.serviceName", "protoPayload.methodName", "operation.first",
    # Azure / Entra
    "category", "operationName", "properties.category", "properties.loggedByService",
    "properties.activityDisplayName", "properties.operationName", "properties.result",
    "properties.resultType", "properties.status.errorCode",
})

FAILING = ("loads", "positive", "cases", "negatives", "names")
EXPIRES_SOON = 14  # days before `expires` from which a waiver gives a warning


def today():
    """The current date (UTC): what `expires` is compared with."""
    return datetime.datetime.now(datetime.timezone.utc).date()


def days_left(waiver, on=None):
    """The days that the waiver still holds after `on` (today): 0 on its `expires`
    date, negative when it has expired."""
    return (datetime.date.fromisoformat(str(waiver["expires"])) - (on or today())).days


def detection_digest(path):
    """What a waiver approves: sha256 of the rule file's name, id, logsource,
    detection and correlation blocks (every YAML document, in order), as canonical
    JSON. Comments, description, tags and other metadata are not part of it."""
    with open(path, encoding="utf-8") as fh:
        docs = [d for d in yaml.safe_load_all(fh) if d]
    content = [{k: d[k] for k in ("name", "id", "logsource", "detection", "correlation")
                if k in d} for d in docs if isinstance(d, dict)]
    text = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def surface_atoms(rule, surface):
    if rule.is_correlation:
        return []
    return [a for a in rule.positive_atoms() if rule.item_field.get(a) in surface]


def discriminating_atoms(rule, surface):
    """The selection items that make the event the technique (not its surface). A
    correlation has none of its own: see base_items()."""
    if rule.is_correlation:
        return []
    rule = rule.stripped()
    on_surface = set(surface_atoms(rule, surface))
    return [a for a in rule.positive_atoms() if a not in on_surface]


def base_items(rule, surface):
    """{base ref: (discriminating items, filter items)} of the bases of a correlation."""
    return {ref: (discriminating_atoms(base, surface), base.negated_atoms())
            for ref, base in rule.bases.items()}


def base_negative_items(rule, events, refs):
    """The base items that a correlation negative breaks, as "base:<ref>/<item>".

    For each base the negative misses (`refs`, from its verified `breaks`), every
    event of the set that no base matches and that misses that base by one item flip
    (near-miss) or by one filter (filtered) is marked as the base's match, and the
    compiled correlation (that base relaxed to "the marked event") runs on the set.
    If it fires, the event is the base's near-miss in the right group and window,
    and the items it flips are what the negative exercises in that base."""
    out = []
    table = oracle.EventTable(events)
    matched = {i for base in rule.bases.values() for hit in table.hit_indices(base.sql)
               for i in hit}
    for ref in refs:
        base = rule.bases.get(ref)
        if base is None:
            continue
        rows, _ = base.truth_table(table)
        for i, event in enumerate(events):
            if i in matched:
                continue
            v = base.verdict(event, rows[i], False)
            if v.mismatch or v.kind not in explain.NON_TRIVIAL or not v.atoms:
                continue
            key = f"base:{ref}"
            marked = [dict(e, **{core.REPAIR_FIELD: key}) if j == i else e
                      for j, e in enumerate(events)]
            if not rule._fires(marked, rule._variant(key)):
                continue
            for atom in v.atoms:
                item = f"{key}/{atom}"
                if item not in out:
                    out.append(item)
    return out


def _spec(rule, atom):
    """`atom` with the field it reads, for a message."""
    field = getattr(rule, "item_field", {}).get(atom)
    return f"`{atom}`" if not field or atom.endswith(field) else f"`{atom}` (reads {field})"


def _surface_text(rule, surface):
    fields = []
    for atom in surface_atoms(rule, surface):
        field = rule.item_field[atom]
        if field not in fields:
            fields.append(field)
    return ", ".join(fields[:4]) + (", ..." if len(fields) > 4 else "")


def content_digest(value):
    """A digest of a case or a record as the gates read it (canonical JSON). It does
    not depend on the layout of the file, or on text that is for people only."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def case_digest(case):
    """The digest of what a case proves: its kind, its `breaks` and its events. The
    `why` text is not part of it."""
    return content_digest({"kind": case["kind"], "breaks": case.get("breaks"),
                           "events": case["events"]})


class Report:
    """What the gate found for one rule."""

    def __init__(self, name):
        self.name = name
        self.rule = None
        self.product = "other"
        self.case_total = self.case_passed = self.positive_cases = 0
        self.evidence_positives = 0  # evidence entries with a counted attack match
        self.negatives = []       # {"source", "kind", "atoms", "digest"[, "base_items"]}
        self.cases_file = False   # the rule has a cases sidecar
        self.case_digests = {}    # case name -> {"kind", "digest"} (the ratchet)
        self.logsources = None    # {"rule": logsource} or {"base:<ref>": logsource}
        self.exercised = []       # the rule items that the negatives break
        self.base_exercised = []  # correlation: "base:<ref>/<item>"
        self.failures = []        # (check, message)
        self.warnings = []
        self.renames = None       # the result of the rename test (gates/names.py)
        self.keep = []            # what a naming waiver that holds keeps

    def fail(self, check, message):
        self.failures.append((check, message))

    def warn(self, check, message):
        self.warnings.append((check, message))

    @property
    def status(self):
        return "FAIL" if self.failures else ("WARN" if self.warnings else "PASS")

    @property
    def atoms(self):
        return list(self.rule.atoms) if self.rule else []

    @property
    def ratio(self):
        return len(self.exercised) / len(self.atoms) if self.atoms else 0.0


def _waivers(r, rule, proof, path, proof_name):
    """The waivers of the proof sidecar that hold for the rule as it is now:
    ({"chokepoint", "presence"} that hold for the rule itself, {base refs with a
    chokepoint waiver}, {check: reason}). A waiver whose digest no longer matches,
    or that names a base the rule does not have, is a failure."""
    held, bases, reasons = set(), set(), {}
    now = None
    for waiver in (proof or {}).get("waivers", ()):
        check, base = waiver["check"], waiver.get("base")
        label = f"the {check} waiver" + (f" for base:{base}" if base else "")
        if base is not None and check != "chokepoint":
            r.fail("negatives", f"{label} in `{proof_name}`: only a chokepoint waiver names "
                                "one base of a correlation; remove `base`")
            continue
        if base is not None and not (rule.is_correlation and base in rule.bases):
            r.fail("negatives", f"{label} in `{proof_name}`: the rule has no correlation base "
                                f"named {base!r}; remove or rename the waiver")
            continue
        left = days_left(waiver)
        if left < 0:
            r.fail("negatives", f"{label} in `{proof_name}` expired on {waiver['expires']} "
                                f"(owner: {waiver['owner']}), so it no longer excuses the "
                                f"rule. {waiver['owner']} reviews the rule and, if the reason "
                                f"still holds ({waiver['reason']}), sets a new `expires` date; "
                                "otherwise give the rule the negative that it lacks")
            continue
        if left <= EXPIRES_SOON:
            r.warn("negatives", f"{label} in `{proof_name}` expires on {waiver['expires']} "
                                f"(in {left} day(s)); after that day the rule fails until "
                                f"{waiver['owner']} reviews it")
        now = now or detection_digest(path)
        if waiver["digest"] != now:
            r.fail("negatives", f"{label} in `{proof_name}` was approved for rule digest "
                                f"{waiver['digest'][:16]}..., and the rule's name/id/logsource/"
                                f"detection/correlation now digest to {now}: the rule changed "
                                f"since a human approved the waiver ({waiver['reason']}), so the "
                                "waiver no longer excuses it. A human reviews the changed rule "
                                "and, if the reason still holds, approves it again by setting "
                                f"the waiver's digest to \"{now}\"; otherwise revert the rule "
                                "change")
            continue
        if check == "naming" and not waiver.get("keep"):
            r.fail("names", f"{label} in `{proof_name}` has no `keep`: list the part(s) of "
                            "the name that the platform writes")
            continue
        if base is not None:
            bases.add(base)
        else:
            held.add(check)
            reasons[check] = waiver["reason"]
            if check == "naming":
                r.keep += list(waiver["keep"])
    return held, bases, reasons


def check_rule(path, proof=None, surface=SURFACE_FIELDS, name=None, root=None, relative=None,
               names=(), constants=()):
    """Check one rule file. `proof` is its parsed proof sidecar (or None), `surface`
    the surface fields, `name` the text that a message prints for the rule. `root`
    (the project root) and `relative` (the text of a path for a message) are for the
    evidence files that the proof sidecar names. `names` are the emulation names
    and `constants` the environment constants of the config (the rename test)."""
    name = name or path
    r = Report(name)
    units = []  # the positive units of the rename test: (label, [flat events])
    stem = name[:-len(".yml")]
    cases_name, proof_name = stem + ".cases.jsonl", stem + ".proof.yml"
    try:
        rule = explain.load(path).stripped()
    except Exception as e:  # noqa: BLE001
        r.fail("loads", f"the rule does not load: {type(e).__name__}: {e} (pySigma must "
                        "compile it and every detection item; fix the rule)")
        return r
    r.rule = rule
    r.product = str(rule.logsource.get("product") or "other").lower() \
        if not rule.is_correlation else _correlation_product(rule)
    r.logsources = {f"base:{ref}": dict(b.logsource) for ref, b in rule.bases.items()} \
        if rule.is_correlation else {"rule": dict(rule.logsource)}

    # The cases of the sidecar.
    has_cases = False
    unverified = []
    try:
        result = cases.run_rule(path)
    except Exception as e:  # noqa: BLE001
        result = (rule, [], [f"the cases file could not be run: {type(e).__name__}: {e}"])
    if result is not None:
        has_cases = r.cases_file = True
        _, results, errors = result
        r.case_digests = {res.case["name"]: {"kind": res.case["kind"],
                                             "digest": case_digest(res.case)}
                          for res in results}
        r.case_total = len(results) + len(errors)
        for err in errors:
            r.fail("cases", f"`{cases_name}` {err}")
        for res in results:
            case = res.case
            where = f"case '{case['name']}' ({case['kind']}, `{cases_name}` " \
                    f"line {case.get('_line', '?')})"
            if not res.ok:
                r.fail("cases", f"{where} fails: {res.detail}. Fix the event set or, if the "
                                "case is right, the rule; never relabel or weaken the case")
                continue
            r.case_passed += 1
            if case["kind"] == "positive":
                r.positive_cases += 1
                units.append((f"the positive case '{case['name']}'",
                              [oracle.flatten(e) for e in case["events"]]))
            elif case["kind"] in ("near-miss", "filtered"):
                breaks = case["breaks"] if isinstance(case["breaks"], list) else [case["breaks"]]
                negative = {"source": f"case:{case['name']}", "kind": case["kind"],
                            "atoms": list(breaks), "digest": case_digest(case)}
                if rule.is_correlation:
                    refs = [a[len("base:"):] for a in breaks if a.startswith("base:")]
                    negative["base_items"] = base_negative_items(
                        rule, [oracle.flatten(e) for e in case["events"]], refs)
                r.negatives.append(negative)
            elif res.verdict.kind in explain.NON_TRIVIAL and res.verdict.atoms:
                unverified.append(f"case '{case['name']}' is declared {case['kind']} but "
                                  f"already grades {res.verdict.kind} on "
                                  f"{', '.join(a for a in res.verdict.atoms if a in rule.atoms)}"
                                  f"; declare it kind {res.verdict.kind} with that `breaks` to "
                                  "count it")
    markers = _evidence(r, rule, path, proof, surface, root, relative, units)
    r.exercised = [a for a in rule.atoms if any(a in n["atoms"] for n in r.negatives)]
    for n in r.negatives:
        r.base_exercised += [b for b in n.get("base_items", ()) if b not in r.base_exercised]

    # positive
    if not r.positive_cases and not r.evidence_positives:
        r.fail("positive", "no passing positive case, and no evidence entry whose attack "
                           f"file the rule fires on: add a positive case to `{cases_name}` "
                           "with the events the technique produces, in the rule's log shape")

    # negatives
    held, waived_bases, reasons = _waivers(r, rule, proof, path, proof_name)
    disc = set(discriminating_atoms(rule, surface))
    pure_surface = not disc
    needs = _check_bases(r, rule, surface, waived_bases, proof_name) \
        if rule.is_correlation else {}
    if not rule.is_correlation and pure_surface and "chokepoint" not in held:
        r.fail("negatives", "every positive item reads a surface field ("
                            f"{_surface_text(rule, surface) or 'the rule has no positive item'}"
                            "), so the rule matches every record of that kind and no negative "
                            "can show that an argument of the technique is load-bearing. This "
                            "is the shape a rule takes when it loses its argument (a flag, a "
                            "provenance field, a policy pattern): restore it. Only if the "
                            "record kind itself is the technique may a human add a "
                            f"`chokepoint` waiver to `{proof_name}`, with an owner, the "
                            "reason, an `expires` date and the "
                            f"digest \"{detection_digest(path)}\"")
    if "chokepoint" in held and rule.is_correlation:
        r.warn("negatives", "a chokepoint waiver names the correlation itself, but the check "
                            "runs on each base: name the base (`base: <name>`) or remove the "
                            f"stale waiver from `{proof_name}`")
    elif "chokepoint" in held and not pure_surface:
        r.warn("negatives", "a chokepoint waiver is present, but the rule has discriminating "
                            "items (" + ", ".join(a for a in rule.atoms if a in disc)
                            + f"); remove the stale waiver from `{proof_name}`")
    presence = (not rule.is_correlation and not rule.negated_atoms()
                and len([a for a in rule.positive_atoms() if a not in rule.vacuous]) == 1)
    if "presence" in held and not presence:
        r.warn("negatives", "a presence waiver is present, but the rule has more than one "
                            "positive item or a filter, so the waiver does not cover it: "
                            f"remove the stale waiver from `{proof_name}`")
    if not r.negatives and "presence" in held and presence:
        r.warn("negatives", "presence rule (waived): no negative can be one item flip from "
                            f"firing; its proof is the positive case ({reasons['presence']})")
    elif not r.negatives:
        why = (f"no passing near-miss or filtered case in `{cases_name}`" if has_cases
               else f"no `{cases_name}`")
        r.fail("negatives", f"no verified near-miss or filtered negative ({why}). "
                            + _hint(rule, disc, surface, cases_name, name)
                            + ("" if not unverified else " Note: " + "; ".join(unverified)))
    elif rule.is_correlation:
        for ref, decisive in needs.items():
            want = {f"base:{ref}/{a}" for a in decisive}
            if any(want & set(n.get("base_items", ())) for n in r.negatives):
                continue
            base = rule.bases[ref]
            disc_items = [a for a in decisive if a not in base.negated_atoms()]
            keep = _surface_text(base, surface)
            keep = f"its surface ({keep})" if keep else "the base's other items"
            r.fail("negatives", f"no verified negative breaks a discriminating item of "
                                f"base:{ref} (" + ", ".join(_spec(base, a) for a in disc_items[:6])
                                + "): every negative only drops a base's event or moves events "
                                "out of the group or the window, which passes just as well for "
                                "the rule with that base's argument deleted. Add a near-miss "
                                f"case to `{cases_name}`: the full correlation (one group, "
                                f"inside the window) whose base:{ref} event keeps {keep} and "
                                "breaks exactly one of those items, declared "
                                f"`breaks: [\"base:{ref}\"]`"
                                + (f"; or a filtered look-alike for its filter "
                                   f"({', '.join(base.negated_atoms()[:4])})"
                                   if base.negated_atoms() else ""))
    elif not pure_surface:
        decisive = disc | set(rule.negated_atoms())
        if not any(set(n["atoms"]) & decisive for n in r.negatives):
            r.fail("negatives", "every verified negative breaks only the surface ("
                                + ", ".join(r.exercised) + "): it would pass just as well for "
                                "the rule with its discriminating items deleted. "
                                + _hint(rule, disc, surface, cases_name, name))

    # names
    from . import names as names_module
    r.renames = names_module.judge(
        r, rule, path, units, names, markers, constants,
        keep=r.keep if "naming" in held else None, proof_name=proof_name,
        digest="" if "naming" in held else detection_digest(path))
    return r


def _evidence(r, rule, path, proof, surface, root, relative, units):
    """Count the evidence of the proof sidecar: an entry with a counted attack match
    is a positive, and each record of a benign file that grades near-miss or filtered
    is a verified negative (the grade is computed, not declared). A file that cannot
    be read counts nothing here; the evidence gate reports it. Each counted attack
    match is added to `units` (the rename test). Returns the marker values."""
    from . import evidence  # evidence imports this module
    markers = []
    for e in evidence.check_rule(path, proof, surface, root, relative):
        if e.marker:
            markers.append(e.marker)
        if e.marked:
            r.evidence_positives += 1
            if rule.is_correlation:
                units.append((f"the attack file {e.attack}", list(e.attack_events)))
            else:
                units += [(f"record #{i} of the attack file {e.attack}", [e.attack_events[i]])
                          for i in e.marked]
        for n in e.negatives:
            where = e.benign + ("" if n["index"] is None else f"#{n['index']}")
            negative = {"source": f"evidence:{where}", "kind": n["kind"], "atoms": n["atoms"],
                        "file": e.benign,
                        "digest": content_digest(e.benign_events if n["index"] is None
                                                 else e.benign_events[n["index"]])}
            if rule.is_correlation:
                refs = [a[len("base:"):] for a in n["atoms"] if a.startswith("base:")]
                negative["base_items"] = base_negative_items(rule, e.benign_events, refs)
            r.negatives.append(negative)
    return markers


def _correlation_product(rule):
    products = {str(b.logsource.get("product") or "other").lower() for b in rule.bases.values()}
    return products.pop() if len(products) == 1 else "other"


def _hint(rule, disc, surface, cases_name, name):
    """What negative to add."""
    if rule.is_correlation:
        return (f"Add a near-miss case to `{cases_name}` that breaks one atom of the "
                f"correlation ({', '.join(rule.atoms)}).")
    items = [a for a in rule.atoms if a in disc]
    keep = _surface_text(rule, surface)
    text = (f"Add a near-miss case to `{cases_name}` that keeps "
            + (f"the surface ({keep})" if keep else "the other items")
            + " and breaks exactly one discriminating item ("
            + ", ".join(_spec(rule, a) for a in items[:6]) + (", ..." if len(items) > 6 else "")
            + ")") if items else f"Add a near-miss case to `{cases_name}`"
    if rule.negated_atoms():
        text += ("; or a filtered case: a record that the selections match and one filter "
                 f"item alone suppresses ({', '.join(rule.negated_atoms()[:4])})")
    return text + f". `detproof cases --atoms {name}` lists the items."


def _check_bases(r, rule, surface, waived, proof_name):
    """The negatives check on each base of a correlation: a pure-surface base fails
    unless a chokepoint waiver names it. Returns {base ref: decisive items} for every
    base with an argument, which a negative must break in place."""
    needs = {}
    for ref, (disc, filters) in base_items(rule, surface).items():
        if not disc and ref not in waived:
            r.fail("negatives", f"base:{ref}: every positive item of the base reads a surface "
                                f"field ("
                                f"{_surface_text(rule.bases[ref], surface) or 'no positive item'}"
                                "), so it matches every record of that kind and the "
                                "correlation's group-by, window and order are all that is left "
                                "of the argument. This is the shape a base takes when it loses "
                                "its argument: restore it. Only if the record kind itself is "
                                "that step of the technique may a human add a `chokepoint` "
                                f"waiver with `base: {ref}` to `{proof_name}`, with an owner, "
                                "the reason and an `expires` date")
        elif disc and ref in waived:
            r.warn("negatives", f"a chokepoint waiver names base:{ref}, but the base has "
                                "discriminating items (" + ", ".join(disc) + "); remove the "
                                f"stale waiver from `{proof_name}`")
        if disc:
            needs[ref] = list(disc) + list(filters)
    return needs


def thin_checks(reports, surface=SURFACE_FIELDS):
    """The thin warning: compare the exercised ratio of each rule with the median of
    the rules of its logsource product. Returns {product: median or None}."""
    medians = {}
    for product in sorted({r.product for r in reports if r.rule}):
        ratios = [r.ratio for r in reports if r.rule and r.product == product and r.negatives]
        medians[product] = statistics.median(ratios) if ratios else None
    for r in reports:
        if not r.rule or not r.negatives:
            continue
        med = medians.get(r.product)
        disc = discriminating_atoms(r.rule, surface)
        reasons = []
        if med and r.ratio < med / 2:
            reasons.append(f"verified negatives exercise {len(r.exercised)}/{len(r.atoms)} "
                           f"items ({r.ratio:.0%}), under half the {r.product} median "
                           f"({med:.0%})")
        if disc and not any(a in disc for a in r.exercised) \
                and not any(c == "negatives" for c, _ in r.failures):
            only = "filters" if all(a in r.rule.negated_atoms() for a in r.exercised) \
                else "surface items and filters"
            subject = "they" if reasons else "the verified negatives"
            reasons.append(f"{subject} break only {only} ({', '.join(r.exercised)}) and no "
                           "discriminating selection item")
        if reasons:
            r.warn("thin", "; ".join(reasons))
    return medians


def run(rules, surface=SURFACE_FIELDS, out=print, name=None, verbose=False, root=None,
        names=(), constants=()):
    """Check each rule of `rules` ((path, proof) pairs) and print one line for each,
    with its failures and warnings. Returns (exit code, reports): 1 when a rule
    fails, else 0. A warning never fails the run."""
    reports = [check_rule(path, proof, surface, name(path) if name else path, root, name,
                          names, constants)
               for path, proof in rules]
    thin_checks(reports, surface)
    for r in reports:
        items = f"{len(r.exercised)}/{len(r.atoms)}" if r.rule else "-"
        out(f"{r.status:<4}  {r.name}: {r.positive_cases + r.evidence_positives} positive, "
            f"{len(r.negatives)} verified negative(s), items exercised {items}"
            + (f", names renamed in {r.renames['renamed']} unit(s)"
               if r.renames and r.renames["renamed"] else "")
            + (f", constants renamed in {r.renames['constants']['units']} unit(s)"
               if r.renames and r.renames["constants"]["units"] else ""))
        for check, message in r.failures:
            out(f"      FAIL {check}: {message}")
        for check, message in r.warnings:
            out(f"      warn {check}: {message}")
        if verbose:
            for n in r.negatives:
                out(f"      {n['source']} ({n['kind']}) breaks {', '.join(n['atoms'])}"
                    + (f" -> {', '.join(n['base_items'])}" if n.get("base_items") else ""))
    failed = sum(1 for r in reports if r.failures)
    warned = sum(1 for r in reports if r.warnings and not r.failures)
    out("")
    if failed:
        out(f"FAILED: {failed} of {len(reports)} rule(s) lack sufficient checks"
            + (f" ({warned} more with warnings)." if warned else "."))
        return 1, reports
    out(f"All {len(reports)} rule(s) have sufficient checks"
        + (f" ({warned} with warnings)." if warned else "."))
    return 0, reports

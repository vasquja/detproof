"""
The change proof: each change to the logic of a rule must be proven by a test.

A change that adds a dead item, an allowlist value with no case, or a value that no
positive needs passes every other gate: the cases still hold, the benign hits do
not rise, and the sufficiency ratchet compares the cases, not what the rule
matches. The change proof compares the rule itself with the rule at a base ref of
git (`detproof check --base-ref REF`).

PAIRS. A rule file and a rule file of the base are a pair when they have the same
Sigma `id` (the id of the correlation document in a correlation file) and one file
of each side has it. Else they are a pair when they have the same path. A rule with
no pair is NEW. A pair whose `detection`, `correlation` and `logsource` blocks are
equal is UNCHANGED and is not judged: a reworded title or description is no change.

UNDO MUTANTS. For each changed pair, there is one mutant for each change: the rule
as it is now, with that one change undone.

  an added block            gets the value that the operator above it in the
                            condition ignores: under an or it never holds, under an
                            and it always holds. Each `not` between turns this round.
  an added map, item or list value
                            is dropped. A map that loses its last item holds on
                            every record.
  a changed item            (its value or its modifiers) gets its base item back.
  a removed item, value, map or block
                            is added back.
  a changed condition       gets the base condition, with the removed blocks back.
  a changed correlation key (type, rules, group-by, timespan, condition) gets its
                            base value.

A list that is only reordered is no change. A change that cannot be undone alone
fails with a line that says that a human decides: a renamed block, maps that moved,
a mutant that does not compile.

KEYS. A mutant is named `<side>-<change>:<item>[=<value>]`, for example
`flt-value:filter_tools.Image="nc"`. The side is `sel` (the items hold under no
`not`), `flt` (under a `not`), `mix` or `unused`.

KILLED. A change is PROVEN when one event set of the project tells the mutant apart
from the rule (the mutant is "killed"):
  - a positive case stops firing, or any other case starts firing;
  - the attack file of an evidence entry loses a hit, or the benign file gains one;
  - a slice of the benign corpus that the rule reads gains a hit.
An evidence file or a slice compares the events that the hits hold. A slice that
loses a hit does not kill: such a mutant is better on the corpus. An event set on
which the rule itself fails is skipped. A mutant is EQUIVALENT, and is not judged,
when its compiled query is the query of the rule, or when each item compiles to the
same query and the two conditions agree for each assignment of true, false and NULL
to the items (at most 10 items).

A change that is not proven fails. The way to green is the test that the change
needs: a case that the rule and the mutant judge differently. When no such test can
exist, a person accepts the change: an entry of `accepted_changes` in the proof
sidecar with an owner, a reason and the digest that the failure prints. The config
key `change_proof = "report"` makes the whole check a list that fails nothing.

A NEW rule gets a line for information: the discriminating items whose drop no
event set tells apart.

REPRESENTATIONS. Each event set is judged as the gates read it (the default
representation) and under each variant of the variants gate (compact, sorted,
multi, cs_like, and re2 when the module re2 is there). A change is proven when one
representation tells the mutant apart from the rule, and the line names it. So a
correction that only a variant can show is proven: an anchored value for a list
with one value for each element, or a letter-case correction that only a
case-sensitive LIKE sees. The variants run here whether the `variants` gate of the
project is on or off. An event set that the rule fails under a representation is
skipped under that one.

COST. The rule and all its undo mutants share one store for each event set: its
records and tables under each representation, and the records on which each item
holds. An undo pays only for its own query and for the items that it changes.
"""

import copy
import fnmatch
import hashlib
import itertools
import json
import os

import yaml

from . import explain
from .explain import core
from .gates import benign, cases, evidence as evidence_gate, sufficiency, variants
from .oracle import events as oracle

# The block that never holds: one item on a field that no record has.
NEVER = {"detproof_never_field": "never"}
CORRELATION_KEYS = ("type", "rules", "group-by", "timespan", "condition")
UNORDERED_KEYS = ("group-by",)      # a list whose order the correlation does not read


class Fault(Exception):
    """The rule cannot be judged."""


def remember_compiles():
    """The explainer compiles a rule and each of its items alone, and an undo mutant
    has all the items of the rule but the one it changes. The query of a document is
    a function of the document: keep each one for the rest of this process."""
    compile_doc = core._compile_doc
    if getattr(compile_doc, "remembers", False):
        return
    known = {}

    def remembered(doc):
        key = json.dumps(doc, default=str)
        if key not in known:
            known[key] = compile_doc(doc)
        return known[key]

    remembered.remembers = True
    core._compile_doc = remembered


def read_docs(path):
    """The YAML documents of a rule file (empty documents left out)."""
    try:
        with open(path, encoding="utf-8") as fh:
            docs = [d for d in yaml.safe_load_all(fh) if d is not None]
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        raise Fault(f"cannot read the rule file: {type(e).__name__}: "
                    + " ".join(str(e).split())) from None
    if not docs or not all(isinstance(d, dict) for d in docs):
        raise Fault("the rule file holds no rule document, or a document that is not a "
                    "mapping")
    return docs


def rule_id(docs):
    """The Sigma id of a rule file: the id of its correlation document, else of its
    first document. None when it is not text."""
    doc = next((d for d in docs if "correlation" in d), docs[0])
    value = doc.get("id")
    return value if isinstance(value, str) and value else None


def pair_rules(head, base):
    """{head rule: (base rule, "id" or "path")} for each head rule with a pair.

    head, base: {relative path: docs}. An id pairs only when one file of each side
    has it; a path pairs only a base file that no id paired."""
    def by_id(side):
        found = {}
        for rel, docs in side.items():
            found.setdefault(rule_id(docs), []).append(rel)
        return {i: rels[0] for i, rels in found.items() if i and len(rels) == 1}

    head_ids, base_ids = by_id(head), by_id(base)
    pairs, claimed = {}, set()
    for ident, rel in head_ids.items():
        if ident in base_ids:
            pairs[rel] = (base_ids[ident], "id")
            claimed.add(base_ids[ident])
    for rel in head:
        if rel not in pairs and rel in base and rel not in claimed:
            pairs[rel] = (rel, "path")
            claimed.add(rel)
    return pairs


# ---- canonical forms ---------------------------------------------------------


def canon(value):
    return json.dumps(value, sort_keys=True, default=str)


def as_list(value):
    return list(value) if isinstance(value, list) else [value]


def minus(values, others):
    """[(index, value)] of `values` that are not matched by a value of `others`
    (a multiset difference, in the order of `values`)."""
    left = [canon(v) for v in others]
    out = []
    for i, value in enumerate(values):
        text = canon(value)
        if text in left:
            left.remove(text)
        else:
            out.append((i, value))
    return out


def doc_label(doc):
    if "correlation" in doc:
        return "correlation"
    return doc.get("name") or doc.get("id") or "rule"


def logic(docs):
    """What the gate compares to call a pair unchanged. The documents of a plain file
    are read by position (a new id is no change); the base rules of a correlation by
    name or id (its `rules` name them)."""
    if not any("correlation" in d for d in docs):
        return [(canon(d.get("detection")), canon(d.get("logsource"))) for d in docs]
    return sorted((doc_label(d), canon(d.get("detection")), canon(d.get("correlation")),
                   canon(d.get("logsource"))) for d in docs)


def maps_of(definition):
    """The maps of a detection block (a dict is one map), or None for a keyword block."""
    if isinstance(definition, dict):
        return [definition]
    if isinstance(definition, list) and definition and all(isinstance(m, dict) for m in definition):
        return list(definition)
    return None


def field_of(key):
    return str(key).split("|")[0]


def item_name(prefix, mapping, key):
    """The atom name that the explainer gives the item `key` of a map."""
    fields = [field_of(k) for k in mapping]
    return f"{prefix}.{key if fields.count(field_of(key)) > 1 else field_of(key)}"


def map_prefix(block, count, index):
    return block if count == 1 else f"{block}[{index}]"


def block_atoms(definition, block):
    """The atom names of one block, as the explainer names them."""
    maps = maps_of(definition)
    if maps is None:
        return [block]
    return [item_name(map_prefix(block, len(maps), i), m, k)
            for i, m in enumerate(maps) for k in m]


def head_map(detection, block, index):
    value = detection[block]
    return value if isinstance(value, dict) else value[index]


def tautology(field):
    """A block value that holds on every record: the field is absent, or present."""
    return [{field: None}, {field + "|exists": True}]


ALWAYS = tautology("detproof_always_field")


def block_places(detection, block):
    """[(operator, nots)]: one entry for each place where the condition reaches
    `block`. The operator is "and" or "or": the nearest operator above the block that
    has more than one operand (`all of x_*` is an and, `1 of x_*` an or). nots is the
    number of `not` between the block and that operator. The operator is None when
    no such operator is above the block (the block is the whole condition, under
    zero or more `not`)."""
    from sigma.conditions import (ConditionAND, ConditionIdentifier, ConditionNOT,
                                  ConditionOR, ConditionSelector)
    from sigma.rule import SigmaRule

    rule = SigmaRule.from_dict({"title": "t", "logsource": {"product": "detproof"},
                                "detection": detection})
    names = [n for n in detection if n != "condition"]
    places = []

    def reached(chain):
        nots = 0
        for step in reversed(chain):
            if step == "not":
                nots += 1
            elif step[1] > 1:
                return (step[0], nots)
        return (None, nots)

    def walk(node, chain):
        if isinstance(node, ConditionIdentifier):
            if node.identifier == block:
                places.append(reached(chain))
        elif isinstance(node, ConditionSelector):
            if node.pattern == "them":
                found = [n for n in names if not n.startswith("_")]
            else:
                found = [n for n in names if fnmatch.fnmatchcase(n, node.pattern)]
            if block in found:
                op = "and" if node.cond_class is ConditionAND else "or"
                places.append(reached(chain + [(op, len(found))]))
        elif isinstance(node, ConditionNOT):
            walk(node.args[0], chain + ["not"])
        elif isinstance(node, (ConditionAND, ConditionOR)):
            op = "and" if isinstance(node, ConditionAND) else "or"
            for arg in node.args:
                walk(arg, chain + [(op, len(node.args))])

    for parsed in rule.detection.parsed_condition:
        walk(parsed.parse(postprocess=False), [])
    return places


def drop_key(detection, block, index, key):
    """Delete one item of a map; a map that is then empty holds on every record."""
    mapping = head_map(detection, block, index)
    del mapping[key]
    if mapping:
        return
    if isinstance(detection[block], dict):
        detection[block] = tautology(field_of(key))
    else:
        detection[block][index:index + 1] = tautology(field_of(key))


def lcs(left, right):
    """[(i, j)] of a longest common subsequence of two lists of texts."""
    n, m = len(left), len(right)
    table = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        for j in range(m - 1, -1, -1):
            table[i][j] = (table[i + 1][j + 1] + 1 if left[i] == right[j]
                           else max(table[i + 1][j], table[i][j + 1]))
    out, i, j = [], 0, 0
    while i < n and j < m:
        if left[i] == right[j]:
            out.append((i, j))
            i, j = i + 1, j + 1
        elif table[i + 1][j] >= table[i][j + 1]:
            i += 1
        else:
            j += 1
    return out


# ---- the undo builder --------------------------------------------------------


class Undo:
    """One change of the head, undone alone.

    kind    what is undone: block, map, item, value, changed, changed-block,
            removed, removed-value, removed-map, removed-block, condition, corr-<key>.
    target  the item, map or block (an atom name, `block`, `block[i]`), with the
            prefix `<base rule>/` in a correlation file; empty for a condition.
    value   the list value (kinds value and removed-value), else None.
    docs    the head documents with the change undone.
    side    (where, ref, atoms): the model ("head" or "mutant"), the base rule of a
            correlation (None for a plain rule) and the atoms whose polarity gives
            the side; None for a key without a side.
    reach   the mutant counts only when the mutant's condition reaches one of the
            atoms of `side` (a removed block that comes back).
    """

    _NO_VALUE = object()

    def __init__(self, kind, target, docs, side=None, value=_NO_VALUE, reach=False):
        self.kind, self.target, self.docs, self.side = kind, target, docs, side
        self.value, self.reach = value, reach
        self.key = None
        self.status, self.killed_by, self.detail = None, None, ""
        self.representation = None  # the representation that killed it

    def name(self, side_text):
        head = f"{side_text}-{self.kind}" if side_text else self.kind
        text = f"{head}:{self.target}" if self.target else head
        if self.value is not Undo._NO_VALUE:
            text += "=" + json.dumps(self.value, sort_keys=True, default=str)
        return text


class Builder:
    """The undo mutants of one pair: base documents and head documents."""

    def __init__(self, base_docs, head_docs):
        self.base, self.head = base_docs, head_docs
        self.undos, self.faults = [], []

    def mutant(self, n, edit):
        """The head documents with edit() applied to a copy of document n."""
        docs = copy.deepcopy(self.head)
        edit(docs[n])
        return docs

    # -- documents -------------------------------------------------------------

    def build(self):
        base_kind = any("correlation" in d for d in self.base)
        head_kind = any("correlation" in d for d in self.head)
        if base_kind != head_kind:
            self.faults.append("the file changed between a plain rule and a correlation")
            return self
        if not head_kind:
            if len(self.base) != 1 or len(self.head) != 1:
                self.faults.append("a plain rule file must hold one document")
                return self
            self.doc(self.base[0], 0, None)
            return self
        self.correlation()
        return self

    def correlation(self):
        bc = next(i for i, d in enumerate(self.base) if "correlation" in d)
        hc = next(i for i, d in enumerate(self.head) if "correlation" in d)
        pairs, unmatched_head = {}, []
        free = [i for i, d in enumerate(self.base) if "detection" in d]
        for n, doc in enumerate(self.head):
            if "detection" not in doc:
                continue
            match = next((i for i in free if doc.get("name") and self.base[i].get("name")
                          == doc.get("name")), None)
            if match is None:
                match = next((i for i in free if doc.get("id") and self.base[i].get("id")
                              == doc.get("id")), None)
            if match is None:
                unmatched_head.append(n)
            else:
                free.remove(match)
                pairs[n] = match
        if len(unmatched_head) == 1 and len(free) == 1:
            # One base rule with a new name and a new id: it is that base rule.
            pairs[unmatched_head.pop()] = free.pop()
        elif unmatched_head and free:
            self.faults.append(
                "base rule(s) " + ", ".join(sorted(str(doc_label(self.head[n]))
                                                   for n in unmatched_head))
                + " of the head have no pair among base rule(s) "
                + ", ".join(sorted(str(doc_label(self.base[i])) for i in free))
                + " of the base (no name or id is the same)")
        self.logsource(self.base[bc], self.head[hc], "")
        rules_changed = self.correlation_keys(bc, hc, pairs)
        if (unmatched_head or free) and not rules_changed:
            self.faults.append("the base rules of the correlation changed (a document was "
                               "added or removed) while its `rules` did not")
        refs = as_list(self.head[hc]["correlation"].get("rules") or [])
        for n, b in pairs.items():
            doc = self.head[n]
            ref = next((r for r in refs if r in (doc.get("name"), doc.get("id"))),
                       doc.get("name") or doc.get("id"))
            self.doc(self.base[b], n, ref)

    def correlation_keys(self, bc, hc, pairs):
        """Undo each changed key of the correlation. True when `rules` changed.

        pairs: {head document: base document} of the base rules. A base rule that has
        a new name or id is the same rule in `rules`."""
        bspec = self.base[bc].get("correlation") or {}
        hspec = self.head[hc].get("correlation") or {}

        def head_ref(ref):
            for n, b in pairs.items():
                bdoc, hdoc = self.base[b], self.head[n]
                if ref and ref == bdoc.get("name"):
                    return hdoc.get("name") or hdoc.get("id")
                if ref and ref == bdoc.get("id"):
                    return hdoc.get("id") or hdoc.get("name")
            return ref

        # Only temporal_ordered reads the order of `rules`.
        ordered = "temporal_ordered" in (bspec.get("type"), hspec.get("type"))
        changed_rules = False
        keys = list(CORRELATION_KEYS) + sorted((set(bspec) | set(hspec)) - set(CORRELATION_KEYS))
        for key in keys:
            old, new = bspec.get(key), hspec.get(key)
            if key == "rules" and old is not None and new is not None:
                left = [canon(head_ref(r)) for r in as_list(old)]
                right = [canon(r) for r in as_list(new)]
                same = left == right if ordered else sorted(left) == sorted(right)
            elif key in UNORDERED_KEYS and old is not None and new is not None:
                same = sorted(map(canon, as_list(old))) == sorted(map(canon, as_list(new)))
            else:
                same = canon(old) == canon(new)
            if same:
                continue
            if key == "rules":
                changed_rules = True
            self.undos.append(Undo(f"corr-{key}", "", self.reverted_key(hc, key, old)))
        return changed_rules

    def reverted_key(self, hc, key, old):
        docs = copy.deepcopy(self.head)
        spec = docs[hc]["correlation"]
        if old is None:
            spec.pop(key, None)
        else:
            spec[key] = copy.deepcopy(old)
        if key != "rules":
            return docs
        # The base rules come back too, and a head document that no rule names goes.
        refs = as_list(old or [])
        named = {k for d in docs if "detection" in d for k in (d.get("name"), d.get("id")) if k}
        for ref in refs:
            if ref not in named:
                docs += [copy.deepcopy(d) for d in self.base if "detection" in d
                         and ref in (d.get("name"), d.get("id"))]
        return [d for d in docs if "detection" not in d
                or any(r in (d.get("name"), d.get("id")) for r in refs)]

    def logsource(self, bdoc, hdoc, tag):
        """A changed log source has no undo: the compiled query does not read it, so
        no event set can tell the two rules apart. The sufficiency ratchet reports it."""

    def doc(self, bdoc, n, ref):
        """The changes of one detection document (n: its index in the head)."""
        hdoc = self.head[n]
        tag = f"{ref}/" if ref else ""
        self.logsource(bdoc, hdoc, tag)
        bd, hd = bdoc.get("detection") or {}, hdoc.get("detection") or {}
        added = [b for b in hd if b != "condition" and b not in bd]
        removed = [b for b in bd if b != "condition" and b not in hd]
        renamed = [(r, a) for r in removed for a in added if canon(bd[r]) == canon(hd[a])]
        for r, a in renamed:
            self.faults.append(f"block {tag}{r} renamed to {tag}{a}")
        gone = {r for r, _ in renamed} | {a for _, a in renamed}
        condition_changed = canon(bd.get("condition")) != canon(hd.get("condition"))
        for block in added:
            if block in gone:
                continue
            neutral = self.neutral(hd, block, tag, condition_changed)
            if neutral is None:
                continue
            self.undos.append(Undo(
                "block", tag + block,
                self.mutant(n, lambda d, b=block, v=neutral:
                            d["detection"].__setitem__(b, copy.deepcopy(v))),
                side=("head", ref, block_atoms(hd[block], block))))
        for block in removed:
            if block in gone:
                continue
            self.undos.append(Undo(
                "removed-block", tag + block,
                self.mutant(n, lambda d, b=block: d["detection"].__setitem__(b, copy.deepcopy(bd[b]))),
                side=("mutant", ref, block_atoms(bd[block], block)), reach=True))
        for block in hd:
            if block != "condition" and block in bd and canon(bd[block]) != canon(hd[block]):
                self.block(n, ref, tag, block, bd[block], hd[block])
        if canon(bd.get("condition")) != canon(hd.get("condition")) and not renamed:
            def condition(d):
                d["detection"]["condition"] = copy.deepcopy(bd.get("condition"))
                for b in removed:
                    d["detection"][b] = copy.deepcopy(bd[b])
            self.undos.append(Undo("condition", tag.rstrip("/"), self.mutant(n, condition)))

    def neutral(self, hd, block, tag, condition_changed):
        """The value that undoes an added block where the head condition reads it: the
        value that its operator ignores. Under an or (`1 of x_*`) the block never
        holds (NEVER); under an and (`all of x_*`) it always holds (ALWAYS); each
        `not` between the block and the operator turns this round. None: no undo of
        the block alone (a fault is recorded, or the block is the whole condition and
        the undo of the condition holds it)."""
        places = block_places(hd, block)
        if not places:
            return NEVER                # no condition reads it: the undo is equivalent
        values = {None if op is None else (op == "and") != (nots % 2 == 1) for op, nots in places}
        if values == {None} and condition_changed:
            return None
        if None in values:
            self.faults.append(f"block {tag}{block} is the whole condition, or a part of it "
                               "that no undo of the block alone can take out")
            return None
        if len(values) > 1:
            self.faults.append(f"block {tag}{block} must hold in one place of the condition "
                               "and must not hold in another")
            return None
        return copy.deepcopy(ALWAYS if values == {True} else NEVER)

    # -- blocks, maps, items, values --------------------------------------------

    def block(self, n, ref, tag, block, bdef, hdef):
        bmaps, hmaps = maps_of(bdef), maps_of(hdef)
        if bmaps is None and hmaps is None:
            self.values(n, tag + block, bdef, hdef, lambda d: d["detection"], block,
                        ("head", ref, [block]))
            return
        if bmaps is None or hmaps is None:
            self.undos.append(Undo(
                "changed-block", tag + block,
                self.mutant(n, lambda d: d["detection"].__setitem__(block, copy.deepcopy(bdef))),
                side=("mutant", ref, block_atoms(bdef, block))))
            return
        btext, htext = [canon(m) for m in bmaps], [canon(m) for m in hmaps]
        if sorted(btext) == sorted(htext):
            return                                      # only reordered
        common = lcs(btext, htext)
        loose_b = [i for i in range(len(bmaps)) if i not in {p[0] for p in common}]
        loose_h = [j for j in range(len(hmaps)) if j not in {p[1] for p in common}]
        if {btext[i] for i in loose_b} & {htext[j] for j in loose_h}:
            self.faults.append(f"maps of {tag}{block} moved")
            return
        anchors = [(-1, -1)] + common + [(len(bmaps), len(hmaps))]
        for (b0, h0), (b1, h1) in zip(anchors, anchors[1:]):
            bgap, hgap = list(range(b0 + 1, b1)), list(range(h0 + 1, h1))
            if bgap and hgap and len(bgap) != len(hgap):
                self.faults.append(f"maps of {tag}{block} changed where maps were also added "
                                   "or removed")
                continue
            if bgap and hgap:
                for i, j in zip(bgap, hgap):
                    self.items(n, ref, tag, block, len(hmaps), j, bmaps[i], hmaps[j])
                continue
            for j in hgap:
                def drop_map(d, j=j):
                    maps = d["detection"][block]
                    d["detection"][block] = [m for k, m in enumerate(maps) if k != j]
                prefix = map_prefix(block, len(hmaps), j)
                self.undos.append(Undo(
                    "map", f"{tag}{block}[{j}]", self.mutant(n, drop_map),
                    side=("head", ref, [item_name(prefix, hmaps[j], k) for k in hmaps[j]])))
            for offset, i in enumerate(bgap):
                at = h0 + 1 + offset

                def add_map(d, i=i, at=at):
                    value = d["detection"][block]
                    maps = [value] if isinstance(value, dict) else value
                    d["detection"][block] = maps[:at] + [copy.deepcopy(bmaps[i])] + maps[at:]
                prefix = map_prefix(block, len(hmaps) + 1, at)
                self.undos.append(Undo(
                    "removed-map", f"{tag}{block}[{i}]", self.mutant(n, add_map),
                    side=("mutant", ref, [item_name(prefix, bmaps[i], k) for k in bmaps[i]])))

    def items(self, n, ref, tag, block, count, j, bmap, hmap):
        """The changes between one base map and the head map j (of count) of a block."""
        prefix = map_prefix(block, count, j)

        def holder(d):
            return head_map(d["detection"], block, j)

        loose_b = [k for k in bmap if k not in hmap]
        loose_h = [k for k in hmap if k not in bmap]
        changed = {}                                    # head key -> base key (modifiers)
        for field in dict.fromkeys(field_of(k) for k in loose_h):
            bs = [k for k in loose_b if field_of(k) == field]
            hs = [k for k in loose_h if field_of(k) == field]
            if len(bs) == 1 and len(hs) == 1:
                changed[hs[0]] = bs[0]
        for key in hmap:
            name = item_name(prefix, hmap, key)
            side = ("head", ref, [name])
            if key in bmap:
                if canon(bmap[key]) != canon(hmap[key]):
                    self.values(n, tag + name, bmap[key], hmap[key], holder, key, side)
            elif key in changed:
                def revert(d, key=key, old=changed[key]):
                    mapping = holder(d)
                    items = list(mapping.items())
                    mapping.clear()
                    for k, v in items:
                        mapping[old if k == key else k] = copy.deepcopy(bmap[old]) if k == key else v
                self.undos.append(Undo("changed", tag + name, self.mutant(n, revert), side=side))
            else:
                self.undos.append(Undo(
                    "item", tag + name,
                    self.mutant(n, lambda d, key=key: drop_key(d["detection"], block, j, key)),
                    side=side))
        for key in loose_b:
            if key in changed.values():
                continue

            def add_back(d, key=key):
                holder(d)[key] = copy.deepcopy(bmap[key])
            grown = dict(hmap)
            grown[key] = bmap[key]
            name = item_name(prefix, grown, key)
            self.undos.append(Undo("removed", tag + name, self.mutant(n, add_back),
                                   side=("mutant", ref, [name])))

    def values(self, n, atom, old, new, container, key, side):
        """The changes of the values of one item, or of a keyword block. old, new: the
        base and the head value; container(d) is the dict that holds the value under
        `key` in a copy of head document n."""
        added, removed = minus(as_list(new), as_list(old)), minus(as_list(old), as_list(new))
        if not added and not removed:
            return                                      # only reordered
        if added and not removed:
            for index, value in added:
                def drop(d, index=index):
                    values = as_list(container(d)[key])
                    container(d)[key] = [v for i, v in enumerate(values) if i != index]
                self.undos.append(Undo("value", atom, self.mutant(n, drop), side=side,
                                       value=value))
        elif removed and not added:
            for _index, value in removed:
                def add(d, value=value):
                    container(d)[key] = as_list(container(d)[key]) + [copy.deepcopy(value)]
                self.undos.append(Undo("removed-value", atom, self.mutant(n, add), side=side,
                                       value=value))
        else:
            self.undos.append(Undo(
                "changed", atom,
                self.mutant(n, lambda d: container(d).__setitem__(key, copy.deepcopy(old))),
                side=side))


# ---- equivalent rules, and the side of a change -------------------------------

SAME_LOGIC_ITEMS = 10   # at most 3**10 assignments of the items


def kleene(node, truth):
    """The value of a condition tree of the explainer when each item is True, False or
    None (SQL NULL: the item reads a field that the record does not have)."""
    op = node[0]
    if op == "id":
        return truth[node[1]]
    if op == "not":
        value = kleene(node[1], truth)
        return None if value is None else not value
    values = [kleene(child, truth) for child in node[1]]
    if op == "and":
        return False if False in values else None if None in values else True
    return True if True in values else None if None in values else False


def same_logic(head, mutant):
    """Do two plain rules give the same hits on every record? True when each item
    compiles to the same query in both, and the two conditions give the same value
    for each assignment of True, False and NULL to the items (so a condition with its
    terms in another order is no change). A record set judges each item once, in
    each representation, so no representation can tell the two rules apart."""
    if head.is_correlation or mutant.is_correlation or head.items != mutant.items:
        return False
    atoms = sorted(head.items)
    if len(atoms) > SAME_LOGIC_ITEMS:
        return False
    for values in itertools.product((True, False, None), repeat=len(atoms)):
        truth = dict(zip(atoms, values))
        if bool(kleene(head.tree, truth)) != bool(kleene(mutant.tree, truth)):
            return False
    return True



def side_of(model, ref, atoms):
    if model is None:
        return "unused"
    part = model.bases.get(ref) if model.is_correlation else model
    if part is None:
        return "unused"
    marks = set()
    for atom in atoms:
        marks |= part.polarity.get(atom, set())
    if not marks:
        return "unused"
    return {frozenset("+"): "sel", frozenset("-"): "flt"}.get(frozenset(marks), "mix")


def finish(undo, head_model, mutant_model):
    """Give the undo its key (after the mutant is judged)."""
    side = None
    if undo.side is not None:
        where, ref, atoms = undo.side
        side = side_of(head_model if where == "head" else mutant_model, ref, atoms)
    undo.key = undo.name(side)
    return side


def locate(detection):
    """{atom: (block, index or None, key)} of the map items of a detection."""
    out = {}
    for block, definition in detection.items():
        maps = None if block == "condition" else maps_of(definition)
        if not maps:
            continue
        for i, mapping in enumerate(maps):
            prefix = map_prefix(block, len(maps), i)
            for key in mapping:
                out[item_name(prefix, mapping, key)] = (block, None if len(maps) == 1 else i, key)
    return out


# ---- the kill test ------------------------------------------------------------


class Evidence:
    """One event set of the project: a case, an evidence file or a corpus slice.
    `raw` are the records as the file holds them, or a function that reads them (a
    corpus slice is read when a mutant is first judged on it)."""

    def __init__(self, source, name, kind, raw):
        self.source, self.name, self.kind, self._raw = source, name, kind, raw

    @property
    def raw(self):
        if callable(self._raw):
            self._raw = self._raw()
        return self._raw

    @property
    def label(self):
        if self.source == "case":
            return f"the {self.kind} case '{self.name}'"
        if self.source == "evidence":
            return f"the {self.kind} file {self.name}"
        return f"the benign slice {self.name}"


def head_fails(evidence, hits):
    """Does the rule itself fail this event set (so the set cannot kill)?"""
    if evidence.source == "corpus":
        return False
    if evidence.kind in ("positive", "attack"):
        return not hits
    return bool(hits)


def covered(hits):
    """The indices of the events that the hits hold. A hit of a plain rule is one
    event; a hit of a correlation is the group of events of one alert."""
    return {i for hit in hits for i in hit}


def kills(evidence, head, mutant):
    """Do the mutant's hits tell it apart from the rule's (sets of hits)?"""
    if evidence.source == "case":
        return not mutant if evidence.kind == "positive" else bool(mutant)
    if evidence.source == "evidence" and evidence.kind == "attack":
        return bool(covered(head) - covered(mutant))
    if evidence.source == "evidence":
        return bool(mutant)
    return bool(covered(mutant) - covered(head))        # a corpus slice gains a hit


class Store:
    """What one event set gives to every rule that is judged on it: its records and
    tables under each representation, and the records on which each item holds
    (keyed by the item's SQL). The rule and all its undo mutants share one store, so
    an undo pays only for the items that it changes and for its own query."""

    def __init__(self, raw, ctx):
        self.raw, self.ctx = raw, ctx
        self.flat = ctx.default_records(raw)
        self.table = oracle.EventTable(self.flat)
        self.lists = any(variants.has_list(e) for e in raw)
        self.records = {}       # compact, sorted -> the flattened records
        self.tables = {}        # input -> EventTable
        self.inputs = {}        # compact, sorted -> the input (variants.Run.input_of)
        self.holds = {}         # (input, item SQL) -> {record index}
        self.elements = None    # the table of the multi-valued model, see element_rows()
        self.fields = None      # the list fields of the records (lower case)
        self.computed = 0       # item queries run on this store (a test reads it)

    def record_input(self, variant, run):
        if variant not in self.inputs:
            self.inputs[variant] = variants.Run.input_of(run, variant)
        return self.inputs[variant]

    def item_holds(self, key, sql, table):
        if (key, sql) not in self.holds:
            self.computed += 1
            self.holds[(key, sql)] = {i for hit in table.hit_indices(sql) for i in hit}
        return self.holds[(key, sql)]

    def list_fields(self):
        _table, _base, element = self.element_rows()
        if self.fields is None:
            self.fields = {name for ids in element for name in ids}
        return self.fields

    def multi_holds(self, field, sql):
        """The records on which an item on `field` holds in the multi-valued model: on
        one element of the list when the record holds the field as a list, else on
        the record's scalar row."""
        if ("multi", field, sql) not in self.holds:
            table, base, element = self.element_rows()
            rows = self.item_holds("multi-rows", sql, table)
            self.holds[("multi", field, sql)] = {
                i for i in range(len(self.raw))
                if (any(r in rows for r in element[i][field]) if element[i].get(field)
                    else base[i] in rows)}
        return self.holds[("multi", field, sql)]

    def element_rows(self):
        """(table, base, element) as variants.multi_truth() builds them: one row for
        each record (its scalar fields) and one for each element of a list."""
        if self.elements is None:
            rows, base, element = [], [], []
            for raw in self.raw:
                scalars, lists = variants.split_lists(raw)
                base.append(len(rows))
                rows.append(scalars)
                ids = {}
                for name, values in lists.items():
                    ids[name.lower()] = list(range(len(rows), len(rows) + len(values)))
                    rows += [dict(scalars, **{name: v}) for v in values]
                element.append(ids)
            self.elements = (oracle.EventTable(rows), base, element)
        return self.elements


def holding(node, sets, every):
    """The records on which a condition tree of the explainer holds, from the records
    on which each item holds: two-valued, as the explainer reads a row."""
    op = node[0]
    if op == "id":
        return sets[node[1]]
    if op == "not":
        return every - holding(node[1], sets, every)
    parts = [holding(child, sets, every) for child in node[1]]
    if op == "and":
        return set.intersection(every, *parts)
    return set().union(*parts)


class SharedRun(variants.Run):
    """variants.Run on a Store. It gives the same hits as Run: the tables and the
    records on which each item holds come from the store, and the hits of the multi
    variant are composed from sets of records, not from one row per record."""

    def __init__(self, rule, sql, store):     # noqa: super().__init__ builds new tables
        self.rule, self.sql, self.raw, self.ctx = rule, sql, store.raw, store.ctx
        self.store = store
        self.flat, self.table, self.lists = store.flat, store.table, store.lists
        self.hits = variants._canon(self.table.hit_indices(sql))
        self.words = variants.sql_words(rule, sql)
        self._records, self._tables = store.records, store.tables
        self._input, self._hits, self._truth, self._flips = {}, {}, {}, {}

    def input_of(self, variant):
        if variant in ("compact", "sorted") and self.ctx.shortcuts:
            return self.store.record_input(variant, self)
        return super().input_of(variant)

    def item_sets(self, key):
        """{atom: records on which the item holds} on one input: None (the default
        records) or "multi" (variants.multi_truth(): an item on a list field holds
        when it holds on one element)."""
        rule = self.rule
        if key != "multi":
            table = self.variant_table(key)
            return {atom: self.store.item_holds(key, sql, table)
                    for atom, sql in rule.items.items()}
        out = {}
        for atom in rule.items:
            field = (rule.item_field[atom] or "").lower()
            if field in self.store.list_fields() and rule.item_negates(atom):
                raise ValueError(f"item {atom} negates inside itself (`|neq`) on a list: the "
                                 "multi-valued model does not say if one value or every value "
                                 "must differ")
            out[atom] = self.store.multi_holds(field, rule.item_sql(atom))
        return out

    def variant_hits(self, variant):
        if variant != "multi" or self.rule.is_correlation or self.input_of(variant) is None:
            return super().variant_hits(variant)
        if variant not in self._hits:
            every = set(range(len(self.raw)))
            composed = [[i] for i in sorted(holding(self.rule.tree, self.item_sets(None), every))]
            if composed != self.hits:
                raise ValueError("internal error: the items' default values, composed "
                                 f"through the condition, give hits {composed}; the "
                                 f"compiled rule gives {self.hits} (report it)")
            self._hits[variant] = [[i] for i in sorted(holding(self.rule.tree,
                                                                self.item_sets("multi"), every))]
        return self._hits[variant]


class Verdicts:
    """The hits of one rule on one event set, for each representation, computed when
    asked. None: the representation cannot judge the set (the variants gate names
    such a rule itself)."""

    def __init__(self, rule, sql, evidence, ctx, store=None):
        self.rule, self.sql, self.evidence, self.ctx = rule, sql, evidence, ctx
        self.store = store
        self.run, self.cache = None, {}

    def get(self, representation):
        if representation not in self.cache:
            try:
                if self.run is None:
                    self.run = (variants.Run(self.rule, self.sql, self.evidence.raw, self.ctx)
                                if self.store is None else
                                SharedRun(self.rule, self.sql, self.store.get()))
                hits = (self.run.hits if representation == "default"
                        else self.run.variant_hits(representation))
                self.cache[representation] = {tuple(h) for h in hits}
            except Exception:  # noqa: BLE001 - that representation does not judge the set
                self.cache[representation] = None
        return self.cache[representation]


class LazyStore:
    """The Store of one event set, built on first use (an undo that the first event
    set kills needs no table of the others)."""

    def __init__(self, evidence, ctx):
        self.evidence, self.ctx, self.store = evidence, ctx, None

    def get(self):
        if self.store is None:
            self.store = Store(self.evidence.raw, self.ctx)
        return self.store


def context():
    """The variants that the change proof judges under: each variant that runs here
    and is in force (variants.not_in_force()). Returns (Context, {variant: why it
    does not run})."""
    ctx = variants.Context()
    skipped = dict(ctx.skipped)
    for variant, why in variants.not_in_force(ctx).items():
        skipped[variant] = f"it is not in force: {why}"
    ctx.variants = [v for v in ctx.variants if v not in skipped]
    return ctx, skipped


class Judge:
    """Judges the undo mutants of one rule on the event sets of the project, under the
    default representation and under each variant of `ctx`."""

    def __init__(self, head_docs, evidence, model=None, ctx=None):
        self.ctx = ctx or context()[0]
        self.representations = ["default"] + list(self.ctx.variants)
        self.rule = model or explain.from_docs(copy.deepcopy(head_docs))
        self.sql = self.rule.sql
        self.evidence = evidence
        self.stores = [LazyStore(e, self.ctx) for e in evidence]
        self.head = [Verdicts(self.rule, self.sql, e, self.ctx, s)
                     for e, s in zip(evidence, self.stores)]
        self.failing = set()        # (label of the event set, representation)

    def judge(self, undo):
        """Set undo.status (killed, not-killed, equivalent or invalid); return the
        mutant's model, or None when it does not compile."""
        try:
            rule = explain.from_docs(copy.deepcopy(undo.docs))
            sql = rule.sql
        except Exception as e:  # noqa: BLE001 - the mutant is not a rule
            undo.status, undo.detail = "invalid", f"{type(e).__name__}: {e}"
            return None
        if sql == self.sql or same_logic(self.rule, rule):
            undo.status = "equivalent"
            return rule
        for evidence, head, store in zip(self.evidence, self.head, self.stores):
            mutant = Verdicts(rule, sql, evidence, self.ctx, store)
            for representation in self.representations:
                before = head.get(representation)
                if before is None:
                    continue
                if head_fails(evidence, before):
                    self.failing.add((evidence.label, representation))
                    continue
                after = mutant.get(representation)
                if after is not None and kills(evidence, before, after):
                    undo.status, undo.killed_by = "killed", evidence.label
                    undo.representation = representation
                    return rule
        undo.status = "not-killed"
        return rule


# ---- one rule ---------------------------------------------------------------------


class Report:
    """The result of one rule: unchanged, changed (its undo mutants and the changes
    that cannot be undone alone) or new (the items for information)."""

    def __init__(self, rel, base_rel=None, how=None):
        self.rel, self.base_rel, self.how = rel, base_rel, how
        self.status = "unchanged"
        self.undos, self.faults = [], []
        self.failing = []
        self.report_only = []
        self.error = None

    def unproven(self):
        """One text for each change that is not proven or not undone alone."""
        out = [f"change cannot be undone alone: {f}; a human decides" for f in self.faults]
        for u in self.undos:
            if u.status == "not-killed":
                out.append(f"change not proven: {u.key}")
            elif u.status == "invalid":
                out.append(f"change cannot be undone alone: {u.key} (the mutant does not "
                           f"compile: {u.detail}); a human decides")
        return out


def evidence_of(project, rule, logsource, slices):
    """[Evidence] of a rule: its cases, its evidence files, and the corpus slices that
    it reads. A sidecar or a file that cannot be read is a Fault."""
    out = []
    if rule.has_cases:
        found, errors = cases.load_cases(rule.cases_path)
        if errors:
            raise Fault(f"its cases sidecar has an error: {errors[0]}"
                        + (f" (and {len(errors) - 1} more)" if len(errors) > 1 else ""))
        out += [Evidence("case", c["name"], c["kind"], c["events"]) for c in found]
    for entry in (rule.proof or {}).get("evidence", ()):
        for which in ("attack", "benign"):
            try:
                path = evidence_gate._resolve(rule.proof_path, entry[which], project.root)
                name = project.relative(path)
                evidence_gate.load_events(path, name)     # each record fits a table
                out.append(Evidence("evidence", name, which,
                                    evidence_gate.load_records(path, name)))
            except (evidence_gate.EvidenceError, OSError) as e:
                raise Fault(f"its {which} file cannot be read: {e}") from None
    out += [Evidence("corpus", s.id, "benign",
                     lambda s=s: evidence_gate.load_records(s.records_path))
            for s in slices if benign.reads(s.logsource, logsource)]
    return out


def judge_pair(report, base_docs, head_docs, evidence, model=None, ctx=None):
    """Build the undo mutants of one changed pair and judge each one."""
    builder = Builder(base_docs, head_docs).build()
    report.faults += builder.faults
    judge = None
    for undo in builder.undos:
        judge = judge or Judge(head_docs, evidence, model, ctx)
        mutant_model = judge.judge(undo)
        finish(undo, judge.rule, mutant_model)
        if undo.reach and undo.status != "invalid":
            _, ref, atoms = undo.side
            if side_of(mutant_model, ref, atoms) == "unused":
                continue        # the condition cannot reach it: the condition undo holds it
        report.undos.append(undo)
    if judge is not None:
        report.failing = sorted(judge.failing)
    return report


def new_rule_report(report, head_docs, evidence, surface, model=None, ctx=None):
    """For information: the discriminating items whose drop no event set tells apart."""
    model = model or explain.from_docs(copy.deepcopy(head_docs))
    if model.is_correlation:
        targets = [(ref, atoms)
                   for ref, (atoms, _) in sufficiency.base_items(model, surface).items()]
    else:
        targets = [(None, sufficiency.discriminating_atoms(model, surface))]
    judge = None
    for ref, atoms in targets:
        n = next((i for i, d in enumerate(head_docs) if "detection" in d and
                  (ref is None or ref in (d.get("name"), d.get("id")))), None)
        if n is None:
            continue
        where = locate(head_docs[n]["detection"])
        for atom in atoms:
            if atom not in where:
                continue
            block, index, key = where[atom]
            docs = copy.deepcopy(head_docs)
            drop_key(docs[n]["detection"], block, 0 if index is None else index, key)
            undo = Undo("drop", (f"{ref}/" if ref else "") + atom, docs)
            judge = judge or Judge(head_docs, evidence, model, ctx)
            judge.judge(undo)
            if undo.status in ("not-killed", "equivalent"):
                report.report_only.append(undo.target)
    return report


# ---- the run ----------------------------------------------------------------------


def run(project, base, slices=(), ctx=None):
    """[Report] for each rule of `project`, compared with the project `base` (the
    files of the base ref). `slices` are the slices of the benign corpus, `ctx` the
    variants to judge under (context())."""
    remember_compiles()
    ctx = ctx or context()[0]
    surface = sufficiency.SURFACE_FIELDS | set(project.surface_fields)
    head_docs, base_docs, reports = {}, {}, []
    by_rel = {project.relative(r.path): r for r in project.rules}
    for rel, rule in by_rel.items():
        try:
            head_docs[rel] = read_docs(rule.path)
        except Fault as e:
            report = Report(rel)
            report.status, report.error = "error", str(e)
            reports.append(report)
    for rule in base.rules:
        try:
            base_docs[base.relative(rule.path)] = read_docs(rule.path)
        except Fault:
            pass                    # no rule to compare with: the head rule is new
    pairs = pair_rules(head_docs, base_docs)
    for rel, docs in head_docs.items():
        if rel in pairs:
            report = Report(rel, *pairs[rel])
            if logic(base_docs[report.base_rel]) != logic(docs):
                report.status = "changed"
        else:
            report = Report(rel)
            report.status = "new"
        reports.append(report)
        if report.status == "unchanged":
            continue
        try:
            try:
                model = explain.from_docs(copy.deepcopy(docs))
            except Exception as e:  # noqa: BLE001 - a rule that does not compile
                raise Fault(f"the rule does not load: {type(e).__name__}: {e}") from None
            found = evidence_of(project, by_rel[rel], model.logsource, slices)
            if report.status == "changed":
                judge_pair(report, base_docs[report.base_rel], docs, found, model, ctx)
            else:
                new_rule_report(report, docs, found, surface, model, ctx)
        except Fault as e:
            report.status, report.error = "error", str(e)
    return sorted(reports, key=lambda r: r.rel)


def change_digest(unproven):
    """The digest of the changes of one rule that are not proven."""
    return hashlib.sha256("\n".join(sorted(unproven)).encode("utf-8")).hexdigest()[:16]


def _escape(text, properties=False):
    text = str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if properties else text


ADVICE = ("Add the test that the change needs: a case that the rule and the rule "
          "without the change judge differently (for a new allowlist value, a "
          "`filtered` case with that value; for a new selection item, a `near-miss` "
          "that breaks it)")


def report(project, ref, base, note=None, slices=(), out=print, annotate=None, enforce=True):
    """Print the change proof. Returns [(rule, message)] for the rules that fail.
    `base` is the project at the ref (None with the reason in `note`)."""
    if annotate is None:
        annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    out(f"== change proof (compared with {ref})")
    if base is None:
        out(note)
        return []
    ctx, skipped = context()
    reports = run(project, base, slices, ctx)
    proofs = {project.relative(r.path): r.proof or {} for r in project.rules}
    failed, counts, annotations = [], {"proven": 0, "equivalent": 0, "accepted": 0}, []
    for r in reports:
        if r.how == "id" and r.base_rel != r.rel:
            out(f"pair  {r.rel}: the rule {r.base_rel} of {ref} has its id")
        if r.status == "error":
            out(f"skip  {r.rel}: not judged: {r.error} (another gate reports it)")
        elif r.status == "new":
            out(f"new   {r.rel}: no rule of {ref} has its id or its path, so no change to "
                "prove. For information, discriminating items whose drop no event set "
                "tells apart: " + (", ".join(r.report_only) or "none"))
        elif r.status == "changed":
            for u in r.undos:
                if u.status == "killed":
                    counts["proven"] += 1
                    out(f"ok    {r.rel}: {u.key}: proven by {u.killed_by}"
                        + ("" if u.representation == "default" else
                           f", as {u.representation} ({variants.HOW[u.representation]})"))
                elif u.status == "equivalent":
                    counts["equivalent"] += 1
                    out(f"same  {r.rel}: {u.key}: equivalent (the rule without the change "
                        "has the same query; nothing to prove)")
            if not r.undos and not r.faults:
                out(f"same  {r.rel}: no change of the logic to undo (a list that is only "
                    "reordered, or a block that no condition reached)")
            unproven = r.unproven()
            if not unproven:
                continue
            digest = change_digest(unproven)
            entry = next((e for e in proofs.get(r.rel, {}).get("accepted_changes", ())
                          if e["digest"] == digest), None)
            detail = "; ".join(unproven)
            fails = enforce and entry is None
            if entry is not None:
                counts["accepted"] += 1
                out(f"ACCEPTED {r.rel}: {detail} (accepted by {entry['owner']}: "
                    f"{entry['reason']})")
            elif enforce:
                how = (f"{ADVICE}. Only if no test can tell the change apart may a human add "
                       f"an entry to `accepted_changes` in `{r.rel[:-len('.yml')]}.proof.yml` "
                       f"with an `owner`, a `reason` and the digest \"{digest}\"")
                failed.append((r.rel, f"{detail}. {how}"))
                out(f"FAIL  {r.rel}: {detail}. {how}")
            else:
                out(f"OPEN  {r.rel}: {detail}")
            annotations.append((r.rel, detail, fails))
    if annotate:
        import subprocess
        prefix = subprocess.run(["git", "-C", project.root, "rev-parse", "--show-prefix"],
                                capture_output=True, text=True, check=False).stdout.strip()
        for rel, detail, fails in annotations:
            out(f"::{'error' if fails else 'warning'} file={_escape(prefix + rel, True)},"
                f"title={_escape('detproof: change not proven', True)}::{_escape(detail)}")
    for variant, why in skipped.items():
        out(f"NOT RUN: variant {variant}: {why}. No change is judged under it.")
    changed = sum(1 for r in reports if r.status == "changed")
    new = sum(1 for r in reports if r.status == "new")
    if failed:
        out(f"FAILED: {len(failed)} rule(s) have a change that no test proves.")
    else:
        out(f"{changed} changed rule(s): {counts['proven']} change(s) proven by a case, an "
            f"evidence file or a corpus record, {counts['equivalent']} equivalent"
            + (f", {counts['accepted']} rule(s) accepted by a person" if counts["accepted"]
               else "")
            + (f", {len(annotations) - counts['accepted']} rule(s) open"
               if len(annotations) > counts["accepted"] else "")
            + f"; {new} new rule(s).")
    return failed

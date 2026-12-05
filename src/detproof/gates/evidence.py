"""
The evidence gate: replay recorded events through each rule.

A case in `<stem>.cases.jsonl` is a small event set that a person wrote. Evidence is
a file of records that an emulation of the technique produced (or a faithful
recording of such a run), with a second file of benign records as its control. A
rule's proof sidecar (`<stem>.proof.yml`) names them:

    evidence:
      - attack: evidence/attack.json     # relative to the proof sidecar
        benign: evidence/benign.json
        marker:                          # optional
          value: demo-role
          fields: [userIdentity.arn]

For each entry the gate checks that

  fires    the compiled rule matches a record of the attack file. With a marker, a
           match counts only when one of the marker's fields contains its value: the
           rule must fire on the records of its own emulation, not on some other
           record that the file happens to hold.
  holds    the benign file holds a record. A negative control that read no record
           cannot fail, so it proves nothing.
  quiet    the rule matches no record of the benign file.
  hard     one benign record or more is a near-miss or a filtered negative of the
           rule (one item flip from firing), through a flip item that
             (a) some counted attack match differs from the record on: the item
                 holds on the one and fails on the other;
             (b) is a filter, or reads a field outside the surface fields, or
                 belongs to a rule with a `chokepoint` waiver that holds; and
             (c) if it is a filter, does not hold on the record only through
                 documentation addresses (RFC 5737, RFC 3849): such an allowlist
                 entry is a placeholder for the operator's own ranges.
           So a pass shows that the rule keys on a discriminating item, not only on
           the shape of the attack file. For a correlation rule the unit is the
           event set of the file, and only a near-miss on a base atom (base:<ref>)
           counts. The check compares with the counted attack matches: a rule that
           has none fails `fires`, and its baseline is not judged.

A file that is missing or that the loader cannot read fails the entry, and the
message names the file and, where there is one, the line or the record.

A file of records is a JSON array, one JSON object (one record), a log envelope
({"Records"|"value"|"items"|"entries": [...]}), or JSON lines. Beside its list an
envelope holds only page keys (PAGE_KEYS): the loader reads only the list, and
would drop another key without a word.
"""

import ipaddress
import json
import os

from .. import explain
from ..explain import core
from ..oracle import events as oracle
from ..oracle import jsonread
from . import sufficiency

CHECKS = ("loads", "files", "fires", "holds", "quiet", "hard")


class EvidenceError(Exception):
    """A file that the loader cannot read as records. The text names the file and,
    where there is one, the line or the record (from 1)."""


# ---- the loader -------------------------------------------------------------

ENVELOPES = ("Records", "value", "items", "entries")  # the keys of a list of records


def _string_or_null(value):
    return value is None or isinstance(value, str)


def _integer(value):
    return (isinstance(value, int) and not isinstance(value, bool)
            and -2 ** 63 <= value < 2 ** 63)


# The keys that a page of a list API puts beside its list, each with the type of its
# value. No value of such a type can hold a record.
PAGE_KEYS = {"nextLink": ("a string or null", _string_or_null),
             "@odata.context": ("a string or null", _string_or_null),
             "@odata.nextLink": ("a string or null", _string_or_null),
             "@odata.deltaLink": ("a string or null", _string_or_null),
             "@odata.count": ("an integer of 64 bits", _integer),
             "nextPageToken": ("a string or null", _string_or_null)}


def _kind(value):
    """The JSON type of a value, for a message."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    return {dict: "an object", list: "a list", str: "a string"}.get(type(value), "a number")


def _cannot_read(error):
    text = str(error).split("\n")[0]
    return (f"JSON that the loader cannot read ({type(error).__name__}: "
            + (text if len(text) <= 100 else text[:100] + "...") + ")")


def _text(path, name):
    if os.path.isdir(path):
        raise EvidenceError(f"{name}: a directory, not a file")
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as e:
        raise EvidenceError(f"{name}: cannot be read ({e.strerror or e})") from None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        line = data.count(b"\n", 0, e.start) + 1
        raise EvidenceError(f"{name}, line {line}: bytes that are not UTF-8 (the byte "
                            f"0x{data[e.start]:02x})") from None
    if text.startswith(chr(0xFEFF)):
        raise EvidenceError(f"{name}, line 1: the file starts with the byte order mark of "
                            "UTF-8 (EF BB BF)")
    return text


def _key_names(keys, most=3):
    names = [repr(key) if len(key) <= 40 else repr(key[:40]) + "..." for key in sorted(keys)]
    if len(names) > most:
        return f"{', '.join(names[:most])} and {len(names) - most} more"
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def _document(name, doc, at):
    """(records, where) of one document (the one document of the file, or a line of
    JSON lines; `at` names the line, or is None): the list of an envelope, the
    elements of an array, or the object as one record."""
    place = f"{name}{', ' + at if at else ''}"
    if isinstance(doc, list) and at is None:
        return doc, [f"element {n} of the array" for n in range(1, len(doc) + 1)]
    if not isinstance(doc, dict):
        if at is None:
            raise EvidenceError(f"{name}: JSON that is not an array or an object ({_kind(doc)})")
        return [doc], [at]
    if type(doc) is jsonread.Twice:
        # json kept only the last value of the key: an envelope that holds its list
        # two times would give the second list only.
        raise EvidenceError(f"{place}: {jsonread.twice_text(doc.key)}")
    env = next((env for env in ENVELOPES if isinstance(doc.get(env), list)), None)
    if env is None:
        odd = next((env for env in ENVELOPES if env in doc), None)
        if odd is not None:
            raise EvidenceError(
                f"{place}: an object whose key {odd!r} is {_kind(doc[odd])}, not a list of "
                f"records: the loader reads an object with the key {', '.join(ENVELOPES[:-1])} "
                f"or {ENVELOPES[-1]} as an envelope of records. Write one record that holds "
                "such a key in a JSON array ([{...}])")
        return [doc], [at or "the object of the file"]
    other = [key for key in doc if key != env and key not in PAGE_KEYS]
    wrong = sorted(key for key in doc if key in PAGE_KEYS and not PAGE_KEYS[key][1](doc[key]))
    if other or wrong:
        what = (f"that also holds the key{'s' if len(other) > 1 else ''} {_key_names(other)}"
                if other else f"whose page key {wrong[0]!r} is {_kind(doc[wrong[0]])}, not "
                              f"{PAGE_KEYS[wrong[0]][0]}")
        raise EvidenceError(
            f"{place}: an envelope (the list {env!r}) {what}: the loader reads only the list "
            "of an envelope, and beside the list an envelope holds only the page keys "
            f"{', '.join(PAGE_KEYS)}. Write the records in a JSON array")
    prefix = f"{at}, " if at else ""
    return doc[env], [f"{prefix}element {n} of the list {env!r}"
                      for n in range(1, len(doc[env]) + 1)]


def _records(path, name):
    text = _text(path, name)

    def loads(text):
        return json.loads(text, object_pairs_hook=jsonread.pairs)

    try:
        try:
            records, where = _document(name, loads(text), None)
        except json.JSONDecodeError as whole:
            # Not one JSON document: JSON lines. When the first line is not JSON
            # either, the file is one document with an error. A line ends at LF only:
            # a JSON string may hold U+2028 as it is.
            records, where, read = [], [], False
            for n, line in enumerate(text.split("\n"), 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    doc = loads(line)
                except json.JSONDecodeError as e:
                    e, n = (whole, whole.lineno) if not read else (e, n)
                    raise EvidenceError(
                        f"{name}, line {n}: not JSON ({e.msg}, at character {e.colno}); a file "
                        "of records is a JSON array, a JSON object or JSON lines") from None
                read = True
                line_records, line_where = _document(name, doc, f"line {n}")
                records += line_records
                where += line_where
    except (ValueError, RecursionError) as e:  # too deep, a number with too many digits
        raise EvidenceError(f"{name}: {_cannot_read(e)}") from None
    for at, record in zip(where, records):
        if not isinstance(record, dict):
            raise EvidenceError(f"{name}, {at}: a record that is not a JSON object "
                                f"({_kind(record)})")
        key = jsonread.key_twice(record)
        if key is not None:
            raise EvidenceError(f"{name}, {at}: {jsonread.twice_text(key)}")
    return records, where


def load_records(path, name=None):
    """The records of a file, as the file holds them. Raises EvidenceError."""
    return _records(path, name or path)[0]


def load_events(path, name=None):
    """The records of a file as flat events, as the rule is run on them. Also raises
    EvidenceError for a record that is too deep to flatten or that one event table
    cannot hold (two keys that give one field, a value that SQLite does not hold)."""
    name = name or path
    events = []
    for record, at in zip(*_records(path, name)):
        try:
            event = oracle.flatten(record)
        except RecursionError as e:
            raise EvidenceError(f"{name}, {at}: {_cannot_read(e)}") from None
        problem = oracle.event_problem(event)
        if problem:
            raise EvidenceError(f"{name}, {at}: a record that one event table cannot hold: "
                                f"{problem[1]}")
        events.append(event)
    return events


# ---- the hard-baseline check -------------------------------------------------

# Documentation address ranges: RFC 5737 (IPv4) and RFC 3849 (IPv6).
DOCUMENTATION_NETS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))


def documentation_address(value):
    """Is `value` an address or a network inside a documentation range?"""
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return False
    return any(net.version == doc.version and net.subnet_of(doc) for doc in DOCUMENTATION_NETS)


def placeholder_only(rule, atom, record):
    """The documentation addresses of the filter item `atom`, when the item holds on
    `record` only through them; else []. The item is compiled again without those
    values and run on the record."""
    item = rule.item_detection[atom]["_item"]
    key, values = next(iter(item.items())) if isinstance(item, dict) else (None, item)
    values = values if isinstance(values, list) else [values]
    docs = [v for v in values if documentation_address(v)]
    if not docs:
        return []
    real = [v for v in values if not documentation_address(v)]
    if real:
        detection = {"_item": {key: real} if key is not None else real, "condition": "_item"}
        sql = core._compile_doc({"title": f"{rule.title} [{atom}, no documentation address]",
                                 "logsource": rule.logsource, "detection": detection})
        if oracle.EventTable([record]).hit_indices(sql):
            return []
    return [str(v) for v in docs]


def _short(value, limit=60):
    text = "<absent>" if value is None else repr(value)
    return text if len(text) <= limit else text[:limit - 3] + "..."


def flip_not_counted(rule, atom, record, held, attack_held, surface, chokepoint):
    """Why the flip item `atom` of a near-miss or filtered benign record does not make
    the baseline hard, or None when it does (the module docstring, check `hard`).
    `held` is the truth of the item on the record, `attack_held` its truth on each
    counted attack match."""
    field = rule.item_field.get(atom)
    is_filter = atom in rule.negated_atoms()
    if not (is_filter or field not in surface or chokepoint):
        return (f"it reads {field}, a surface field, and the rule has no chokepoint waiver "
                "that holds")
    if all(h == held for h in attack_held):
        shown = f"{field}={_short(record.get(field))}" if field else "a keyword item"
        return (f"the item {'holds' if held else 'fails'} on it and on every counted attack "
                "match, so no attack match differs from it on the field that the item reads "
                f"({shown} here)")
    if is_filter:
        docs = placeholder_only(rule, atom, record)
        if docs:
            return ("the filter holds on it only through documentation addresses "
                    f"({', '.join(docs)}), a placeholder for the operator's own ranges")
    return None


def judge_hard(rule, benign, verdicts, ours, surface, chokepoint):
    """(counted, not counted) of a graded baseline: the benign records that make the
    baseline hard, and each flip that does not count with the reason."""
    if not rule.is_correlation:
        truth, _ = rule.truth_table(oracle.EventTable(benign))
        attack_truth, _ = rule.truth_table(oracle.EventTable(ours))
    counted, skipped = [], []
    for i, v in enumerate(verdicts):
        if v.kind not in explain.NON_TRIVIAL:
            continue
        index = None if rule.is_correlation else i
        atoms = []
        for atom in v.atoms:
            if rule.is_correlation:
                # Only a base repair shows that a base is load-bearing; a group-by,
                # timespan, order or threshold repair moves the same events.
                why = (None if atom.startswith("base:") else
                       "a correlation counts a near-miss set only on a base atom (base:<ref>)")
            else:
                why = flip_not_counted(rule, atom, benign[i], truth[i][atom],
                                       [row[atom] for row in attack_truth], surface, chokepoint)
            if why:
                skipped.append({"index": index, "kind": v.kind, "atom": atom, "why": why})
            else:
                atoms.append(atom)
        if atoms:
            counted.append({"index": index, "kind": v.kind, "atoms": atoms})
    return counted, skipped


# ---- the gate ---------------------------------------------------------------

class Entry:
    """What the gate found for one evidence entry of a rule."""

    def __init__(self, attack, benign):
        self.attack, self.benign = attack, benign  # as messages name them
        self.attack_records = self.benign_records = 0
        self.attack_hits = []     # indices of the attack records in a match
        self.marked = []          # ... of those, the ones that count (the marker)
        self.benign_hits = []
        self.kinds = {}           # grade -> count of benign records
        self.hard = []            # {"index", "kind", "atoms"}
        self.not_counted = []     # {"index", "kind", "atom", "why"}
        self.negatives = []       # every near-miss or filtered benign record
        self.benign_events = []   # the flat records of the benign file
        self.attack_events = []   # ... and of the attack file
        self.marker = None        # the marker value of the entry
        self.failures = []        # (check, message)
        self.lines = []           # explanation lines

    def fail(self, check, message):
        self.failures.append((check, message))

    @property
    def status(self):
        return "FAIL" if self.failures else "PASS"


def has_marker(event, marker):
    """Does one of the marker's fields contain its value on the flat event?"""
    return any(marker["value"] in str(event.get(f) or "") for f in marker["fields"])


def _resolve(proof_path, relative, root):
    """The absolute path of a file that a proof sidecar names, or an EvidenceError:
    the path is relative to the sidecar and stays inside `root` (when given)."""
    if os.path.isabs(relative):
        raise EvidenceError(f"{relative!r} is an absolute path: name the file relative to the "
                            "proof sidecar")
    path = os.path.normpath(os.path.join(os.path.dirname(proof_path), relative))
    if root is not None and os.path.relpath(path, root).split(os.sep)[0] == os.pardir:
        raise EvidenceError(f"{relative!r} leaves the directory of the project config")
    return path


def entry_paths(proof_path, proof, root=None):
    """The files that the evidence entries of a proof sidecar name, as absolute paths
    (a name that cannot be resolved is left out; check_entry() reports it)."""
    out = []
    for entry in (proof or {}).get("evidence", ()):
        for which in ("attack", "benign"):
            try:
                out.append(_resolve(proof_path, entry[which], root))
            except EvidenceError:
                pass
    return out


def _summary(record):
    """A few values that name a record in a message."""
    parts = []
    for field, value in record.items():
        if isinstance(value, str) and value and len(value) <= 60:
            parts.append(f"{field}={value!r}")
        if len(parts) == 3:
            break
    return ", ".join(parts)


def check_entry(rule_path, proof_path, entry, surface=sufficiency.SURFACE_FIELDS,
                chokepoint=False, root=None, name=None):
    """Check one evidence entry of the rule at `rule_path`. `name` makes the text of a
    path for a message (default: the path itself)."""
    name = name or (lambda p: p)
    e = Entry(entry["attack"], entry["benign"])
    try:
        sql = oracle.compile_rule(rule_path)
        rule = explain.load(rule_path).stripped()
    except Exception as err:  # noqa: BLE001
        e.fail("loads", f"the rule does not load: {type(err).__name__}: {err}")
        return e
    files = {}
    for which in ("attack", "benign"):
        try:
            path = _resolve(proof_path, entry[which], root)
            if not os.path.exists(path):
                raise EvidenceError(f"{name(path)}: no such file")
            files[which] = load_events(path, name(path))
            e.attack, e.benign = (name(path), e.benign) if which == "attack" \
                else (e.attack, name(path))
        except EvidenceError as err:
            e.fail("files", f"the {which} file: {err}")
    if e.failures:
        e.fail("files", "nothing proves the rule through this entry")
        return e
    attack, benign = files["attack"], files["benign"]
    e.attack_records, e.benign_records = len(attack), len(benign)
    e.benign_events, e.attack_events = benign, attack
    e.marker = (entry.get("marker") or {}).get("value")
    marker = entry.get("marker")

    # fires
    e.attack_hits = sorted({i for hit in oracle.EventTable(attack).hit_indices(sql)
                            for i in hit})
    e.marked = [i for i in e.attack_hits if not marker or has_marker(attack[i], marker)]
    ours = [attack[i] for i in e.marked]
    if not e.attack_hits:
        e.fail("fires", f"the rule does not fire on the {len(attack)} record(s) of {e.attack}")
        e.lines += _explained(lambda: core.explain_miss(
            rule, attack, k=2, label=lambda r: "attack record"))
    elif not ours:
        e.fail("fires", f"the rule fires on {len(e.attack_hits)} record(s) of {e.attack}, and "
                        f"none carries the marker: one of {', '.join(marker['fields'])} must "
                        f"contain {marker['value']!r}. The rule fired on a record that the "
                        "file does not mean as the attack, or the marker's value or fields "
                        "changed")
        for i in e.attack_hits[:3]:
            e.lines.append(f"attack record #{i}: " + ", ".join(
                f"{f}={_short(attack[i].get(f))}" for f in marker["fields"]))

    # holds, quiet
    if not benign:
        e.fail("holds", f"the benign file {e.benign} holds no record, so the negative control "
                        "cannot fail")
        return e
    e.benign_hits = sorted({i for hit in oracle.EventTable(benign).hit_indices(sql)
                            for i in hit})
    if e.benign_hits:
        e.fail("quiet", f"the rule fires on {len(e.benign_hits)} record(s) of the benign file "
                        f"{e.benign}")
        if not rule.is_correlation:
            for i in e.benign_hits[:3]:
                e.lines.append(f"benign record #{i} ({_summary(benign[i])}):")
                e.lines += _explained(lambda i=i: ["  " + ln for ln in
                                                   core.explain_hit(rule, benign[i])])

    # hard
    try:
        verdicts = explain.judge_events(rule, benign)
    except Exception as err:  # noqa: BLE001
        e.fail("hard", f"the benign file {e.benign} could not be graded "
                       f"({type(err).__name__}: {err}), so nothing shows that a record of it "
                       "is a near-miss or a filtered negative of the rule")
        return e
    for i, v in enumerate(verdicts):
        e.kinds[v.kind] = e.kinds.get(v.kind, 0) + 1
        if v.kind in explain.NON_TRIVIAL and not v.fired and not v.mismatch:
            e.negatives.append({"index": None if rule.is_correlation else i, "kind": v.kind,
                                "atoms": list(v.atoms)})
    if ours:
        e.hard, e.not_counted = judge_hard(rule, benign, verdicts, ours, surface, chokepoint)
        if not e.hard:
            e.fail("hard", f"the benign file {e.benign} holds no near-miss or filtered record "
                           "of the rule that differs from the attack in a discriminating field "
                           f"({grades(e)})")
            for s in e.not_counted:
                where = "the benign event set" if s["index"] is None \
                    else f"benign record #{s['index']}"
                e.lines.append(f"{where} is {s['kind']} on `{s['atom']}`, which does not "
                               f"count: {s['why']}")
            e.lines.append("to make the baseline hard, add a copy of a counted attack match "
                           "that breaks one discriminating item (a near-miss), or that an "
                           "allowlist filter of the rule holds (filtered)")
    return e


def grades(e):
    order = sorted(e.kinds, key=lambda k: core.KIND_RANK[k])
    return ", ".join(f"{e.kinds[k]} {k}" for k in order) or "no record"


def _explained(fn):
    """Run an explanation helper; an explanation must never break the gate."""
    try:
        return list(fn())
    except Exception as err:  # noqa: BLE001
        return [f"(no explanation: {type(err).__name__}: {err})"]


def chokepoint_holds(rule_path, proof):
    """Does the proof sidecar hold a chokepoint waiver for the rule as it is now,
    that has not expired?"""
    digest = None
    for waiver in (proof or {}).get("waivers", ()):
        if (waiver["check"] == "chokepoint" and waiver.get("base") is None
                and sufficiency.days_left(waiver) >= 0):
            digest = digest or sufficiency.detection_digest(rule_path)
            if waiver["digest"] == digest:
                return True
    return False


def check_rule(rule_path, proof, surface=sufficiency.SURFACE_FIELDS, root=None, name=None):
    """The Entry of each evidence entry of a rule ([] when its proof names none)."""
    entries = (proof or {}).get("evidence", ())
    if not entries:
        return []
    try:
        chokepoint = chokepoint_holds(rule_path, proof)
    except Exception:  # noqa: BLE001  (a rule that does not load: check_entry reports it)
        chokepoint = False
    proof_path = rule_path[:-len(".yml")] + ".proof.yml"
    return [check_entry(rule_path, proof_path, entry, surface, chokepoint, root, name)
            for entry in entries]


def run(rules, surface=sufficiency.SURFACE_FIELDS, out=print, name=None, root=None):
    """Check each evidence entry of `rules` ((path, proof) pairs) and print one line
    for each. Returns (exit code, {rule path: [Entry]}): 1 when an entry fails."""
    name = name or (lambda p: p)
    results, total, failed, without = {}, 0, 0, 0
    for path, proof in rules:
        entries = results[path] = check_rule(path, proof, surface, root, name)
        if not entries:
            without += 1
        for e in entries:
            total += 1
            failed += bool(e.failures)
            if e.failures:
                out(f"FAIL  {name(path)} [{e.attack} / {e.benign}]")
                for check, message in e.failures:
                    out(f"      FAIL {check}: {message}")
            else:
                out(f"PASS  {name(path)} [{e.attack} / {e.benign}]: "
                    f"{len(e.marked)}/{e.attack_records} attack record(s) match; benign file "
                    f"quiet ({e.benign_records} record(s): {grades(e)}), {len(e.hard)} hard")
            for line in e.lines:
                out("        " + line)
    out("")
    note = f" {without} rule(s) name no evidence." if without else ""
    if failed:
        out(f"FAILED: {failed} of {total} evidence entries do not prove their rule.{note}")
        return 1, results
    out(f"Each evidence entry proves its rule ({total} checked).{note}")
    return 0, results

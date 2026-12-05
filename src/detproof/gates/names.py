"""
The rename test: a rule must key on the technique, not on the names of its test data.

An emulation gives names to the objects that it makes: a test user `demo-nomfa-user`,
a role `emu-0042-role`. A rule can pass each case and each evidence file and still be
wrong, because it matches that name: `userName|contains: demo-`. The real attacker
does not use the name. The same holds for the environment that the test data was
recorded in: a rule that needs the account id of the lab fires in no other account.

So this test takes each POSITIVE UNIT of a rule (the events of a positive case that
passes, or an attack record of an evidence entry that carries the marker), renames
the names in it, and runs the rule again. The rule must still fire.

What is renamed:

  * an IDENTITY: an emulation name (`emulation_names` in the config) or the marker
    value of an evidence entry of the rule, and the rest of its token (letters,
    digits, `_`, `.`, `-`). What stands before the name in the token is kept: the
    platform often writes it (`role/`, `ami-`).
    Two renames, each drawn at random for the run and never printed:
      same-shape   each letter and digit becomes another of its class, so a rule
                   keyed on a part of the name stops, however its pattern spells it;
      neutral      the identity becomes random lowercase letters of another length,
                   so a rule keyed on the shape of the name (`-[a-z]{4}$`) stops.
  * an ENVIRONMENT CONSTANT (`environment_constants` in the config), as a whole
    value: each letter and digit becomes another of its class.
  * both together, for a unit that holds both and that each rename alone leaves
    firing: a rule that needs `the constant or the name` stops there.

The test also fails a rule whose detection spells an emulation name, and a rule whose
verified negatives ALL break only name-keyed items (items whose truth on a positive
unit changes under an identity rename): such negatives differ from the attack only
in the naming, so they do not show that the rule keys on the technique.

Limits. Only names and listed constants are renamed. A rule keyed on another value
of one run (a source address, a timestamp, an id that is in no list) passes here. A
unit that holds no identity and no constant shows nothing either way.
"""

import itertools
import json
import random
import re
import string

from ..oracle import events as oracle

_RANDOM = random.SystemRandom()
_CLASSES = (string.ascii_lowercase, string.ascii_uppercase, string.digits)
RENAMES = ("same-shape", "neutral")
TOKEN_REST = r"[\w.-]*"  # the rest of an identity token after the name


def _derangement(chars):
    """A random permutation of `chars` that moves every character."""
    while True:
        out = list(chars)
        _RANDOM.shuffle(out)
        if all(a != b for a, b in zip(chars, out)):
            return dict(zip(chars, out))


# One substitution for the run, so a name that recurs in a unit stays one name.
_SAME_SHAPE = {}
for _chars in _CLASSES:
    _SAME_SHAPE.update(_derangement(_chars))
_NEUTRAL = {}


def _neutral(text):
    if text not in _NEUTRAL:
        taken = set(_NEUTRAL.values())
        while True:
            token = "".join(_RANDOM.choice(string.ascii_lowercase)
                            for _ in range(len(text) + _RANDOM.randint(3, 8)))
            if token not in taken:
                break
        _NEUTRAL[text] = token
    return _NEUTRAL[text]


def identity_pattern(names):
    """A pattern for each identity: a name (the longest first) and the rest of its
    token, in any letter case. None when there is no name."""
    cores = [re.escape(n) for n in sorted({n for n in names if n}, key=len, reverse=True)]
    return re.compile(rf"(?:{'|'.join(cores)}){TOKEN_REST}", re.IGNORECASE) if cores else None


def constant_pattern(constants):
    """A pattern for each environment constant as a whole value: no letter or digit
    on either side. None when there is no constant."""
    values = [re.escape(c) for c in sorted({c for c in constants if c}, key=len, reverse=True)]
    return re.compile(rf"(?<![A-Za-z0-9])(?:{'|'.join(values)})(?![A-Za-z0-9])",
                      re.IGNORECASE) if values else None


def _rename_identity(token, how, keep=()):
    """The identity renamed, except the substrings that a `naming` waiver keeps:
    those stay, and each stretch between them is renamed."""
    kept = set()
    for k in keep:
        for m in re.finditer(re.escape(k), token, re.IGNORECASE):
            kept.update(range(*m.span()))
    if how == "same-shape":
        return "".join(ch if i in kept else _SAME_SHAPE.get(ch, ch)
                       for i, ch in enumerate(token))
    out = []
    for is_kept, run in itertools.groupby(range(len(token)), key=lambda i: i in kept):
        run = list(run)
        text = token[run[0]:run[-1] + 1]
        out.append(text if is_kept else _neutral(text))
    return "".join(out)


def _rename_constant(token):
    return "".join(_SAME_SHAPE.get(ch, ch) for ch in token)


def _apply(events, pattern, replace):
    return [{k: pattern.sub(lambda m: replace(m.group(0)), v) if isinstance(v, str) else v
             for k, v in event.items()} for event in events]


def _found(events, pattern):
    """The matches of `pattern` in the values of the events: {lowercase: as written}."""
    out = {}
    if pattern is not None:
        for event in events:
            for value in event.values():
                for m in pattern.finditer(value) if isinstance(value, str) else ():
                    out.setdefault(m.group(0).lower(), m.group(0))
    return out


def _fires(rule, events):
    return bool(events) and bool(oracle.EventTable(events).hit_indices(rule.sql))


def _flipped(rule, own, renamed):
    """The items whose truth on an event of the unit changes under the rename. For a
    correlation: the bases whose matches change."""
    both = oracle.EventTable(own + renamed)
    n = len(own)
    if rule.is_correlation:
        out = []
        for ref, base in rule.bases.items():
            hit = {i for h in both.hit_indices(base.sql) for i in h}
            if any((i in hit) != (n + i in hit) for i in range(n)):
                out.append(f"base:{ref}")
        return out
    rows, _ = rule.truth_table(both)
    return [a for a in rule.atoms if any(rows[i][a] != rows[n + i][a] for i in range(n))]


def literal_names(path, names):
    """The emulation names that the detection of the rule file spells, in any letter
    case. The names of the config only: a marker value is caught by the rename."""
    import yaml
    try:
        with open(path, encoding="utf-8") as fh:
            docs = [d for d in yaml.safe_load_all(fh) if isinstance(d, dict)]
    except (OSError, yaml.YAMLError, UnicodeDecodeError):
        return []
    text = json.dumps([[d.get("detection"), d.get("correlation")] for d in docs],
                      default=str).lower()
    return [n for n in names if n and n.lower() in text]


def rename_test(rule, units, names=(), constants=(), keep=()):
    """Rename the identities and the constants in each positive unit ([(label, [flat
    events])]) and run the rule again. Returns
      {"units", "renamed", "name_keyed",
       "stopped":   [{"unit", "names", "flipped", "renames"}],
       "constants": {"units", "stopped": [{"unit", "constants", "flipped"}]},
       "together":  {"units", "stopped": [{"unit", "names", "constants", "flipped"}]}}
    `renamed` counts the units that hold an identity, and `name_keyed` is the set of
    items that an identity rename flips on a unit. `keep` are the substrings of an
    identity that a `naming` waiver keeps."""
    out = {"units": 0, "renamed": 0, "stopped": [], "name_keyed": set(),
           "constants": {"units": 0, "stopped": []}, "together": {"units": 0, "stopped": []}}
    identity, constant = identity_pattern(names), constant_pattern(constants)
    for label, own in units:
        if not _fires(rule, own):
            continue  # no positive unit: the other checks report it
        out["units"] += 1
        ids, held = _found(own, identity), _found(own, constant)
        constant_stopped = False
        if held:
            out["constants"]["units"] += 1
            renamed = _apply(own, constant, _rename_constant)
            if not _fires(rule, renamed):
                constant_stopped = True
                # Name the constants whose rename alone stops the unit; all, if none.
                alone = [c for c in sorted(held) if not _fires(rule, _apply(
                    own, constant_pattern([c]), _rename_constant))]
                out["constants"]["stopped"].append({
                    "unit": label, "flipped": _flipped(rule, own, renamed),
                    "constants": [held[c] for c in alone or sorted(held)]})
        if not ids:
            continue
        out["renamed"] += 1
        flipped, stopped_by = [], []
        for how in RENAMES:
            renamed = _apply(own, identity, lambda t, how=how: _rename_identity(t, how, keep))
            flipped += [a for a in _flipped(rule, own, renamed) if a not in flipped]
            if not _fires(rule, renamed):
                stopped_by.append(how)
        out["name_keyed"] |= set(flipped)
        if stopped_by:
            out["stopped"].append({"unit": label, "flipped": flipped, "renames": stopped_by,
                                   "names": [ids[k] for k in sorted(ids)]})
        if held and not stopped_by and not constant_stopped:
            out["together"]["units"] += 1
            flipped, stopped = [], False
            for how in RENAMES:
                renamed = _apply(_apply(own, identity,
                                        lambda t, how=how: _rename_identity(t, how, keep)),
                                 constant, _rename_constant)
                flipped += [a for a in _flipped(rule, own, renamed) if a not in flipped]
                stopped = stopped or not _fires(rule, renamed)
            if stopped:
                out["together"]["stopped"].append({
                    "unit": label, "flipped": flipped,
                    "names": [ids[k] for k in sorted(ids)],
                    "constants": [held[k] for k in sorted(held)]})
    return out


def _items(flipped):
    return ", ".join(flipped) if flipped else "the rule as a whole"


def judge(report, rule, path, units, names=(), markers=(), constants=(), keep=None,
          proof_name="", digest=""):
    """Run the checks of this module for one rule and put each failure on `report`
    (the Report of the sufficiency gate) under the check `names`. `keep` is the
    list of a `naming` waiver that holds (None: no such waiver). Returns the result
    of rename_test()."""
    spelled = literal_names(path, names)
    if spelled:
        report.fail("names", "the detection spells the emulation name(s) "
                             + ", ".join(repr(n) for n in spelled) + ": the rule keys on "
                             "what the test data is called, and the attacker does not use "
                             "that name. Key on the technique (the action, its arguments, "
                             "the policy) and remove the name")
    identities = list(names) + list(markers)
    result = rename_test(rule, units, identities, constants, keep or ())
    if keep is not None and not rename_test(rule, units, identities, ())["stopped"]:
        report.warn("names", "a naming waiver is present, but each positive unit still "
                             "fires when its names are renamed in full; remove the stale "
                             f"waiver from `{proof_name}`")
    for s in result["stopped"]:
        report.fail("names", f"{s['unit']} stops firing when its emulation name(s) "
                             + ", ".join(repr(n) for n in s["names"]) + " are renamed "
                             f"({' and '.join(s['renames'])} rename"
                             + (", keeping " + ", ".join(repr(k) for k in keep) if keep else "")
                             + f"). The item(s) that depend on the name: "
                             f"{_items(s['flipped'])}. A rule that needs the name of the "
                             "test data does not find the real attack: key those items on "
                             "the technique. Only if the platform itself writes the part of "
                             "the name that the rule reads (a naming convention of the "
                             "platform) may a human add a `naming` waiver to "
                             f"`{proof_name}` with that part in `keep`, an owner, the reason, "
                             f"an `expires` date and the digest \"{digest}\"")
    for s in result["constants"]["stopped"]:
        report.fail("names", f"{s['unit']} stops firing when the environment constant(s) "
                             + ", ".join(repr(c) for c in s["constants"]) + " are renamed. "
                             f"The item(s) that depend on them: {_items(s['flipped'])}. "
                             "The rule fires only in the environment that the test data "
                             "was recorded in: remove the constant from the rule")
    for s in result["together"]["stopped"]:
        report.fail("names", f"{s['unit']} still fires when its emulation name(s) or its "
                             "environment constant(s) are renamed, and stops when both are ("
                             + ", ".join(repr(n) for n in s["names"] + s["constants"])
                             + f"). The item(s): {_items(s['flipped'])}. An attack in "
                             "another environment carries neither")
    keyed = result["name_keyed"]
    negatives = [n for n in report.negatives if n["atoms"]]
    if keyed and negatives and not result["stopped"] \
            and all(set(n["atoms"]) <= keyed for n in negatives):
        report.fail("names", "every verified negative breaks only item(s) that depend on "
                             f"an emulation name ({', '.join(sorted(keyed))}): the negatives "
                             "differ from the attack only in the naming, so they do not "
                             "show that the rule keys on the technique. Add a near-miss "
                             "that breaks an item of the technique")
    return result


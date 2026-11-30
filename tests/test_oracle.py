"""The oracle on toy rules and synthetic events (RFC 5737 addresses, example.com)."""

import json
import os
import tempfile
import textwrap
import unittest

from detproof import oracle

HEADER = """\
title: {title}
id: {id}
status: experimental
logsource:
  product: toy
"""

PLAIN = HEADER.format(title="Toy login from a watched address",
                      id="11111111-1111-4111-8111-111111111111") + """\
detection:
  selection:
    action: login
    src_ip|startswith: '192.0.2.'
  filter:
    user.name: svc-backup
  condition: selection and not filter
"""

CONTAINS = HEADER.format(title="Toy admin group", id="22222222-2222-4222-8222-222222222222") + """\
detection:
  selection:
    groups|contains: '"admin", "ops"'
  condition: selection
"""

REGEX = HEADER.format(title="Toy host pattern", id="33333333-3333-4333-8333-333333333333") + """\
detection:
  selection:
    host|re: '^web-\\d+\\.example\\.com$'
  condition: selection
"""

CORRELATION = HEADER.format(title="Toy failed login",
                            id="44444444-4444-4444-8444-444444444444") + """\
name: toy_failed_login
detection:
  selection:
    action: login_failed
  condition: selection
---
title: Toy three failed logins
id: 55555555-5555-4555-8555-555555555555
status: experimental
correlation:
  type: event_count
  rules:
    - toy_failed_login
  group-by:
    - user
  timespan: 5m
  condition:
    gte: 3
"""

TWO_RULES = PLAIN + "---\n" + CONTAINS


class RuleFiles(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)

    def rule(self, text, name="rule.yml"):
        path = os.path.join(self._dir.name, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(textwrap.dedent(text))
        return path


class PlainRule(RuleFiles):
    ATTACK = {"action": "login", "src_ip": "192.0.2.7", "user": {"name": "alice"}}

    def hits(self, *records):
        events = [oracle.flatten(r) for r in records]
        return oracle.evaluate(oracle.compile_rule(self.rule(PLAIN)), events)

    def test_fires_on_the_attack_and_returns_the_event(self):
        hits = self.hits(self.ATTACK)
        self.assertEqual(hits, [[oracle.flatten(self.ATTACK)]])

    def test_quiet_when_one_selection_item_breaks(self):
        self.assertEqual(self.hits({**self.ATTACK, "src_ip": "198.51.100.7"}), [])
        self.assertEqual(self.hits({**self.ATTACK, "action": "logout"}), [])

    def test_quiet_when_the_filter_holds(self):
        self.assertEqual(self.hits({**self.ATTACK, "user": {"name": "svc-backup"}}), [])

    def test_a_field_no_event_carries_matches_nothing(self):
        self.assertEqual(self.hits({"action": "login"}), [])

    def test_one_hit_for_each_matching_event(self):
        other = {**self.ATTACK, "src_ip": "192.0.2.9"}
        self.assertEqual(len(self.hits(self.ATTACK, {"action": "logout"}, other)), 2)

    def test_a_file_with_two_rules_is_refused(self):
        with self.assertRaises(ValueError):
            oracle.compile_rule(self.rule(TWO_RULES))


class MissingField(RuleFiles):
    """`not filter` on a record without the filter's field: Sigma keeps the record,
    a backend with SQL's three-valued NOT drops it."""

    RECORD = {"action": "login", "src_ip": "192.0.2.7"}  # no user.name

    def test_two_valued_keeps_the_record(self):
        sql = oracle.compile_rule(self.rule(PLAIN))
        self.assertEqual(len(oracle.EventTable([self.RECORD]).hits(sql)), 1)

    def test_three_valued_drops_the_record(self):
        sql = oracle.compile_rule(self.rule(PLAIN), three_valued=True)
        self.assertEqual(oracle.EventTable([self.RECORD], three_valued=True).hits(sql), [])


class Representation(RuleFiles):
    def test_a_plain_value_is_case_sensitive(self):
        sql = oracle.compile_rule(self.rule(PLAIN))
        event = {"action": "LOGIN", "src_ip": "192.0.2.7"}
        self.assertEqual(oracle.EventTable([event]).hits(sql), [])

    def test_contains_reads_a_list_as_its_json_text(self):
        sql = oracle.compile_rule(self.rule(CONTAINS))
        record = {"groups": ["admin", "ops"]}
        spaced = oracle.flatten(record)
        self.assertEqual(spaced["groups"], '["admin", "ops"]')
        self.assertEqual(len(oracle.evaluate(sql, [spaced])), 1)
        compact = oracle.flatten(record, separators=(",", ":"))
        self.assertEqual(compact["groups"], '["admin","ops"]')
        self.assertEqual(oracle.evaluate(sql, [compact]), [])

    def test_sort_keys_sorts_the_objects_of_a_list(self):
        flat = oracle.flatten({"items": [{"b": 1, "a": 2}]}, sort_keys=True)
        self.assertEqual(flat["items"], '[{"a": 2, "b": 1}]')

    def test_case_sensitive_like(self):
        sql = oracle.compile_rule(self.rule(CONTAINS))
        event = oracle.flatten({"groups": ["ADMIN", "OPS"]})
        self.assertEqual(len(oracle.EventTable([event]).hits(sql)), 1)
        self.assertEqual(oracle.EventTable([event], case_sensitive_like=True).hits(sql), [])

    def test_regex_and_a_replaced_search(self):
        sql = oracle.compile_rule(self.rule(REGEX))
        events = [{"host": "web-12.example.com"}, {"host": "db-1.example.com"}, {"other": 1}]
        self.assertEqual(oracle.EventTable(events).hit_indices(sql), [[0]])
        seen = []

        def never(pattern, text):
            seen.append((pattern, text))
            return False

        self.assertEqual(oracle.EventTable(events, regexp=never).hits(sql), [])
        self.assertEqual([text for _, text in seen], ["web-12.example.com", "db-1.example.com"])

    def test_a_rule_field_reads_a_key_in_another_letter_case(self):
        sql = oracle.compile_rule(self.rule(PLAIN))
        event = {"Action": "login", "SRC_IP": "192.0.2.7"}
        self.assertEqual(len(oracle.evaluate(sql, [event])), 1)


class Correlation(RuleFiles):
    def event(self, user, second):
        return {"action": "login_failed", "user": user,
                "timestamp": f"2026-01-01 00:00:{second:02d}.000"}

    def test_an_alert_names_each_event_behind_it(self):
        sql = oracle.compile_rule(self.rule(CORRELATION))
        events = [self.event("alice", 1), self.event("bob", 2), self.event("alice", 3),
                  self.event("alice", 4)]
        hits = oracle.EventTable(events).hit_indices(sql)
        self.assertEqual([sorted(hit) for hit in hits], [[0, 2, 3]])

    def test_below_the_threshold_is_quiet(self):
        sql = oracle.compile_rule(self.rule(CORRELATION))
        events = [self.event("alice", 1), self.event("bob", 2), self.event("alice", 3)]
        self.assertEqual(oracle.evaluate(sql, events), [])


class EventsTheTableRefuses(unittest.TestCase):
    def refused(self, event):
        self.assertIsNotNone(oracle.event_problem(event))
        with self.assertRaises(oracle.EventError) as raised:
            oracle.EventTable([{"ok": 1}, event])
        self.assertEqual(raised.exception.index, 1)
        return raised.exception

    def test_keys_that_differ_only_by_ascii_case(self):
        error = self.refused({"comm": "a", "Comm": "b"})
        self.assertEqual(error.keys, ("Comm", "comm"))
        self.assertEqual(oracle.key_clashes({"comm": 1, "Comm": 2, "x": 3}), [("Comm", "comm")])

    def test_keys_in_two_events_share_one_column(self):
        oracle.EventTable([{"comm": "a"}, {"Comm": "b"}])
        self.assertEqual(oracle.fold("ComM"), "comm")
        self.assertNotEqual(oracle.fold("Ä"), oracle.fold("ä"))

    def test_a_key_that_hides_the_row_id(self):
        for key in ("_rowid", "ROWID"):
            self.refused({key: 1})

    def test_a_key_with_nul_or_a_lone_surrogate(self):
        self.refused({"a\x00b": 1})
        self.refused({"a\ud800": 1})

    def test_values_sqlite_does_not_hold(self):
        self.refused({"n": 1 << 63})
        self.refused({"n": float("nan")})
        self.refused({"n": float("inf")})
        self.refused({"s": "\ud800"})
        self.assertIsNone(oracle.event_problem({"n": (1 << 63) - 1, "b": True, "f": 1.5}))

    def test_two_keys_that_give_one_field(self):
        flat = oracle.flatten({"a.b": 1, "a": {"b": 2}})
        self.assertIsInstance(flat, oracle.FieldTwice)
        self.assertEqual(flat.field, "a.b")
        self.refused(flat)
        self.assertNotIsInstance(oracle.flatten({"a": {"b": 2}, "c": 1}), oracle.FieldTwice)


class JsonRead(unittest.TestCase):
    def test_an_object_with_one_key_two_times(self):
        value = json.loads('{"Records": [{"a": 1, "a": 2}]}', object_pairs_hook=oracle.pairs)
        self.assertEqual(oracle.key_twice(value), "a")
        clean = json.loads('{"Records": [{"a": 1}]}', object_pairs_hook=oracle.pairs)
        self.assertIsNone(oracle.key_twice(clean))
        self.assertNotIsInstance(clean, oracle.Twice)

    def test_cut_json(self):
        whole = '{"verb": "create", "n": 12, "ok": true, "list": [1, {"a": null}]}'
        for end in range(1, len(whole)):
            self.assertTrue(oracle.cut_json(whole[:end]), whole[:end])
        for text in (whole, "", whole + "{", whole + "x", '{"a": 1,}', '{"a": NaN',
                     '{"a": "\\x', '[1, 2', '{"a": "\x00', '{"a" 1'):
            self.assertFalse(oracle.cut_json(text), text)
        self.assertTrue(oracle.cut_json('{"a": "\\u00'))

    def test_utf8_cut(self):
        def read(data):
            return data.decode("utf-8", "surrogateescape")

        self.assertEqual(oracle.utf8_cut("plain é"), "plain é")
        self.assertEqual(oracle.utf8_cut(read("é".encode()[:1])), "")
        self.assertEqual(oracle.utf8_cut(read(b"ab" + "€".encode()[:2])), "ab")
        self.assertIsNone(oracle.utf8_cut(read(b"a\xffb")))
        self.assertIsNone(oracle.utf8_cut(read(b"ab\x80")))


if __name__ == "__main__":
    unittest.main()

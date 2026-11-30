"""The oracle: compile a Sigma rule with pySigma's SQLite backend and run it on events."""

from .events import (RESERVED, EventError, EventTable, FieldTwice, ThreeValuedSqliteBackend,
                     backend, compile_rule, evaluate, event_problem, field_twice_text,
                     flatten, fold, key_clashes)
from .jsonread import Twice, cut_json, key_twice, pairs, twice_text, utf8_cut

__all__ = ["RESERVED", "EventError", "EventTable", "FieldTwice", "ThreeValuedSqliteBackend",
           "Twice", "backend", "compile_rule", "cut_json", "evaluate", "event_problem",
           "field_twice_text", "flatten", "fold", "key_clashes", "key_twice", "pairs",
           "twice_text", "utf8_cut"]

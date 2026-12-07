# What the oracle decides

detproof evaluates a rule with one backend (pySigma's SQLite backend) on one representation of the events (an in-memory SQLite table). Other stores and backends can decide differently. These are the decisions, each proven by a test in `tests/test_oracle.py`.

| Question | The oracle's answer | Option that changes it |
| --- | --- | --- |
| A plain value (`field: value`) | Case-sensitive | none |
| `contains`, `startswith`, `endswith`, wildcards | SQLite `LIKE`: folds the 26 ASCII letters | `EventTable(case_sensitive_like=True)` |
| A list value in a record | Matched as its JSON text, as `json.dumps` writes it: a blank after each `,` and `:`, keys in record order | `flatten(separators=(",", ":"))`, `flatten(sort_keys=True)` |
| A field the record does not have, under `not` | The test is false, so `not filter` keeps the record (Sigma's meaning) | `compile_rule(three_valued=True)` with `EventTable(three_valued=True)`: SQL's NULL |
| `re` | Python's `re.search` | `EventTable(regexp=...)`, for example RE2 |
| Field names | Two names that differ only in ASCII letter case are one field | none |
| A correlation rule | One hit for each alert, holding each event that contributed | none |

The variants gate runs each rule again with these options, one at a time, and fails a rule whose hits depend on one ([definition-of-done.md](definition-of-done.md)).

The table refuses an event that it cannot hold as it is, and names the event and the keys: two keys of one event that differ only in ASCII letter case, a key named `_rowid` or `rowid`, two keys that give one dotted field, an integer outside 64 bits, NaN or Infinity, and text with a lone surrogate.

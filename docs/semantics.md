# What the oracle decides

detproof evaluates a rule with one backend (pySigma's SQLite backend) on one representation of the events (an in-memory SQLite table). Other stores and backends can decide differently. These are the decisions, each proven by a test in `tests/test_oracle.py`.

| Question | The oracle's answer | Option that changes it |
| --- | --- | --- |
| A plain value (`field: value`) | Case-sensitive | none |
| `contains`, `startswith`, `endswith`, wildcards | SQLite `LIKE`: folds the 26 ASCII letters | `EventTable(case_sensitive_like=True)` |
| A list value in a record | Matched as its JSON text, as `json.dumps` writes it: a blank after each `,` and `:`, keys in record order | `flatten(separators=(",", ":"))`, `flatten(sort_keys=True)` |
| A field the record does not have, under `not` | The test is false, so `not filter` keeps the record (Sigma's meaning) | `compile_rule(three_valued=True)` with `EventTable(three_valued=True)`: SQL's NULL. The null safety gate runs each rule in both ways. |
| `re` | Python's `re.search` | `EventTable(regexp=...)`, for example RE2 |
| Field names | Two names that differ only in ASCII letter case are one field | none |
| A correlation rule | One hit for each alert, holding each event that contributed | none |

The variants gate runs each rule again with these options, one at a time, and fails a rule whose hits depend on one ([definition-of-done.md](definition-of-done.md)).

## The golden probes

The table above is a summary. The proof is a set of **golden probes**: 55 very small experiments. Each probe is one statement about how a rule is evaluated, one rule item, and one record. The answer is `fires` (the item matches the record) or `quiet` (it does not). A probe has an answer for the normal run (`default`) and for each variant of the variants gate.

Why this matters to you: when you write a rule item, you make an assumption, for example "this comparison ignores letter case". Find the probe for that assumption and read its row. If the row does not say `fires` in each column, a log product exists on which your item gives another answer.

The names in the text below, such as `eq-case`, are rows of the table at the end of this page. The table is generated from the code, and a test fails when the page and the code disagree, so the page cannot go out of date. `detproof probes` prints the same table on your installation.

### Letter case

- A plain value is compared exactly: `Create` does not match `create` (`eq-case`), also when the item has a list of values (`eq-list-case`).
- `contains`, `startswith`, `endswith` and a value with a wildcard ignore the case of the 26 ASCII letters (`contains-case`, `startswith-case`, `endswith-case`, `wildcard-case`). The variant `cs_like` is a product that does not: there each of these four is quiet. Do not rely on the fold. Write the value in the letter case that the log has.
- The fold is for ASCII letters only: `ÉTÉ` does not match `été` (`contains-non-ascii`).
- The modifier `cased` is exact (`cased-case`).
- `cidr` matches an address of the network (`cidr-like`).
- A field name ignores letter case: `Verb` reads the key `verb` (`field-name-case`).

### Lists and objects

A record can hold a list, for example the groups of a user. By default detproof gives the rule the list as one text, as JSON writes it: `["admins", "dev"]`. Other products keep the list as separate values (the variant `multi`), or write the text without blanks (`compact`) or with sorted keys (`sorted`). Most surprises are here.

- A plain value never equals a list, because the field is the whole text. As separate values it does match one element (`list-equality`).
- `contains` searches inside the text, so it finds an element (`list-contains`).
- A value that holds the JSON quotes of an element, such as `"admins"` with the quotes, matches the text only. As separate values no element has quotes, and the item is quiet (`list-quotes`).
- A regular expression with `^` and `$` matches one element of separate values, and never the whole text (`list-element-anchored`).
- Neither form matches a longer element such as "admins-readonly" (`list-longer-element`). But an element that itself holds quotes can deceive both (`list-quotes-in-element`, `list-escaped-quote`).
- The text has a blank after each comma and colon (`list-blank`). A value that needs the blank is quiet on the compact text, and a value without the blank is quiet by default (`list-no-blank`).
- The text keeps the key order of the record. A value that needs one key before another is quiet when a product sorts the keys (`list-key-order`).
- A number, a boolean and a null in a list are as JSON writes them (`list-scalars-text`). A non-ASCII letter in a list is an escape in the text, so `contains` does not find it there (`list-non-ascii`).
- A name below a list is not a field: you cannot address `rules.verbs` when `rules` is a list (`list-leaf-no-field`).
- An empty list is the text `[]`, so the field exists. As separate values it has no value (`list-empty-exists`).
- An object is not a field. Only its leaves are, with dotted names (`object-leaf`, `object-no-field`). An empty object leaves nothing (`object-empty-exists`).

### A missing field, null and empty

- `field: null` holds when the record does not have the field (`null-absent`) and when the field is a JSON null (`null-json-null`). It does not hold on an empty string (`null-empty`), and by default not on an empty list (`null-empty-list`).
- An empty string does not match a missing field (`empty-absent`).
- `exists: true` does not hold on a JSON null (`exists-json-null`). `exists: false` holds on a missing field (`exists-false-absent`).
- A filter under `not` keeps a record that does not have the field of the filter (`not-absent`). This is Sigma's meaning. A product that follows SQL would drop the record.

### Types

- A number and its text are different values, in both directions (`number-text`, `text-number`). A number equals the same number (`number-number`), and an integer equals the float of the same value (`int-float`).
- `startswith` and a regular expression read a number as its text (`like-on-number`, `re-on-number`).
- A comparison such as `gt` puts each text above each number (`gt-text`). So `n|gt: 5` holds on the text `"1"`.
- `field: true` holds on a JSON true and on the text `true` (`bool-true`, `bool-on-text`). The text `'true'` in a rule does not match a JSON true (`text-on-bool`).

### Regular expressions

- `re` is case-sensitive (`re-case`). With `i` it ignores case, also of non-ASCII letters (`re-i`, `re-i-non-ascii`).
- `re` searches inside the value (`re-search`). Use `^` and `$` to match the whole value (`re-anchored`).
- A dot does not match a line break (`re-dot-newline`), with `s` it does (`re-s`). With `m`, `^` matches at the start of each line (`re-m`).
- Two places where regex engines disagree. `\s` matches a no-break space in Python and not in RE2 (`re-space-class`). `$` matches before a final line break in Python and not in RE2 (`re-dollar-newline`). The variant `re2` shows both.

### The table

<!-- probes:begin -->
<!-- Generated by `detproof probes --write-doc` from the golden probes of detproof. Do not edit by hand. -->

| probe | statement | detection | record | default | compact | sorted | multi | cs_like | re2 |
|---|---|---|---|---|---|---|---|---|---|
| `eq-case` | equality is case-sensitive (SQL `=`; Sigma's default is not) | `verb: 'Create'` | `{"verb": "create"}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `eq-list-case` | a list of values is an OR of equalities; each one is case-sensitive | `verb: ['Create', 'Update']` | `{"verb": "update"}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `contains-case` | \|contains ignores ASCII case (LIKE) | `verb\|contains: 'Create'` | `{"verb": "create"}` | fires | fires | fires | fires | quiet | fires |
| `startswith-case` | \|startswith ignores ASCII case (LIKE) | `verb\|startswith: 'CRE'` | `{"verb": "create"}` | fires | fires | fires | fires | quiet | fires |
| `endswith-case` | \|endswith ignores ASCII case (LIKE) | `verb\|endswith: 'ATE'` | `{"verb": "create"}` | fires | fires | fires | fires | quiet | fires |
| `wildcard-case` | a wildcard value is LIKE, so it ignores ASCII case; the same value without the wildcard does not | `verb: 'CRE*'` | `{"verb": "create"}` | fires | fires | fires | fires | quiet | fires |
| `contains-non-ascii` | LIKE folds ASCII letters only | `name\|contains: 'ÉTÉ'` | `{"name": "été"}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `cased-case` | \|cased is case-sensitive (GLOB) | `verb\|cased: 'Create'` | `{"verb": "create"}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `cidr-like` | \|cidr matches an address of the network (a LIKE test on its text) | `ip\|cidr: '192.0.2.0/24'` | `{"ip": "192.0.2.77"}` | fires | fires | fires | fires | fires | fires |
| `list-equality` | equality on a list never matches (the field is the JSON text) | `user.groups: 'system:masters'` | `{"user": {"groups": ["system:masters", "dev"]}}` | quiet | quiet | quiet | fires | quiet | quiet |
| `list-contains` | \|contains matches inside the JSON text of a list | `user.groups\|contains: 'system:MASTERS'` | `{"user": {"groups": ["system:masters", "dev"]}}` | fires | fires | fires | fires | quiet | fires |
| `list-quotes` | a value with the JSON quotes of an element matches the text only | `user.groups\|contains: '"system:masters"'` | `{"user": {"groups": ["system:masters", "dev"]}}` | fires | fires | fires | quiet | fires | fires |
| `list-element-anchored` | an anchored \|re value matches one element of a multi-valued field only, not the JSON text of the list | `user.groups\|re: '^system:masters$'` | `{"user": {"groups": ["system:masters", "dev"]}}` | quiet | quiet | quiet | fires | quiet | quiet |
| `list-longer-element` | neither the value with the JSON quotes of an element nor the anchored value matches a longer element that has no quote and no line break | `user.groups\|re: ['\"system:masters\"', '^system:masters$']` | `{"user": {"groups": ["system:masters-readonly", "dev"]}}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `list-quotes-in-element` | as multi, a value with the JSON quotes of an element matches a longer element that holds the name in quotes | `user.groups\|re: '\"system:masters\"'` | `{"user": {"groups": ["x\"system:masters\"y", "dev"]}}` | quiet | quiet | quiet | fires | quiet | quiet |
| `list-escaped-quote` | the JSON text writes a quote inside an element as `\"`, so a value with the JSON quotes of an element matches a longer element that ends with a quote and the name | `user.groups\|re: '\"system:masters\"'` | `{"user": {"groups": ["x\"system:masters", "dev"]}}` | fires | fires | fires | quiet | fires | fires |
| `list-blank` | the JSON text has a blank after each `,` and `:` | `user.groups\|contains: '"system:masters", "dev"'` | `{"user": {"groups": ["system:masters", "dev"]}}` | fires | quiet | quiet | quiet | fires | fires |
| `list-no-blank` | the text without blanks does not match by default | `user.groups\|contains: '"system:masters","dev"'` | `{"user": {"groups": ["system:masters", "dev"]}}` | quiet | fires | fires | quiet | quiet | quiet |
| `list-key-order` | the JSON text keeps the key order of the record | `rules\|re: '\"verbs\":\s*\[[^\]]*\],\s*\"apiGroups\"'` | `{"rules": [{"verbs": ["*"], "apiGroups": [""]}]}` | fires | fires | quiet | fires | fires | fires |
| `list-scalars-text` | a scalar element is as JSON writes it (`true`, `null`, a string in quotes) | `v: '[1, true, null, "x"]'` | `{"v": [1, true, null, "x"]}` | fires | quiet | quiet | quiet | fires | fires |
| `list-leaf-no-field` | a name below a list is not a field | `rules.verbs\|exists: true` | `{"rules": [{"verbs": ["*"]}]}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `list-empty-exists` | an empty list is the text `[]`, so the field exists | `items\|exists: true` | `{"items": []}` | fires | fires | fires | quiet | fires | fires |
| `object-empty-exists` | an empty object leaves no field | `spec\|exists: true` | `{"spec": {}}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `object-no-field` | an object with a leaf has no field of its own | `spec\|exists: true` | `{"spec": {"a": 1}}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `object-leaf` | a leaf of an object is a field with a dotted name | `spec.a: 1` | `{"spec": {"a": 1}}` | fires | fires | fires | fires | fires | fires |
| `list-non-ascii` | the JSON text escapes a non-ASCII character | `names\|contains: 'é'` | `{"names": ["café"]}` | quiet | quiet | quiet | fires | quiet | quiet |
| `re-case` | \|re is case-sensitive | `verb\|re: 'Create'` | `{"verb": "create"}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `re-i` | \|re\|i ignores case | `verb\|re\|i: 'Create'` | `{"verb": "create"}` | fires | fires | fires | fires | fires | fires |
| `re-i-non-ascii` | \|re\|i folds a non-ASCII letter too | `name\|re\|i: 'ÉTÉ'` | `{"name": "été"}` | fires | fires | fires | fires | fires | fires |
| `re-search` | \|re is a search, not a match of the whole value | `apiVersion\|re: 'v1'` | `{"apiVersion": "apps/v1beta1"}` | fires | fires | fires | fires | fires | fires |
| `re-anchored` | with `^` and `$`, \|re must match the whole value | `apiVersion\|re: '^v1$'` | `{"apiVersion": "apps/v1beta1"}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `re-dot-newline` | `.` does not match a line break | `line\|re: 'a.b'` | `{"line": "a\nb"}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `re-s` | with \|s, `.` matches a line break | `line\|re\|s: 'a.b'` | `{"line": "a\nb"}` | fires | fires | fires | fires | fires | fires |
| `re-m` | with \|m, `^` matches at the start of each line | `line\|re\|m: '^b'` | `{"line": "a\nb"}` | fires | fires | fires | fires | fires | fires |
| `re-space-class` | `\s` matches a no-break space in Python re, not in RE2 | `line\|re: 'rewrite\sname'` | `{"line": "rewrite\u00a0name"}` | fires | fires | fires | fires | fires | quiet |
| `re-dollar-newline` | `$` matches before a final line break in Python re, not in RE2 | `line\|re: 'end$'` | `{"line": "the end\n"}` | fires | fires | fires | fires | fires | quiet |
| `field-name-case` | a field name matches without regard to letter case (SQLite columns) | `Verb: 'create'` | `{"verb": "create"}` | fires | fires | fires | fires | fires | fires |
| `number-text` | the text of a number does not equal the number | `code: '200'` | `{"code": 200}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `text-number` | a number does not equal the text of the number | `code: 200` | `{"code": "200"}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `number-number` | a number equals the number | `code: 200` | `{"code": 200}` | fires | fires | fires | fires | fires | fires |
| `int-float` | an integer equals the float of the same value | `code: 200` | `{"code": 200.0}` | fires | fires | fires | fires | fires | fires |
| `like-on-number` | LIKE reads a number as its text | `code\|startswith: '2'` | `{"code": 200}` | fires | fires | fires | fires | fires | fires |
| `re-on-number` | \|re reads a number as its text | `code\|re: '^2[0-9][0-9]$'` | `{"code": 200}` | fires | fires | fires | fires | fires | fires |
| `gt-text` | \|gt puts a text value above each number (the order of SQLite) | `n\|gt: 5` | `{"n": "1"}` | fires | fires | fires | fires | fires | fires |
| `bool-true` | `field: true` holds on a JSON true | `flag: true` | `{"flag": true}` | fires | fires | fires | fires | fires | fires |
| `bool-on-text` | `field: true` holds on the text `true` too | `flag: true` | `{"flag": "true"}` | fires | fires | fires | fires | fires | fires |
| `text-on-bool` | the text `true` does not equal a JSON true (the table holds 1) | `flag: 'true'` | `{"flag": true}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `null-absent` | `field: null` holds on a record without the field | `verb: 'delete', dryRun: null` | `{"verb": "delete"}` | fires | fires | fires | fires | fires | fires |
| `null-json-null` | `field: null` holds on a JSON null | `verb: 'delete', dryRun: null` | `{"verb": "delete", "dryRun": null}` | fires | fires | fires | fires | fires | fires |
| `null-empty` | `field: null` does not hold on an empty string | `f: null` | `{"f": ""}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `null-empty-list` | `field: null` does not hold on an empty list (the text `[]`); as multi the field has no value, and the item holds | `f: null` | `{"f": []}` | quiet | quiet | quiet | fires | quiet | quiet |
| `empty-absent` | an empty string does not match a record without the field | `verb: 'get', f: ''` | `{"verb": "get"}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `exists-json-null` | `\|exists: true` does not hold on a JSON null | `f\|exists: true` | `{"f": null}` | quiet | quiet | quiet | quiet | quiet | quiet |
| `exists-false-absent` | `\|exists: false` holds on a record without the field | `verb: 'get', f\|exists: false` | `{"verb": "get"}` | fires | fires | fires | fires | fires | fires |
| `not-absent` | `not filter` keeps a record without the filter's field (two-valued logic) | `(verb: 'delete') and not (dryRun: 'All')` | `{"verb": "delete"}` | fires | fires | fires | fires | fires | fires |

<!-- probes:end -->

A team can keep such a table in a document of its own: put the two marker lines that stand around the table in the source of this page (HTML comments, `probes:begin` and `probes:end`) in a Markdown file and run `detproof probes --write-doc FILE`. `detproof probes --check-doc FILE` fails when the table is not current, when the text names a probe that does not exist, and when a probe has no name in the text. In such a file, a code span of lower-case words joined by hyphens is always the name of a probe.

## Records that the table refuses

The table refuses an event that it cannot hold as it is, and names the event and the keys: two keys of one event that differ only in ASCII letter case, a key named `_rowid` or `rowid`, two keys that give one dotted field, an integer outside 64 bits, NaN or Infinity, and text with a lone surrogate.

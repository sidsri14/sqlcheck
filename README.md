# sqlcheck

Audit code for the SQL-building patterns that become injections: f-string /
template-literal queries with interpolation, `+`/`%` concatenation, `.format()`
on SQL text, dynamic table/column names, lone-string `execute()`, concatenated
`ORDER BY`/`LIMIT`, and `SELECT *` in application code.

## Run

Node 20+, no dependencies:

```sh
node bin/sqlcheck.js check <file>
node bin/sqlcheck.js check <file> --json --fail-on-high
node bin/sqlcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| S001 | high | f-string/template SQL with `{…}`/`${…}` and no placeholder |
| S002 | high | `+`/`%` concatenation around SELECT/INSERT/UPDATE/DELETE |
| S003 | high | `.format()`/`%` formatting on SQL text |
| S004 | medium | dynamic table/column (FROM/JOIN/ORDER BY built up) |
| S005 | medium | `execute`/`query`/`raw` called with a lone string, no params |
| S006 | medium | ORDER BY/LIMIT direction concatenated from input |
| S007 | low | `SELECT *` in application code |
| S008 | low | file declares itself an example |

A `#` / `//` comment or `sqlcheck:ignore` / `allowlist` / `intentional`
marker exempts line-scoped rules; a placeholder (`?`, `%s`, `$1`, `:name`)
on the line does too.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/sqlcheck.js check examples/sloppy.py
score=61 high=2 medium=3 low=2 pass=false
HIGH   S001 line 1 — f-string SQL
HIGH   S002 line 3 — concatenated ORDER BY (also S004/S006)
MEDIUM S004 lines 1, 3 — dynamic identifiers
MEDIUM S005 line 2 — lone-string execute
MEDIUM S006 line 3 — ORDER BY from input
LOW    S007 lines 1, 2 — SELECT *
LOW    S008 self-declared example
```

## Tests

```sh
npm test
```

14 tests cover each rule's firing and non-firing case (parameterized lines
stay silent, comment/allowlist exemptions hold, localhost-style carve-outs
where applicable), multi-finding aggregation, scoring and formatting. All
passed first run.

## Limits

- Reads text with line-scoped regexes — no parser, no taint tracking, no DB.
- Cannot tell whether a variable was validated upstream; placeholders and
  markers are the only evidence accepted.
- A clean report means no obvious SQL-building sink, not "not injectable".

## License

MIT

// Audit code text for the SQL-building patterns that become injections.
//
// SQL injection fails in boring, repeatable ways: query strings assembled
// with + or % or f-strings, .format()/.execute() on interpolated text,
// dynamic table or column names spliced in, and ORDER BY / LIMIT directions
// taken from input. Parameter placeholders (?, %s, $1, :name) are the fix;
// anything else is a finding unless the line says why.
//
// It reads text with line-scoped regexes — no parser, no taint tracking, no
// DB. It cannot tell whether a variable was validated three functions away.
// A nearby placeholder, allowlist, or exempt marker suppresses the finding.
// The README says so plainly: a clean report means "no obvious SQL-building
// sink", not "not injectable".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) => /^\s*(#|\/\/)/.test(line) || /sqlcheck:ignore|intentional|exempt|allowlist/i.test(line);
const parameterized = (line) => /\?|%s|\$\d+|:\w+/.test(line);

export const RULES = [
  {
    id: "S001",
    severity: "high",
    title: "f-string / template SQL with interpolation",
    test(ctx) {
      const lines = linesWith(ctx.text, /f["'].*\b(SELECT|INSERT|UPDATE|DELETE|WHERE)\b.*\{[^}]+\}/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !parameterized(textLine(ctx.text, n)));
      const lines2 = linesWith(ctx.text, /`[^`]*\b(SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^`]*\$\{[^}]+\}[^`]*`/i);
      const real2 = lines2.filter((n) => !commentLine(textLine(ctx.text, n)) && !parameterized(textLine(ctx.text, n)));
      const all = [...new Set([...real, ...real2])];
      return all.length ? `line(s) ${all.slice(0, 6).join(", ")}` : null;
    },
    fix: "Build the query with placeholders and pass values separately; interpolation bakes input into SQL.",
  },
  {
    id: "S002",
    severity: "high",
    title: "String-concatenated SQL (+ / %)",
    test(ctx) {
      const lines = linesWith(ctx.text, /["'].*\b(SELECT|INSERT|UPDATE|DELETE)\b.*["']\s*\+|%\s*\(|\+.*\b(SELECT|INSERT|UPDATE|DELETE)\b/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !parameterized(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Stop concatenating SQL strings; use the driver's parameter binding for every value.",
  },
  {
    id: "S003",
    severity: "high",
    title: ".format() / % formatting on SQL",
    test(ctx) {
      const lines = linesWith(ctx.text, /["'].*\b(SELECT|INSERT|UPDATE|DELETE|WHERE)\b.*["']\s*\.format\(|["'].*%s.*["']\s*%/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !parameterized(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: ".format() and % produce SQL text, not bound parameters; switch to execute(sql, params).",
  },
  {
    id: "S004",
    severity: "medium",
    title: "Dynamic table or column name",
    test(ctx) {
      const lines = linesWith(ctx.text, /(FROM|JOIN|ORDER BY|GROUP BY)\s*["']?\s*\+|f["'].*\b(FROM|ORDER BY)\b.*\{/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Identifiers cannot be bound parameters — validate against a fixed allowlist of table/column names and reject everything else.",
  },
  {
    id: "S005",
    severity: "medium",
    title: "Raw execute with a single interpolated string",
    test(ctx) {
      const lines = linesWith(ctx.text, /\.(execute|executemany|query|raw)\s*\(\s*[`'"]|cursor\.execute\s*\(\s*f["']/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !parameterized(textLine(ctx.text, n)) && !/,\s*(\[|\(|\{)/.test(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Pass values as the second argument (execute(sql, params)); a lone string argument is almost never parameterized.",
  },
  {
    id: "S006",
    severity: "medium",
    title: "ORDER BY / LIMIT direction from input",
    test(ctx) {
      const lines = linesWith(ctx.text, /ORDER BY.*\+|LIMIT\s*["']?\s*\+|offset.*\+|\+.*\b(ASC|DESC|LIMIT)\b/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Map direction/page input to ASC/DESC and integer ranges explicitly; never concatenate them into SQL.",
  },
  {
    id: "S007",
    severity: "low",
    title: "SELECT * in application code",
    test(ctx) {
      const lines = linesWith(ctx.text, /\bSELECT\s+\*/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "List the columns you need; SELECT * over-fetches (often secrets) and breaks silently on schema change.",
  },
  {
    id: "S008",
    severity: "low",
    title: "Example marker suggests fixture, not live code",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (QUERY|SQL)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking sinks that tests never exercise.",
  },
];

export function auditText(text) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text };
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "sqlcheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `sqlcheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}

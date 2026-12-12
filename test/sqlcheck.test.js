import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `rows = await db.execute(
  "SELECT id, name FROM users WHERE id = ?",
  [userId],
);`;

test("a clean query produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("S001 flags f-string/template SQL", () => {
  assert.equal(hit(`q = f"SELECT * FROM users WHERE id = {uid}"`, "S001"), 1);
  assert.equal(hit(clean(), "S001"), 0);
});

test("S002 flags concatenated SQL", () => {
  assert.equal(hit(`q = "SELECT * FROM users WHERE id = " + uid`, "S002"), 1);
  assert.equal(hit(clean(), "S002"), 0);
});

test("S003 flags .format() on SQL", () => {
  assert.equal(hit(`q = "SELECT * FROM t WHERE a = {}".format(v)`, "S003"), 1);
  assert.equal(hit(clean(), "S003"), 0);
});

test("S004 flags dynamic identifiers", () => {
  assert.equal(hit(`q = "SELECT * FROM " + table`, "S004"), 1);
  assert.equal(hit(`q = "SELECT * FROM " + table  # allowlist validated above`, "S004"), 0);
});

test("S005 flags lone-string execute", () => {
  assert.equal(hit(`cursor.execute("SELECT * FROM t")`, "S005"), 1);
  assert.equal(hit(clean(), "S005"), 0);
});

test("S006 flags concatenated ORDER BY", () => {
  assert.equal(hit(`q = "SELECT a FROM t ORDER BY " + col`, "S006"), 1);
  assert.equal(hit(clean(), "S006"), 0);
});

test("S007 flags SELECT *", () => {
  assert.equal(hit(`q = "SELECT * FROM t WHERE id = ?"`, "S007"), 1);
  assert.equal(hit(clean(), "S007"), 0);
});

test("S008 flags self-declared examples", () => {
  assert.equal(hit(`# EXAMPLE ONLY - DO NOT USE`, "S008"), 1);
  assert.equal(hit(clean(), "S008"), 0);
});

test("one file can raise several findings", () => {
  const bad = `q = f"SELECT * FROM users WHERE id = {uid}"\ncursor.execute("SELECT * FROM t")`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("S001"));
  assert.ok(rules.includes("S005"));
  assert.ok(rules.includes("S007"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`q = f"SELECT 1 WHERE x = {y}"`));
  assert.match(text, /S001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["S001", "S002", "S003", "S004", "S005", "S006", "S007", "S008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});

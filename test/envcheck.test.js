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

const clean = () => `NODE_ENV=production
PORT=3000
LOG_LEVEL=info`;

test("a plain config produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("E001 flags provider secrets", () => {
  assert.equal(hit(`AWS_KEY=AKIAIOSFODNN7QX1Z2AB`, "E001"), 1);
  assert.equal(hit(clean(), "E001"), 0);
});

test("E002 flags credential URLs", () => {
  assert.equal(hit(`DATABASE_URL=postgres://app:s3cret@db:5432/app`, "E002"), 1);
  assert.equal(hit(clean(), "E002"), 0);
});

test("E003 flags DEBUG on", () => {
  assert.equal(hit(`DEBUG=True`, "E003"), 1);
  assert.equal(hit(clean(), "E003"), 0);
});

test("E004 flags default passwords", () => {
  assert.equal(hit(`ADMIN_PASSWORD=password`, "E004"), 1);
  assert.equal(hit(clean(), "E004"), 0);
});

test("E005 flags unquoted expansions", () => {
  assert.equal(hit(`GREETING=hello $USER`, "E005"), 1);
  assert.equal(hit(clean(), "E005"), 0);
});

test("E006 flags allow-all defaults", () => {
  assert.equal(hit(`CORS_ORIGIN_ALLOW_ALL=True`, "E006"), 1);
  assert.equal(hit(clean(), "E006"), 0);
});

test("E007 flags export prefixes", () => {
  assert.equal(hit(`export PORT=3000`, "E007"), 1);
  assert.equal(hit(clean(), "E007"), 0);
});

test("E008 flags self-declared examples", () => {
  assert.equal(hit(`# EXAMPLE ONLY - DO NOT USE`, "E008"), 1);
  assert.equal(hit(clean(), "E008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`# DEBUG=True`, "E003"), 0);
  assert.equal(hit(`# AWS_KEY=AKIAIOSFODNN7QX1Z2AB`, "E001"), 0);
});

test("one file can raise several findings", () => {
  const bad = `DEBUG=True\nCORS_ORIGIN_ALLOW_ALL=True\n# EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("E003"));
  assert.ok(rules.includes("E006"));
  assert.ok(rules.includes("E008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`DEBUG=True`));
  assert.match(text, /E003/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["E001", "E002", "E003", "E004", "E005", "E006", "E007", "E008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});

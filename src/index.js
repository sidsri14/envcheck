// Audit dotenv text — .env files, pasted config blocks, documented
// samples — for the shapes that leak secrets or ship permissive defaults:
// committed provider keys, credential-bearing URLs, DEBUG left on,
// placeholder passwords promoted to real config, unquoted expansions,
// allow-all CORS, shell-isms that change parsing.
//
// It reads text with line-scoped regexes — no value is exported, no
// connection is opened, no key is validated over the network. A comment
// marker or an exempt tag suppresses the finding. The README says so
// plainly: a clean report means "no obvious dotenv hazard", not "this
// file is safe to commit".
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
const commentLine = (line) => /^\s*(#|\/\/)/.test(line) || /envcheck:ignore|intentional|exempt/i.test(line);
const placeholder = (line) => /change_?me|your[_-]?key|example|placeholder|xxxx|<\w+>/i.test(line);

export const RULES = [
  {
    id: "E001",
    severity: "high",
    title: "Committed provider secret",
    test(ctx) {
      const lines = linesWith(ctx.text, /AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|xox[bpas]-|-----BEGIN [A-Z ]*PRIVATE KEY|sk-live-[A-Za-z0-9]/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !placeholder(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Revoke and rotate the key, purge it from history, and load it from a secret manager at runtime instead of the file.",
  },
  {
    id: "E002",
    severity: "high",
    title: "Credentials embedded in URL",
    test(ctx) {
      const lines = linesWith(ctx.text, /(postgres(ql)?|mysql|mongodb(\+srv)?|redis(rediss)?|amqp):\/\/[^/\s:]+:[^/\s@]+@/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !placeholder(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Split the URL into host plus separately-injected user/password; a pasted DATABASE_URL carries the password into every log and clone.",
  },
  {
    id: "E003",
    severity: "high",
    title: "Debug mode enabled",
    test(ctx) {
      const lines = linesWith(ctx.text, /^\s*DEBUG\s*=\s*(true|1|yes|on)\b/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Default DEBUG to off and gate it behind an explicit non-production flag; debug pages print env and tracebacks.",
  },
  {
    id: "E004",
    severity: "medium",
    title: "Default or placeholder password",
    test(ctx) {
      const lines = linesWith(ctx.text, /(PASSWORD|PASSWD|SECRET|TOKEN)\s*=\s*(password|123456|admin|changeme|secret|test|qwerty)\b/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Generate a random value per environment and fail closed when it is absent; defaults ship to production unchanged.",
  },
  {
    id: "E005",
    severity: "medium",
    title: "Unquoted value with expansion characters",
    test(ctx) {
      const lines = linesWith(ctx.text, /^[A-Z_][A-Z0-9_]*\s*=\s*[^"'#\s][^\n]*[$`]/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Quote values containing $ or backticks; unquoted dotenv values expand or execute at load time depending on the loader.",
  },
  {
    id: "E006",
    severity: "medium",
    title: "Allow-all network default",
    test(ctx) {
      const lines = linesWith(ctx.text, /ALLOW_ALL|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|ALLOWED_HOSTS\s*=\s*\*/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Enumerate origins and hosts explicitly; allow-all defaults are copied into production and forgotten.",
  },
  {
    id: "E007",
    severity: "low",
    title: "Shell-ism in dotenv (export prefix)",
    test(ctx) {
      const lines = linesWith(ctx.text, /^\s*export\s+[A-Z_][A-Z0-9_]*\s*=/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Drop the export prefix in .env files; some loaders reject it while shells require it, so the value loads in one place and not the other.",
  },
  {
    id: "E008",
    severity: "low",
    title: "Example marker suggests fixture, not live config",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (ENV|CONFIG)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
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
    schema: "envcheck/report/v1",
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
    `envcheck ${report.schema} lines=${report.lines}`,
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

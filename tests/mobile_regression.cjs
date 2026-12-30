"use strict";
const assert = require("node:assert/strict");
global.window = global;
require("../mobile/rules.js");
require("../mobile/scanner.js");
const S = global.SkillGuardScanner, R = global.SkillGuardRules;
for (const [name, text] of [["mcp.json", '{"mcpServers":{"fixture":{"command":'], ["mcp.json", "{}"], ["package.json", "[]"], ["package.json", '{"scripts":[]}']]) {
  const result = S.scanText(text, name);
  assert.equal(result.verdict, "review");
  const finding = result.findings.find((f) => f.rule_id === "SG-GEN-003");
  assert.ok(finding);
  finding.suppressed = true;
  assert.notEqual(R.computeTrustScore(result.findings, "developer").verdict, "safe");
}
assert.equal(S.scanText('{"mcpServers":{}}', "mcp.json").verdict, "safe");
for (const policy of ["developer", "balanced", "strict"]) {
  assert.notEqual(R.computeTrustScore([{severity: "high"}], policy).verdict, "safe");
  assert.equal(R.computeTrustScore([{severity: "critical"}], policy).verdict, "danger");
}
assert.equal(S.scanDemo("safe").verdict_label, "No Flagged Risks Detected");
const limited=S.scanText("print('fixture')","a.py",{disabledRules:["SG-SH-004"]});
assert.equal(limited.verdict,"review");
assert.equal(limited.disabled_rule_count,1);
assert.ok(limited.coverage_limited);
assert.equal(S.scanText("a".repeat(4001),"a.txt").verdict,"review");
for (const bad of ["(a|aa)+$", "a+a+a+$", "(a?)+$"]) assert.throws(() => R.validateSafePattern(bad,"regex"));
R.validateSafePattern("\\btoken_[a-z0-9]{4,16}\\b","regex");
console.log("SkillGuard mobile regression cases passed");

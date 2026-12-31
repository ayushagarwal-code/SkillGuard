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

let saved;
global.localStorage = {getItem: () => saved, setItem: (_, value) => { saved = value; }};
require("../mobile/store.js");
const historyStore = global.SkillGuardStore;
const saveLines = (...lines) => historyStore.saveScan({
  findings: lines.map(line => ({line, fingerprint: "same", severity: "low", rule_id: "draft"})),
  file_manifest: [],
}).id;
const single = saveLines(1), pair = saveLines(1, 2), moved = saveLines(2);
const changed = historyStore.compareScans(single, pair);
assert.deepEqual(changed.counts, {added: 1, removed: 0, persisting: 1});
assert.deepEqual(changed.group_counts, {added: 0, removed: 0, persisting: 1});
assert.equal(changed.added[0].line, 2);
assert.equal(historyStore.compareScans(pair, single).counts.removed, 1);
assert.equal(historyStore.compareScans(single, moved).counts.persisting, 1);

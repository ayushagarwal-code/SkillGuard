/* SkillGuard Mobile v1.0.3 — localStorage persistence for history, suppressions, rule overrides & custom rules. */
(function (global) {
  "use strict";

  const R = global.SkillGuardRules;
  const S = global.SkillGuardScanner;

  const STORAGE_KEY = "skillguard-mobile-state-v1";
  const MAX_HISTORY = 30;

  function defaultState() {
    return {
      version: 1,
      policy: R.DEFAULT_POLICY,
      nextScanId: 1,
      nextCustomId: 1,
      nextSupId: 1,
      history: [],
      suppressions: [],
      ruleOverrides: { rules: {}, categories: {} },
      customRules: [],
    };
  }

  function loadState() {
    try {
      const raw = global.localStorage.getItem(STORAGE_KEY);
      if (!raw) return defaultState();
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object") return defaultState();
      const base = defaultState();
      return {
        version: 1,
        policy: Object.prototype.hasOwnProperty.call(R.POLICY_PROFILES, parsed.policy) ? parsed.policy : base.policy,
        nextScanId: Math.max(1, Number(parsed.nextScanId) || 1),
        nextCustomId: Math.max(1, Number(parsed.nextCustomId) || 1),
        nextSupId: Math.max(1, Number(parsed.nextSupId) || 1),
        history: Array.isArray(parsed.history) ? parsed.history : [],
        suppressions: Array.isArray(parsed.suppressions) ? parsed.suppressions : [],
        ruleOverrides: {
          rules: parsed.ruleOverrides && typeof parsed.ruleOverrides.rules === "object" ? parsed.ruleOverrides.rules : {},
          categories: parsed.ruleOverrides && typeof parsed.ruleOverrides.categories === "object" ? parsed.ruleOverrides.categories : {},
        },
        customRules: Array.isArray(parsed.customRules) ? parsed.customRules : [],
      };
    } catch (_err) {
      return defaultState();
    }
  }

  function saveState(state) {
    try {
      global.localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
      return true;
    } catch (_err) {
      return false;
    }
  }

  function getPolicy() {
    return loadState().policy;
  }

  function setPolicy(policyId) {
    const state = loadState();
    state.policy = Object.prototype.hasOwnProperty.call(R.POLICY_PROFILES, policyId) ? policyId : R.DEFAULT_POLICY;
    saveState(state);
    return state.policy;
  }

  function getDisabledSets() {
    const ov = loadState().ruleOverrides;
    const disabledRules = new Set();
    const disabledCats = new Set();
    for (const [k, v] of Object.entries(ov.rules || {})) {
      if (v === false) disabledRules.add(k);
    }
    for (const [k, v] of Object.entries(ov.categories || {})) {
      if (v === false) disabledCats.add(k);
    }
    return { disabledRules, disabledCats };
  }

  function getRuleOverrides() {
    return loadState().ruleOverrides;
  }

  function setRuleOverride(scope, key, enabled) {
    if (scope !== "rule" && scope !== "category") {
      throw new Error("Invalid override scope.");
    }
    const state = loadState();
    const bucket = scope === "rule" ? state.ruleOverrides.rules : state.ruleOverrides.categories;
    bucket[String(key).slice(0, 80)] = Boolean(enabled);
    saveState(state);
    return state.ruleOverrides;
  }

  function listCustomRules() {
    return loadState().customRules;
  }

  function addCustomRule(payload) {
    const title = String(payload.title || "").trim();
    if (title.length < 3 || title.length > 120) {
      throw new Error("Rule title must be between 3 and 120 characters.");
    }
    const category = Object.prototype.hasOwnProperty.call(R.CATEGORY_META, payload.category)
      ? payload.category
      : "prompt_injection";
    const severity = String(payload.severity || "medium").toLowerCase();
    if (!Object.prototype.hasOwnProperty.call(R.SEVERITY_ORDER, severity)) {
      throw new Error("Invalid severity level.");
    }
    const matchType = payload.match_type === "regex" ? "regex" : "literal";
    const pattern = String(payload.pattern || "");
    const caseSensitive = Boolean(payload.case_sensitive);
    R.validateSafePattern(pattern, matchType, caseSensitive);

    const state = loadState();
    const id = state.nextCustomId++;
    const rule = {
      id,
      rule_id: "CUSTOM-" + String(id).padStart(3, "0"),
      title,
      category,
      severity,
      permission: R.CATEGORY_META[category].permission,
      match_type: matchType,
      pattern,
      case_sensitive: caseSensitive,
      explanation: String(payload.explanation || "").trim().slice(0, 400) || "Custom rule '" + title + "' matched package content.",
      remediation: String(payload.remediation || "").trim().slice(0, 400) || "Review the matched line and remove or justify it.",
      enabled: payload.enabled !== false,
      created_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      source: "custom",
    };
    state.customRules.push(rule);
    saveState(state);
    return rule;
  }

  function toggleCustomRule(id, enabled) {
    const state = loadState();
    const item = state.customRules.find((r) => Number(r.id) === Number(id));
    if (!item) return null;
    item.enabled = Boolean(enabled);
    saveState(state);
    return item;
  }

  function deleteCustomRule(id) {
    const state = loadState();
    const before = state.customRules.length;
    state.customRules = state.customRules.filter((r) => Number(r.id) !== Number(id));
    saveState(state);
    return state.customRules.length < before;
  }

  function listSuppressions() {
    return loadState().suppressions;
  }

  function getSuppressionMap() {
    const map = {};
    for (const sup of loadState().suppressions) {
      map[String(sup.fingerprint || "").toLowerCase()] = sup;
    }
    return map;
  }

  function addSuppression(fingerprint, ruleId, reason, filePath = "") {
    const fp = String(fingerprint || "").trim().toLowerCase();
    const cleanReason = String(reason || "").trim();
    if (!fp || fp.length < 16 || !/^[0-9a-f]+$/.test(fp)) {
      throw new Error("A valid SHA-256 finding fingerprint is required.");
    }
    if (cleanReason.length < 3) {
      throw new Error("Please enter a suppression reason (at least 3 characters).");
    }
    const state = loadState();
    const existing = state.suppressions.find((s) => s.fingerprint === fp);
    const now = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    if (existing) {
      existing.reason = cleanReason.slice(0, 500);
      existing.rule_id = String(ruleId || "").slice(0, 60);
      existing.file_path = String(filePath || "").slice(0, 240);
      existing.created_at = now;
      saveState(state);
      return existing;
    }
    const entry = {
      id: state.nextSupId++,
      fingerprint: fp,
      rule_id: String(ruleId || "").slice(0, 60),
      file_path: String(filePath || "").slice(0, 240),
      reason: cleanReason.slice(0, 500),
      created_at: now,
    };
    state.suppressions.unshift(entry);
    saveState(state);
    return entry;
  }

  function deleteSuppression(id) {
    const state = loadState();
    const before = state.suppressions.length;
    state.suppressions = state.suppressions.filter((s) => Number(s.id) !== Number(id));
    saveState(state);
    return state.suppressions.length < before;
  }

  function applySuppressionsToResult(result) {
    if (!result || typeof result !== "object") return result;
    const supMap = getSuppressionMap();
    const findings = (result.findings || []).map((f) => Object.assign({}, f));
    let suppressedCount = 0;
    const sevAll = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const sevActive = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const perms = {};
    for (const p of R.PERMISSION_ORDER) perms[p] = 0;

    for (const f of findings) {
      const sev = String(f.severity || "info").toLowerCase();
      sevAll[sev] = (sevAll[sev] || 0) + 1;
      const fp = String(f.fingerprint || "").toLowerCase();
      const sup = supMap[fp];
      if (sup) {
        f.suppressed = true;
        f.suppression_id = sup.id;
        f.suppression_reason = sup.reason;
        f.suppression_created_at = sup.created_at;
        suppressedCount += 1;
      } else {
        f.suppressed = false;
        delete f.suppression_id;
        delete f.suppression_reason;
        delete f.suppression_created_at;
        sevActive[sev] = (sevActive[sev] || 0) + 1;
        if (f.permission) perms[f.permission] = (perms[f.permission] || 0) + 1;
      }
    }

    const policy = result.policy_profile || R.DEFAULT_POLICY;
    const scored = R.computeTrustScore(findings, policy);
    let score = scored.score;
    let verdict = scored.verdict;
    let verdictLabel = scored.verdict_label;
    if (result.empty_warning && score >= 80) {
      score = 72;
      verdict = "review";
      verdictLabel = "Review First";
    }

    return Object.assign({}, result, {
      findings,
      total_findings: findings.length,
      active_findings: findings.length - suppressedCount,
      suppressed_findings: suppressedCount,
      severity_counts: sevAll,
      active_severity_counts: sevActive,
      permissions: perms,
      trust_score: score,
      verdict,
      verdict_label: verdictLabel,
      category_deductions: scored.category_deductions,
    });
  }

  function compactResultForStorage(result) {
    /* Bound context lines slightly when persisting to keep localStorage well under 5 MB. */
    const compactFindings = (result.findings || []).slice(0, 250).map((f) => ({
      rule_id: f.rule_id,
      title: f.title,
      category: f.category,
      category_label: f.category_label,
      severity: f.severity,
      permission: f.permission,
      file: f.file,
      line: f.line,
      snippet: f.snippet,
      explanation: f.explanation,
      remediation: f.remediation,
      why_it_matters: f.why_it_matters,
      what_to_check: f.what_to_check,
      safer_alternative: f.safer_alternative,
      fingerprint: f.fingerprint,
      context: f.context || [],
      suppressed: Boolean(f.suppressed),
      source: f.source || "builtin",
    }));
    return Object.assign({}, result, { findings: compactFindings });
  }

  function saveScan(result) {
    const state = loadState();
    const id = state.nextScanId++;
    const stored = compactResultForStorage(result);
    stored.id = id;
    stored.pinned_baseline = false;
    state.history.unshift(stored);

    /* Enforce MAX_HISTORY while preserving pinned baselines when possible. */
    if (state.history.length > MAX_HISTORY) {
      const kept = [];
      for (const item of state.history) {
        if (kept.length < MAX_HISTORY || item.pinned_baseline) {
          kept.push(item);
        }
      }
      state.history = kept.slice(0, MAX_HISTORY + 10);
    }
    if (!saveState(state)) {
      /* Retry without context arrays if storage quota is tight. */
      for (const item of state.history) {
        if (item.id !== id && Array.isArray(item.findings)) {
          item.findings = item.findings.map((f) => Object.assign({}, f, { context: [] }));
        }
      }
      saveState(state);
    }
    return applySuppressionsToResult(stored);
  }

  function listHistory() {
    return loadState().history.map((h) => applySuppressionsToResult(h));
  }

  function getScan(id) {
    const found = loadState().history.find((h) => Number(h.id) === Number(id));
    return found ? applySuppressionsToResult(found) : null;
  }

  function togglePinScan(id) {
    const state = loadState();
    const found = state.history.find((h) => Number(h.id) === Number(id));
    if (!found) return false;
    found.pinned_baseline = !found.pinned_baseline;
    saveState(state);
    return found.pinned_baseline;
  }

  function deleteScan(id) {
    const state = loadState();
    const before = state.history.length;
    state.history = state.history.filter((h) => Number(h.id) !== Number(id));
    saveState(state);
    return state.history.length < before;
  }

  function clearHistory(preservePinned = true) {
    const state = loadState();
    const before = state.history.length;
    state.history = preservePinned ? state.history.filter((h) => h.pinned_baseline) : [];
    saveState(state);
    return before - state.history.length;
  }

  function compareScans(idA, idB) {
    const scanA = getScan(idA);
    const scanB = getScan(idB);
    if (!scanA || !scanB) return null;

    function keyFor(f) {
      if (f.fingerprint) return String(f.fingerprint);
      return S.sha256Hex((f.rule_id || "") + "|" + (f.file || "") + "|" + (f.snippet || ""));
    }

    function group(scan) {
      const groups = new Map();
      for (const f of scan.findings || []) {
        const k = keyFor(f);
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(f);
      }
      return groups;
    }
    const mapA = group(scanA), mapB = group(scanB);
    const added = [], removed = [], persisting = [];
    const groupCounts = {added: 0, removed: 0, persisting: 0};
    for (const k of new Set([...mapA.keys(), ...mapB.keys()])) {
      const a = mapA.get(k) || [], b = mapB.get(k) || [];
      const linesA = new Set(a.map(f => f.line)), linesB = new Set(b.map(f => f.line));
      a.sort((x,y) => Number(linesB.has(y.line)) - Number(linesB.has(x.line)));
      b.sort((x,y) => Number(linesA.has(y.line)) - Number(linesA.has(x.line)));
      const shared = Math.min(a.length, b.length);
      groupCounts[shared ? "persisting" : a.length ? "removed" : "added"]++;
      persisting.push(...b.slice(0, shared));
      added.push(...b.slice(shared));
      removed.push(...a.slice(shared));
    }

    const sorter = (a, b) => {
      const sd = (R.SEVERITY_ORDER[a.severity] ?? 9) - (R.SEVERITY_ORDER[b.severity] ?? 9);
      if (sd !== 0) return sd;
      return String(a.rule_id || "").localeCompare(String(b.rule_id || ""));
    };
    added.sort(sorter);
    removed.sort(sorter);
    persisting.sort(sorter);

    const manA = {};
    const manB = {};
    for (const m of scanA.file_manifest || []) manA[String(m.path)] = m;
    for (const m of scanB.file_manifest || []) manB[String(m.path)] = m;

    const filesAdded = Object.keys(manB).filter((p) => !manA[p]).sort();
    const filesRemoved = Object.keys(manA).filter((p) => !manB[p]).sort();
    const filesModified = Object.keys(manA)
      .filter((p) => manB[p] && manA[p].sha256 !== manB[p].sha256)
      .sort();
    const filesUnchanged = Object.keys(manA).filter((p) => manB[p] && manA[p].sha256 === manB[p].sha256).length;

    return {
      scan_a: scanA,
      scan_b: scanB,
      score_delta: Number(scanB.trust_score || 0) - Number(scanA.trust_score || 0),
      added,
      removed,
      persisting,
      group_counts: groupCounts,
      counts: {
        added: added.length,
        removed: removed.length,
        persisting: persisting.length,
      },
      manifest_diff: {
        package_hash_changed: String(scanA.package_sha256 || "") !== String(scanB.package_sha256 || ""),
        files_added: filesAdded,
        files_removed: filesRemoved,
        files_modified: filesModified,
        files_unchanged: filesUnchanged,
      },
    };
  }

  function getScanOptions() {
    const sets = getDisabledSets();
    return {
      policyProfile: getPolicy(),
      disabledRules: sets.disabledRules,
      disabledCats: sets.disabledCats,
      customRules: listCustomRules(),
      suppressionMap: getSuppressionMap(),
    };
  }

  global.SkillGuardStore = {
    getPolicy,
    setPolicy,
    getDisabledSets,
    getRuleOverrides,
    setRuleOverride,
    listCustomRules,
    addCustomRule,
    toggleCustomRule,
    deleteCustomRule,
    listSuppressions,
    getSuppressionMap,
    addSuppression,
    deleteSuppression,
    applySuppressionsToResult,
    saveScan,
    listHistory,
    getScan,
    togglePinScan,
    deleteScan,
    clearHistory,
    compareScans,
    getScanOptions,
  };
})(window);

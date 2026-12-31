/* SkillGuard Mobile v1.0.3 — Safe DOM-API-only offline controller. */
(function () {
  "use strict";

  const R = window.SkillGuardRules;
  const S = window.SkillGuardScanner;
  const DB = window.SkillGuardStore;
  const Theme = window.SkillGuardTheme;

  const SVG_NS = "http://www.w3.org/2000/svg";

  const ui = {
    activeTab: "scan",
    currentResult: null,
    expandedFingerprints: new Set(),
    filters: {
      search: "",
      severity: "all",
      category: "all",
      status: "all",
      permission: "",
    },
    pendingSuppress: null,
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        node.setAttribute(k, String(v));
      }
    }
    return node;
  }

  function showToast(message, kind = "info") {
    const region = byId("toast-region");
    if (!region) return;
    const t = el("div", "toast" + (kind === "error" ? " toast-error" : kind === "success" ? " toast-success" : ""), message);
    region.appendChild(t);
    window.setTimeout(() => {
      if (t.parentNode === region) region.removeChild(t);
    }, 3200);
  }

  function formatBytes(n) {
    const v = Math.max(0, Number(n) || 0);
    if (v >= 1024 * 1024) return (v / (1024 * 1024)).toFixed(1) + " MB";
    if (v >= 1024) return (v / 1024).toFixed(1) + " KB";
    return v + " B";
  }

  function switchTab(tabId) {
    const valid = new Set(["scan", "findings", "history", "rules"]);
    if (!valid.has(tabId)) return;
    ui.activeTab = tabId;
    for (const id of valid) {
      const btn = byId("nav-tab-" + id);
      const panel = byId("panel-" + id);
      const active = id === tabId;
      if (btn) {
        btn.classList.toggle("is-active", active);
        btn.setAttribute("aria-selected", active ? "true" : "false");
      }
      if (panel) {
        panel.hidden = !active;
      }
    }
    if (tabId === "findings") renderFindings();
    if (tabId === "history") renderHistory();
    if (tabId === "rules") renderRulesTab();
  }

  function updateThemeButton() {
    const btn = byId("btn-theme-toggle");
    if (!btn) return;
    const current = document.documentElement.getAttribute("data-theme") || "dark";
    btn.setAttribute("aria-label", current === "dark" ? "Switch to light theme" : "Switch to dark theme");
  }

  function populateCategorySelects() {
    const filterCat = byId("filter-category");
    const crCat = byId("cr-category");
    if (filterCat) {
      clearNode(filterCat);
      const allOpt = el("option", "", "All Categories");
      allOpt.value = "all";
      filterCat.appendChild(allOpt);
      for (const [key, meta] of Object.entries(R.CATEGORY_META)) {
        const opt = el("option", "", meta.label);
        opt.value = key;
        filterCat.appendChild(opt);
      }
    }
    if (crCat) {
      clearNode(crCat);
      for (const [key, meta] of Object.entries(R.CATEGORY_META)) {
        if (key === "integrity") continue;
        const opt = el("option", "", meta.label);
        opt.value = key;
        crCat.appendChild(opt);
      }
    }
  }

  function setCurrentResult(result, saveToHistory = true) {
    ui.currentResult = saveToHistory ? DB.saveScan(result) : DB.applySuppressionsToResult(result);
    renderHero();
    renderFindings();
    renderHistory();
  }

  function renderHero() {
    const res = ui.currentResult;
    const arc = byId("score-ring-arc");
    const scoreEl = byId("hero-score");
    const verdictEl = byId("hero-verdict");
    const targetEl = byId("hero-target");
    const metaEl = byId("hero-meta");
    const badgeEl = byId("nav-findings-badge");
    const fVerdict = byId("f-verdict-badge");
    const fScore = byId("f-score-label");
    const fTarget = byId("f-target-label");

    const exportBtns = ["btn-exp-html", "btn-exp-sarif", "btn-exp-md", "btn-exp-json"];
    for (const id of exportBtns) {
      const b = byId(id);
      if (b) b.disabled = !res;
    }

    if (!res) {
      if (scoreEl) scoreEl.textContent = "--";
      if (arc) arc.setAttribute("class", "ring-progress ring-0 verdict-stroke-safe");
      if (verdictEl) {
        verdictEl.className = "verdict-badge verdict-idle";
        verdictEl.textContent = "Ready to Audit";
      }
      if (targetEl) targetEl.textContent = "No package scanned yet";
      if (metaEl) metaEl.textContent = "Zero network calls. Never executes scanned code or manifests.";
      if (badgeEl) badgeEl.textContent = "0";
      if (fVerdict) {
        fVerdict.className = "verdict-badge verdict-idle";
        fVerdict.textContent = "No Scan";
      }
      if (fScore) fScore.textContent = "-- / 100";
      if (fTarget) fTarget.textContent = "Run a scan to inspect findings";
      byId("deductions-card").classList.add("is-hidden");
      byId("manifest-card").classList.add("is-hidden");
      byId("warnings-banner").classList.add("is-hidden");
      return;
    }

    const score = Math.max(0, Math.min(100, Math.round(Number(res.trust_score || 0))));
    const verdict = res.verdict === "safe" || res.verdict === "review" || res.verdict === "danger" ? res.verdict : "review";

    if (scoreEl) scoreEl.textContent = String(score);
    if (arc) arc.setAttribute("class", "ring-progress ring-" + score + " verdict-stroke-" + verdict);
    if (verdictEl) {
      verdictEl.className = "verdict-badge verdict-" + verdict;
      verdictEl.textContent = res.verdict_label || "Review First";
    }
    if (targetEl) targetEl.textContent = res.target_name || "Scanned package";
    if (metaEl) {
      metaEl.textContent = (res.policy_label || "Balanced") + " · " + (res.source_type || "text") + " · " + (res.scanned_at || "");
    }
    if (badgeEl) badgeEl.textContent = String(res.active_findings || 0);
    if (fVerdict) {
      fVerdict.className = "verdict-badge verdict-" + verdict;
      fVerdict.textContent = res.verdict_label || "Review First";
    }
    if (fScore) fScore.textContent = score + " / 100";
    if (fTarget) fTarget.textContent = res.target_name || "Scanned package";

    const perms = res.permissions || {};
    for (const chip of document.querySelectorAll("#permission-chips .perm-chip")) {
      const pName = chip.getAttribute("data-perm");
      const cnt = Number(perms[pName] || 0);
      chip.classList.toggle("is-hit", cnt > 0);
      const cntNode = chip.querySelector(".perm-cnt");
      if (cntNode) cntNode.textContent = String(cnt);
    }

    const sev = res.active_severity_counts || {};
    const crit = Number(sev.critical || 0);
    const high = Number(sev.high || 0);
    byId("kpi-active").textContent = String(res.active_findings || 0);
    byId("kpi-active-sub").textContent = (res.total_findings || 0) + " total detected";
    byId("kpi-crit-high").textContent = String(crit + high);
    byId("kpi-crit-high-sub").textContent = crit + " crit · " + high + " high";
    byId("kpi-suppressed").textContent = String(res.suppressed_findings || 0);
    byId("kpi-files").textContent = String(res.text_files_scanned || 0);
    byId("kpi-bytes").textContent = formatBytes(res.bytes_scanned || 0) + " text · " + (res.binary_files_skipped || 0) + " binary skipped";

    const warnBanner = byId("warnings-banner");
    const warnings = res.warnings || [];
    if (warnings.length) {
      byId("warnings-text").textContent = warnings.join(" ");
      warnBanner.classList.remove("is-hidden");
    } else {
      warnBanner.classList.add("is-hidden");
    }

    renderDeductions(res);
    renderManifest(res);
  }

  function renderDeductions(res) {
    const card = byId("deductions-card");
    const bars = byId("deductions-bars");
    const sub = byId("deductions-sub");
    clearNode(bars);
    card.classList.remove("is-hidden");

    const entries = Object.entries(res.category_deductions || {}).filter(([, val]) => Number(val) > 0);
    entries.sort((a, b) => Number(b[1]) - Number(a[1]));

    if (!entries.length) {
      sub.textContent = "Zero category deductions under the active policy.";
      const row = el("div", "bar-row");
      row.appendChild(el("span", "bar-name", "Clean Audit"));
      const track = el("div", "bar-track");
      track.appendChild(el("div", "bar-fill bar-safe pct-100"));
      row.appendChild(track);
      row.appendChild(el("span", "bar-val tabular", "0 pts"));
      bars.appendChild(row);
      return;
    }

    const totalDed = entries.reduce((sum, [, val]) => sum + Number(val), 0);
    sub.textContent = "Total capped deduction: -" + totalDed + " pts (" + (res.policy_label || "Balanced") + ").";
    const maxVal = Math.max(45, ...entries.map(([, val]) => Number(val)));

    for (const [cat, val] of entries) {
      const label = R.CATEGORY_META[cat] ? R.CATEGORY_META[cat].label : cat;
      const pct = Math.max(2, Math.min(100, Math.round((Number(val) / maxVal) * 100)));
      const row = el("div", "bar-row");
      row.appendChild(el("span", "bar-name", label));
      const track = el("div", "bar-track");
      track.appendChild(el("div", "bar-fill pct-" + pct));
      row.appendChild(track);
      row.appendChild(el("span", "bar-val tabular", "-" + val));
      bars.appendChild(row);
    }
  }

  function renderManifest(res) {
    const card = byId("manifest-card");
    const list = byId("manifest-list");
    const pkgLabel = byId("pkg-sha-label");
    clearNode(list);
    const items = res.file_manifest || [];
    if (!items.length) {
      card.classList.add("is-hidden");
      return;
    }
    card.classList.remove("is-hidden");
    pkgLabel.textContent = "Package SHA-256: " + String(res.package_sha256 || "").slice(0, 32) + "...";
    for (const m of items.slice(0, 40)) {
      const row = el("div", "manifest-row");
      const top = el("div", "row-between");
      top.appendChild(el("span", "manifest-path mono", m.path));
      top.appendChild(el("span", "badge badge-sup", m.kind + " · " + formatBytes(m.size_bytes)));
      row.appendChild(top);
      row.appendChild(el("span", "manifest-hash mono", m.sha256));
      list.appendChild(row);
    }
    if (items.length > 40) {
      list.appendChild(el("p", "empty-hint", "...and " + (items.length - 40) + " additional file(s)."));
    }
  }

  function getFilteredFindings() {
    if (!ui.currentResult) return [];
    const q = ui.filters.search.trim().toLowerCase();
    return (ui.currentResult.findings || []).filter((f) => {
      if (ui.filters.severity !== "all" && String(f.severity || "").toLowerCase() !== ui.filters.severity) return false;
      if (ui.filters.category !== "all" && String(f.category || "") !== ui.filters.category) return false;
      if (ui.filters.status === "active" && f.suppressed) return false;
      if (ui.filters.status === "suppressed" && !f.suppressed) return false;
      if (ui.filters.permission && String(f.permission || "") !== ui.filters.permission) return false;
      if (q) {
        const hay = [
          f.rule_id, f.title, f.file, f.snippet, f.category_label,
          f.permission, f.why_it_matters, f.what_to_check, f.safer_alternative,
        ].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function buildFindingCard(f) {
    const fp = String(f.fingerprint || "");
    const expanded = ui.expandedFingerprints.has(fp);
    const card = el("article", "finding-card" + (f.suppressed ? " is-suppressed" : ""));

    const head = el("div", "finding-head");
    const badges = el("div", "finding-badges");
    const sev = String(f.severity || "info").toLowerCase();
    badges.appendChild(el("span", "badge sev-" + sev, sev));
    badges.appendChild(el("span", "finding-rule-id mono", f.rule_id));
    badges.appendChild(el("span", "badge badge-sup", f.permission || f.category_label));
    if (f.suppressed) badges.appendChild(el("span", "badge badge-pin", "Suppressed"));
    head.appendChild(badges);

    head.appendChild(el("h3", "finding-title", f.title));
    head.appendChild(el("div", "finding-loc mono", f.file + ":" + (f.line || 0)));
    head.appendChild(el("pre", "finding-snippet mono", f.snippet || ""));

    const actions = el("div", "finding-actions");
    const expandBtn = el("button", "btn btn-ghost btn-sm", expanded ? "Hide Context" : "Inspect ±3 Lines");
    expandBtn.type = "button";
    expandBtn.setAttribute("aria-expanded", expanded ? "true" : "false");
    expandBtn.addEventListener("click", () => {
      if (ui.expandedFingerprints.has(fp)) ui.expandedFingerprints.delete(fp);
      else ui.expandedFingerprints.add(fp);
      renderFindings();
    });
    actions.appendChild(expandBtn);

    if (f.suppressed) {
      const restoreBtn = el("button", "btn btn-ghost btn-sm", "Restore");
      restoreBtn.type = "button";
      restoreBtn.addEventListener("click", () => {
        if (f.suppression_id !== undefined) {
          DB.deleteSuppression(f.suppression_id);
          ui.currentResult = DB.applySuppressionsToResult(ui.currentResult);
          renderHero();
          renderFindings();
          renderRulesTab();
          showToast("Suppression removed; finding is active again.", "success");
        }
      });
      actions.appendChild(restoreBtn);
    } else {
      const supBtn = el("button", "btn btn-danger-ghost btn-sm", "Suppress");
      supBtn.type = "button";
      supBtn.addEventListener("click", () => openSuppressModal(f));
      actions.appendChild(supBtn);
    }
    head.appendChild(actions);
    card.appendChild(head);

    if (expanded) {
      const detail = el("div", "finding-detail");
      const ctxLines = f.context || [];
      if (ctxLines.length) {
        const viewer = el("div", "ctx-viewer");
        for (const cl of ctxLines) {
          const lineDiv = el("div", "ctx-line" + (cl.is_match ? " ctx-match" : ""));
          lineDiv.appendChild(el("span", "ctx-num", cl.line_no));
          lineDiv.appendChild(el("span", "", cl.text));
          viewer.appendChild(lineDiv);
        }
        detail.appendChild(viewer);
      }

      const remGrid = el("div", "rem-grid");
      const cols = [
        ["Why it matters", f.why_it_matters || f.explanation || ""],
        ["What to check", f.what_to_check || ""],
        ["Safer alternative", f.safer_alternative || f.remediation || ""],
      ];
      for (const [heading, copy] of cols) {
        const rc = el("div", "rem-card");
        rc.appendChild(el("h4", "rem-title", heading));
        rc.appendChild(el("p", "rem-text", copy));
        remGrid.appendChild(rc);
      }
      detail.appendChild(remGrid);

      if (f.suppressed && f.suppression_reason) {
        detail.appendChild(el("div", "fp-line", "Suppression reason: " + f.suppression_reason));
      }
      detail.appendChild(el("div", "fp-line mono", "SHA-256 fingerprint: " + fp));
      card.appendChild(detail);
    }

    return card;
  }

  function renderFindings() {
    const list = byId("findings-list");
    const shownLabel = byId("f-shown-label");
    const permBanner = byId("perm-filter-banner");
    const resetBtn = byId("btn-clear-filters");
    clearNode(list);

    const hasFilter =
      ui.filters.search.trim() !== "" ||
      ui.filters.severity !== "all" ||
      ui.filters.category !== "all" ||
      ui.filters.status !== "all" ||
      ui.filters.permission !== "";
    resetBtn.classList.toggle("is-hidden", !hasFilter);

    if (ui.filters.permission) {
      byId("perm-filter-label").textContent = "Permission filter: " + ui.filters.permission;
      permBanner.classList.remove("is-hidden");
    } else {
      permBanner.classList.add("is-hidden");
    }

    if (!ui.currentResult) {
      shownLabel.textContent = "0 shown";
      const empty = el("div", "card empty-state-card");
      empty.appendChild(el("p", "empty-hint", "No scan results yet. Open the Scan tab to audit a file, .zip archive, snippet, or demo package."));
      const goBtn = el("button", "btn btn-primary btn-sm", "Go to Scan");
      goBtn.type = "button";
      goBtn.addEventListener("click", () => switchTab("scan"));
      empty.appendChild(goBtn);
      list.appendChild(empty);
      return;
    }

    const filtered = getFilteredFindings();
    shownLabel.textContent = filtered.length + " shown";
    if (!filtered.length) {
      const empty = el("div", "card empty-state-card");
      empty.appendChild(el("p", "empty-hint", hasFilter ? "No findings match the current filters." : "Zero findings detected in this package."));
      list.appendChild(empty);
      return;
    }

    for (const f of filtered) {
      list.appendChild(buildFindingCard(f));
    }
  }

  function openSuppressModal(finding) {
    ui.pendingSuppress = finding;
    byId("suppress-modal-meta").textContent = finding.rule_id + " · " + finding.file + ":" + (finding.line || 0);
    byId("suppress-reason-input").value = "";
    const err = byId("suppress-error");
    err.classList.add("is-hidden");
    err.textContent = "";
    byId("suppress-modal").classList.remove("is-hidden");
    byId("suppress-reason-input").focus();
  }

  function closeSuppressModal() {
    ui.pendingSuppress = null;
    byId("suppress-modal").classList.add("is-hidden");
  }

  function saveSuppressionFromModal() {
    const f = ui.pendingSuppress;
    if (!f) return;
    const reason = byId("suppress-reason-input").value;
    const err = byId("suppress-error");
    try {
      DB.addSuppression(f.fingerprint, f.rule_id, reason, f.file);
      closeSuppressModal();
      ui.currentResult = DB.applySuppressionsToResult(ui.currentResult);
      renderHero();
      renderFindings();
      renderRulesTab();
      showToast("Finding suppressed by SHA-256 fingerprint.", "success");
    } catch (exc) {
      err.textContent = exc.message || "Could not save suppression.";
      err.classList.remove("is-hidden");
    }
  }

  function renderHistorySparkline(history) {
    const svg = byId("history-sparkline");
    const empty = byId("spark-empty");
    clearNode(svg);
    if (history.length < 2) {
      svg.classList.add("is-hidden");
      empty.classList.remove("is-hidden");
      return;
    }
    svg.classList.remove("is-hidden");
    empty.classList.add("is-hidden");

    const ordered = history.slice(0, 20).reverse();
    const w = 320;
    const h = 120;
    const padL = 28;
    const padR = 12;
    const padT = 12;
    const padB = 18;
    const innerW = w - padL - padR;
    const innerH = h - padT - padB;

    for (const val of [0, 50, 100]) {
      const y = padT + innerH - (val / 100) * innerH;
      svg.appendChild(svgEl("line", { x1: padL, y1: y, x2: w - padR, y2: y, class: "spark-grid" }));
      const lbl = svgEl("text", { x: 4, y: y + 3, class: "spark-label" });
      lbl.textContent = String(val);
      svg.appendChild(lbl);
    }

    const pts = ordered.map((item, idx) => {
      const x = padL + (ordered.length === 1 ? innerW / 2 : (idx / (ordered.length - 1)) * innerW);
      const score = Math.max(0, Math.min(100, Number(item.trust_score || 0)));
      const y = padT + innerH - (score / 100) * innerH;
      return { x, y, verdict: item.verdict || "review" };
    });

    svg.appendChild(
      svgEl("polyline", {
        points: pts.map((p) => p.x.toFixed(1) + "," + p.y.toFixed(1)).join(" "),
        class: "spark-line",
      })
    );

    for (const p of pts) {
      const cls = p.verdict === "safe" ? "spark-dot-safe" : p.verdict === "danger" ? "spark-dot-danger" : "spark-dot-review";
      svg.appendChild(svgEl("circle", { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: 3.6, class: cls }));
    }
  }

  function renderHistory() {
    const history = DB.listHistory();
    renderHistorySparkline(history);

    const selA = byId("diff-select-a");
    const selB = byId("diff-select-b");
    const prevA = selA.value;
    const prevB = selB.value;
    clearNode(selA);
    clearNode(selB);

    for (const item of history) {
      const label = "#" + item.id + " · " + item.target_name + " (" + item.trust_score + ")";
      const optA = el("option", "", label);
      optA.value = String(item.id);
      const optB = el("option", "", label);
      optB.value = String(item.id);
      selA.appendChild(optA);
      selB.appendChild(optB);
    }
    if (history.length >= 2) {
      selA.value = history.some((h) => String(h.id) === prevA) ? prevA : String(history[1].id);
      selB.value = history.some((h) => String(h.id) === prevB) ? prevB : String(history[0].id);
    } else if (history.length === 1) {
      selA.value = String(history[0].id);
      selB.value = String(history[0].id);
    }

    const list = byId("history-list");
    clearNode(list);
    if (!history.length) {
      list.appendChild(el("p", "empty-hint", "No saved scans yet."));
      return;
    }

    for (const item of history) {
      const row = el("div", "history-item");
      const top = el("div", "row-between");
      const title = el("strong", "list-row-title", "#" + item.id + " · " + item.target_name);
      const right = el("div", "finding-badges");
      if (item.pinned_baseline) right.appendChild(el("span", "badge badge-pin", "Pinned"));
      const vCls = item.verdict === "safe" || item.verdict === "review" || item.verdict === "danger" ? item.verdict : "review";
      right.appendChild(el("span", "badge verdict-" + vCls, item.trust_score + "/100"));
      top.appendChild(title);
      top.appendChild(right);
      row.appendChild(top);

      row.appendChild(
        el(
          "div",
          "meta-text",
          (item.source_type || "text") + " · " + (item.active_findings || 0) + " active · " + (item.scanned_at || "")
        )
      );

      const acts = el("div", "history-actions");
      const loadBtn = el("button", "btn btn-ghost btn-sm", "Open");
      loadBtn.type = "button";
      loadBtn.addEventListener("click", () => {
        ui.currentResult = DB.getScan(item.id);
        renderHero();
        renderFindings();
        switchTab("scan");
      });
      const pinBtn = el("button", "btn btn-ghost btn-sm", item.pinned_baseline ? "Unpin" : "Pin");
      pinBtn.type = "button";
      pinBtn.addEventListener("click", () => {
        DB.togglePinScan(item.id);
        renderHistory();
      });
      const delBtn = el("button", "btn btn-danger-ghost btn-sm", "Delete");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => {
        DB.deleteScan(item.id);
        renderHistory();
      });
      acts.appendChild(loadBtn);
      acts.appendChild(pinBtn);
      acts.appendChild(delBtn);
      row.appendChild(acts);
      list.appendChild(row);
    }
  }

  function runDiff() {
    const out = byId("diff-output");
    clearNode(out);
    const idA = Number(byId("diff-select-a").value);
    const idB = Number(byId("diff-select-b").value);
    if (!idA || !idB) {
      showToast("Run at least two scans to compare.", "error");
      return;
    }
    const diff = DB.compareScans(idA, idB);
    if (!diff) {
      showToast("Selected scans could not be found.", "error");
      return;
    }
    out.classList.remove("is-hidden");

    const deltaSign = diff.score_delta > 0 ? "+" : "";
    const pills = el("div", "diff-pills");
    pills.appendChild(el("span", "diff-pill tabular", "Delta: " + deltaSign + diff.score_delta));
    pills.appendChild(el("span", "diff-pill tabular", "New: " + diff.counts.added));
    pills.appendChild(el("span", "diff-pill tabular", "Fixed: " + diff.counts.removed));
    pills.appendChild(el("span", "diff-pill tabular", "Persisting: " + diff.counts.persisting));
    const groups = diff.group_counts;
    pills.appendChild(el("span", "diff-pill tabular", "Groups +" + groups.added + " / -" + groups.removed));
    out.appendChild(pills);

    const md = diff.manifest_diff;
    const manCard = el("div", "diff-group-card");
    manCard.appendChild(el("strong", "list-row-title", "Manifest Integrity"));
    manCard.appendChild(
      el(
        "p",
        "list-row-sub",
        (md.package_hash_changed ? "Package SHA-256 changed. " : "Package SHA-256 unchanged. ") +
          "+" + md.files_added.length + " added · -" + md.files_removed.length +
          " removed · ~" + md.files_modified.length + " modified · " + md.files_unchanged + " unchanged"
      )
    );
    out.appendChild(manCard);

    function appendGroup(title, items) {
      const box = el("div", "diff-group-card");
      box.appendChild(el("strong", "list-row-title", title + " (" + items.length + ")"));
      if (!items.length) {
        box.appendChild(el("p", "list-row-sub", "None."));
      } else {
        for (const f of items.slice(0, 12)) {
          box.appendChild(el("div", "list-row-sub mono", "[" + String(f.severity || "").toUpperCase() + "] " + f.rule_id + " · " + f.file + ":" + (f.line || 0)));
        }
        if (items.length > 12) {
          box.appendChild(el("p", "list-row-sub", "...and " + (items.length - 12) + " more."));
        }
      }
      out.appendChild(box);
    }

    appendGroup("New Findings", diff.added);
    appendGroup("Fixed Findings", diff.removed);
    appendGroup("Persisting Findings", diff.persisting);
  }

  function renderRulesTab() {
    const ov = DB.getRuleOverrides();

    /* Risk categories */
    const catList = byId("categories-list");
    clearNode(catList);
    for (const [key, meta] of Object.entries(R.CATEGORY_META)) {
      if (key === "integrity") continue;
      const enabled = ov.categories[key] !== false;
      const row = el("div", "list-row-card");
      const main = el("div", "list-row-main");
      main.appendChild(el("p", "list-row-title", meta.label));
      main.appendChild(el("p", "list-row-sub", meta.description));
      const toggle = el("button", "toggle-btn " + (enabled ? "is-on" : "is-off"), enabled ? "ON" : "OFF");
      toggle.type = "button";
      toggle.setAttribute("aria-pressed", enabled ? "true" : "false");
      toggle.addEventListener("click", () => {
        DB.setRuleOverride("category", key, !enabled);
        renderRulesTab();
        showToast(meta.label + " turned " + (!enabled ? "ON" : "OFF") + ".", "success");
      });
      row.appendChild(main);
      row.appendChild(toggle);
      catList.appendChild(row);
    }

    /* Custom rules */
    const crList = byId("custom-rules-list");
    clearNode(crList);
    const customRules = DB.listCustomRules();
    if (!customRules.length) {
      crList.appendChild(el("p", "empty-hint", "No custom rules saved yet."));
    } else {
      for (const cr of customRules) {
        const row = el("div", "list-row-card");
        const main = el("div", "list-row-main");
        const top = el("div", "finding-badges");
        top.appendChild(el("span", "badge sev-" + cr.severity, cr.severity));
        top.appendChild(el("span", "finding-rule-id mono", cr.rule_id));
        main.appendChild(top);
        main.appendChild(el("p", "list-row-title", cr.title));
        main.appendChild(el("p", "list-row-sub mono", cr.match_type + ": " + cr.pattern));
        const acts = el("div", "stack-xs");
        const tgl = el("button", "toggle-btn " + (cr.enabled ? "is-on" : "is-off"), cr.enabled ? "ON" : "OFF");
        tgl.type = "button";
        tgl.addEventListener("click", () => {
          DB.toggleCustomRule(cr.id, !cr.enabled);
          renderRulesTab();
        });
        const del = el("button", "btn btn-danger-ghost btn-sm", "Del");
        del.type = "button";
        del.addEventListener("click", () => {
          DB.deleteCustomRule(cr.id);
          renderRulesTab();
        });
        acts.appendChild(tgl);
        acts.appendChild(del);
        row.appendChild(main);
        row.appendChild(acts);
        crList.appendChild(row);
      }
    }

    /* Suppressions */
    const supList = byId("suppressions-list");
    clearNode(supList);
    const sups = DB.listSuppressions();
    if (!sups.length) {
      supList.appendChild(el("p", "empty-hint", "No suppressed findings."));
    } else {
      for (const sup of sups) {
        const row = el("div", "list-row-card");
        const main = el("div", "list-row-main");
        main.appendChild(el("p", "list-row-title mono", sup.rule_id + " · " + (sup.file_path || "")));
        main.appendChild(el("p", "list-row-sub", sup.reason));
        main.appendChild(el("p", "fp-line mono", String(sup.fingerprint || "").slice(0, 24) + "..."));
        const rm = el("button", "btn btn-danger-ghost btn-sm", "Remove");
        rm.type = "button";
        rm.addEventListener("click", () => {
          DB.deleteSuppression(sup.id);
          if (ui.currentResult) {
            ui.currentResult = DB.applySuppressionsToResult(ui.currentResult);
            renderHero();
            renderFindings();
          }
          renderRulesTab();
        });
        row.appendChild(main);
        row.appendChild(rm);
        supList.appendChild(row);
      }
    }

    /* Built-in rule catalog */
    const catalog = R.listAllRules();
    byId("builtin-catalog-sub").textContent = catalog.length + " built-in regex & semantic rules.";
    const builtinList = byId("builtin-rules-list");
    clearNode(builtinList);
    for (const r of catalog) {
      const enabled = ov.rules[r.rule_id] !== false;
      const row = el("div", "list-row-card");
      const main = el("div", "list-row-main");
      const top = el("div", "finding-badges");
      top.appendChild(el("span", "badge sev-" + r.severity, r.severity));
      top.appendChild(el("span", "finding-rule-id mono", r.rule_id));
      main.appendChild(top);
      main.appendChild(el("p", "list-row-title", r.title));
      main.appendChild(el("p", "list-row-sub", r.category_label + " · " + r.engine));
      const tgl = el("button", "toggle-btn " + (enabled ? "is-on" : "is-off"), enabled ? "ON" : "OFF");
      tgl.type = "button";
      tgl.addEventListener("click", () => {
        DB.setRuleOverride("rule", r.rule_id, !enabled);
        renderRulesTab();
      });
      row.appendChild(main);
      row.appendChild(tgl);
      builtinList.appendChild(row);
    }
  }

  function runRuleTester() {
    const pattern = byId("rt-pattern").value;
    const sample = byId("rt-sample").value;
    const matchType = byId("rt-match-type").value;
    const caseSens = byId("rt-case").checked;
    const err = byId("rt-error");
    const summary = byId("rt-summary");
    const results = byId("rt-results");
    clearNode(results);
    err.classList.add("is-hidden");

    try {
      const out = S.testRuleLive(pattern, sample, matchType, caseSens);
      summary.textContent = out.match_count + " match(es)";
      if (!out.matches.length) {
        results.appendChild(el("p", "empty-hint", "Pattern is valid and ReDoS-safe, with 0 matches in sample text."));
        return;
      }
      for (const m of out.matches.slice(0, 15)) {
        results.appendChild(
          el("div", "rt-hit mono", "Line " + m.line + ": \"" + m.matched + "\" — " + m.line_text)
        );
      }
    } catch (exc) {
      summary.textContent = "Rejected";
      err.textContent = exc.message || "Invalid pattern.";
      err.classList.remove("is-hidden");
    }
  }

  function handleExport(format) {
    if (!ui.currentResult) {
      showToast("Run a scan before exporting.", "error");
      return;
    }
    const base = String(ui.currentResult.target_name || "skillguard").replace(/[^A-Za-z0-9._-]+/g, "_");
    let content = "";
    let mime = "application/json;charset=utf-8";
    let ext = ".json";

    if (format === "html") {
      content = S.exportHtml(ui.currentResult);
      mime = "text/html;charset=utf-8";
      ext = ".report.html";
    } else if (format === "sarif") {
      content = S.exportSarif(ui.currentResult);
      mime = "application/json;charset=utf-8";
      ext = ".sarif.json";
    } else if (format === "md") {
      content = S.exportMarkdown(ui.currentResult);
      mime = "text/markdown;charset=utf-8";
      ext = ".audit.md";
    } else {
      content = S.exportJson(ui.currentResult);
      mime = "application/json;charset=utf-8";
      ext = ".audit.json";
    }

    try {
      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = base + ext;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast("Exported " + base + ext, "success");
    } catch (exc) {
      showToast("Export failed: " + (exc.message || "error"), "error");
    }
  }

  async function handleFileSelected(file) {
    if (!file) return;
    const status = byId("file-scan-status");
    status.classList.remove("is-hidden");
    status.textContent = "Scanning " + file.name + "...";
    try {
      const opts = DB.getScanOptions();
      const buf = await file.arrayBuffer();
      const lower = String(file.name || "").toLowerCase();
      let res;
      if (lower.endsWith(".zip")) {
        res = await S.scanZipArrayBuffer(buf, file.name, opts);
      } else {
        const text = new TextDecoder("utf-8", { fatal: false }).decode(buf);
        res = S.scanText(text, file.name, opts);
      }
      setCurrentResult(res, true);
      status.textContent = "Scanned " + file.name + " — Trust Score " + res.trust_score + "/100 (" + res.active_findings + " active).";
      showToast("Scan complete: " + res.verdict_label, res.verdict === "danger" ? "error" : "success");
    } catch (exc) {
      status.textContent = "Rejected: " + (exc.message || "unable to scan file.");
      showToast(exc.message || "Failed to scan file.", "error");
    }
  }

  function registerServiceWorker() {
    // Native Capacitor serves the packaged assets directly. Registering a
    // browser worker can interfere with an offline restart or an APK upgrade.
    // Unregister old native-origin workers only; never clear local app data.
    var native = Boolean(window.Capacitor && typeof window.Capacitor.isNativePlatform === "function" &&
      window.Capacitor.isNativePlatform());
    if (native) {
      if ("serviceWorker" in navigator && typeof navigator.serviceWorker.getRegistrations === "function") {
        navigator.serviceWorker.getRegistrations().then(function (registrations) {
          return Promise.all(registrations.map(function (registration) { return registration.unregister(); }));
        }).catch(function () {});
      }
      return;
    }
    if (!("serviceWorker" in navigator)) return;
    if (window.location.protocol !== "https:" && window.location.hostname !== "127.0.0.1" && window.location.hostname !== "localhost") {
      return;
    }
    navigator.serviceWorker.register("./sw.js").catch(() => {
      /* Safe offline/WebView fallback when service workers are unavailable. */
    });
  }

  function wireEvents() {
    /* Bottom nav tabs */
    for (const btn of document.querySelectorAll(".bottom-nav .nav-btn")) {
      btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
    }

    /* Theme toggle */
    byId("btn-theme-toggle").addEventListener("click", () => {
      Theme.toggle();
      updateThemeButton();
    });

    /* Policy switcher */
    const policySelect = byId("policy-select");
    policySelect.value = DB.getPolicy();
    policySelect.addEventListener("change", () => {
      const next = DB.setPolicy(policySelect.value);
      if (ui.currentResult) {
        const rescored = R.computeTrustScore(ui.currentResult.findings, next);
        const updated = Object.assign({}, ui.currentResult, {
          policy_profile: next,
          policy_label: R.POLICY_PROFILES[next].label,
          trust_score: ui.currentResult.empty_warning && rescored.score >= 80 ? 72 : rescored.score,
          verdict: ui.currentResult.empty_warning && rescored.score >= 80 ? "review" : rescored.verdict,
          verdict_label: ui.currentResult.empty_warning && rescored.score >= 80 ? "Review First" : rescored.verdict_label,
          category_deductions: rescored.category_deductions,
        });
        ui.currentResult = updated;
        renderHero();
        renderFindings();
      }
      showToast("Policy switched to " + R.POLICY_PROFILES[next].shortLabel + ".", "info");
    });

    /* Permission chips jump to filtered Findings */
    for (const chip of document.querySelectorAll("#permission-chips .perm-chip")) {
      chip.addEventListener("click", () => {
        ui.filters.permission = chip.getAttribute("data-perm") || "";
        switchTab("findings");
      });
    }

    /* Demo buttons */
    for (const btn of document.querySelectorAll("[data-demo]")) {
      btn.addEventListener("click", () => {
        const demoId = btn.getAttribute("data-demo");
        try {
          const res = S.scanDemo(demoId, DB.getScanOptions());
          setCurrentResult(res, true);
          showToast(res.target_name + ": " + res.trust_score + "/100 (" + res.verdict_label + ")", res.verdict === "danger" ? "error" : "success");
        } catch (exc) {
          showToast(exc.message || "Demo scan failed.", "error");
        }
      });
    }

    /* Export buttons */
    for (const btn of document.querySelectorAll("[data-export]")) {
      btn.addEventListener("click", () => handleExport(btn.getAttribute("data-export")));
    }

    byId("btn-view-findings").addEventListener("click", () => switchTab("findings"));

    /* File picker */
    byId("file-picker").addEventListener("change", (ev) => {
      const files = ev.target && ev.target.files;
      if (files && files[0]) handleFileSelected(files[0]);
      ev.target.value = "";
    });

    /* Paste scan */
    byId("btn-scan-paste").addEventListener("click", () => {
      const text = byId("paste-text").value;
      const fname = byId("paste-filename").value.trim() || "SKILL.md";
      try {
        const res = S.scanText(text, fname, DB.getScanOptions());
        setCurrentResult(res, true);
        showToast("Scanned " + fname + ": " + res.trust_score + "/100", res.verdict === "danger" ? "error" : "success");
      } catch (exc) {
        showToast(exc.message || "Text scan failed.", "error");
      }
    });
    byId("btn-clear-paste").addEventListener("click", () => {
      byId("paste-text").value = "";
    });

    /* Findings filters */
    byId("findings-search").addEventListener("input", (ev) => {
      ui.filters.search = ev.target.value || "";
      renderFindings();
    });
    byId("filter-severity").addEventListener("change", (ev) => {
      ui.filters.severity = ev.target.value || "all";
      renderFindings();
    });
    byId("filter-category").addEventListener("change", (ev) => {
      ui.filters.category = ev.target.value || "all";
      renderFindings();
    });
    for (const sb of document.querySelectorAll("[data-status]")) {
      sb.addEventListener("click", () => {
        ui.filters.status = sb.getAttribute("data-status") || "all";
        for (const other of document.querySelectorAll("[data-status]")) {
          other.classList.toggle("is-active", other === sb);
        }
        renderFindings();
      });
    }
    byId("btn-clear-perm").addEventListener("click", () => {
      ui.filters.permission = "";
      renderFindings();
    });
    byId("btn-clear-filters").addEventListener("click", () => {
      ui.filters = { search: "", severity: "all", category: "all", status: "all", permission: "" };
      byId("findings-search").value = "";
      byId("filter-severity").value = "all";
      byId("filter-category").value = "all";
      for (const other of document.querySelectorAll("[data-status]")) {
        other.classList.toggle("is-active", other.getAttribute("data-status") === "all");
      }
      renderFindings();
    });

    /* History & Diff */
    byId("btn-run-diff").addEventListener("click", runDiff);
    byId("btn-prune-history").addEventListener("click", () => {
      const removed = DB.clearHistory(true);
      renderHistory();
      showToast("Removed " + removed + " unpinned scan(s).", "info");
    });

    /* Live rule tester */
    byId("btn-run-rule-test").addEventListener("click", runRuleTester);

    /* Custom rule form */
    byId("custom-rule-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      const err = byId("cr-error");
      err.classList.add("is-hidden");
      try {
        DB.addCustomRule({
          title: byId("cr-title").value,
          category: byId("cr-category").value,
          severity: byId("cr-severity").value,
          match_type: byId("cr-match-type").value,
          pattern: byId("cr-pattern").value,
          case_sensitive: byId("cr-case").checked,
        });
        byId("cr-title").value = "";
        byId("cr-pattern").value = "";
        renderRulesTab();
        showToast("Custom rule added.", "success");
      } catch (exc) {
        err.textContent = exc.message || "Could not add custom rule.";
        err.classList.remove("is-hidden");
      }
    });

    /* Suppression modal */
    byId("btn-suppress-cancel").addEventListener("click", closeSuppressModal);
    byId("btn-suppress-save").addEventListener("click", saveSuppressionFromModal);
    byId("suppress-modal").addEventListener("click", (ev) => {
      if (ev.target === byId("suppress-modal")) closeSuppressModal();
    });

    /* Keyboard shortcuts */
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && !byId("suppress-modal").classList.contains("is-hidden")) {
        closeSuppressModal();
      } else if (ev.key === "/" && ui.activeTab === "findings" && document.activeElement.tagName !== "INPUT" && document.activeElement.tagName !== "TEXTAREA") {
        ev.preventDefault();
        byId("findings-search").focus();
      }
    });
  }

  function init() {
    updateThemeButton();
    populateCategorySelects();
    wireEvents();

    const history = DB.listHistory();
    if (history.length) {
      ui.currentResult = history[0];
    }
    renderHero();
    renderFindings();
    renderHistory();
    renderRulesTab();
    registerServiceWorker();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();

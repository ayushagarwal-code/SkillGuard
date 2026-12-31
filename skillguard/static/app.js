/* SkillGuard Frontend Controller — strictly safe DOM APIs and CSS-class styling only. */
(function () {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";
  var state = {
    currentScan: null,
    meta: null,
    rulesData: null,
    suppressions: [],
    history: [],
    trend: [],
    activeTab: "scan",
    statusFilter: "all",
    permissionFilter: "",
    expandedFingerprints: new Set(),
    pendingSuppressFinding: null,
    csrfToken: "",
  };

  function readCsrf() {
    var el = document.querySelector('meta[name="csrf-token"]');
    return el ? el.getAttribute("content") || "" : "";
  }

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, attrs, text) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === "className") {
          node.className = attrs[k];
        } else if (attrs[k] !== null && attrs[k] !== undefined) {
          node.setAttribute(k, String(attrs[k]));
        }
      });
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        node.setAttribute(k, String(attrs[k]));
      });
    }
    return node;
  }

  function clearNode(node) {
    if (!node) return;
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function toast(message, kind) {
    var region = $("toast-region");
    if (!region) return;
    // Keep at most 1 toast visible so rapid clicks never cover page actions.
    clearNode(region);
    var cls = "toast";
    if (kind === "error") cls += " toast-error";
    if (kind === "success") cls += " toast-success";
    var node = el("div", { className: cls }, message);
    region.appendChild(node);
    window.setTimeout(function () {
      if (node.parentNode) node.parentNode.removeChild(node);
    }, 3200);
  }

  async function apiFetch(url, options) {
    var opts = options ? Object.assign({}, options) : {};
    var method = (opts.method || "GET").toUpperCase();
    var headers = Object.assign({}, opts.headers || {});
    if (method !== "GET" && method !== "HEAD") {
      headers["X-CSRF-Token"] = state.csrfToken || readCsrf();
    }
    opts.headers = headers;
    opts.credentials = "same-origin";

    var resp = await fetch(url, opts);
    var data = null;
    try {
      data = await resp.json();
    } catch (_err) {
      data = null;
    }
    if (!resp.ok) {
      var errMsg = (data && data.error) ? data.error : ("Request failed (HTTP " + resp.status + ")");
      throw new Error(errMsg);
    }
    return data;
  }

  function getSelectedPolicy() {
    var sel = $("policy-select");
    return sel ? sel.value : "balanced";
  }

  function switchTab(tabId) {
    state.activeTab = tabId;
    document.querySelectorAll(".nav-tab").forEach(function (btn) {
      var active = btn.getAttribute("data-tab") === tabId;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach(function (panel) {
      var show = panel.id === "panel-" + tabId;
      panel.classList.toggle("is-active", show);
      if (show) {
        panel.removeAttribute("hidden");
      } else {
        panel.setAttribute("hidden", "");
      }
    });
    if (tabId === "history") {
      loadHistory();
    } else if (tabId === "rules") {
      loadRules();
    } else if (tabId === "findings") {
      loadSuppressions();
      renderFindings();
    }
  }

  function setRingScore(score, verdict) {
    var arc = $("score-ring-arc");
    var val = $("hero-score");
    var track = document.querySelector("#score-ring-svg .ring-track");
    if (!arc || !val) return;
    var clamped = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
    arc.setAttribute(
      "class",
      "ring-progress ring-" + clamped + " verdict-stroke-" + (verdict || "safe")
    );
    if (track) {
      track.setAttribute(
        "class",
        "ring-track" + (verdict === "danger" && clamped === 0 ? " ring-track-danger" : "")
      );
    }
    val.textContent = String(clamped);
  }

  function renderHeroAndKpis(scan) {
    var exportBtns = document.querySelectorAll(".export-btn");
    if (!scan) {
      exportBtns.forEach(function (b) { b.disabled = true; });
      return;
    }

    exportBtns.forEach(function (b) { b.disabled = false; });
    setRingScore(scan.trust_score, scan.verdict);

    $("hero-target").textContent = scan.target_name || "Unnamed Package";
    var badge = $("hero-verdict");
    badge.textContent = scan.verdict_label || "Review First";
    badge.className = "verdict-badge verdict-" + (scan.verdict || "review");

    var shortHash = (scan.package_sha256 || "").slice(0, 16);
    $("hero-meta").textContent =
      "Source: " + (scan.source_type || "text") +
      " · Policy: " + (scan.policy_label || scan.policy_profile || "Balanced") +
      " · Integrity: " + (shortHash ? shortHash + "..." : "—");

    var perms = scan.permissions || {};
    document.querySelectorAll("#permission-chips .perm-chip").forEach(function (chip) {
      var permName = chip.getAttribute("data-perm");
      var cnt = Number(perms[permName] || 0);
      var cntSpan = chip.querySelector(".perm-cnt");
      if (cntSpan) cntSpan.textContent = String(cnt);
      chip.classList.toggle("is-hit", cnt > 0);
    });

    var activeSev = scan.active_severity_counts || scan.severity_counts || {};
    var crit = Number(activeSev.critical || 0);
    var high = Number(activeSev.high || 0);
    var activeCnt = Number(scan.active_findings || 0);
    var supCnt = Number(scan.suppressed_findings || 0);

    $("nav-findings-count").textContent = String(activeCnt);
    $("kpi-active").textContent = String(activeCnt);
    $("kpi-active-sub").textContent = Number(scan.total_findings || 0) + " total detected";
    $("kpi-crithigh").textContent = String(crit + high);
    $("kpi-crithigh-sub").textContent = crit + " crit · " + high + " high";
    $("kpi-suppressed").textContent = String(supCnt);
    $("kpi-suppressed-sub").textContent = supCnt > 0 ? "Excluded from score" : "Fingerprint-keyed";
    $("kpi-files").textContent = String(scan.files_scanned || 0);
    $("kpi-files-sub").textContent =
      Number(scan.text_files_scanned || 0) + " text · " +
      Number(scan.binary_files_skipped || 0) + " binary skipped";

    // Warnings banner
    var warnBanner = $("scan-warnings-banner");
    var warnText = $("scan-warnings-text");
    clearNode(warnText);
    var warnings = scan.warnings || [];
    if (warnings.length > 0) {
      warnBanner.classList.remove("is-hidden");
      warnings.forEach(function (w, idx) {
        if (idx > 0) warnText.appendChild(el("br"));
        warnText.appendChild(document.createTextNode(String(w)));
      });
    } else {
      warnBanner.classList.add("is-hidden");
    }

    renderBreakdown(scan);
    renderManifest(scan);
    populateFindingFilters(scan);
    renderFindings();
  }

  function renderBreakdown(scan) {
    var wrap = $("breakdown-bars");
    clearNode(wrap);
    $("breakdown-policy-note").textContent =
      "Starts at 100 minus capped category deductions. Policy: " +
      (scan.policy_label || scan.policy_profile || "Balanced (Default)") + ".";
    $("pkg-sha-display").textContent =
      "Package SHA-256: " + (scan.package_sha256 ? scan.package_sha256.slice(0, 24) + "..." : "—");

    var deductions = scan.category_deductions || {};
    var catMeta = {};
    if (state.meta && state.meta.categories) {
      state.meta.categories.forEach(function (c) { catMeta[c.id] = c; });
    }
    var keys = Object.keys(deductions);
    if (keys.length === 0) {
      wrap.appendChild(
        el("p", { className: "empty-hint" }, "Zero active category deductions — clean score 100/100.")
      );
      return;
    }

    keys.sort(function (a, b) { return deductions[b] - deductions[a]; });
    keys.forEach(function (catId) {
      var ded = Number(deductions[catId] || 0);
      var meta = catMeta[catId] || { label: catId, cap: 40 };
      var pct = Math.max(0, Math.min(100, Math.round((ded / Math.max(1, Number(meta.cap || 40))) * 100)));
      var row = el("div", { className: "bar-row" });
      row.appendChild(el("span", { className: "bar-name" }, meta.label));
      var track = el("div", { className: "bar-track" });
      track.appendChild(el("div", { className: "bar-fill pct-" + pct + (ded === 0 ? " bar-safe" : "") }));
      row.appendChild(track);
      row.appendChild(el("span", { className: "bar-val" }, "-" + ded + " pts"));
      wrap.appendChild(row);
    });
  }

  function renderManifest(scan) {
    var tbody = $("manifest-tbody");
    clearNode(tbody);
    var manifest = scan.file_manifest || [];
    $("manifest-count").textContent = manifest.length + " file" + (manifest.length === 1 ? "" : "s");
    if (manifest.length === 0) {
      var trEmpty = el("tr");
      trEmpty.appendChild(el("td", { colspan: "4", className: "empty-cell" }, "No files recorded."));
      tbody.appendChild(trEmpty);
      return;
    }
    manifest.forEach(function (m) {
      var tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, m.path || ""));
      tr.appendChild(el("td", null, m.kind || "text"));
      tr.appendChild(el("td", { className: "tabular" }, String(m.size_bytes || 0) + " B"));
      tr.appendChild(el("td", { className: "mono" }, (m.sha256 || "").slice(0, 32) + "..."));
      tbody.appendChild(tr);
    });
  }

  function populateFindingFilters(scan) {
    var catSel = $("filter-category");
    var fileSel = $("filter-file");
    var prevCat = catSel.value;
    var prevFile = fileSel.value;
    clearNode(catSel);
    clearNode(fileSel);
    catSel.appendChild(el("option", { value: "" }, "All categories"));
    fileSel.appendChild(el("option", { value: "" }, "All files"));

    var cats = {};
    var files = {};
    (scan.findings || []).forEach(function (f) {
      cats[f.category] = f.category_label || f.category;
      files[f.file] = true;
    });
    Object.keys(cats).sort().forEach(function (cid) {
      catSel.appendChild(el("option", { value: cid }, cats[cid]));
    });
    Object.keys(files).sort().forEach(function (fp) {
      fileSel.appendChild(el("option", { value: fp }, fp));
    });
    if (cats[prevCat]) catSel.value = prevCat;
    if (files[prevFile]) fileSel.value = prevFile;
  }

  function filteredFindings() {
    if (!state.currentScan) return [];
    var q = ($("findings-search").value || "").trim().toLowerCase();
    var sev = $("filter-severity").value;
    var cat = $("filter-category").value;
    var file = $("filter-file").value;
    var status = state.statusFilter;
    var perm = state.permissionFilter;

    return (state.currentScan.findings || []).filter(function (f) {
      if (status === "active" && f.suppressed) return false;
      if (status === "suppressed" && !f.suppressed) return false;
      if (sev && String(f.severity).toLowerCase() !== sev) return false;
      if (cat && f.category !== cat) return false;
      if (file && f.file !== file) return false;
      if (perm && f.permission !== perm) return false;
      if (q) {
        var hay = [f.rule_id, f.title, f.file, f.snippet, f.category_label, f.permission, f.why_it_matters].join(" ").toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  function renderFindings() {
    var list = $("findings-list");
    clearNode(list);
    if (!state.currentScan) {
      var box = el("div", { className: "card empty-state" });
      box.appendChild(el("p", { className: "empty-title" }, "No findings to display"));
      box.appendChild(el("p", { className: "section-sub" }, "Scan a folder, archive, pasted text, or load a demo package."));
      list.appendChild(box);
      return;
    }

    var items = filteredFindings();
    if (items.length === 0) {
      var empty = el("div", { className: "card empty-state" });
      var allLen = (state.currentScan.findings || []).length;
      empty.appendChild(
        el("p", { className: "empty-title" }, allLen === 0 ? "Clean audit — zero findings detected" : "No findings match the active filters")
      );
      empty.appendChild(
        el("p", { className: "section-sub" }, allLen === 0 ? "No active security patterns matched enabled rules." : "Try clearing your search or status filter.")
      );
      list.appendChild(empty);
      return;
    }

    items.forEach(function (f) {
      var isExp = state.expandedFingerprints.has(f.fingerprint + ":" + f.line);
      var card = el("article", {
        className: "finding-card" + (f.suppressed ? " is-suppressed" : ""),
      });

      var head = el("div", { className: "finding-head" });
      var main = el("div", { className: "finding-head-main" });

      var badges = el("div", { className: "finding-badges" });
      badges.appendChild(el("span", { className: "badge sev-" + (f.severity || "info") }, f.severity || "info"));
      badges.appendChild(el("code", { className: "finding-rule-id" }, f.rule_id || ""));
      badges.appendChild(el("span", { className: "badge badge-sup" }, f.permission || f.category_label || ""));
      badges.appendChild(el("code", { className: "finding-loc" }, (f.file || "") + ":" + String(f.line || 0)));
      if (f.suppressed) {
        badges.appendChild(el("span", { className: "badge badge-sup" }, "Suppressed"));
      }
      if (f.source === "custom") {
        badges.appendChild(el("span", { className: "badge badge-pin" }, "Custom"));
      }
      main.appendChild(badges);
      main.appendChild(el("h3", { className: "finding-title" }, f.title || f.rule_id));
      main.appendChild(el("pre", { className: "finding-snippet mono" }, f.snippet || ""));

      var toggleBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-sm btn-ghost",
          "aria-expanded": isExp ? "true" : "false",
        },
        isExp ? "Hide Details" : "Inspect ±3"
      );
      toggleBtn.addEventListener("click", function () {
        var key = f.fingerprint + ":" + f.line;
        if (state.expandedFingerprints.has(key)) {
          state.expandedFingerprints.delete(key);
        } else {
          state.expandedFingerprints.add(key);
        }
        renderFindings();
      });

      head.appendChild(main);
      head.appendChild(toggleBtn);
      card.appendChild(head);

      if (isExp) {
        var detail = el("div", { className: "finding-detail" });

        // Safe ±3 line Context Viewer
        var ctxLines = f.context || [];
        if (ctxLines.length > 0) {
          detail.appendChild(el("div", { className: "field-label" }, "Context viewer (±3 lines, redacted & escaped)"));
          var viewer = el("div", { className: "ctx-viewer" });
          ctxLines.forEach(function (ln) {
            var row = el("div", { className: "ctx-line" + (ln.is_match ? " ctx-match" : "") });
            row.appendChild(el("span", { className: "ctx-num" }, String(ln.line_no)));
            row.appendChild(el("span", null, ln.text || ""));
            viewer.appendChild(row);
          });
          detail.appendChild(viewer);
        }

        // Beginner Plain-English Remediation Cards
        var remGrid = el("div", { className: "rem-grid" });
        var c1 = el("div", { className: "rem-card" });
        c1.appendChild(el("h4", { className: "rem-title" }, "Why it matters"));
        c1.appendChild(el("p", { className: "rem-text" }, f.why_it_matters || f.explanation || ""));
        var c2 = el("div", { className: "rem-card" });
        c2.appendChild(el("h4", { className: "rem-title" }, "What to check"));
        c2.appendChild(el("p", { className: "rem-text" }, f.what_to_check || "Inspect surrounding lines and verify intent."));
        var c3 = el("div", { className: "rem-card" });
        c3.appendChild(el("h4", { className: "rem-title" }, "Safer alternative"));
        c3.appendChild(el("p", { className: "rem-text" }, f.safer_alternative || f.remediation || ""));
        remGrid.appendChild(c1);
        remGrid.appendChild(c2);
        remGrid.appendChild(c3);
        detail.appendChild(remGrid);

        if (f.suppressed && f.suppression_reason) {
          detail.appendChild(
            el("p", { className: "meta-text" }, "Suppressed reason: " + f.suppression_reason)
          );
        }

        var actions = el("div", { className: "row-between" });
        actions.appendChild(
          el("code", { className: "fp-line" }, "SHA-256 fingerprint: " + (f.fingerprint || ""))
        );
        var btnGroup = el("div", { className: "row-actions" });
        var copyBtn = el("button", { type: "button", className: "btn btn-sm btn-ghost" }, "Copy Rule ID");
        copyBtn.addEventListener("click", function () {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(f.rule_id || "").then(function () {
              toast("Copied " + f.rule_id, "success");
            }).catch(function () {
              toast("Rule ID: " + f.rule_id);
            });
          } else {
            toast("Rule ID: " + f.rule_id);
          }
        });
        btnGroup.appendChild(copyBtn);

        if (f.suppressed && f.suppression_id) {
          var unsupBtn = el("button", { type: "button", className: "btn btn-sm btn-secondary" }, "Restore Finding");
          unsupBtn.addEventListener("click", function () {
            removeSuppression(f.suppression_id);
          });
          btnGroup.appendChild(unsupBtn);
        } else {
          var supBtn = el("button", { type: "button", className: "btn btn-sm btn-secondary" }, "Suppress False Positive");
          supBtn.addEventListener("click", function () {
            openSuppressModal(f);
          });
          btnGroup.appendChild(supBtn);
        }
        actions.appendChild(btnGroup);
        detail.appendChild(actions);
        card.appendChild(detail);
      }

      list.appendChild(card);
    });
  }

  function openSuppressModal(finding) {
    state.pendingSuppressFinding = finding;
    $("suppress-reason-input").value = "";
    $("suppress-error").classList.add("is-hidden");
    $("suppress-modal-meta").textContent =
      finding.rule_id + " at " + finding.file + ":" + finding.line +
      " — keyed to SHA-256 fingerprint; modified code automatically re-alerts.";
    $("suppress-modal").classList.remove("is-hidden");
    $("suppress-reason-input").focus();
  }

  function closeSuppressModal() {
    state.pendingSuppressFinding = null;
    $("suppress-modal").classList.add("is-hidden");
  }

  async function submitSuppression(ev) {
    ev.preventDefault();
    var f = state.pendingSuppressFinding;
    if (!f) return;
    var reason = ($("suppress-reason-input").value || "").trim();
    var errEl = $("suppress-error");
    if (reason.length < 3) {
      errEl.textContent = "Please provide a reason of at least 3 characters.";
      errEl.classList.remove("is-hidden");
      return;
    }
    try {
      var res = await apiFetch("/api/suppressions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fingerprint: f.fingerprint,
          rule_id: f.rule_id,
          file_path: f.file,
          reason: reason,
          scan_id: state.currentScan ? state.currentScan.id : null,
        }),
      });
      closeSuppressModal();
      if (res && res.scan) {
        state.currentScan = res.scan;
        renderHeroAndKpis(res.scan);
      }
      await loadSuppressions();
      toast("Finding suppressed by fingerprint.", "success");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("is-hidden");
    }
  }

  async function removeSuppression(supId) {
    try {
      var q = state.currentScan && state.currentScan.id ? "?scan_id=" + state.currentScan.id : "";
      var res = await apiFetch("/api/suppressions/" + supId + q, { method: "DELETE" });
      if (res && res.scan) {
        state.currentScan = res.scan;
        renderHeroAndKpis(res.scan);
      }
      await loadSuppressions();
      toast("Suppression removed — finding restored.", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function loadSuppressions() {
    try {
      var data = await apiFetch("/api/suppressions");
      state.suppressions = data.suppressions || [];
      renderSuppressions();
    } catch (_err) {
      /* Ignore transient errors */
    }
  }

  function renderSuppressions() {
    var tbody = $("suppressions-tbody");
    clearNode(tbody);
    $("suppressions-count").textContent = state.suppressions.length + " active";
    if (state.suppressions.length === 0) {
      var empty = el("tr");
      empty.appendChild(el("td", { colspan: "5", className: "empty-cell" }, "No fingerprint suppressions saved."));
      tbody.appendChild(empty);
      return;
    }
    state.suppressions.forEach(function (s) {
      var tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, s.rule_id || ""));
      tr.appendChild(el("td", { className: "mono" }, s.file_path || ""));
      tr.appendChild(el("td", null, s.reason || ""));
      tr.appendChild(el("td", { className: "mono" }, (s.fingerprint || "").slice(0, 16) + "..."));
      var tdAct = el("td");
      var btn = el("button", { type: "button", className: "btn btn-sm btn-ghost" }, "Restore");
      btn.addEventListener("click", function () { removeSuppression(s.id); });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  function applyScanResult(scan, switchToFindings) {
    state.currentScan = scan;
    state.expandedFingerprints.clear();
    renderHeroAndKpis(scan);
    if (switchToFindings) {
      switchTab("findings");
    }
    loadHistory();
  }

  async function runDemoScan(demoId) {
    try {
      var scan = await apiFetch("/api/scan/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ demo_id: demoId, policy: getSelectedPolicy() }),
      });
      applyScanResult(scan, false);
      toast("Loaded " + demoId + " demo scan — " + scan.trust_score + "/100 (" + scan.verdict_label + ").", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function runFolderScan(ev) {
    ev.preventDefault();
    var p = ($("input-folder-path").value || "").trim();
    if (!p) {
      toast("Enter a local folder or .zip path first.", "error");
      return;
    }
    try {
      var scan = await apiFetch("/api/scan/folder", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: p, policy: getSelectedPolicy() }),
      });
      applyScanResult(scan, true);
      toast("Scanned " + scan.target_name + " (" + scan.trust_score + "/100).", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function runZipScan(ev) {
    ev.preventDefault();
    var fileInput = $("input-zip-file");
    if (!fileInput.files || fileInput.files.length === 0) {
      toast("Select a .zip archive to upload.", "error");
      return;
    }
    var fd = new FormData();
    fd.append("file", fileInput.files[0]);
    fd.append("policy", getSelectedPolicy());
    try {
      var scan = await apiFetch("/api/scan/zip", { method: "POST", body: fd });
      applyScanResult(scan, true);
      toast("Audited archive " + scan.target_name + " (" + scan.trust_score + "/100).", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function runBatchScan(ev) {
    ev.preventDefault();
    var input = $("input-batch-files");
    if (!input.files || input.files.length === 0) {
      toast("Choose one or more files for the batch queue.", "error");
      return;
    }
    var fd = new FormData();
    for (var i = 0; i < input.files.length; i++) {
      fd.append("files", input.files[i]);
    }
    fd.append("policy", getSelectedPolicy());
    try {
      var res = await apiFetch("/api/scan/batch", { method: "POST", body: fd });
      renderBatchResults(res);
      loadHistory();
      if (res.items && res.items.length > 0) {
        var first = await apiFetch("/api/scans/" + res.items[0].id);
        state.currentScan = first;
        renderHeroAndKpis(first);
      }
      toast("Batch complete: " + (res.items ? res.items.length : 0) + " item(s) audited.", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderBatchResults(res) {
    var card = $("batch-results-card");
    var tbody = $("batch-results-body");
    clearNode(tbody);
    card.classList.remove("is-hidden");
    $("batch-results-meta").textContent =
      "Batch " + (res.batch_id || "") + " · " +
      (res.items ? res.items.length : 0) + " passed · " +
      (res.errors ? res.errors.length : 0) + " rejected";

    (res.items || []).forEach(function (item) {
      var tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, item.target_name || ""));
      tr.appendChild(el("td", { className: "tabular" }, String(item.trust_score) + "/100"));
      var tdV = el("td");
      tdV.appendChild(el("span", { className: "verdict-badge verdict-" + item.verdict }, item.verdict_label));
      tr.appendChild(tdV);
      tr.appendChild(el("td", { className: "tabular" }, String(item.active_findings)));
      tr.appendChild(el("td", { className: "tabular" }, String(item.files_scanned)));
      var tdAct = el("td");
      var btn = el("button", { type: "button", className: "btn btn-sm btn-ghost" }, "Inspect");
      btn.addEventListener("click", async function () {
        var full = await apiFetch("/api/scans/" + item.id);
        applyScanResult(full, true);
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
    (res.errors || []).forEach(function (e) {
      var tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, e.file || ""));
      tr.appendChild(el("td", { colspan: "5", className: "form-error" }, "Rejected: " + (e.error || "")));
      tbody.appendChild(tr);
    });
  }

  async function runTextScan(ev) {
    if (ev && ev.preventDefault) ev.preventDefault();
    var text = $("input-raw-text").value || "";
    var filename = ($("input-text-filename").value || "SKILL.md").trim() || "SKILL.md";
    try {
      var scan = await apiFetch("/api/scan/text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: text, filename: filename, policy: getSelectedPolicy() }),
      });
      applyScanResult(scan, true);
      toast("Audited " + scan.target_name + " (" + scan.trust_score + "/100).", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  /* History, Sparkline & Diff */
  async function loadHistory() {
    try {
      var data = await apiFetch("/api/scans?limit=100");
      state.history = data.scans || [];
      state.trend = data.trend || [];
      renderHistory();
      renderSparkline();
      populateDiffSelects();
    } catch (_err) {
      /* Ignore transient errors */
    }
  }

  function renderSparkline() {
    var wrap = $("trend-sparkline-wrap");
    clearNode(wrap);
    $("trend-summary").textContent = state.history.length + " saved scan" + (state.history.length === 1 ? "" : "s");
    var pts = state.trend || [];
    if (pts.length === 0) {
      wrap.appendChild(el("p", { className: "empty-hint" }, "Save at least one scan to render the Trust Score trend line."));
      return;
    }

    var W = 760;
    var H = 140;
    var padX = 36;
    var padY = 16;
    var plotW = W - padX * 2;
    var plotH = H - padY * 2;
    var svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, class: "spark-svg", role: "img", "aria-label": "Trust score trend chart" });

    // Threshold guides at 80 and 45
    [80, 45].forEach(function (val) {
      var y = padY + plotH * (1 - val / 100);
      svg.appendChild(svgEl("line", { x1: padX, y1: y.toFixed(1), x2: W - padX, y2: y.toFixed(1), class: "spark-grid" }));
      var lbl = svgEl("text", { x: 4, y: (y + 3).toFixed(1), class: "spark-label" });
      lbl.textContent = String(val);
      svg.appendChild(lbl);
    });

    var coords = pts.map(function (p, i) {
      var x = pts.length === 1 ? padX + plotW / 2 : padX + (i / (pts.length - 1)) * plotW;
      var y = padY + plotH * (1 - Math.max(0, Math.min(100, Number(p.trust_score || 0))) / 100);
      return { x: x, y: y, p: p };
    });

    if (coords.length > 1) {
      var poly = coords.map(function (c) { return c.x.toFixed(1) + "," + c.y.toFixed(1); }).join(" ");
      svg.appendChild(svgEl("polyline", { points: poly, class: "spark-line" }));
    }

    coords.forEach(function (c) {
      var dot = svgEl("circle", {
        cx: c.x.toFixed(1),
        cy: c.y.toFixed(1),
        r: c.p.pinned_baseline ? "5.5" : "4",
        class: "spark-dot-" + (c.p.verdict || "review"),
      });
      var title = svgEl("title");
      title.textContent = "#" + c.p.id + " " + c.p.target_name + ": " + c.p.trust_score + "/100";
      dot.appendChild(title);
      svg.appendChild(dot);
    });

    wrap.appendChild(svg);
  }

  function populateDiffSelects() {
    var selA = $("diff-select-a");
    var selB = $("diff-select-b");
    var prevA = selA.value;
    var prevB = selB.value;
    clearNode(selA);
    clearNode(selB);

    state.history.forEach(function (s) {
      var label = "#" + s.id + " · " + s.target_name + " (" + s.trust_score + "/100)" + (s.pinned_baseline ? " [BASE]" : "");
      selA.appendChild(el("option", { value: String(s.id) }, label));
      selB.appendChild(el("option", { value: String(s.id) }, label));
    });

    var validIds = new Set(state.history.map(function (s) { return String(s.id); }));
    if (state.history.length >= 2) {
      if (prevA && prevB && prevA !== prevB && validIds.has(prevA) && validIds.has(prevB)) {
        selA.value = prevA;
        selB.value = prevB;
      } else {
        selA.value = String(state.history[1].id);
        selB.value = String(state.history[0].id);
      }
    } else if (state.history.length === 1) {
      selA.value = String(state.history[0].id);
      selB.value = String(state.history[0].id);
    }
  }

  function renderHistory() {
    var tbody = $("history-tbody");
    clearNode(tbody);
    if (state.history.length === 0) {
      var trE = el("tr");
      trE.appendChild(el("td", { colspan: "9", className: "empty-cell" }, "No scans recorded yet."));
      tbody.appendChild(trE);
      return;
    }

    state.history.forEach(function (s) {
      var tr = el("tr");
      tr.appendChild(el("td", { className: "mono tabular" }, "#" + s.id));
      var tdName = el("td");
      tdName.appendChild(el("strong", null, s.target_name || ""));
      if (s.pinned_baseline) {
        tdName.appendChild(document.createTextNode(" "));
        tdName.appendChild(el("span", { className: "badge badge-pin" }, "Baseline"));
      }
      tr.appendChild(tdName);
      tr.appendChild(el("td", null, s.source_type || ""));
      tr.appendChild(el("td", null, s.policy_profile || "balanced"));
      tr.appendChild(el("td", { className: "tabular" }, String(s.trust_score) + "/100"));
      var tdV = el("td");
      tdV.appendChild(el("span", { className: "verdict-badge verdict-" + s.verdict }, s.verdict_label));
      tr.appendChild(tdV);
      tr.appendChild(el("td", { className: "tabular" }, String(s.active_findings)));
      tr.appendChild(el("td", { className: "mono" }, (s.package_sha256 || "").slice(0, 10) + "..."));

      var tdAct = el("td");
      var grp = el("div", { className: "row-actions" });

      var openBtn = el("button", { type: "button", className: "btn btn-sm btn-ghost" }, "Open");
      openBtn.addEventListener("click", async function () {
        var full = await apiFetch("/api/scans/" + s.id);
        applyScanResult(full, true);
      });

      var pinBtn = el("button", { type: "button", className: "btn btn-sm btn-ghost" }, s.pinned_baseline ? "Unpin" : "Pin");
      pinBtn.addEventListener("click", async function () {
        await apiFetch("/api/scans/" + s.id + "/pin", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pinned: !s.pinned_baseline }),
        });
        toast(s.pinned_baseline ? "Baseline unpinned." : "Pinned #" + s.id + " as baseline.", "success");
        loadHistory();
      });

      var delBtn = el("button", { type: "button", className: "btn btn-sm btn-danger-ghost" }, "Delete");
      delBtn.addEventListener("click", async function () {
        await apiFetch("/api/scans/" + s.id, { method: "DELETE" });
        toast("Deleted scan #" + s.id, "success");
        loadHistory();
      });

      grp.appendChild(openBtn);
      grp.appendChild(pinBtn);
      grp.appendChild(delBtn);
      tdAct.appendChild(grp);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  async function runDiff() {
    var aId = $("diff-select-a").value;
    var bId = $("diff-select-b").value;
    if (!aId || !bId) {
      toast("Save at least two scans to compare.", "error");
      return;
    }
    try {
      var diff = await apiFetch("/api/diff?a=" + encodeURIComponent(aId) + "&b=" + encodeURIComponent(bId));
      renderDiffOutput(diff);
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderDiffOutput(diff) {
    var out = $("diff-output");
    clearNode(out);
    var sign = diff.score_delta > 0 ? "+" : "";
    var row = el("div", { className: "diff-summary-row" });
    row.appendChild(el("span", { className: "diff-pill" }, "Score Delta: " + sign + diff.score_delta));
    row.appendChild(el("span", { className: "diff-pill" }, "New: +" + diff.counts.added));
    row.appendChild(el("span", { className: "diff-pill" }, "Fixed: -" + diff.counts.removed));
    row.appendChild(el("span", { className: "diff-pill" }, "Persisting: " + diff.counts.persisting));
    var groups = diff.group_counts;
    if (groups) row.appendChild(el("span", { className: "diff-pill" }, "Groups +" + groups.added + " / -" + groups.removed));
    var md = diff.manifest_diff || {};
    row.appendChild(
      el(
        "span",
        { className: "diff-pill" },
        "Integrity Hash: " + (md.package_hash_changed ? "CHANGED" : "UNCHANGED")
      )
    );
    out.appendChild(row);

    if (md.files_added.length || md.files_removed.length || md.files_modified.length) {
      var mText =
        "Manifest delta — Added: " + (md.files_added.join(", ") || "none") +
        " | Removed: " + (md.files_removed.join(", ") || "none") +
        " | Modified SHA-256: " + (md.files_modified.join(", ") || "none");
      out.appendChild(el("p", { className: "meta-text mono" }, mText));
    }

    [["Newly Added Risky Patterns", diff.added, "sev-critical"], ["Fixed / Removed Patterns", diff.removed, "sev-low"]].forEach(function (pair) {
      var title = pair[0];
      var items = pair[1] || [];
      var badgeCls = pair[2];
      if (items.length === 0) return;
      out.appendChild(el("h3", { className: "section-title" }, title + " (" + items.length + ")"));
      items.forEach(function (f) {
        var box = el("div", { className: "rt-hit" });
        box.appendChild(el("span", { className: "badge " + badgeCls }, f.severity || "info"));
        box.appendChild(document.createTextNode(" " + f.rule_id + " · " + f.file + ":" + f.line + " — " + f.title));
        out.appendChild(box);
      });
    });

    if (diff.added.length === 0 && diff.removed.length === 0) {
      out.appendChild(el("p", { className: "empty-hint" }, "No finding differences between these two scans."));
    }
  }

  /* Rules Manager, Custom Rules & Live Tester */
  async function loadRules() {
    try {
      var data = await apiFetch("/api/rules");
      state.rulesData = data;
      renderCategoryToggles(data.categories || []);
      populateCustomRuleCategories(data.categories || []);
      renderCustomRules(data.custom_rules || []);
      renderBuiltinRules(data.builtin_rules || []);
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderCategoryToggles(cats) {
    var grid = $("category-toggles-grid");
    clearNode(grid);
    cats.forEach(function (c) {
      var tile = el("div", { className: "cat-tile" });
      var info = el("div");
      info.appendChild(el("h3", { className: "cat-tile-title" }, c.label));
      info.appendChild(el("p", { className: "cat-tile-sub" }, "Cap -" + c.cap + " pts · " + c.permission));
      var btn = el(
        "button",
        {
          type: "button",
          className: "toggle-btn " + (c.enabled ? "is-on" : "is-off"),
          "aria-pressed": c.enabled ? "true" : "false",
        },
        c.enabled ? "ON" : "OFF"
      );
      btn.addEventListener("click", async function () {
        await apiFetch("/api/rules/toggle", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ scope: "category", key: c.id, enabled: !c.enabled }),
        });
        toast(c.label + " " + (c.enabled ? "disabled" : "enabled") + ".", "success");
        loadRules();
      });
      tile.appendChild(info);
      tile.appendChild(btn);
      grid.appendChild(tile);
    });
  }

  function populateCustomRuleCategories(cats) {
    var sel = $("cr-category");
    var prev = sel.value;
    clearNode(sel);
    cats.forEach(function (c) {
      sel.appendChild(el("option", { value: c.id }, c.label));
    });
    if (prev) sel.value = prev;
  }

  function resetCustomRuleForm() {
    $("custom-rule-pk").value = "";
    $("custom-rule-form-title").textContent = "Add Custom Rule";
    $("btn-cancel-edit-rule").classList.add("is-hidden");
    $("form-custom-rule").reset();
  }

  function loadCustomRuleIntoForm(r) {
    $("custom-rule-pk").value = String(r.id);
    $("custom-rule-form-title").textContent = "Edit " + r.rule_id;
    $("btn-cancel-edit-rule").classList.remove("is-hidden");
    $("cr-title").value = r.title || "";
    $("cr-match-type").value = r.match_type || "literal";
    $("cr-severity").value = r.severity || "medium";
    $("cr-category").value = r.category || "prompt_injection";
    $("cr-permission").value = r.permission || "Prompt Injection";
    $("cr-case-sensitive").checked = !!r.case_sensitive;
    $("cr-pattern").value = r.pattern || "";
    $("cr-explanation").value = r.explanation || "";
    $("cr-remediation").value = r.remediation || "";
    $("cr-title").focus();
  }

  async function saveCustomRule(ev) {
    ev.preventDefault();
    var pk = $("custom-rule-pk").value;
    var payload = {
      title: $("cr-title").value,
      match_type: $("cr-match-type").value,
      severity: $("cr-severity").value,
      category: $("cr-category").value,
      permission: $("cr-permission").value,
      case_sensitive: $("cr-case-sensitive").checked,
      pattern: $("cr-pattern").value,
      explanation: $("cr-explanation").value,
      remediation: $("cr-remediation").value,
      enabled: true,
    };
    try {
      if (pk) {
        await apiFetch("/api/rules/custom/" + encodeURIComponent(pk), {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        toast("Custom rule updated.", "success");
      } else {
        await apiFetch("/api/rules/custom", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        toast("Custom rule created.", "success");
      }
      resetCustomRuleForm();
      loadRules();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderCustomRules(rules) {
    var tbody = $("custom-rules-tbody");
    clearNode(tbody);
    $("custom-rules-count").textContent = rules.length + " rule" + (rules.length === 1 ? "" : "s");
    if (rules.length === 0) {
      var trE = el("tr");
      trE.appendChild(el("td", { colspan: "6", className: "empty-cell" }, "No custom rules defined yet."));
      tbody.appendChild(trE);
      return;
    }
    rules.forEach(function (r) {
      var tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, r.rule_id));
      var tdS = el("td");
      tdS.appendChild(el("span", { className: "badge sev-" + r.severity }, r.severity));
      tr.appendChild(tdS);
      var tdT = el("td");
      tdT.appendChild(el("strong", null, r.title));
      tdT.appendChild(el("br"));
      tdT.appendChild(el("code", { className: "meta-text" }, r.pattern));
      tr.appendChild(tdT);
      tr.appendChild(el("td", null, r.match_type));
      tr.appendChild(el("td", null, r.enabled ? "Enabled" : "Disabled"));
      var tdA = el("td");
      var grp = el("div", { className: "row-actions" });
      var editBtn = el("button", { type: "button", className: "btn btn-sm btn-ghost" }, "Edit");
      editBtn.addEventListener("click", function () { loadCustomRuleIntoForm(r); });
      var togBtn = el("button", { type: "button", className: "btn btn-sm btn-ghost" }, r.enabled ? "Disable" : "Enable");
      togBtn.addEventListener("click", async function () {
        await apiFetch("/api/rules/custom/" + r.id, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ enabled: !r.enabled }),
        });
        loadRules();
      });
      var delBtn = el("button", { type: "button", className: "btn btn-sm btn-danger-ghost" }, "Delete");
      delBtn.addEventListener("click", async function () {
        await apiFetch("/api/rules/custom/" + r.id, { method: "DELETE" });
        toast("Deleted " + r.rule_id, "success");
        loadRules();
      });
      grp.appendChild(editBtn);
      grp.appendChild(togBtn);
      grp.appendChild(delBtn);
      tdA.appendChild(grp);
      tr.appendChild(tdA);
      tbody.appendChild(tr);
    });
  }

  function renderBuiltinRules(rules) {
    var tbody = $("builtin-rules-tbody");
    clearNode(tbody);
    var q = ($("rules-search").value || "").trim().toLowerCase();
    var filtered = rules.filter(function (r) {
      if (!q) return true;
      var hay = [r.rule_id, r.title, r.category_label, r.severity, r.permission, r.safer_alternative].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
    filtered.forEach(function (r) {
      var tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, r.rule_id));
      var tdS = el("td");
      tdS.appendChild(el("span", { className: "badge sev-" + r.severity }, r.severity));
      tr.appendChild(tdS);
      tr.appendChild(el("td", null, r.category_label));
      var tdT = el("td");
      tdT.appendChild(el("strong", null, r.title));
      tdT.appendChild(el("div", { className: "meta-text" }, r.safer_alternative || r.remediation || ""));
      tr.appendChild(tdT);
      tr.appendChild(el("td", null, r.engine));
      var tdTog = el("td");
      var btn = el(
        "button",
        {
          type: "button",
          className: "toggle-btn " + (r.enabled ? "is-on" : "is-off"),
          "aria-pressed": r.enabled ? "true" : "false",
        },
        r.enabled ? "ON" : "OFF"
      );
      btn.addEventListener("click", async function () {
        await apiFetch("/api/rules/toggle", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ scope: "rule", key: r.rule_id, enabled: !r.rule_enabled }),
        });
        loadRules();
      });
      tdTog.appendChild(btn);
      tr.appendChild(tdTog);
      tbody.appendChild(tr);
    });
  }

  async function runLiveRuleTest() {
    var pat = $("rt-pattern").value || $("cr-pattern").value || "";
    var mode = $("rt-match-type").value || $("cr-match-type").value || "literal";
    var sample = $("rt-sample").value || "";
    var statusEl = $("rt-status");
    var resultsEl = $("rt-results");
    clearNode(resultsEl);
    if (!pat.trim()) {
      statusEl.textContent = "Enter a pattern to test.";
      return;
    }
    try {
      var res = await apiFetch("/api/rules/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pattern: pat,
          match_type: mode,
          case_sensitive: $("cr-case-sensitive").checked,
          sample_text: sample,
        }),
      });
      statusEl.textContent = "Valid pattern · " + res.match_count + " match(es) found.";
      (res.matches || []).forEach(function (m) {
        resultsEl.appendChild(
          el("div", { className: "rt-hit mono" }, "Line " + m.line + " [" + m.start + ":" + m.end + "] → \"" + m.matched + "\"")
        );
      });
    } catch (err) {
      statusEl.textContent = "Rejected: " + err.message;
      resultsEl.appendChild(el("div", { className: "rt-hit form-error" }, err.message));
    }
  }

  function wireEvents() {
    state.csrfToken = readCsrf();

    document.querySelectorAll(".nav-tab").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchTab(btn.getAttribute("data-tab"));
      });
    });

    $("theme-toggle").addEventListener("click", function () {
      if (window.SkillGuardTheme) {
        window.SkillGuardTheme.toggle();
      }
    });

    document.querySelectorAll("[data-demo]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        runDemoScan(btn.getAttribute("data-demo"));
      });
    });

    document.querySelectorAll(".export-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        if (!state.currentScan || !state.currentScan.id) return;
        var fmt = btn.getAttribute("data-fmt");
        window.location.href = "/api/export/" + state.currentScan.id + "/" + encodeURIComponent(fmt);
      });
    });

    document.querySelectorAll("#permission-chips .perm-chip").forEach(function (chip) {
      chip.addEventListener("click", function () {
        var p = chip.getAttribute("data-perm");
        if (state.permissionFilter === p) {
          state.permissionFilter = "";
        } else {
          state.permissionFilter = p;
        }
        switchTab("findings");
        renderFindings();
      });
    });

    $("form-folder").addEventListener("submit", runFolderScan);
    $("form-zip").addEventListener("submit", runZipScan);
    $("form-batch").addEventListener("submit", runBatchScan);
    $("form-text").addEventListener("submit", runTextScan);
    $("btn-clear-text").addEventListener("click", function () {
      $("input-raw-text").value = "";
      $("input-raw-text").focus();
    });

    var zipInput = $("input-zip-file");
    var dropzone = $("zip-dropzone");
    zipInput.addEventListener("change", function () {
      $("zip-selected-label").textContent = zipInput.files.length > 0
        ? "Selected: " + zipInput.files[0].name
        : "Hardened against Zip Slip, symlinks & zip bombs (>100x ratio)";
    });
    ["dragenter", "dragover"].forEach(function (evName) {
      dropzone.addEventListener(evName, function (e) {
        e.preventDefault();
        dropzone.classList.add("is-dragover");
      });
    });
    ["dragleave", "drop"].forEach(function (evName) {
      dropzone.addEventListener(evName, function (e) {
        e.preventDefault();
        dropzone.classList.remove("is-dragover");
      });
    });
    dropzone.addEventListener("drop", function (e) {
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        zipInput.files = e.dataTransfer.files;
        $("zip-selected-label").textContent = "Selected: " + e.dataTransfer.files[0].name;
      }
    });

    // Finding Filters
    ["findings-search", "filter-severity", "filter-category", "filter-file"].forEach(function (id) {
      $(id).addEventListener("input", renderFindings);
      $(id).addEventListener("change", renderFindings);
    });
    document.querySelectorAll(".seg-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        document.querySelectorAll(".seg-btn").forEach(function (b) { b.classList.remove("is-active"); });
        btn.classList.add("is-active");
        state.statusFilter = btn.getAttribute("data-status") || "all";
        renderFindings();
      });
    });
    $("btn-reset-filters").addEventListener("click", function () {
      $("findings-search").value = "";
      $("filter-severity").value = "";
      $("filter-category").value = "";
      $("filter-file").value = "";
      state.permissionFilter = "";
      state.statusFilter = "all";
      document.querySelectorAll(".seg-btn").forEach(function (b) {
        b.classList.toggle("is-active", b.getAttribute("data-status") === "all");
      });
      renderFindings();
    });

    // History & Diff
    $("btn-run-diff").addEventListener("click", runDiff);
    $("btn-prune-history").addEventListener("click", async function () {
      try {
        var res = await apiFetch("/api/scans/prune", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ keep_latest: 20, preserve_pinned: true }),
        });
        toast("Pruned " + res.removed + " unpinned old scan(s).", "success");
        loadHistory();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Rules
    $("form-custom-rule").addEventListener("submit", saveCustomRule);
    $("btn-cancel-edit-rule").addEventListener("click", resetCustomRuleForm);
    $("btn-test-rule").addEventListener("click", runLiveRuleTest);
    $("rules-search").addEventListener("input", function () {
      if (state.rulesData) renderBuiltinRules(state.rulesData.builtin_rules || []);
    });

    // Suppression Modal
    $("form-suppress").addEventListener("submit", submitSuppression);
    $("suppress-modal-close").addEventListener("click", closeSuppressModal);
    $("suppress-modal-cancel").addEventListener("click", closeSuppressModal);
    $("suppress-modal").addEventListener("click", function (e) {
      if (e.target === $("suppress-modal")) closeSuppressModal();
    });

    // Keyboard Shortcuts: /, Escape, Ctrl+Enter
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") {
        if (!$("suppress-modal").classList.contains("is-hidden")) {
          closeSuppressModal();
        }
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
        e.preventDefault();
        if (state.activeTab === "scan") {
          var raw = ($("input-raw-text").value || "").trim();
          var folder = ($("input-folder-path").value || "").trim();
          if (raw) {
            runTextScan();
          } else if (folder) {
            $("form-folder").requestSubmit();
          } else {
            runDemoScan("malicious");
          }
        }
        return;
      }
      if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey) {
        var tag = (document.activeElement && document.activeElement.tagName) || "";
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
        e.preventDefault();
        if (state.activeTab === "rules") {
          $("rules-search").focus();
        } else {
          switchTab("findings");
          $("findings-search").focus();
        }
      }
    });
  }

  async function init() {
    wireEvents();
    try {
      var meta = await apiFetch("/api/meta");
      state.meta = meta;
      if (meta.csrf_token) state.csrfToken = meta.csrf_token;
    } catch (_err) {
      /* Ignore */
    }
    await Promise.all([loadHistory(), loadSuppressions()]);
    // If history already exists, load the latest scan automatically; otherwise leave ready state
    if (state.history.length > 0) {
      try {
        var latest = await apiFetch("/api/scans/" + state.history[0].id);
        state.currentScan = latest;
        renderHeroAndKpis(latest);
      } catch (_err) {
        /* Ignore */
      }
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();

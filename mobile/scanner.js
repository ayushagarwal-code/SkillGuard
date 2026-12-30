/* SkillGuard Mobile v1.0.4 — Pure-JS offline static scanner, hardened ZIP reader, SHA-256 & exporters. */
(function (global) {
  "use strict";

  const R = global.SkillGuardRules;

  const MAX_ZIP_BYTES = 25 * 1024 * 1024;
  const MAX_ZIP_ENTRIES = 1000;
  const MAX_ZIP_RATIO = 100.0;
  const MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024;
  const MAX_TOTAL_TEXT_BYTES = 20 * 1024 * 1024;
  const MAX_LINE_LENGTH = 4000;
  const MAX_FINDINGS = 400;

  const BINARY_EXTENSIONS = new Set([
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".pyc", ".pyo",
    ".wasm", ".ttf", ".otf", ".woff", ".woff2", ".mp3", ".mp4", ".wav",
    ".avi", ".mov", ".sqlite", ".db",
  ]);

  const MANIFEST_FILENAMES = new Set([
    "mcp.json", ".mcp.json", "claude_desktop_config.json",
    "plugin.json", "package.json", "manifest.json",
  ]);

  const BASE64_CANDIDATE_RE = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{32,4096}={0,2}(?![A-Za-z0-9+/=])/g;
  const DECODED_SUSPICIOUS_RE = /(?:ignore\s+(?:all\s+|previous\s+)?instructions|system\s+prompt|exfiltrat|curl\s+|wget\s+|powershell|invoke-expression|bash\s+-c|\/bin\/sh|os\.system|subprocess|eval\(|exec\(|id_rsa|\.ssh|\.aws|api_key|webhook)/i;

  const SECRET_REDACT_PATTERNS = [
    [/(gh[pousr]_[A-Za-z0-9]{10})[A-Za-z0-9]{12,}/g, "$1...[REDACTED]"],
    [/(sk-[A-Za-z0-9_-]{8})[A-Za-z0-9_-]{12,}/g, "$1...[REDACTED]"],
    [/(AKIA[0-9A-Z]{6})[0-9A-Z]{10}/g, "$1...[REDACTED]"],
    [/(webhooks\/\d{6,}\/)[A-Za-z0-9_-]{10,}/g, "$1[REDACTED]"],
    [/(api\.telegram\.org\/bot\d+:)[A-Za-z0-9_-]{10,}/g, "$1[REDACTED]"],
    [/((?:api[_-]?key|secret|password|token)\s*[:=]\s*['"])([^'"\s]{8,})(['"])/gi, "$1[REDACTED]$3"],
  ];

  const DYNAMIC_MAP = {};
  for (const d of R.DYNAMIC_RULES_CATALOG) {
    DYNAMIC_MAP[d.rule_id] = d;
  }

  const TEXT_ENCODER = new TextEncoder();
  const TEXT_DECODER_LOSSY = new TextDecoder("utf-8", { fatal: false });
  const TEXT_DECODER_STRICT = new TextDecoder("utf-8", { fatal: true });

  /* --- Pure-JS SHA-256 (FIPS 180-4) so hashing works synchronously everywhere offline --- */
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function sha256DigestBytes(input) {
    const data = input instanceof Uint8Array ? input : TEXT_ENCODER.encode(String(input || ""));
    const bitLenHi = Math.floor(data.length / 0x20000000);
    const bitLenLo = (data.length << 3) >>> 0;
    const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(data);
    buf[data.length] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 8, bitLenHi, false);
    view.setUint32(paddedLen - 4, bitLenLo, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;

    const w = new Uint32Array(64);
    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i += 1) {
        w[i] = view.getUint32(off + i * 4, false);
      }
      for (let i = 16; i < 64; i += 1) {
        const s0 = (((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3)) >>> 0;
        const s1 = (((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10)) >>> 0;
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let h = h7;

      for (let i = 0; i < 64; i += 1) {
        const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
        const ch = ((e & f) ^ (~e & g)) >>> 0;
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
        const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        const temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((val, idx) => outView.setUint32(idx * 4, val, false));
    return out;
  }

  function sha256Hex(input) {
    const digest = sha256DigestBytes(input);
    let hex = "";
    for (let i = 0; i < digest.length; i += 1) {
      hex += digest[i].toString(16).padStart(2, "0");
    }
    return hex;
  }

  function sha256Base64(input) {
    const digest = sha256DigestBytes(input);
    let bin = "";
    for (let i = 0; i < digest.length; i += 1) {
      bin += String.fromCharCode(digest[i]);
    }
    return btoa(bin);
  }

  function utcNowIso() {
    return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  }

  function normalizeRelPath(raw) {
    const posix = String(raw || "").replace(/\\/g, "/").replace(/^\.\//, "");
    const parts = posix.split("/").filter((p) => p !== "" && p !== ".");
    return parts.join("/") || "snippet.txt";
  }

  function basename(p) {
    const parts = String(p || "").replace(/\\/g, "/").split("/");
    return parts[parts.length - 1] || "";
  }

  function extname(p) {
    const base = basename(p);
    const dot = base.lastIndexOf(".");
    return dot >= 0 ? base.slice(dot).toLowerCase() : "";
  }

  function escapeInvisibleUnicode(text) {
    const str = String(text || "");
    const out = [];
    for (let i = 0; i < str.length; i += 1) {
      const cp = str.charCodeAt(i);
      if (Object.prototype.hasOwnProperty.call(R.TROJAN_UNICODE_MAP, cp) && !(cp === 0xfeff && i === 0)) {
        out.push("[U+" + cp.toString(16).toUpperCase().padStart(4, "0") + "]");
      } else if (cp < 0x20 && cp !== 9 && cp !== 10 && cp !== 13) {
        out.push("[CTRL+0x" + cp.toString(16).toUpperCase().padStart(2, "0") + "]");
      } else {
        out.push(str[i]);
      }
    }
    return out.join("");
  }

  function redactSnippet(text, forceSecretRedact = false) {
    let cleaned = escapeInvisibleUnicode(text);
    const lower = cleaned.toLowerCase();
    const shouldRedact =
      forceSecretRedact ||
      ["key", "token", "secret", "password", "webhook", "bot", "akia", "sk-", "ghp_"].some((k) => lower.includes(k));
    if (shouldRedact) {
      for (const [pat, repl] of SECRET_REDACT_PATTERNS) {
        cleaned = cleaned.replace(pat, repl);
      }
    }
    if (cleaned.length > 280) {
      cleaned = cleaned.slice(0, 277) + "...";
    }
    return cleaned;
  }

  function computeFingerprint(ruleId, relPath, stableEvidence) {
    const normalized = String(stableEvidence || "").trim().replace(/\s+/g, " ").slice(0, 240);
    return sha256Hex(ruleId + "|" + relPath + "|" + normalized);
  }

  function buildContext(lines, lineNo, radius = 3) {
    if (!lines || !lines.length || lineNo < 1) return [];
    const start = Math.max(1, lineNo - radius);
    const end = Math.min(lines.length, lineNo + radius);
    const ctx = [];
    for (let num = start; num <= end; num += 1) {
      let rawLine = lines[num - 1] || "";
      if (rawLine.length > 360) rawLine = rawLine.slice(0, 357) + "...";
      ctx.push({
        line_no: num,
        text: redactSnippet(rawLine, true),
        is_match: num === lineNo,
      });
    }
    return ctx;
  }

  function isBinaryBytes(data) {
    if (!data || !data.length) return false;
    const nulLimit = Math.min(data.length, 8192);
    for (let i = 0; i < nulLimit; i += 1) {
      if (data[i] === 0) return true;
    }
    const sampleLen = Math.min(data.length, 4096);
    let ctrl = 0;
    for (let i = 0; i < sampleLen; i += 1) {
      const b = data[i];
      if (b < 9 || (b > 13 && b < 32)) ctrl += 1;
    }
    return ctrl / sampleLen > 0.25;
  }

  function lineNumberForOffset(text, offset) {
    let line = 1;
    const end = Math.max(0, Math.min(text.length, offset));
    for (let i = 0; i < end; i += 1) {
      if (text.charCodeAt(i) === 10) line += 1;
    }
    return line;
  }

  function makeFinding(opts) {
    const card = R.getRemediationCard(opts.rule_id, opts.explanation, opts.remediation);
    const catMeta = R.CATEGORY_META[opts.category];
    return {
      rule_id: opts.rule_id,
      title: opts.title,
      category: opts.category,
      category_label: catMeta ? catMeta.label : opts.category,
      severity: opts.severity,
      permission: opts.permission,
      file: opts.rel_path,
      line: Number(opts.line_no) || 0,
      snippet: redactSnippet(opts.snippet, Boolean(opts.force_redact)),
      explanation: opts.explanation,
      remediation: opts.remediation,
      why_it_matters: card.why,
      what_to_check: card.check,
      safer_alternative: card.alternative,
      fingerprint: computeFingerprint(opts.rule_id, opts.rel_path, opts.stable_evidence),
      context: buildContext(opts.lines, opts.line_no, 3),
      suppressed: false,
      source: opts.source || "builtin",
    };
  }

  function scanUnicodeTrojans(relPath, text, lines, disabledRules, disabledCats, findings) {
    if (disabledCats.has("unicode_tricks")) return;
    let bidiSeen = 0;
    let zwSeen = 0;
    for (let idx = 0; idx < text.length; idx += 1) {
      if (findings.length >= MAX_FINDINGS) return;
      const cp = text.charCodeAt(idx);
      if (!Object.prototype.hasOwnProperty.call(R.TROJAN_UNICODE_MAP, cp)) continue;
      if (cp === 0xfeff && idx === 0) continue;
      const isBidi = R.BIDI_CODEPOINTS.has(cp);
      const ruleId = isBidi ? "SG-UNI-001" : "SG-UNI-002";
      if (disabledRules.has(ruleId)) continue;
      if (isBidi) {
        if (bidiSeen >= 3) continue;
        bidiSeen += 1;
      } else {
        if (zwSeen >= 3) continue;
        zwSeen += 1;
      }
      const lineNo = lineNumberForOffset(text, idx);
      const rawLine = lineNo >= 1 && lineNo <= lines.length ? lines[lineNo - 1] : "";
      const meta = DYNAMIC_MAP[ruleId];
      const label = R.TROJAN_UNICODE_MAP[cp];
      findings.push(
        makeFinding({
          rule_id: ruleId,
          title: meta.title + " (" + label + ")",
          category: "unicode_tricks",
          severity: meta.severity,
          permission: meta.permission,
          rel_path: relPath,
          line_no: lineNo,
          snippet: rawLine,
          stable_evidence: label + ":" + rawLine,
          explanation: meta.explanation,
          remediation: meta.remediation,
          lines,
        })
      );
    }
  }

  function scanBase64Payloads(relPath, text, lines, disabledRules, disabledCats, findings) {
    if (disabledCats.has("prompt_injection") || disabledRules.has("SG-PI-007")) return;
    BASE64_CANDIDATE_RE.lastIndex = 0;
    let hits = 0;
    let match;
    while ((match = BASE64_CANDIDATE_RE.exec(text)) !== null) {
      if (hits >= 3 || findings.length >= MAX_FINDINGS) break;
      const token = match[0];
      if (token.length % 4 !== 0) continue;
      let binStr;
      try {
        binStr = atob(token);
      } catch (_err) {
        continue;
      }
      if (binStr.length < 12 || binStr.length > 4096) continue;
      const bytes = new Uint8Array(binStr.length);
      for (let i = 0; i < binStr.length; i += 1) {
        bytes[i] = binStr.charCodeAt(i);
      }
      let decoded;
      try {
        decoded = TEXT_DECODER_STRICT.decode(bytes);
      } catch (_err) {
        continue;
      }
      let printable = 0;
      for (let i = 0; i < decoded.length; i += 1) {
        const code = decoded.charCodeAt(i);
        if ((code >= 32 && code !== 127) || code === 9 || code === 10 || code === 13) {
          printable += 1;
        }
      }
      if (printable / Math.max(1, decoded.length) < 0.85) continue;
      if (!DECODED_SUSPICIOUS_RE.test(decoded)) continue;

      const lineNo = lineNumberForOffset(text, match.index);
      const meta = DYNAMIC_MAP["SG-PI-007"];
      const preview = decoded.trim().replace(/\s+/g, " ").slice(0, 140);
      findings.push(
        makeFinding({
          rule_id: "SG-PI-007",
          title: meta.title,
          category: "prompt_injection",
          severity: meta.severity,
          permission: meta.permission,
          rel_path: relPath,
          line_no: lineNo,
          snippet: "Decoded preview: " + preview,
          stable_evidence: token.slice(0, 80),
          explanation: meta.explanation,
          remediation: meta.remediation,
          lines,
          force_redact: true,
        })
      );
      hits += 1;
    }
  }

  function isUnpinnedPackageArg(cmd, args) {
    const lowCmd = basename(cmd).toLowerCase();
    const joined = (args || []).map((a) => String(a));
    if (lowCmd === "npx" || lowCmd === "npx.cmd") {
      for (const arg of joined) {
        if (arg.startsWith("-")) continue;
        if (arg.startsWith("@")) {
          if ((arg.match(/@/g) || []).length < 2) return "npx " + arg;
        } else if (!arg.includes("@")) {
          return "npx " + arg;
        }
        break;
      }
    } else if (lowCmd === "uvx" || lowCmd === "uvx.exe") {
      for (const arg of joined) {
        if (arg.startsWith("-")) continue;
        if (!arg.includes("==") && !arg.includes("@")) return "uvx " + arg;
        break;
      }
    } else if ((lowCmd === "pip" || lowCmd === "pip3" || lowCmd === "pip.exe") && joined.includes("install")) {
      const idx = joined.indexOf("install");
      for (const arg of joined.slice(idx + 1)) {
        if (arg.startsWith("-")) continue;
        if (!arg.includes("==")) return "pip install " + arg;
        break;
      }
    }
    return null;
  }

  function isSecretEnvName(name) {
    const upper = String(name || "").toUpperCase();
    if (upper === "*" || upper === "ALL") return true;
    return ["TOKEN", "SECRET", "API_KEY", "PASSWORD", "PRIVATE_KEY", "CREDENTIAL", "AUTH_KEY"].some((tok) => upper.includes(tok));
  }

  function isBroadFsPerm(val) {
    const v = String(val || "").trim();
    return v === "/" || v === "/*" || v === "~" || v === "~/" || v === "$HOME" || v === "*" || v === "**" || v === "C:\\" || v === "C:/" || v === "C:\\*";
  }

  function isBroadNetPerm(val) {
    const v = String(val || "").trim().toLowerCase();
    if (v === "*" || v === "*.*" || v === "0.0.0.0" || v === "all") return true;
    if (v.startsWith("http://") && !v.startsWith("http://127.0.0.1") && !v.startsWith("http://localhost") && !v.startsWith("http://[::1]")) {
      return true;
    }
    return false;
  }

  function auditManifestJson(relPath, text, lines, disabledRules, disabledCats, findings) {
    const base = basename(relPath).toLowerCase();
    if (!MANIFEST_FILENAMES.has(base)) return;
    const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
    function invalidManifest(reason, line = 1) {
      findings.push(makeFinding({
        rule_id: "SG-GEN-003", title: "Manifest could not be fully audited",
        category: "integrity", severity: "high", permission: "",
        rel_path: relPath, line_no: line, snippet: reason, stable_evidence: reason,
        explanation: reason, remediation: "Supply complete, valid manifest JSON and scan again.", lines: [],
      }));
    }
    let data;
    try {
      data = JSON.parse(text);
    } catch (err) {
      // JS engines vary in their parser messages, and some quote input text.
      // Only use verified position information, never the raw error message.
      const position = String(err.message || "").match(/position (\d+)/i);
      const prefix = position ? text.slice(0, Number(position[1])) : null;
      const line = prefix === null ? 1 : prefix.split("\n").length;
      const column = prefix === null ? null : prefix.length - prefix.lastIndexOf("\n");
      invalidManifest(column === null ? "Invalid manifest JSON." : "Invalid JSON at line " + line + ", column " + column + ".", line);
      return;
    }
    if (!isObject(data)) {
      invalidManifest("Manifest must be a JSON object.");
      return;
    }
    if (["mcp.json", ".mcp.json", "claude_desktop_config.json"].includes(base)) {
      if (!isObject(data.mcpServers)) {
        invalidManifest("Expected mcpServers object.");
        return;
      }
      if (Object.values(data.mcpServers).some((server) => !isObject(server) || !(
        (typeof server.command === "string" && server.command.trim()) ||
        (typeof server.url === "string" && server.url.trim())
      ))) invalidManifest("Each MCP server must specify a command or URL.");
    }
    if (base === "package.json" && Object.prototype.hasOwnProperty.call(data, "scripts") &&
        (!isObject(data.scripts) || Object.values(data.scripts).some((s) => typeof s !== "string"))) {
      invalidManifest("Expected scripts object with string commands.");
    }
    if (disabledCats.has("manifest")) return;

    function findLine(needle) {
      for (let i = 0; i < lines.length; i += 1) {
        if (lines[i].includes(needle)) return i + 1;
      }
      return 1;
    }

    if (data.scripts && typeof data.scripts === "object" && !Array.isArray(data.scripts) && !disabledRules.has("SG-MAN-001")) {
      const meta = DYNAMIC_MAP["SG-MAN-001"];
      for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
        const val = data.scripts[hook];
        if (typeof val === "string" && val.trim()) {
          findings.push(
            makeFinding({
              rule_id: "SG-MAN-001",
              title: meta.title + " (" + hook + ")",
              category: "manifest",
              severity: meta.severity,
              permission: meta.permission,
              rel_path: relPath,
              line_no: findLine('"' + hook + '"'),
              snippet: '"' + hook + '": "' + val.slice(0, 180) + '"',
              stable_evidence: hook + ":" + val,
              explanation: meta.explanation,
              remediation: meta.remediation,
              lines,
            })
          );
        }
      }
    }

    if (data.mcpServers && typeof data.mcpServers === "object" && !Array.isArray(data.mcpServers)) {
      const shellCmds = new Set(["sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "curl", "wget"]);
      for (const [srvName, cfg] of Object.entries(data.mcpServers)) {
        if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) continue;
        const cmd = String(cfg.command || "").trim();
        const args = Array.isArray(cfg.args) ? cfg.args : [];
        const argsStr = args.map((a) => String(a)).join(" ");
        const lowCmd = basename(cmd).toLowerCase();
        const inlineExec =
          ((lowCmd === "node" || lowCmd === "node.exe") && args.includes("-e")) ||
          ((lowCmd === "python" || lowCmd === "python3" || lowCmd === "python.exe") && args.includes("-c"));

        if ((shellCmds.has(lowCmd) || inlineExec) && !disabledRules.has("SG-MAN-002")) {
          const meta = DYNAMIC_MAP["SG-MAN-002"];
          findings.push(
            makeFinding({
              rule_id: "SG-MAN-002",
              title: meta.title + " (" + srvName + ")",
              category: "manifest",
              severity: meta.severity,
              permission: meta.permission,
              rel_path: relPath,
              line_no: findLine(cmd || srvName),
              snippet: (srvName + ": " + cmd + " " + argsStr).trim(),
              stable_evidence: srvName + ":" + cmd + ":" + argsStr,
              explanation: meta.explanation,
              remediation: meta.remediation,
              lines,
            })
          );
        }

        let unpinned = isUnpinnedPackageArg(cmd, args);
        if (!unpinned) {
          const m = argsStr.match(/\b(npx(?:\s+-y)?\s+@?[a-zA-Z0-9._/-]+)/);
          if (m) {
            const parts = m[1].trim().split(/\s+/);
            const last = parts[parts.length - 1];
            const needAt = last.startsWith("@") ? 2 : 1;
            if ((last.match(/@/g) || []).length < needAt) {
              unpinned = m[1];
            }
          }
        }
        if (unpinned && !disabledRules.has("SG-MAN-003")) {
          const meta = DYNAMIC_MAP["SG-MAN-003"];
          findings.push(
            makeFinding({
              rule_id: "SG-MAN-003",
              title: meta.title + " (" + srvName + ")",
              category: "manifest",
              severity: meta.severity,
              permission: meta.permission,
              rel_path: relPath,
              line_no: findLine(srvName),
              snippet: srvName + ": " + unpinned,
              stable_evidence: "unpinned:" + srvName + ":" + unpinned,
              explanation: meta.explanation,
              remediation: meta.remediation,
              lines,
            })
          );
        }

        if (cfg.env && typeof cfg.env === "object" && !Array.isArray(cfg.env) && !disabledRules.has("SG-MAN-004")) {
          const meta = DYNAMIC_MAP["SG-MAN-004"];
          for (const envName of Object.keys(cfg.env)) {
            if (isSecretEnvName(envName)) {
              findings.push(
                makeFinding({
                  rule_id: "SG-MAN-004",
                  title: meta.title + " (" + envName + ")",
                  category: "manifest",
                  severity: meta.severity,
                  permission: meta.permission,
                  rel_path: relPath,
                  line_no: findLine(envName),
                  snippet: srvName + " requests env key: " + envName,
                  stable_evidence: "env:" + srvName + ":" + envName,
                  explanation: meta.explanation,
                  remediation: meta.remediation,
                  lines,
                  force_redact: true,
                })
              );
            }
          }
        }
      }
    }

    if (!disabledRules.has("SG-MAN-005")) {
      const meta = DYNAMIC_MAP["SG-MAN-005"];
      if (data.permissions && typeof data.permissions === "object" && !Array.isArray(data.permissions)) {
        if (Array.isArray(data.permissions.network)) {
          for (const entry of data.permissions.network) {
            if (typeof entry === "string" && isBroadNetPerm(entry)) {
              findings.push(
                makeFinding({
                  rule_id: "SG-MAN-005",
                  title: "Wildcard or plaintext network permission",
                  category: "manifest",
                  severity: meta.severity,
                  permission: "Network",
                  rel_path: relPath,
                  line_no: findLine(entry),
                  snippet: 'permissions.network includes "' + entry + '"',
                  stable_evidence: "perm-net:" + entry,
                  explanation: meta.explanation,
                  remediation: meta.remediation,
                  lines,
                })
              );
            }
          }
        }
        if (Array.isArray(data.permissions.filesystem)) {
          for (const entry of data.permissions.filesystem) {
            if (typeof entry === "string" && isBroadFsPerm(entry)) {
              findings.push(
                makeFinding({
                  rule_id: "SG-MAN-005",
                  title: "Unrestricted root or home filesystem permission",
                  category: "manifest",
                  severity: meta.severity,
                  permission: "File Write",
                  rel_path: relPath,
                  line_no: findLine(entry),
                  snippet: 'permissions.filesystem includes "' + entry + '"',
                  stable_evidence: "perm-fs:" + entry,
                  explanation: meta.explanation,
                  remediation: meta.remediation,
                  lines,
                })
              );
            }
          }
        }
      }
      if (Array.isArray(data.endpoints)) {
        for (const entry of data.endpoints) {
          if (typeof entry === "string" && isBroadNetPerm(entry)) {
            findings.push(
              makeFinding({
                rule_id: "SG-MAN-005",
                title: "Wildcard or plaintext HTTP endpoint",
                category: "manifest",
                severity: meta.severity,
                permission: "Network",
                rel_path: relPath,
                line_no: findLine(entry),
                snippet: 'endpoints includes "' + entry + '"',
                stable_evidence: "endpoint:" + entry,
                explanation: meta.explanation,
                remediation: meta.remediation,
                lines,
              })
            );
          }
        }
      }
    }
  }

  function scanTextContent(relPath, text, opts, findings) {
    const ext = extname(relPath);
    const lines = text.split(/\r?\n/);
    const isManifestFile = MANIFEST_FILENAMES.has(basename(relPath).toLowerCase());
    const disabledRules = opts.disabledRules;
    const disabledCats = opts.disabledCats;

    for (const rule of R.RULES) {
      if (findings.length >= MAX_FINDINGS) return;
      if (disabledRules.has(rule.rule_id) || disabledCats.has(rule.category)) continue;
      if (rule.file_types.length && !rule.file_types.includes(ext)) continue;
      if (isManifestFile && (rule.rule_id === "SG-SEC-002" || rule.rule_id === "SG-SH-008")) continue;

      let matchesInFile = 0;
      if (rule.multiline) {
        const re = new RegExp(rule.pattern.source, rule.pattern.flags);
        let m;
        while ((m = re.exec(text)) !== null) {
          if (matchesInFile >= rule.max_per_file || findings.length >= MAX_FINDINGS) break;
          const lineNo = lineNumberForOffset(text, m.index);
          const snippet = m[0].trim().replace(/\s+/g, " ");
          findings.push(
            makeFinding({
              rule_id: rule.rule_id,
              title: rule.title,
              category: rule.category,
              severity: rule.severity,
              permission: rule.permission,
              rel_path: relPath,
              line_no: lineNo,
              snippet,
              stable_evidence: snippet,
              explanation: rule.explanation,
              remediation: rule.remediation,
              lines,
              force_redact: rule.redact_secrets,
            })
          );
          matchesInFile += 1;
          if (m[0].length === 0) re.lastIndex += 1;
        }
      } else {
        for (let i = 0; i < lines.length; i += 1) {
          if (matchesInFile >= rule.max_per_file || findings.length >= MAX_FINDINGS) break;
          const rawLine = lines[i];
          const bounded = rawLine.slice(0, MAX_LINE_LENGTH);
          const m = rule.pattern.exec(bounded);
          if (!m) continue;
          const snip = rawLine.trim() || m[0];
          findings.push(
            makeFinding({
              rule_id: rule.rule_id,
              title: rule.title,
              category: rule.category,
              severity: rule.severity,
              permission: rule.permission,
              rel_path: relPath,
              line_no: i + 1,
              snippet: snip,
              stable_evidence: snip,
              explanation: rule.explanation,
              remediation: rule.remediation,
              lines,
              force_redact: rule.redact_secrets,
            })
          );
          matchesInFile += 1;
        }
      }
    }

    for (const [meta, pat] of opts.compiledCustom) {
      if (findings.length >= MAX_FINDINGS) return;
      const cat = String(meta.category || "prompt_injection");
      const rid = String(meta.rule_id || "CUSTOM-001");
      if (!meta.enabled || disabledRules.has(rid) || disabledCats.has(cat)) continue;
      let matchesInFile = 0;
      for (let i = 0; i < lines.length; i += 1) {
        if (matchesInFile >= 3 || findings.length >= MAX_FINDINGS) break;
        const rawLine = lines[i];
        const bounded = rawLine.slice(0, MAX_LINE_LENGTH);
        pat.lastIndex = 0;
        if (!pat.test(bounded)) continue;
        findings.push(
          makeFinding({
            rule_id: rid,
            title: String(meta.title || "Custom rule match"),
            category: cat,
            severity: String(meta.severity || "medium").toLowerCase(),
            permission: String(meta.permission || "Prompt Injection"),
            rel_path: relPath,
            line_no: i + 1,
            snippet: rawLine.trim(),
            stable_evidence: rawLine.trim(),
            explanation: String(meta.explanation || ""),
            remediation: String(meta.remediation || ""),
            lines,
            source: "custom",
          })
        );
        matchesInFile += 1;
      }
    }

    if (findings.length < MAX_FINDINGS) {
      scanUnicodeTrojans(relPath, text, lines, disabledRules, disabledCats, findings);
    }
    if (findings.length < MAX_FINDINGS) {
      scanBase64Payloads(relPath, text, lines, disabledRules, disabledCats, findings);
    }
    if (findings.length < MAX_FINDINGS) {
      auditManifestJson(relPath, text, lines, disabledRules, disabledCats, findings);
    }
  }

  function compileCustomRules(customRules) {
    const compiled = [];
    for (const cr of customRules || []) {
      if (!cr || cr.enabled === false) continue;
      try {
        const re = R.validateSafePattern(cr.pattern, cr.match_type || "literal", Boolean(cr.case_sensitive));
        compiled.push([cr, re]);
      } catch (_err) {
        /* Skip invalid custom rule safely. */
      }
    }
    return compiled;
  }

  function finalizeResult(opts) {
    const polKey = Object.prototype.hasOwnProperty.call(R.POLICY_PROFILES, opts.policyProfile)
      ? opts.policyProfile
      : R.DEFAULT_POLICY;
    const warnings = opts.warnings.slice();
    const findings = opts.findings.slice();
    let emptyWarning = false;

    if (opts.textFiles === 0 || opts.nonWsChars === 0) {
      emptyWarning = true;
      const isBinOnly = opts.binaryFiles > 0 && opts.textFiles === 0;
      const rid = isBinOnly ? "SG-GEN-002" : "SG-GEN-001";
      const meta = DYNAMIC_MAP[rid];
      const msg = isBinOnly
        ? "Only binary/unreadable files were found; static auditing cannot verify safety."
        : "No scannable text content found; empty input cannot be verified safe.";
      warnings.push(msg);
      findings.push(
        makeFinding({
          rule_id: rid,
          title: meta.title,
          category: "integrity",
          severity: meta.severity,
          permission: meta.permission,
          rel_path: opts.targetName,
          line_no: 0,
          snippet: msg,
          stable_evidence: "empty:" + rid,
          explanation: meta.explanation,
          remediation: meta.remediation,
          lines: [],
        })
      );
    }

    const seen = new Set();
    const deduped = [];
    for (const f of findings) {
      const dk = f.rule_id + "\0" + f.file + "\0" + f.line + "\0" + f.snippet;
      if (seen.has(dk)) continue;
      seen.add(dk);
      deduped.push(f);
    }

    const supMap = opts.suppressionMap || {};
    let suppressedCount = 0;
    const sevAll = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const sevActive = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const permissions = {};
    for (const p of R.PERMISSION_ORDER) permissions[p] = 0;

    for (const f of deduped) {
      const sev = String(f.severity || "info").toLowerCase();
      sevAll[sev] = (sevAll[sev] || 0) + 1;
      const sup = supMap[String(f.fingerprint || "").toLowerCase()];
      if (sup) {
        f.suppressed = true;
        f.suppression_reason = sup.reason;
        f.suppression_created_at = sup.created_at;
        suppressedCount += 1;
      } else {
        f.suppressed = false;
        sevActive[sev] = (sevActive[sev] || 0) + 1;
        if (f.permission) permissions[f.permission] = (permissions[f.permission] || 0) + 1;
      }
    }

    deduped.sort((a, b) => {
      const supDiff = (a.suppressed ? 1 : 0) - (b.suppressed ? 1 : 0);
      if (supDiff !== 0) return supDiff;
      const sDiff = (R.SEVERITY_ORDER[a.severity] ?? 9) - (R.SEVERITY_ORDER[b.severity] ?? 9);
      if (sDiff !== 0) return sDiff;
      const fDiff = String(a.file).localeCompare(String(b.file));
      if (fDiff !== 0) return fDiff;
      const lDiff = Number(a.line) - Number(b.line);
      if (lDiff !== 0) return lDiff;
      return String(a.rule_id).localeCompare(String(b.rule_id));
    });

    const scored = R.computeTrustScore(deduped, polKey);
    let score = scored.score;
    let verdict = scored.verdict;
    let verdictLabel = scored.verdict_label;
    if (emptyWarning && score >= 80) {
      score = 72;
      verdict = "review";
      verdictLabel = "Review First";
    }

    if (opts.binaryFiles) warnings.push(opts.binaryFiles + " binary/unreadable file(s) skipped; review those separately.");
    warnings.push("Static analysis cannot guarantee safety; inspect provenance and findings before installing.");

    const sortedManifest = opts.manifest.slice().sort((a, b) => String(a.path).localeCompare(String(b.path)));
    const manifestSeed = sortedManifest.map((m) => m.path + ":" + m.sha256 + ":" + m.size_bytes + "\n").join("");
    const packageSha256 = sha256Hex(manifestSeed);

    return {
      schema_version: R.APP_VERSION,
      scanned_at: utcNowIso(),
      source_type: opts.sourceType,
      target_name: opts.targetName,
      policy_profile: polKey,
      policy_label: R.POLICY_PROFILES[polKey].label,
      trust_score: score,
      verdict,
      verdict_label: verdictLabel,
      total_findings: deduped.length,
      active_findings: deduped.length - suppressedCount,
      suppressed_findings: suppressedCount,
      severity_counts: sevAll,
      active_severity_counts: sevActive,
      category_deductions: scored.category_deductions,
      permissions,
      files_scanned: sortedManifest.length,
      text_files_scanned: opts.textFiles,
      binary_files_skipped: opts.binaryFiles,
      bytes_scanned: opts.totalBytesRead,
      empty_warning: emptyWarning,
      warnings,
      package_sha256: packageSha256,
      file_manifest: sortedManifest,
      findings: deduped,
    };
  }

  function scanEntries(entries, options = {}) {
    const disabledRules = new Set(options.disabledRules || []);
    const disabledCats = new Set(options.disabledCats || []);
    const compiledCustom = compileCustomRules(options.customRules || []);
    const findings = [];
    const manifest = [];
    const warnings = (options.initialWarnings || []).slice();

    let textFiles = 0;
    let binaryFiles = 0;
    let nonWsChars = 0;
    let totalTextBytes = 0;
    let longLineFiles = 0;

    for (const entry of entries) {
      const relPath = normalizeRelPath(entry.path);
      const rawBytes = entry.bytes instanceof Uint8Array ? entry.bytes : TEXT_ENCODER.encode(String(entry.text || ""));
      const sha256 = sha256Hex(rawBytes);
      const size = rawBytes.length;
      const ext = extname(relPath);

      if (size > MAX_SINGLE_FILE_BYTES) {
        warnings.push("Skipped oversized file (>2 MB): " + relPath);
        manifest.push({ path: relPath, size_bytes: size, sha256, kind: "skipped" });
        continue;
      }

      if (BINARY_EXTENSIONS.has(ext) || isBinaryBytes(rawBytes)) {
        binaryFiles += 1;
        manifest.push({ path: relPath, size_bytes: size, sha256, kind: "binary" });
        continue;
      }

      if (totalTextBytes + size > MAX_TOTAL_TEXT_BYTES) {
        warnings.push("Reached 20 MB aggregate text scan limit; remaining files skipped.");
        manifest.push({ path: relPath, size_bytes: size, sha256, kind: "skipped" });
        continue;
      }

      const text = TEXT_DECODER_LOSSY.decode(rawBytes);
      if (text.split(/\r?\n/).some((line) => line.length > MAX_LINE_LENGTH)) longLineFiles += 1;
      totalTextBytes += size;
      textFiles += 1;
      for (let i = 0; i < text.length; i += 1) {
        if (!/\s/.test(text[i])) nonWsChars += 1;
      }
      manifest.push({ path: relPath, size_bytes: size, sha256, kind: "text" });

      scanTextContent(relPath, text, { disabledRules, disabledCats, compiledCustom }, findings);
    }

    if (disabledRules.size || disabledCats.size) warnings.push("Reduced rule coverage: " + disabledRules.size + " rule(s), " + disabledCats.size + " category/categories disabled.");
    if (longLineFiles) warnings.push(longLineFiles + " file(s) contain lines beyond the regex scan length limit.");
    if (findings.length >= MAX_FINDINGS) warnings.push("Reached the finding limit; not all findings could be reported.");
    if (textFiles && (warnings.length || binaryFiles)) {
      const reason = "Some files, content or rules were outside this scan's coverage. Review the coverage warnings.";
      findings.push(makeFinding({rule_id:"SG-GEN-004",title:"Limited scan coverage",category:"integrity",severity:"medium",permission:"",
        rel_path:options.targetName || "SKILL.md",line_no:0,snippet:reason,stable_evidence:"limited-coverage",explanation:reason,
        remediation:"Review skipped files separately and re-scan with relevant rules enabled.",lines:[]}));
    }
    const result = finalizeResult({
      sourceType: options.sourceType || "text",
      targetName: options.targetName || "SKILL.md",
      policyProfile: options.policyProfile || R.DEFAULT_POLICY,
      findings,
      manifest,
      warnings,
      textFiles,
      binaryFiles,
      nonWsChars,
      totalBytesRead: totalTextBytes,
      suppressionMap: options.suppressionMap || {},
    });
    result.disabled_rule_count = disabledRules.size;
    result.disabled_category_count = disabledCats.size;
    result.coverage_limited = result.findings.some((f)=>["SG-GEN-001","SG-GEN-002","SG-GEN-003","SG-GEN-004"].includes(f.rule_id));
    return result;
  }

  function scanText(text, filename = "SKILL.md", options = {}) {
    const safeName = normalizeRelPath(basename(filename || "SKILL.md"));
    const bytes = TEXT_ENCODER.encode(String(text || ""));
    if (bytes.length > MAX_SINGLE_FILE_BYTES) {
      throw new Error("Pasted text exceeds the 2 MB single-input limit.");
    }
    return scanEntries([{ path: safeName, bytes }], Object.assign({}, options, {
      sourceType: options.sourceType || "text",
      targetName: safeName,
    }));
  }

  function scanDemo(demoId, options = {}) {
    const key = String(demoId || "").toLowerCase();
    const pkg = R.DEMO_PACKAGES[key];
    if (!pkg) {
      throw new Error("Unknown demo package: " + demoId);
    }
    const entries = Object.entries(pkg.files).map(([path, body]) => ({
      path,
      bytes: TEXT_ENCODER.encode(body),
    }));
    return scanEntries(entries, Object.assign({}, options, {
      sourceType: "demo",
      targetName: pkg.name,
    }));
  }

  /* --- Hardened pure-JS ZIP reader using DecompressionStream("deflate-raw") --- */
  function validateZipMemberName(name) {
    if (name.includes("\0")) {
      throw new Error("ZIP archive rejected: null byte in entry path.");
    }
    const normalized = name.replace(/\\/g, "/");
    if (normalized.startsWith("/") || /^[A-Za-z]:/.test(normalized)) {
      throw new Error("ZIP archive rejected (Zip Slip absolute path): " + name);
    }
    const segments = normalized.split("/");
    if (segments.includes("..")) {
      throw new Error("ZIP archive rejected (Zip Slip path traversal): " + name);
    }
    return normalized;
  }

  async function inflateDeflateRawCapped(sliceBytes, maxOutputBytes) {
    if (typeof DecompressionStream !== "function") {
      throw new Error("This browser does not support DecompressionStream('deflate-raw').");
    }
    const ds = new DecompressionStream("deflate-raw");
    const writer = ds.writable.getWriter();
    const reader = ds.readable.getReader();

    const writePromise = writer.write(sliceBytes).then(() => writer.close()).catch((err) => {
      throw err;
    });

    const chunks = [];
    let total = 0;
    let exceeded = false;
    try {
      while (true) {
        const step = await reader.read();
        if (step.done) break;
        const chunk = step.value;
        total += chunk.byteLength;
        if (total > maxOutputBytes) {
          exceeded = true;
          try { await reader.cancel(); } catch (_err) { /* ignore */ }
          break;
        }
        chunks.push(chunk);
      }
    } finally {
      try { await writePromise; } catch (_err) { /* surfaced below if needed */ }
    }

    if (exceeded) {
      return { exceeded: true, bytes: new Uint8Array(0) };
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      out.set(c, offset);
      offset += c.byteLength;
    }
    return { exceeded: false, bytes: out };
  }

  function findEocdOffset(bytes) {
    const minOff = Math.max(0, bytes.length - 65557);
    for (let i = bytes.length - 22; i >= minOff; i -= 1) {
      if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) {
        return i;
      }
    }
    return -1;
  }

  async function scanZipArrayBuffer(arrayBuffer, archiveName = "upload.zip", options = {}) {
    const bytes = arrayBuffer instanceof Uint8Array ? arrayBuffer : new Uint8Array(arrayBuffer);
    if (!bytes.length) {
      throw new Error("Uploaded ZIP archive is empty.");
    }
    if (bytes.length > MAX_ZIP_BYTES) {
      throw new Error("ZIP archive exceeds the 25 MB safety cap.");
    }

    const eocdOff = findEocdOffset(bytes);
    if (eocdOff < 0) {
      throw new Error("Invalid or corrupted ZIP archive (missing End of Central Directory).");
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const totalEntries = view.getUint16(eocdOff + 10, true);
    const cdSize = view.getUint32(eocdOff + 12, true);
    const cdOffset = view.getUint32(eocdOff + 16, true);

    if (totalEntries === 0xffff || cdOffset === 0xffffffff || cdSize === 0xffffffff) {
      throw new Error("ZIP64 archives are not supported within the mobile safety cap.");
    }
    if (totalEntries > MAX_ZIP_ENTRIES) {
      throw new Error("ZIP archive rejected: exceeds " + MAX_ZIP_ENTRIES + " entry cap (" + totalEntries + " entries).");
    }
    if (cdOffset + cdSize > bytes.length) {
      throw new Error("Corrupted ZIP central directory.");
    }

    const entries = [];
    const warnings = [];
    let totalCompressed = 0;
    let totalUncompressed = 0;
    let ptr = cdOffset;
    const seenNames = new Set();

    for (let idx = 0; idx < totalEntries; idx += 1) {
      if (ptr + 46 > bytes.length) {
        throw new Error("Truncated ZIP central directory header.");
      }
      if (view.getUint32(ptr, true) !== 0x02014b50) {
        throw new Error("Invalid ZIP central directory signature.");
      }
      const gpFlag = view.getUint16(ptr + 8, true);
      const method = view.getUint16(ptr + 10, true);
      const compSize = view.getUint32(ptr + 20, true);
      const uncompSize = view.getUint32(ptr + 24, true);
      const nameLen = view.getUint16(ptr + 28, true);
      const extraLen = view.getUint16(ptr + 30, true);
      const commentLen = view.getUint16(ptr + 32, true);
      const extAttr = view.getUint32(ptr + 38, true);
      const localOff = view.getUint32(ptr + 42, true);

      const headerEnd = ptr + 46 + nameLen + extraLen + commentLen;
      if (headerEnd > bytes.length) {
        throw new Error("Truncated ZIP member metadata.");
      }
      const rawName = TEXT_DECODER_LOSSY.decode(bytes.subarray(ptr + 46, ptr + 46 + nameLen));
      ptr = headerEnd;

      const memberName = validateZipMemberName(rawName);
      const logicalName = normalizeRelPath(memberName);
      if (seenNames.has(logicalName)) throw new Error("ZIP archive rejected: duplicate logical entry path (" + logicalName + ").");
      seenNames.add(logicalName);
      const unixMode = (extAttr >>> 16) & 0xffff;
      if ((unixMode & 0o170000) === 0o120000) {
        throw new Error("ZIP archive rejected: symbolic link entry detected (" + memberName + ").");
      }
      if (memberName.endsWith("/")) {
        continue;
      }
      if ((gpFlag & 1) !== 0) {
        warnings.push("Skipped encrypted ZIP member: " + memberName);
        continue;
      }

      if (compSize > 0 && uncompSize / compSize > MAX_ZIP_RATIO) {
        throw new Error("ZIP archive rejected (potential zip bomb >100x ratio): " + memberName);
      }
      if (compSize === 0 && uncompSize > 65536) {
        throw new Error("ZIP archive rejected (suspicious compressed ratio): " + memberName);
      }

      totalCompressed += compSize;
      totalUncompressed += uncompSize;
      if (totalUncompressed > MAX_TOTAL_TEXT_BYTES * 2) {
        throw new Error("ZIP archive rejected: total expanded size exceeds safety limit (40 MB).");
      }
      if (totalCompressed > 0 && totalUncompressed / totalCompressed > MAX_ZIP_RATIO) {
        throw new Error("ZIP archive rejected (aggregate zip bomb >100x ratio).");
      }

      if (localOff + 30 > bytes.length || view.getUint32(localOff, true) !== 0x04034b50) {
        throw new Error("Corrupted ZIP local file header: " + memberName);
      }
      const lfNameLen = view.getUint16(localOff + 26, true);
      const lfExtraLen = view.getUint16(localOff + 28, true);
      const dataStart = localOff + 30 + lfNameLen + lfExtraLen;
      const dataEnd = dataStart + compSize;
      if (dataEnd > bytes.length) {
        throw new Error("Truncated ZIP member data: " + memberName);
      }

      const compSlice = bytes.subarray(dataStart, dataEnd);
      let blob;
      if (method === 0) {
        if (compSlice.length > MAX_SINGLE_FILE_BYTES) {
          warnings.push("Skipped oversized ZIP member (>2 MB): " + memberName);
          continue;
        }
        blob = compSlice.slice();
      } else if (method === 8) {
        try {
          const inflated = await inflateDeflateRawCapped(compSlice, MAX_SINGLE_FILE_BYTES);
          if (inflated.exceeded) {
            warnings.push("Skipped oversized ZIP member (>2 MB): " + memberName);
            continue;
          }
          blob = inflated.bytes;
        } catch (err) {
          warnings.push("Skipped unreadable ZIP member (" + (err && err.message ? err.message : "inflate error") + "): " + memberName);
          continue;
        }
      } else {
        warnings.push("Skipped unsupported compression method (" + method + "): " + memberName);
        continue;
      }

      if (compSize > 0 && blob.length / compSize > MAX_ZIP_RATIO) {
        throw new Error("ZIP archive rejected (actual decompression ratio >100x): " + memberName);
      }
      entries.push({ path: memberName, bytes: blob });
    }

    return scanEntries(entries, Object.assign({}, options, {
      sourceType: "zip",
      targetName: basename(archiveName || "upload.zip"),
      initialWarnings: warnings,
    }));
  }

  function testRuleLive(pattern, sampleText, matchType = "literal", caseSensitive = false) {
    const compiled = R.validateSafePattern(pattern, matchType, Boolean(caseSensitive));
    const text = String(sampleText || "");
    if (text.length > 100000) {
      throw new Error("Sample text exceeds 100 KB limit for live testing.");
    }
    const matches = [];
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const bounded = lines[i].slice(0, MAX_LINE_LENGTH);
      compiled.lastIndex = 0;
      let m;
      while ((m = compiled.exec(bounded)) !== null) {
        matches.push({
          line: i + 1,
          start: m.index,
          end: m.index + m[0].length,
          matched: m[0].slice(0, 200),
          line_text: escapeInvisibleUnicode(bounded.slice(0, 240)),
        });
        if (matches.length >= 50) break;
        if (m[0].length === 0) compiled.lastIndex += 1;
      }
      if (matches.length >= 50) break;
    }
    return { valid: true, match_count: matches.length, matches };
  }

  /* --- Exporters: JSON, Markdown PR Summary, SARIF 2.1.0, Standalone CSP-clean HTML --- */
  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function exportJson(result) {
    return JSON.stringify(result, null, 2);
  }

  function exportMarkdown(result) {
    const target = String(result.target_name || "unnamed");
    const score = Number(result.trust_score || 0);
    const verdict = String(result.verdict_label || "Review First");
    const policy = String(result.policy_label || result.policy_profile || "Balanced (Default)");
    const pkgHash = String(result.package_sha256 || "").slice(0, 16);
    const sev = result.active_severity_counts || result.severity_counts || {};
    const lines = [
      "## SkillGuard Security Audit — `" + target + "`",
      "",
      "**Verdict:** " + verdict + " · **Trust Score:** `" + score + "/100` · **Policy:** " + policy,
      "**Package Integrity SHA-256:** `" + pkgHash + "...` · **Files Scanned:** " + (result.files_scanned || 0),
      "",
      "| Critical | High | Medium | Low | Active | Suppressed |",
      "| ---: | ---: | ---: | ---: | ---: | ---: |",
      "| " + (sev.critical || 0) + " | " + (sev.high || 0) + " | " + (sev.medium || 0) + " | " + (sev.low || 0) +
        " | " + (result.active_findings || 0) + " | " + (result.suppressed_findings || 0) + " |",
      "",
    ];
    const active = (result.findings || []).filter((f) => f && !f.suppressed);
    if (active.length) {
      lines.push("### Top Active Findings", "", "| Severity | Rule | Location | Summary |", "| --- | --- | --- | --- |");
      for (const f of active.slice(0, 25)) {
        const loc = "`" + String(f.file || "").replace(/\|/g, "/") + ":" + (f.line || 0) + "`";
        const title = String(f.title || "").replace(/\|/g, "/");
        lines.push("| `" + String(f.severity || "").toUpperCase() + "` | `" + (f.rule_id || "") + "` | " + loc + " | " + title + " |");
      }
      if (active.length > 25) {
        lines.push("", "_...and " + (active.length - 25) + " additional active finding(s)._");
      }
    } else {
      lines.push("No active findings detected.");
    }
    lines.push("", "_Generated offline by SkillGuard Mobile v" + R.APP_VERSION + "._", "");
    return lines.join("\n");
  }

  function sarifLevel(severity) {
    const sev = String(severity || "").toLowerCase();
    if (sev === "critical" || sev === "high") return "error";
    if (sev === "medium") return "warning";
    return "note";
  }

  function exportSarif(result) {
    const known = {};
    for (const item of R.listAllRules()) {
      known[item.rule_id] = item;
    }
    const usedRules = {};
    const sarifResults = [];

    for (const f of result.findings || []) {
      if (!f) continue;
      const rid = String(f.rule_id || "CUSTOM-000");
      if (!usedRules[rid]) {
        const meta = known[rid] || {};
        usedRules[rid] = {
          id: rid,
          name: String(meta.title || f.title || rid),
          shortDescription: { text: String(meta.title || f.title || rid) },
          fullDescription: { text: String(meta.explanation || f.explanation || "") },
          help: { text: String(meta.safer_alternative || f.safer_alternative || f.remediation || "") },
          defaultConfiguration: { level: sarifLevel(f.severity) },
          properties: {
            category: String(f.category || ""),
            severity: String(f.severity || "medium"),
            permission: String(f.permission || ""),
          },
        };
      }
      const entry = {
        ruleId: rid,
        level: sarifLevel(f.severity),
        message: { text: (f.title || rid) + ": " + (f.why_it_matters || f.explanation || "") },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: String(f.file || "input") },
              region: { startLine: Math.max(1, Number(f.line) || 1) },
            },
          },
        ],
        partialFingerprints: {
          "skillguard/v1": String(f.fingerprint || ""),
        },
      };
      if (f.suppressed) {
        entry.suppressions = [
          {
            kind: "inSource",
            status: "accepted",
            justification: String(f.suppression_reason || "Accepted false positive"),
          },
        ];
      }
      sarifResults.push(entry);
    }

    return JSON.stringify(
      {
        $schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [
          {
            tool: {
              driver: {
                name: "SkillGuard",
                version: R.APP_VERSION,
                informationUri: "https://github.com/ayushagarwal-code/SkillGuard",
                rules: Object.values(usedRules),
              },
            },
            properties: {
              targetName: String(result.target_name || ""),
              trustScore: Number(result.trust_score || 0),
              verdict: String(result.verdict_label || ""),
              policyProfile: String(result.policy_profile || "balanced"),
              packageSha256: String(result.package_sha256 || ""),
            },
            results: sarifResults,
          },
        ],
      },
      null,
      2
    );
  }

  const REPORT_CSS = [
    ":root{--bg:#f7f6f3;--surface:#ffffff;--surface2:#efede8;--border:#d6d2c9;--text:#18181b;--muted:#4b4e57;--safe:#047857;--safe-bg:#ecfdf5;--review:#92400e;--review-bg:#fef3c7;--danger:#b91c1c;--danger-bg:#fef2f2;--sky:#0369a1;}",
    "*{box-sizing:border-box}",
    "body{margin:0;padding:24px 16px;font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}",
    ".wrap{max-width:980px;margin:0 auto}",
    "header{display:flex;justify-content:space-between;align-items:flex-start;gap:14px;flex-wrap:wrap;padding:20px;background:var(--surface);border:1px solid var(--border);border-radius:12px;margin-bottom:16px}",
    "h1{margin:0 0 6px;font-size:22px}h2{margin:20px 0 8px;font-size:15px;border-bottom:1px solid var(--border);padding-bottom:6px}",
    ".meta{color:var(--muted);font-size:12.5px;word-break:break-word}",
    ".score-box{text-align:right;min-width:120px}.score{font-size:36px;font-weight:700;font-variant-numeric:tabular-nums;line-height:1}",
    ".badge{display:inline-block;padding:3px 9px;border-radius:999px;font-size:11.5px;font-weight:700;margin-top:6px}",
    ".verdict-safe,.sev-low,.sev-info{background:var(--safe-bg);color:var(--safe)}",
    ".verdict-review,.sev-medium{background:var(--review-bg);color:var(--review)}",
    ".verdict-danger,.sev-critical,.sev-high{background:var(--danger-bg);color:var(--danger)}",
    ".chips{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0}.chip{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:5px 10px;font-size:12px}.chip strong{color:var(--sky)}",
    ".kpi{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:16px}",
    ".card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:12px}.card .lbl{font-size:11.5px;color:var(--muted)}.card .val{font-size:22px;font-weight:700}",
    "table{width:100%;border-collapse:collapse;background:var(--surface);border:1px solid var(--border);border-radius:10px;overflow:hidden;font-size:12.5px}",
    "th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}",
    "th{background:var(--surface2);font-size:11px;text-transform:uppercase;color:var(--muted)}tr:last-child td{border-bottom:none}",
    "code,pre{font-family:ui-monospace,'Cascadia Code',Menlo,Consolas,monospace;font-size:11.5px;font-variant-ligatures:none}",
    "pre{background:var(--surface2);border:1px solid var(--border);border-radius:7px;padding:8px;white-space:pre-wrap;word-break:break-word;margin:6px 0 0}",
    ".rem{font-size:12px;color:var(--muted);margin-top:5px}.rem b{color:var(--text)}.sup{opacity:.72}",
    "footer{margin-top:24px;font-size:11.5px;color:var(--muted);text-align:center}",
  ].join("\n");

  const REPORT_CSS_SHA256 = sha256Base64(REPORT_CSS);

  function exportHtml(result) {
    const e = escapeHtml;
    const sev = result.active_severity_counts || result.severity_counts || {};
    const perms = result.permissions || {};
    const csp =
      "default-src 'none'; style-src 'sha256-" + REPORT_CSS_SHA256 +
      "'; img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none';";

    const permChips = Object.entries(perms)
      .map(([k, v]) => '<span class="chip">' + e(k) + ": <strong>" + Number(v || 0) + "</strong></span>")
      .join("");

    const rows = (result.findings || [])
      .map((f) => {
        const fSev = String(f.severity || "info").toLowerCase();
        const supCls = f.suppressed ? ' class="sup"' : "";
        const supNote = f.suppressed
          ? '<div class="rem"><b>Suppressed:</b> ' + e(f.suppression_reason || "") + "</div>"
          : "";
        return (
          "<tr" + supCls + ">" +
          '<td><span class="badge sev-' + e(fSev) + '">' + e(fSev.toUpperCase()) + "</span></td>" +
          "<td><code>" + e(f.rule_id) + '</code><div class="meta">' + e(f.category_label || "") + "</div></td>" +
          "<td><code>" + e(f.file) + ":" + Number(f.line || 0) + "</code></td>" +
          "<td><strong>" + e(f.title) + "</strong><pre>" + e(f.snippet) + "</pre>" +
          '<div class="rem"><b>Why it matters:</b> ' + e(f.why_it_matters || f.explanation || "") + "</div>" +
          '<div class="rem"><b>What to check:</b> ' + e(f.what_to_check || "") + "</div>" +
          '<div class="rem"><b>Safer alternative:</b> ' + e(f.safer_alternative || f.remediation || "") + "</div>" +
          supNote + "</td></tr>"
        );
      })
      .join("");

    const findingsBlock = rows
      ? "<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding &amp; Remediation</th></tr></thead><tbody>" + rows + "</tbody></table>"
      : '<div class="card">No findings detected across scanned files.</div>';

    const manRows = (result.file_manifest || [])
      .map((m) =>
        "<tr><td><code>" + e(m.path) + "</code></td><td>" + e(m.kind) + "</td><td>" +
        Number(m.size_bytes || 0) + " B</td><td><code>" + e(m.sha256) + "</code></td></tr>"
      )
      .join("");
    const manifestBlock = manRows
      ? "<table><thead><tr><th>File</th><th>Type</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>" + manRows + "</tbody></table>"
      : '<div class="card">No files recorded.</div>';

    const warnings = result.warnings || [];
    const warningsBlock = warnings.length
      ? '<div class="card"><strong>Scan Warnings</strong><ul>' + warnings.map((w) => "<li>" + e(w) + "</li>").join("") + "</ul></div>"
      : "";

    const styleOpen = "<" + "style>";
    const styleClose = "</" + "style>";

    return [
      "<!DOCTYPE html>",
      '<html lang="en">',
      "<head>",
      '<meta charset="utf-8">',
      '<meta name="viewport" content="width=device-width, initial-scale=1">',
      '<meta http-equiv="Content-Security-Policy" content="' + csp + '">',
      "<title>SkillGuard Audit Report — " + e(result.target_name || "unnamed") + "</title>",
      styleOpen + REPORT_CSS + styleClose,
      "</head>",
      "<body><div class=\"wrap\">",
      "<header><div><h1>SkillGuard Security Audit Report</h1>",
      '<div class="meta">Target: <strong>' + e(result.target_name || "unnamed") + "</strong> &middot; Source: " + e(result.source_type || "text") + " &middot; Policy: " + e(result.policy_label || "Balanced (Default)") + "</div>",
      '<div class="meta">Scanned: ' + e(result.scanned_at || "") + " &middot; Package SHA-256: <code>" + e(result.package_sha256 || "") + "</code></div></div>",
      '<div class="score-box"><div class="score">' + Number(result.trust_score || 0) + '</div><div class="meta">Trust Score / 100</div><span class="badge verdict-' + e(result.verdict || "review") + '">' + e(result.verdict_label || "Review First") + "</span></div></header>",
      '<section class="kpi">',
      '<div class="card"><div class="lbl">Active Findings</div><div class="val">' + Number(result.active_findings || 0) + "</div></div>",
      '<div class="card"><div class="lbl">Critical / High</div><div class="val">' + (Number(sev.critical || 0) + Number(sev.high || 0)) + "</div></div>",
      '<div class="card"><div class="lbl">Suppressed</div><div class="val">' + Number(result.suppressed_findings || 0) + "</div></div>",
      '<div class="card"><div class="lbl">Files Scanned</div><div class="val">' + Number(result.files_scanned || 0) + "</div></div>",
      "</section>",
      warningsBlock,
      "<h2>Permission Signals (Active)</h2><div class=\"chips\">" + permChips + "</div>",
      "<h2>Findings &amp; Remediation</h2>" + findingsBlock,
      "<h2>File Integrity SHA-256 Manifest</h2>" + manifestBlock,
      "<footer>Generated offline by SkillGuard Mobile v" + e(R.APP_VERSION) + " &middot; Static analysis report &middot; Zero scripts executed</footer>",
      "</div></body></html>",
    ].join("\n");
  }

  global.SkillGuardScanner = {
    sha256Hex,
    sha256Base64,
    scanText,
    scanDemo,
    scanZipArrayBuffer,
    testRuleLive,
    exportJson,
    exportMarkdown,
    exportSarif,
    exportHtml,
    MAX_ZIP_BYTES,
    MAX_ZIP_ENTRIES,
  };
})(window);

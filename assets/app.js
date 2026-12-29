(function () {
  "use strict";

  const Engine = window.JQLGuard2027Engine;
  const CFG = window.JQLGUARD2027_CONFIG || { proPriceLabel: "$19", proKeyPrefix: "JQL27-PRO-" };

  let lastJqlResults = [];
  let lastFilterGraph = null;
  let isPro = (typeof window !== "undefined" && !!window.JQLGUARD2027_CONFIG && window.JQLGUARD2027_CONFIG.offlinePro === true);

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function initTabs() {
    const btns = document.querySelectorAll(".tab-btn");
    const panels = document.querySelectorAll(".panel");
    btns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-tab");
        btns.forEach((b) => b.classList.toggle("active", b === btn));
        panels.forEach((p) => p.classList.toggle("active", p.id === target));
      });
    });
  }

  function renderJqlResults(results) {
    lastJqlResults = results;
    const all = results.flatMap((r) => r.findings);
    const high = all.filter((f) => f.severity === "high").length;
    const warn = all.filter((f) => f.severity === "warn").length;

    $("jqlSummary").innerHTML = [
      `<div class="stat-card"><div class="stat-label">Files / Snippets</div><div class="stat-val">${results.length}</div></div>`,
      `<div class="stat-card"><div class="stat-label">High-Risk JQL Syntax</div><div class="stat-val" style="color:#f43f5e;">${high}</div></div>`,
      `<div class="stat-card"><div class="stat-label">Link / Filter / API Refs</div><div class="stat-val" style="color:#f59e0b;">${warn}</div></div>`,
      `<div class="stat-card"><div class="stat-label">Enforcement Date</div><div class="stat-val" style="color:#38bdf8;">2027-01-11</div></div>`
    ].join("");

    const tbody = $("jqlTableBody");
    if (!all.length) {
      tbody.innerHTML = `<tr><td colspan="4" style="color:#34d399;">No 2027-01-11 high-risk JQL syntax detected (note: offline scan checks syntax only, not live worklog/link counts).</td></tr>`;
      return;
    }

    tbody.innerHTML = all
      .map((f) => {
        const cls = f.severity === "high" ? "danger" : "warn";
        return `<tr>
          <td><code>${escapeHtml(f.file)}:${f.line}</code></td>
          <td><span class="pill ${cls}">${escapeHtml(f.category)}</span></td>
          <td><code style="font-size:12px;">${escapeHtml(f.snippet)}</code></td>
          <td style="font-size:12px;color:#cbd5e1;">${escapeHtml(f.guidance)}</td>
        </tr>`;
      })
      .join("");
  }

  function scanPastedJql() {
    const raw = $("jqlInput").value.trim();
    if (!raw) { renderJqlResults([]); return; }
    renderJqlResults([Engine.scanJqlText("pasted-queries.jql", raw)]);
  }

  function handleJqlFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    Promise.all(
      files.map((file) => new Promise((resolve) => {
        const r = new FileReader();
        r.onload = () => resolve(Engine.scanJqlText(file.name, r.result || ""));
        r.onerror = () => resolve(Engine.scanJqlText(file.name, ""));
        r.readAsText(file);
      }))
    ).then(renderJqlResults);
  }

  function loadJqlSample() {
    const sample = [
      '-- Synthetic JQL audit sample (example.invalid)',
      'project = OPS AND status WAS IN ("In Progress", "Blocked") DURING ("2024-01-01", "2025-12-31")',
      'project = OPS AND assignee CHANGED AFTER -400d AND UPDATEDBY("ops@example.invalid")',
      'object in aql("objectType = Server AND Status = Active")',
      'worklogAuthor = "contractor@example.invalid" AND worklogDate >= "2025-01-01"',
      'issue in linkedIssues("OPS-100") AND filter = "Master Escalations"',
      'POST https://site.example.invalid/rest/api/3/jql/match'
    ].join("\n");
    $("jqlInput").value = sample;
    scanPastedJql();
  }

  function renderFilterGraph() {
    const raw = $("filterGraphInput").value.trim();
    if (!raw) {
      $("filterGraphResult").innerHTML = "";
      return;
    }
    try {
      const obj = JSON.parse(raw);
      const res = Engine.analyzeFilterNesting(obj);
      lastFilterGraph = res;
      const rows = res.results
        .map((r) => {
          const badge = r.hasCycle
            ? `<span class="pill danger">Circular Reference (Rejected)</span>`
            : (r.exceedsLimit
              ? `<span class="pill danger">Depth ${r.depth} &gt; 8 (Rejected)</span>`
              : `<span class="pill ok">Depth ${r.depth} / 8 OK</span>`);
          return `<div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid #334155;font-size:13px;">
            <span><code>${escapeHtml(r.name)}</code></span>
            <span>${badge}</span>
          </div>`;
        })
        .join("");
      $("filterGraphResult").innerHTML =
        `<div class="stat-card"><div style="margin-bottom:8px;font-size:13px;">Analyzed <strong>${res.totalFilters}</strong> filters — <strong style="color:${res.violations ? "#f43f5e" : "#34d399"};">${res.violations} violation(s)</strong></div>${rows}</div>`;
    } catch (e) {
      $("filterGraphResult").innerHTML = `<div class="stat-card" style="color:#fda4af;">Invalid JSON: ${escapeHtml(e.message)}</div>`;
    }
  }

  function loadFilterSample() {
    const sample = {
      "Level1": 'filter = "Level2"',
      "Level2": 'filter = "Level3"',
      "Level3": 'filter = "Level4"',
      "Level4": 'filter = "Level5"',
      "Level5": 'filter = "Level6"',
      "Level6": 'filter = "Level7"',
      "Level7": 'filter = "Level8"',
      "Level8": 'filter = "Level9"',
      "Level9": "project = OPS",
      "CycleA": 'filter = "CycleB"',
      "CycleB": 'filter = "CycleA"'
    };
    $("filterGraphInput").value = JSON.stringify(sample, null, 2);
    renderFilterGraph();
  }

  function renderMatchApi() {
    const res = Engine.validateMatchApiPayload($("matchIdsInput").value, $("matchJqlsInput").value);
    const cls = res.compliant ? "ok" : "danger";
    const title = res.compliant
      ? "Compliant with 2027-01-11 /jql/match Limits"
      : `Rejected — Split into ${res.requiredCalls} Compliant Call(s)`;
    $("matchApiResult").innerHTML =
      `<div style="margin-bottom:6px;"><span class="pill ${cls}">${escapeHtml(title)}</span></div>` +
      `<p style="margin:6px 0 0;font-size:13px;color:#cbd5e1;">` +
      `IDs: <strong>${res.ids}</strong> / 50 (${res.idBatches} batch${res.idBatches === 1 ? "" : "es"}) · ` +
      `JQLs: <strong>${res.jqls}</strong> / 10 (${res.jqlBatches} batch${res.jqlBatches === 1 ? "" : "es"}). ` +
      `Requests exceeding 50 work item IDs or 10 JQL queries are rejected starting 2027-01-11.</p>`;
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function buildMarkdownReport() {
    const all = lastJqlResults.flatMap((r) => r.findings);
    const lines = [
      "# JQLGuard2027 — Offline Jira Cloud 2027-01-11 Audit Report",
      "",
      "- **Enforcement Date**: `2027-01-11` (zero customer data deleted).",
      "- **Offline Scope Note**: Static syntax scan only; cannot see live worklog counts or whether your site's General Configuration history window is 1 year or 3 years.",
      `- **Total Syntax Findings**: ${all.length}`,
      ""
    ];
    all.forEach((f, i) => {
      lines.push(`${i + 1}. **${f.category}** (\`${f.file}:${f.line}\`): ${f.guidance}`);
    });
    if (lastFilterGraph) {
      lines.push("", `## Nested Saved Filters (${lastFilterGraph.violations} violations / ${lastFilterGraph.totalFilters} total)`);
      lastFilterGraph.results.forEach((r) => {
        lines.push(`- \`${r.name}\`: depth ${r.depth}, cycle=${r.hasCycle}`);
      });
    }
    return lines.join("\n");
  }

  function setProUnlocked(unlocked) {
    isPro = unlocked;
    $("exportMdBtn").disabled = !unlocked;
    $("exportJsonBtn").disabled = !unlocked;
    $("exportIcsBtn").disabled = !unlocked;
    $("proStatusBadge").textContent = unlocked
      ? "Pro Offline Unlocked"
      : `Free Mode — ${CFG.proPriceLabel || "$19"}`;
    $("proStatusBadge").className = unlocked ? "pill ok" : "pill info";
  }

  function initPro() {
    setProUnlocked((typeof window !== "undefined" && !!window.JQLGUARD2027_CONFIG && window.JQLGUARD2027_CONFIG.offlinePro === true));
    $("exportMdBtn").addEventListener("click", () => {
      if (!isPro) return;
      downloadFile("jqlguard2027-audit-report.md", buildMarkdownReport(), "text/markdown");
    });
    $("exportJsonBtn").addEventListener("click", () => {
      if (!isPro) return;
      downloadFile(
        "jqlguard2027-audit.json",
        JSON.stringify({ generatedAt: new Date().toISOString(), enforcementDate: "2027-01-11", jqlFindings: lastJqlResults, filterGraph: lastFilterGraph }, null, 2),
        "application/json"
      );
    });
    $("exportIcsBtn").addEventListener("click", () => {
      if (!isPro) return;
      downloadFile("jqlguard2027-2027-01-11.ics", Engine.generateIcs(), "text/calendar");
    });
  }

  function init() {
    initTabs();
    renderMatchApi();
    initPro();

    $("scanJqlBtn").addEventListener("click", scanPastedJql);
    $("loadJqlSampleBtn").addEventListener("click", loadJqlSample);
    $("checkFiltersBtn").addEventListener("click", renderFilterGraph);
    $("loadFilterSampleBtn").addEventListener("click", loadFilterSample);
    $("matchIdsInput").addEventListener("input", renderMatchApi);
    $("matchJqlsInput").addEventListener("input", renderMatchApi);

    const dz = $("jqlDropzone");
    const picker = $("jqlPicker");
    dz.addEventListener("click", () => picker.click());
    picker.addEventListener("change", (e) => handleJqlFiles(e.target.files));
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => { e.preventDefault(); dz.classList.remove("dragover"); handleJqlFiles(e.dataTransfer.files); });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();

;(function () {
  function renderProPurchase() {
    var cfg = window.JQLGUARD2027_CONFIG || {};
    var box = document.getElementById("pro-purchase");
    if (!box) return;
    var price = cfg.proPriceLabel || ("$" + (cfg.proPriceUsd || cfg.priceUsd));
    if (!/one[ -]?time/i.test(price)) price += " one-time";
    document.getElementById("pro-purchase-price").textContent = price;
    var target = document.getElementById("pro-checkout");
    target.textContent = "";
    var url = typeof cfg.checkoutUrl === "string" ? cfg.checkoutUrl.trim() : "";
    if (url && /^https:\/\//i.test(url)) {
      var link = document.createElement("a");
      link.id = "pro-get-link";
      link.className = "btn";
      link.href = url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "Get Pro";
      target.appendChild(link);
    } else {
      target.textContent = "Coming soon on SellApp";
    }
    if (cfg.offlinePro === true) {
      target.textContent = "You are using the Pro offline package.";
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", renderProPurchase);
  else renderProPurchase();
})();

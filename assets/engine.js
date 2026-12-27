(function (root) {
  "use strict";

  const MATCH_API_MAX_IDS = 50;
  const MATCH_API_MAX_JQLS = 10;
  const MAX_FILTER_DEPTH = 8;

  function redactJiraSecrets(str) {
    if (!str) return "";
    let out = String(str);
    out = out.replace(/\bATATT[A-Za-z0-9_\-=]{12,}/g, "[REDACTED_JIRA_TOKEN]");
    out = out.replace(/(Bearer\s+)[A-Za-z0-9._\-]{12,}/gi, "$1[REDACTED_BEARER]");
    out = out.replace(/(Basic\s+)[A-Za-z0-9+/=]{12,}/gi, "$1[REDACTED_BASIC_AUTH]");
    return out;
  }

  function scanJqlText(filename, content) {
    const fileLabel = filename || "pasted-jql";
    const text = String(content || "");
    const findings = [];

    const add = (line, category, severity, snippet, guidance) => {
      findings.push({
        file: fileLabel,
        line,
        category,
        severity,
        snippet: redactJiraSecrets(snippet).slice(0, 150),
        guidance
      });
    };

    const lines = text.split(/\r?\n/);
    lines.forEach((rawLine, idx) => {
      const lineNo = idx + 1;
      const line = rawLine.trim();
      if (!line) return;

      // 1. Field change history operators (1-year default; 3-year high-frequency; admin configurable 1–3 yrs)
      if (/\b(?:WAS\s+IN|WAS\s+NOT\s+IN|WAS\s+NOT|WAS|CHANGED)\b|\bUPDATEDBY\s*\(/i.test(line)) {
        const hasOldDate = /\b(?:202[0-5]-\d{2}-\d{2}|-(?:[4-9]\d\d|\d{4,})d|-(?:[6-9]\d|\d{3,})w)\b/i.test(line);
        add(
          lineNo,
          hasOldDate ? "History Window Operator (>1yr Date Ref)" : "History Window Operator (WAS/CHANGED/UPDATEDBY)",
          "high",
          line,
          "Enforced 2027-01-11: WAS, WAS IN, CHANGED, and UPDATEDBY() default to 1 year of field change history (3 years for Atlassian-identified high-frequency sites; admins can set 1–3 years in General Configuration). Current-value searches and work item age are unaffected; full history remains in UI & REST API."
        );
      }

      // 2. Assets aql() / iql() — 10,000 matching assets cap (returns ERROR, not partial results)
      if (/\b(?:aql|iql)\s*\(/i.test(line)) {
        add(
          lineNo,
          "Assets aql() / iql() (10,000 Cap → Error)",
          "high",
          line,
          "Enforced 2027-01-11: Each aql()/iql() function can match at most 10,000 assets. Exceeding 10,000 returns an error rather than partial results. Narrow the AQL predicate."
        );
      }

      // 3. Worklog JQL fields — latest 1,000 searchable worklogs per work item
      if (/\b(?:worklogAuthor|worklogDate|worklogComment)\b/i.test(line)) {
        add(
          lineNo,
          "Worklog JQL (Latest 1,000 per Item)",
          "high",
          line,
          "Enforced 2027-01-11 (no data deleted): Only the latest 1,000 worklogs per work item remain searchable via JQL (offline scan cannot see live worklog counts). For complete historical time audits on high-volume items, read worklogs via Jira REST API."
        );
      }

      // 4. Issue links — 1,000 local / 500 remote links searchable per work item
      if (/\b(?:linkedIssues|linkedIssuesOf|issueLinkType|issueLink)\b/i.test(line)) {
        add(
          lineNo,
          "Issue Links JQL (1,000 Local / 500 Remote)",
          "warn",
          line,
          "Enforced 2027-01-11 (no data deleted): Each work item searches at most 1,000 local links and 500 remote links in JQL; excess links are excluded from JQL results."
        );
      }

      // 5. Nested saved filter references — max 8 levels, no cycles
      if (/\bfilter\s*(?:=|!=|\bIN\b|\bNOT\s+IN\b)/i.test(line)) {
        add(
          lineNo,
          "Saved Filter Reference (Max 8 Levels)",
          "warn",
          line,
          "Enforced 2027-01-11: Nested saved filters are capped at 8 levels deep; deeper nesting or circular references are rejected, and expanded clauses/values count toward overall query limits."
        );
      }

      // 6. JQL Match API endpoint reference
      if (/\/rest\/api\/[23]\/jql\/match/i.test(line)) {
        add(
          lineNo,
          "JQL Match API Call (Max 50 IDs / 10 JQLs)",
          "warn",
          line,
          "Enforced 2027-01-11: /rest/api/3/jql/match accepts at most 50 work item IDs and 10 JQL queries per call; larger payloads are rejected. Chunk requests accordingly."
        );
      }
    });

    return {
      file: fileLabel,
      total: findings.length,
      high: findings.filter((f) => f.severity === "high").length,
      warn: findings.filter((f) => f.severity === "warn").length,
      findings
    };
  }

  // Analyze saved filter dependency graph (JSON object: { "FilterA": "filter = \"FilterB\" AND ...", ... })
  function analyzeFilterNesting(filterMapObj) {
    const names = Object.keys(filterMapObj || {});
    const deps = {};
    names.forEach((name) => {
      const jql = String(filterMapObj[name] || "");
      const refs = [];
      const re = /\bfilter\s*=\s*(?:"([^"]+)"|'([^']+)'|(\d+))/gi;
      let m;
      while ((m = re.exec(jql)) !== null) {
        const ref = m[1] || m[2] || m[3];
        if (ref) refs.push(ref);
      }
      deps[name] = refs;
    });

    const results = [];
    names.forEach((rootName) => {
      let maxDepth = 1;
      let hasCycle = false;

      const dfs = (curr, depth, stack) => {
        if (stack.has(curr)) {
          hasCycle = true;
          return;
        }
        if (depth > maxDepth) maxDepth = depth;
        if (depth > 25) return;
        stack.add(curr);
        (deps[curr] || []).forEach((next) => {
          if (Object.prototype.hasOwnProperty.call(deps, next)) {
            dfs(next, depth + 1, stack);
          } else if (depth + 1 > maxDepth) {
            maxDepth = depth + 1;
          }
        });
        stack.delete(curr);
      };

      dfs(rootName, 1, new Set());
      results.push({
        name: rootName,
        directRefs: deps[rootName],
        depth: maxDepth,
        hasCycle,
        exceedsLimit: hasCycle || maxDepth > MAX_FILTER_DEPTH
      });
    });

    return {
      totalFilters: names.length,
      violations: results.filter((r) => r.exceedsLimit).length,
      results
    };
  }

  function validateMatchApiPayload(issueIdCount, jqlCount) {
    const ids = Math.max(0, parseInt(issueIdCount, 10) || 0);
    const jqls = Math.max(0, parseInt(jqlCount, 10) || 0);
    const idsOver = ids > MATCH_API_MAX_IDS;
    const jqlsOver = jqls > MATCH_API_MAX_JQLS;
    const idBatches = ids > 0 ? Math.ceil(ids / MATCH_API_MAX_IDS) : 0;
    const jqlBatches = jqls > 0 ? Math.ceil(jqls / MATCH_API_MAX_JQLS) : 0;
    return {
      ids,
      jqls,
      idsOver,
      jqlsOver,
      compliant: !idsOver && !jqlsOver,
      requiredCalls: Math.max(1, idBatches) * Math.max(1, jqlBatches),
      idBatches,
      jqlBatches
    };
  }

  function generateIcs() {
    return [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//JQLGuard2027//Offline 2027-01-11 Enforcement//EN",
      "BEGIN:VEVENT",
      "UID:jqlguard2027-20270111@offline.local",
      "DTSTART;VALUE=DATE:20270111",
      "SUMMARY:[Jira Cloud] 2027-01-11 JQL History Window & Data-Intensive Limits Enforcement",
      "DESCRIPTION:Enforcement date for Jira Cloud JQL limits (no customer data deleted): WAS/WAS IN/CHANGED/UPDATEDBY() 1-yr default history (3-yr high-frequency; admin configurable 1-3 yrs), Assets aql()/iql() 10,000 cap (errors), 1,000 local / 500 remote links, latest 1,000 worklogs searchable, max 8 nested saved filter levels, and /jql/match max 50 IDs / 10 JQLs.",
      "END:VEVENT",
      "END:VCALENDAR"
    ].join("\r\n");
  }

  const api = {
    MATCH_API_MAX_IDS,
    MATCH_API_MAX_JQLS,
    MAX_FILTER_DEPTH,
    redactJiraSecrets,
    scanJqlText,
    analyzeFilterNesting,
    validateMatchApiPayload,
    generateIcs
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.JQLGuard2027Engine = api;
  }
})(typeof window !== "undefined" ? window : globalThis);

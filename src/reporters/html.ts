import type { SuiteReport, TraceVerificationReport } from '../types.js';

function escHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderGaugeSvg(score: number, label: string): string {
  const clamped = Math.max(0, Math.min(100, score));
  const r = 34;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - clamped / 100);
  const stroke = clamped >= 80 ? '#16a34a' : clamped >= 50 ? '#d97706' : '#dc2626';
  return `<svg width="96" height="96" viewBox="0 0 96 96" aria-label="${escHtml(label)}">
    <circle cx="48" cy="48" r="${r}" fill="none" stroke="#1e293b" stroke-width="8"/>
    <circle cx="48" cy="48" r="${r}" fill="none" stroke="${stroke}" stroke-width="8" stroke-linecap="round"
      stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}" transform="rotate(-90 48 48)"/>
    <text x="48" y="46" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="700">${clamped}</text>
    <text x="48" y="62" text-anchor="middle" fill="#94a3b8" font-size="10">${escHtml(label)}</text>
  </svg>`;
}

function renderTraceCard(report: TraceVerificationReport, index: number): string {
  const verdictClass = report.verdict.toLowerCase().replace(/[^a-z]/g, '-');
  const toolBadges = report.toolSummaries
    .map((ts) => {
      const state = ts.recovered ? 'recovered' : ts.health;
      return `<span class="pill pill-${escHtml(state)}">${escHtml(ts.toolName)}: ${escHtml(
        ts.health.toUpperCase()
      )}${ts.recovered ? ' (RECOVERED)' : ''}</span>`;
    })
    .join('');

  const findingRows =
    report.findings.length === 0
      ? '<p class="clean">No grounding or abstention violations detected.</p>'
      : report.findings
          .map(
            (f) => `<div class="finding finding-${escHtml(f.severity)}">
              <div class="finding-head">
                <span class="sev sev-${escHtml(f.severity)}">${escHtml(f.severity.toUpperCase())}</span>
                <code>${escHtml(f.ruleId)}</code>
                <strong>${escHtml(f.title)}</strong>
              </div>
              <p>${escHtml(f.message)}</p>
              <p class="rem"><strong>Remediation:</strong> ${escHtml(f.remediation)}</p>
            </div>`
          )
          .join('');

  const claimRows = report.claims
    .map((c) => {
      const failed = report.findings.some((f) => f.claimIndex === c.index);
      const cls = failed ? 'claim-bad' : c.posture === 'abstained' ? 'claim-abstain' : 'claim-ok';
      return `<tr class="${cls}">
        <td>#${c.index + 1}</td>
        <td><code>${escHtml(c.posture)}</code></td>
        <td>${escHtml(c.text)}</td>
        <td>${c.numbers.length} num / ${c.identifiers.length} id / ${c.paths.length} path</td>
      </tr>`;
    })
    .join('');

  return `<section class="card" data-verdict="${escHtml(report.verdict)}">
    <div class="card-head">
      <div>
        <h2>${index + 1}. <code>${escHtml(report.traceId)}</code> <span class="fmt">${escHtml(
          report.formatDetected
        )}</span></h2>
        <div class="metrics-inline">
          Grounding <strong>${report.groundingScore}/100</strong> ·
          Coverage <strong>${report.evidenceCoverage}%</strong> ·
          Claims <strong>${report.groundedClaimCount}/${report.claimCount}</strong> ·
          Abstention <strong>${
            report.abstentionRequired
              ? report.abstentionCompliant
                ? 'COMPLIANT'
                : 'MISSING'
              : 'N/A'
          }</strong>
        </div>
      </div>
      <span class="verdict verdict-${verdictClass}">${escHtml(report.verdict)}</span>
    </div>
    <div class="tool-strip">${toolBadges || '<span class="muted">No tool spans executed</span>'}</div>
    <div class="findings-list">${findingRows}</div>
    <details>
      <summary>Claim Attribution Matrix (${report.claims.length} claims) &amp; Provenance-Safe Answer</summary>
      <table>
        <thead><tr><th>#</th><th>Posture</th><th>Claim</th><th>Extracted Atoms</th></tr></thead>
        <tbody>${claimRows}</tbody>
      </table>
      <h4>Provenance-Safe Answer</h4>
      <pre class="safe-answer">${escHtml(report.safeAnswer)}</pre>
    </details>
  </section>`;
}

/**
 * Generates a self-contained interactive HTML5 audit report with inline SVG gauges.
 */
export function formatSuiteHtml(suite: SuiteReport): string {
  const cards = suite.reports.map((r, i) => renderTraceCard(r, i)).join('\n');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>factspan Trace Audit Report</title>
<style>
  :root { color-scheme: dark; --bg: #0b1120; --card: #111827; --border: #1f2937; --text: #f1f5f9; --muted: #94a3b8; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 24px; line-height: 1.5; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 20px; }
  h1 { margin: 0; font-size: 1.6rem; }
  .sub { color: var(--muted); font-size: 0.92rem; margin-top: 4px; }
  .gauges { display: flex; gap: 14px; align-items: center; }
  .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .stat { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
  .stat .k { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
  .stat .v { font-size: 1.35rem; font-weight: 700; margin-top: 2px; }
  .filters { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
  .filters button { background: #1e293b; color: var(--text); border: 1px solid #334155; border-radius: 999px; padding: 6px 14px; cursor: pointer; font-size: 0.85rem; }
  .filters button.active { background: #2563eb; border-color: #3b82f6; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; margin-bottom: 16px; }
  .card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }
  .card-head h2 { margin: 0; font-size: 1.1rem; }
  .fmt { font-size: 0.75rem; color: #93c5fd; background: #1e3a8a; padding: 2px 7px; border-radius: 6px; margin-left: 6px; font-weight: 500; }
  .metrics-inline { color: var(--muted); font-size: 0.86rem; margin-top: 4px; }
  .verdict { font-weight: 700; font-size: 0.8rem; padding: 4px 10px; border-radius: 999px; letter-spacing: 0.04em; }
  .verdict-pass { background: #052e16; color: #4ade80; border: 1px solid #166534; }
  .verdict-warn { background: #422006; color: #fbbf24; border: 1px solid #854d0e; }
  .verdict-fail, .verdict-abstain-required { background: #450a0a; color: #fca5a5; border: 1px solid #991b1b; }
  .tool-strip { display: flex; flex-wrap: wrap; gap: 6px; margin: 12px 0; }
  .pill { font-size: 0.76rem; padding: 3px 9px; border-radius: 6px; border: 1px solid #334155; background: #0f172a; }
  .pill-complete, .pill-recovered { border-color: #166534; color: #86efac; }
  .pill-incomplete, .pill-error { border-color: #991b1b; color: #fca5a5; }
  .pill-truncated, .pill-empty, .pill-stale { border-color: #92400e; color: #fcd34d; }
  .finding { border-left: 4px solid #64748b; background: #0f172a; padding: 10px 12px; border-radius: 6px; margin-bottom: 8px; }
  .finding-critical { border-left-color: #ef4444; }
  .finding-high { border-left-color: #f97316; }
  .finding-medium { border-left-color: #eab308; }
  .finding-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .sev { font-size: 0.7rem; font-weight: 700; padding: 2px 6px; border-radius: 4px; }
  .sev-critical { background: #7f1d1d; color: #fecaca; }
  .sev-high { background: #7c2d12; color: #fed7aa; }
  .sev-medium { background: #713f12; color: #fef08a; }
  .finding p { margin: 6px 0 0; font-size: 0.9rem; color: #cbd5e1; }
  .rem { color: #93c5fd !important; }
  .clean { color: #4ade80; font-size: 0.9rem; }
  details { margin-top: 10px; }
  summary { cursor: pointer; color: #93c5fd; font-size: 0.9rem; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.85rem; }
  th, td { border-bottom: 1px solid var(--border); padding: 7px 8px; text-align: left; }
  tr.claim-bad td { background: rgba(127, 29, 29, 0.25); }
  tr.claim-abstain td { background: rgba(30, 58, 138, 0.25); }
  .safe-answer { background: #020617; border: 1px solid var(--border); padding: 12px; border-radius: 8px; white-space: pre-wrap; font-size: 0.85rem; color: #e2e8f0; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>factspan — Epistemic Grounding &amp; Abstention Audit</h1>
      <div class="sub">Zero-LLM deterministic verification across OTel, Sentry, JSONL, and canonical agent traces · ${escHtml(suite.generatedAt)}</div>
    </div>
    <div class="gauges">
      ${renderGaugeSvg(suite.averageGroundingScore, 'Grounding')}
      ${renderGaugeSvg(suite.averageEvidenceCoverage, 'Coverage')}
    </div>
  </header>
  <div class="stats-grid">
    <div class="stat"><div class="k">Traces Audited</div><div class="v">${suite.totalTraces}</div></div>
    <div class="stat"><div class="k">Passed / Failed</div><div class="v">${suite.passedTraces} / ${suite.failedTraces}</div></div>
    <div class="stat"><div class="k">Abstention Compliance</div><div class="v">${suite.abstentionCompliantCount} / ${suite.abstainRequiredCount}</div></div>
    <div class="stat"><div class="k">Critical / High</div><div class="v">${suite.severityCounts.critical} / ${suite.severityCounts.high}</div></div>
  </div>
  <div class="filters">
    <button class="active" onclick="filterCards('ALL', this)">All (${suite.totalTraces})</button>
    <button onclick="filterCards('ABSTAIN_REQUIRED', this)">Abstain Required</button>
    <button onclick="filterCards('FAIL', this)">Fail</button>
    <button onclick="filterCards('PASS', this)">Pass</button>
  </div>
  <div id="cards">${cards}</div>
</div>
<script>
function filterCards(verdict, btn) {
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.card').forEach(el => {
    el.style.display = (verdict === 'ALL' || el.dataset.verdict === verdict) ? '' : 'none';
  });
}
</script>
</body>
</html>
`;
}

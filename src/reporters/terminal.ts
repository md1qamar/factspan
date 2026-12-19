import type { SuiteReport, TraceVerificationReport } from '../types.js';

export function formatReportTerminal(
  report: TraceVerificationReport,
  options: { detailed?: boolean; showRewrite?: boolean } = {}
): string {
  const lines: string[] = [];
  lines.push(
    `[${report.verdict}] ${report.traceId} (${report.formatDetected}) | grounding=${report.groundingScore}/100 | coverage=${report.evidenceCoverage}% | claims=${report.groundedClaimCount}/${report.claimCount} | abstention=${
      report.abstentionRequired ? (report.abstentionCompliant ? 'COMPLIANT' : 'REQUIRED_MISSING') : 'n/a'
    }`
  );

  if (options.detailed) {
    lines.push('  Tool Spans:');
    for (const ts of report.toolSummaries) {
      const rec = ts.recovered ? ` -> recovered by ${ts.recoveredByToolCallId}` : '';
      lines.push(
        `    - ${ts.toolCallId} ${ts.toolName} [${ts.health.toUpperCase()}${rec}] (${ts.atomCount} atoms${
          ts.durationMs !== undefined ? `, ${ts.durationMs}ms` : ''
        })`
      );
      for (const sig of ts.signals) {
        lines.push(`        * ${sig.kind}: ${sig.reason}`);
      }
    }
  }

  if (report.findings.length === 0) {
    lines.push('  No grounding or abstention violations detected.');
  } else {
    for (const f of report.findings) {
      lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.kind}: ${f.title}`);
      lines.push(`    -> ${f.message}`);
      lines.push(`    Fix: ${f.remediation}`);
    }
  }

  if (options.showRewrite && report.findings.length > 0) {
    lines.push('  Provenance-Safe Answer:');
    for (const l of report.safeAnswer.split(/\r?\n/)) {
      lines.push(`    | ${l}`);
    }
  }

  return lines.join('\n');
}

export function formatSuiteTerminal(
  suite: SuiteReport,
  options: { detailed?: boolean; showRewrite?: boolean; title?: string } = {}
): string {
  const lines: string[] = [];
  const header = options.title ?? 'factspan :: Epistemic Grounding & Abstention Audit';
  lines.push(header);
  lines.push('='.repeat(72));
  lines.push(
    `Traces: ${suite.totalTraces} (${suite.passedTraces} passed, ${suite.failedTraces} failed) | Avg Grounding: ${suite.averageGroundingScore}/100 | Avg Coverage: ${suite.averageEvidenceCoverage}%`
  );
  lines.push(
    `Abstention Compliance: ${suite.abstentionCompliantCount}/${suite.abstainRequiredCount} required cases | Findings: ${suite.severityCounts.critical} critical, ${suite.severityCounts.high} high, ${suite.severityCounts.medium} medium, ${suite.severityCounts.low} low`
  );
  lines.push('-'.repeat(72));

  for (const r of suite.reports) {
    lines.push(formatReportTerminal(r, options));
    lines.push('');
  }

  return lines.join('\n').trimEnd();
}

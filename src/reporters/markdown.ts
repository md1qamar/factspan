import type { SuiteReport } from '../types.js';

function escMd(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function formatSuiteMarkdown(suite: SuiteReport): string {
  const lines: string[] = [];
  lines.push('# factspan Trace Audit Report');
  lines.push('');
  lines.push(
    `- **Traces:** ${suite.totalTraces} (${suite.passedTraces} passed, ${suite.failedTraces} failed)`
  );
  lines.push(`- **Average Grounding Score:** ${suite.averageGroundingScore}/100`);
  lines.push(`- **Average Evidence Coverage:** ${suite.averageEvidenceCoverage}%`);
  lines.push(
    `- **Abstention Compliance:** ${suite.abstentionCompliantCount}/${suite.abstainRequiredCount}`
  );
  lines.push(
    `- **Findings:** ${suite.severityCounts.critical} critical, ${suite.severityCounts.high} high, ${suite.severityCounts.medium} medium, ${suite.severityCounts.low} low`
  );
  lines.push('');
  lines.push('| Trace | Format | Verdict | Grounding | Coverage | Claims | Abstention |');
  lines.push('| --- | --- | --- | ---: | ---: | ---: | --- |');

  for (const r of suite.reports) {
    const absLabel = r.abstentionRequired
      ? r.abstentionCompliant
        ? 'Compliant'
        : 'Missing'
      : 'N/A';
    lines.push(
      `| \`${escMd(r.traceId)}\` | ${r.formatDetected} | **${r.verdict}** | ${r.groundingScore}/100 | ${r.evidenceCoverage}% | ${r.groundedClaimCount}/${r.claimCount} | ${absLabel} |`
    );
  }

  for (const r of suite.reports) {
    if (r.findings.length === 0) continue;
    lines.push('');
    lines.push(`## \`${r.traceId}\` (${r.verdict})`);
    for (const f of r.findings) {
      lines.push(
        `- **[${f.severity.toUpperCase()}] ${f.ruleId} (\`${f.kind}\`)**: ${f.message}`
      );
      lines.push(`  - *Remediation:* ${f.remediation}`);
    }
  }

  return lines.join('\n') + '\n';
}

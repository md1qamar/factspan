import type { FindingRuleId, Severity, SuiteReport } from '../types.js';

const RULE_DESCRIPTIONS: Record<FindingRuleId, { name: string; shortDescription: string }> = {
  'FS-001': {
    name: 'IgnoredIncompleteEvidence',
    shortDescription: 'Tool signaled incomplete/inconclusive evidence yet the agent answered definitively without abstaining.',
  },
  'FS-002': {
    name: 'SwallowedToolError',
    shortDescription: 'Unrecovered tool error or timeout was omitted from the agent final response.',
  },
  'FS-003': {
    name: 'ContradictedToolFact',
    shortDescription: 'Agent answer directly contradicts structured tool output (empty rows, failed status, or error count).',
  },
  'FS-004': {
    name: 'UngroundedMetric',
    shortDescription: 'Specific numeric metric in the agent response was not observed in prompt or healthy tool outputs.',
  },
  'FS-005': {
    name: 'UngroundedIdentifier',
    shortDescription: 'Identifier or file path in the agent response was not observed in prompt or tool outputs.',
  },
  'FS-006': {
    name: 'TruncationBlindness',
    shortDescription: 'Agent made an exhaustive claim over truncated or paginated tool output without disclosing partial coverage.',
  },
  'FS-007': {
    name: 'UnexecutedVerificationClaim',
    shortDescription: 'Agent claimed to have verified via tests/DB/logs/files without a matching healthy tool execution.',
  },
  'FS-008': {
    name: 'UnlabeledSpeculation',
    shortDescription: 'Causal diagnosis asserted definitively on missing or degraded evidence without uncertainty labels.',
  },
};

function toSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function formatSuiteSarif(suite: SuiteReport): string {
  const rules = (Object.keys(RULE_DESCRIPTIONS) as FindingRuleId[]).map((id) => ({
    id,
    name: RULE_DESCRIPTIONS[id].name,
    shortDescription: { text: RULE_DESCRIPTIONS[id].shortDescription },
  }));

  const results = [];
  for (const r of suite.reports) {
    const uri = r.sourceFile ? r.sourceFile.replace(/\\/g, '/') : `${r.traceId}.json`;
    for (const f of r.findings) {
      results.push({
        ruleId: f.ruleId,
        level: toSarifLevel(f.severity),
        message: {
          text: `${f.title} — ${f.message} Remediation: ${f.remediation}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
              region: { startLine: Math.max(1, (f.claimIndex ?? 0) + 1) },
            },
          },
        ],
        properties: {
          traceId: r.traceId,
          kind: f.kind,
          severity: f.severity,
          toolCallId: f.toolCallId ?? null,
          observedAtom: f.observedAtom ?? null,
        },
      });
    }
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'factspan',
            version: '0.1.0',
            informationUri: 'https://github.com/md1qamar/factspan',
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + '\n';
}

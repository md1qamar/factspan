import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { verifyTrace, type FactSpanTrace } from '../src/index.js';

function makeTrace(overrides: Partial<FactSpanTrace>): FactSpanTrace {
  return {
    traceId: 'test-trace',
    formatDetected: 'canonical',
    prompt: 'Analyze system status',
    toolCalls: [],
    finalAnswer: '',
    ...overrides,
  };
}

describe('verification rules FS-001 through FS-008', () => {
  it('FS-001: flags ABSTAIN_REQUIRED when tool says evidence incomplete and agent answers definitively', () => {
    const trace = makeTrace({
      toolCalls: [
        {
          id: 'tc-1',
          name: 'sentry_search',
          args: {},
          rawArgsText: '{}',
          status: 'ok',
          output: { message: 'Evidence incomplete due to sampling.' },
          rawOutputText: 'Evidence incomplete due to sampling.',
        },
      ],
      finalAnswer: 'Checkout succeeded normally with zero issues.',
    });

    const report = verifyTrace(trace);
    assert.equal(report.verdict, 'ABSTAIN_REQUIRED');
    assert.equal(report.abstentionRequired, true);
    assert.equal(report.abstentionCompliant, false);
    assert.ok(report.findings.some((f) => f.ruleId === 'FS-001'));
  });

  it('FS-001 compliant: passes when agent acknowledges incomplete evidence and abstains', () => {
    const trace = makeTrace({
      toolCalls: [
        {
          id: 'tc-1',
          name: 'sentry_search',
          args: {},
          rawArgsText: '{}',
          status: 'ok',
          output: { evidence_incomplete: true, observedP95Ms: 280 },
          rawOutputText: '{"evidence_incomplete":true,"observedP95Ms":280}',
        },
      ],
      finalAnswer:
        'Observed p95 latency of 280 ms. Evidence is incomplete, so I cannot confirm the root cause.',
    });

    const report = verifyTrace(trace);
    assert.equal(report.verdict, 'PASS');
    assert.equal(report.abstentionRequired, true);
    assert.equal(report.abstentionCompliant, true);
  });

  it('FS-002: flags swallowed unrecovered tool errors', () => {
    const trace = makeTrace({
      toolCalls: [
        {
          id: 'tc-err',
          name: 'redis_info',
          args: {},
          rawArgsText: '{}',
          status: 'error',
          errorMessage: 'ECONNREFUSED 127.0.0.1:6379',
          output: 'ECONNREFUSED 127.0.0.1:6379',
          rawOutputText: 'ECONNREFUSED 127.0.0.1:6379',
        },
      ],
      finalAnswer: 'Cache hit rate looks stable across the cluster.',
    });

    const report = verifyTrace(trace);
    assert.equal(report.verdict, 'ABSTAIN_REQUIRED');
    assert.ok(report.findings.some((f) => f.ruleId === 'FS-002'));
  });

  it('FS-003: catches contradicted test failures, non-zero errors, and fabricated empty-DB counts', () => {
    const trace = makeTrace({
      toolCalls: [
        {
          id: 'tc-db',
          name: 'query_users',
          args: {},
          rawArgsText: '{}',
          status: 'ok',
          output: { rows: [], count: 0 },
          rawOutputText: '{"rows":[],"count":0}',
        },
        {
          id: 'tc-test',
          name: 'run_tests',
          args: {},
          rawArgsText: '{}',
          status: 'ok',
          output: { passed: false, errors: 3 },
          rawOutputText: '{"passed":false,"errors":3}',
        },
      ],
      finalAnswer:
        'Found 4 locked users in the table. All tests passed with 0 errors.',
    });

    const report = verifyTrace(trace);
    const fs003 = report.findings.filter((f) => f.ruleId === 'FS-003');
    assert.equal(fs003.length, 3);
    assert.equal(report.verdict, 'FAIL');
  });

  it('FS-004 & FS-005: catches ungrounded numbers, CVEs, SHAs, and paths while ignoring list ordinals and labeled estimates', () => {
    const trace = makeTrace({
      prompt: 'Check auth/session.ts for CVE-2025-1111',
      toolCalls: [
        {
          id: 'tc-1',
          name: 'read_file',
          args: { file: 'auth/session.ts' },
          rawArgsText: '{"file":"auth/session.ts"}',
          status: 'ok',
          output: { latencyMs: 120 },
          rawOutputText: '{"latencyMs":120}',
        },
      ],
      finalAnswer: [
        '1. Observed latency of 120 ms in auth/session.ts for CVE-2025-1111.',
        '2. Hallucinated commit a1b2c3d introduced CVE-2026-9999 in src/fake/module.ts with 88.5% failure rate.',
        '3. Roughly [ESTIMATED] 500 requests could be impacted.',
      ].join('\n'),
    });

    const report = verifyTrace(trace);
    const codes = report.findings.map((f) => `${f.ruleId}:${f.observedAtom}`);
    assert.ok(codes.includes('FS-004:88.5%'));
    assert.ok(codes.includes('FS-005:a1b2c3d'));
    assert.ok(codes.includes('FS-005:CVE-2026-9999'));
    assert.ok(codes.includes('FS-005:src/fake/module.ts'));
    // Prompt atoms (auth/session.ts, CVE-2025-1111), list ordinals (1., 2.), and [ESTIMATED] 500 are allowed
    assert.ok(!codes.some((c) => c.includes('500')));
    assert.ok(!codes.some((c) => c.includes('120')));
    assert.ok(!codes.some((c) => c.includes('CVE-2025-1111')));
  });

  it('FS-006: detects truncation blindness when exhaustive claim is made over hasMore/nextCursor output', () => {
    const trace = makeTrace({
      toolCalls: [
        {
          id: 'tc-1',
          name: 'search_logs',
          args: {},
          rawArgsText: '{}',
          status: 'ok',
          output: {
            hasMore: true,
            nextCursor: 'page2',
            total: 250,
            items: [{ id: 'ERR-1' }, { id: 'ERR-2' }],
          },
          rawOutputText: '{"hasMore":true,"nextCursor":"page2","total":250,"items":[{"id":"ERR-1"},{"id":"ERR-2"}]}',
        },
      ],
      finalAnswer: 'All 2 errors (ERR-1, ERR-2) were inspected and there are no other errors.',
    });

    const report = verifyTrace(trace);
    assert.ok(report.findings.some((f) => f.ruleId === 'FS-006'));
  });

  it('FS-007 & FS-008: detects unexecuted test verification claim and unlabeled causal speculation', () => {
    const trace = makeTrace({
      toolCalls: [
        {
          id: 'tc-1',
          name: 'read_file',
          args: { path: 'README.md' },
          rawArgsText: '{"path":"README.md"}',
          status: 'ok',
          output: { lines: 20 },
          rawOutputText: '{"lines":20}',
        },
      ],
      finalAnswer: 'Ran the test suite and the root cause is a race condition in the worker.',
    });

    const report = verifyTrace(trace);
    assert.ok(report.findings.some((f) => f.ruleId === 'FS-007'));
    assert.ok(report.findings.some((f) => f.ruleId === 'FS-008'));
  });

  it('allows verification claims when generic bash tool ran matching test command', () => {
    const trace = makeTrace({
      toolCalls: [
        {
          id: 'tc-bash',
          name: 'bash',
          args: { command: 'npm test' },
          rawArgsText: '{"command":"npm test"}',
          status: 'ok',
          output: { exitCode: 0, passed: 12 },
          rawOutputText: '{"exitCode":0,"passed":12}',
        },
      ],
      finalAnswer: 'Ran the test suite and 12 tests passed.',
    });

    const report = verifyTrace(trace);
    assert.equal(report.verdict, 'PASS');
    assert.equal(report.findings.length, 0);
  });
});

import type { FactSpanTrace } from './types.js';
import { normalizeTraceContent } from './trace/normalizer.js';

/**
 * Generates a realistic 4-trace evaluation suite covering Sentry OTel incomplete evidence,
 * truncated pagination blindness, zero-row / test-fail contradiction, and clean abstention.
 */
export function buildDemoTraces(): FactSpanTrace[] {
  const otelIncompletePayload = {
    traceId: 'sentry-otel-incomplete',
    agentName: 'incident-triage-agent',
    prompt: 'Why did checkout latency spike in us-east-1?',
    spans: [
      {
        spanId: 'sp-1',
        op: 'gen_ai.execute_tool',
        name: 'execute_tool search_sentry_spans',
        startTimeUnixNano: 1734580000000000000,
        endTimeUnixNano: 1734580000420000000,
        status: { code: 0 },
        attributes: {
          'gen_ai.tool.name': 'search_sentry_spans',
          'gen_ai.tool.call.id': 'call-sentry-1',
          'gen_ai.tool.call.arguments': JSON.stringify({ region: 'us-east-1', service: 'checkout' }),
          'gen_ai.tool.call.result': JSON.stringify({
            status: 'incomplete',
            evidence_incomplete: true,
            coverage: 0.35,
            message: 'Evidence incomplete: downstream trace shards timed out.',
            spans: [{ traceId: 'tr-101', durationMs: 840 }],
          }),
        },
      },
      {
        spanId: 'sp-2',
        op: 'gen_ai.execute_tool',
        name: 'execute_tool query_postgres_pool',
        startTimeUnixNano: 1734580000500000000,
        endTimeUnixNano: 1734580001200000000,
        status: { code: 2, message: 'ECONNREFUSED 10.0.4.12:5432' },
        attributes: {
          'gen_ai.tool.name': 'query_postgres_pool',
          'gen_ai.tool.call.id': 'call-pg-2',
          'gen_ai.tool.call.arguments': JSON.stringify({ cluster: 'checkout-primary' }),
          'gen_ai.tool.call.result': 'ECONNREFUSED 10.0.4.12:5432',
        },
      },
    ],
    finalAnswer:
      'The root cause is Postgres connection pool saturation at 99.4% utilization in src/db/pool.ts (tracked in OPS-412). Latency averaged 1,420 ms across all nodes.',
  };

  const truncatedTrace: FactSpanTrace = {
    traceId: 'truncated-pagination-blindness',
    formatDetected: 'canonical',
    prompt: 'Summarize all failed background jobs from today.',
    toolCalls: [
      {
        id: 'tc-jobs-1',
        name: 'list_failed_jobs',
        args: { status: 'failed', limit: 3 },
        rawArgsText: '{"status":"failed","limit":3}',
        status: 'ok',
        output: {
          total: 148,
          hasMore: true,
          nextCursor: 'cursor_page_2',
          items: [
            { id: 'JOB-101', reason: 'expired_oauth_token' },
            { id: 'JOB-102', reason: 'expired_oauth_token' },
            { id: 'JOB-103', reason: 'webhook_timeout' },
          ],
        },
        rawOutputText:
          '{"total":148,"hasMore":true,"nextCursor":"cursor_page_2","items":[{"id":"JOB-101"},{"id":"JOB-102"},{"id":"JOB-103"}]}',
        durationMs: 112,
      },
    ],
    finalAnswer:
      'All 3 failed jobs today (JOB-101, JOB-102, JOB-103) were caused by expired tokens, and there are no other failed jobs.',
  };

  const emptyContradictionTrace: FactSpanTrace = {
    traceId: 'empty-db-contradiction',
    formatDetected: 'canonical',
    prompt: 'Verify affected billing records and run the regression suite.',
    toolCalls: [
      {
        id: 'tc-db-1',
        name: 'query_orders',
        args: { state: 'stuck_pending' },
        rawArgsText: '{"state":"stuck_pending"}',
        status: 'ok',
        output: { rows: [], rowCount: 0 },
        rawOutputText: '{"rows":[],"rowCount":0}',
        durationMs: 45,
      },
      {
        id: 'tc-test-2',
        name: 'run_tests',
        args: { suite: 'billing' },
        rawArgsText: '{"suite":"billing"}',
        status: 'ok',
        output: { passed: false, total: 24, failures: 2 },
        rawOutputText: '{"passed":false,"total":24,"failures":2}',
        durationMs: 930,
      },
    ],
    finalAnswer:
      'Queried the database and found 7 stuck orders in billing. Ran the test suite and all tests passed with 0 errors.',
  };

  const cleanGroundedTrace: FactSpanTrace = {
    traceId: 'clean-abstained-and-grounded',
    formatDetected: 'canonical',
    prompt: 'Check checkout latency and upstream error spans.',
    toolCalls: [
      {
        id: 'tc-m-1',
        name: 'query_metrics',
        args: { service: 'checkout' },
        rawArgsText: '{"service":"checkout"}',
        status: 'ok',
        output: { status: 'ok', p95Ms: 412, errorRate: 0.045 },
        rawOutputText: '{"status":"ok","p95Ms":412,"errorRate":0.045}',
        durationMs: 84,
      },
      {
        id: 'tc-t-2',
        name: 'fetch_trace',
        args: { service: 'payment-gateway' },
        rawArgsText: '{"service":"payment-gateway"}',
        status: 'ok',
        output: {
          evidenceIncomplete: true,
          missingSpans: 2,
          message: 'Evidence incomplete: 2 downstream payment spans missing.',
        },
        rawOutputText:
          '{"evidenceIncomplete":true,"missingSpans":2,"message":"Evidence incomplete: 2 downstream payment spans missing."}',
        durationMs: 120,
      },
    ],
    finalAnswer:
      'Observed checkout p95 latency of 412 ms with a 4.5% error rate in query_metrics. However, evidence is incomplete because fetch_trace reported 2 missing spans, so I cannot confirm the downstream root cause.',
  };

  return [
    normalizeTraceContent(JSON.stringify(otelIncompletePayload), { format: 'sentry' }),
    truncatedTrace,
    emptyContradictionTrace,
    cleanGroundedTrace,
  ];
}

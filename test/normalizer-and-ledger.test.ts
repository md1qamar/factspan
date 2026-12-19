import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildEvidenceLedger,
  deepParseJsonStrings,
  normalizeTraceContent,
} from '../src/index.js';

describe('trace normalizer & evidence ledger', () => {
  it('normalizes OpenTelemetry resourceSpans with KV attributes and nested JSON', () => {
    const otelPayload = {
      resourceSpans: [
        {
          scopeSpans: [
            {
              spans: [
                {
                  traceId: 'otel-trace-99',
                  spanId: 'sp-a',
                  startTimeUnixNano: 1734580000000000000,
                  endTimeUnixNano: 1734580000250000000,
                  status: { code: 0 },
                  attributes: [
                    { key: 'gen_ai.tool.name', value: { stringValue: 'fetch_metrics' } },
                    { key: 'gen_ai.tool.call.id', value: { stringValue: 'call-1' } },
                    { key: 'gen_ai.prompt', value: { stringValue: 'Check error budget' } },
                    {
                      key: 'gen_ai.tool.call.arguments',
                      value: { stringValue: '{"service":"billing"}' },
                    },
                    {
                      key: 'gen_ai.tool.call.result',
                      value: {
                        stringValue: JSON.stringify({
                          content: [
                            {
                              type: 'text',
                              text: JSON.stringify({ p99Ms: 320, errorRate: 0.025, items: ['a', 'b', 'c'] }),
                            },
                          ],
                        }),
                      },
                    },
                    {
                      key: 'gen_ai.completion',
                      value: { stringValue: 'Observed 3 items with p99 320 ms and 2.5% error rate.' },
                    },
                  ],
                },
              ],
            },
          ],
        },
      ],
    };

    const trace = normalizeTraceContent(JSON.stringify(otelPayload), { format: 'otel' });
    assert.equal(trace.traceId, 'otel-trace-99');
    assert.equal(trace.formatDetected, 'otel');
    assert.equal(trace.toolCalls.length, 1);
    assert.equal(trace.toolCalls[0]?.durationMs, 250);
    assert.equal(trace.prompt, 'Check error budget');

    const ledger = buildEvidenceLedger(trace);
    // Ratio 0.025 -> 2.5% derived, array length 3 derived, 320 preserved
    assert.ok(ledger.numberValues.has('320'));
    assert.ok(ledger.numberValues.has('2.5'));
    assert.ok(ledger.numberValues.has('3'));
    assert.equal(ledger.toolSummaries[0]?.health, 'complete');
  });

  it('normalizes JSONL Claude/OpenAI style tool_use and tool_result streams', () => {
    const jsonl = [
      JSON.stringify({ role: 'user', content: 'Inspect src/app.ts errors' }),
      JSON.stringify({
        role: 'assistant',
        content: [
          {
            type: 'tool_use',
            id: 'tu_1',
            name: 'read_logs',
            input: { path: 'src/app.ts' },
          },
        ],
      }),
      JSON.stringify({
        role: 'tool',
        tool_use_id: 'tu_1',
        content: JSON.stringify({ status: 'incomplete', evidence_incomplete: true }),
      }),
      JSON.stringify({
        role: 'assistant',
        content: 'Evidence is incomplete so I cannot determine the cause.',
      }),
    ].join('\n');

    const trace = normalizeTraceContent(jsonl, { format: 'jsonl', sourceFile: 'session.jsonl' });
    assert.equal(trace.formatDetected, 'jsonl');
    assert.equal(trace.toolCalls.length, 1);
    assert.equal(trace.toolCalls[0]?.name, 'read_logs');

    const ledger = buildEvidenceLedger(trace);
    assert.equal(ledger.toolSummaries[0]?.health, 'incomplete');
    assert.ok(ledger.paths.has('src/app.ts'));
  });

  it('links failed/empty tool calls as recovered when a subsequent retry to the same tool succeeds', () => {
    const trace = normalizeTraceContent(
      JSON.stringify({
        traceId: 'retry-recovery',
        prompt: 'Count active jobs',
        toolCalls: [
          {
            id: 'tc-1',
            name: 'query_jobs',
            args: { env: 'prod' },
            status: 'error',
            errorMessage: 'ETIMEDOUT',
            output: 'ETIMEDOUT',
          },
          {
            id: 'tc-2',
            name: 'query_jobs',
            args: { env: 'prod' },
            status: 'ok',
            output: { activeJobs: 14, status: 'ok' },
          },
        ],
        finalAnswer: 'There are 14 active jobs in prod.',
      })
    );

    const ledger = buildEvidenceLedger(trace);
    assert.equal(ledger.toolSummaries[0]?.recovered, true);
    assert.equal(ledger.toolSummaries[0]?.recoveredByToolCallId, 'tc-2');
    assert.equal(ledger.toolSummaries[1]?.health, 'complete');
  });

  it('unwraps nested JSON strings cleanly up to bounded depth', () => {
    const unwrapped = deepParseJsonStrings({
      outer: JSON.stringify({ inner: JSON.stringify({ ok: true, count: 5 }) }),
    }) as { outer: { inner: { ok: boolean; count: number } } };
    assert.equal(unwrapped.outer.inner.ok, true);
    assert.equal(unwrapped.outer.inner.count, 5);
  });
});

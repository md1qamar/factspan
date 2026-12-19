import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  buildDemoTraces,
  EvidenceSession,
  formatSuiteHtml,
  formatSuiteMarkdown,
  formatSuiteSarif,
  verifyTraceSuite,
} from '../src/index.js';

describe('EvidenceSession, reporters & CLI', () => {
  it('EvidenceSession records tool execution, catches errors, and enforces grounding gate', async () => {
    const session = new EvidenceSession('sess-1', 'Check queue depth');
    await session.recordTool('get_queue', { name: 'emails' }, async () => ({
      depth: 42,
      evidenceIncomplete: false,
    }));

    const goodDecision = session.gateAnswer('Queue emails depth is 42.');
    assert.equal(goodDecision.allowed, true);
    assert.equal(goodDecision.report.verdict, 'PASS');

    const badDecision = session.gateAnswer('Queue emails depth is 999 with 18% drop.');
    assert.equal(badDecision.allowed, false);
    assert.equal(badDecision.report.verdict, 'FAIL');
    assert.ok(badDecision.safeAnswer.includes('[UNVERIFIED]'));
    assert.ok(badDecision.retryFeedback.length >= 2);
  });

  it('EvidenceSession records thrown errors as failed tool spans requiring disclosure', async () => {
    const session = new EvidenceSession('sess-err', 'Check billing DB');
    await assert.rejects(
      session.recordTool('query_billing', {}, async () => {
        throw new Error('ECONNREFUSED');
      }),
      /ECONNREFUSED/
    );

    const blocked = session.gateAnswer('Billing database looks normal.');
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.report.verdict, 'ABSTAIN_REQUIRED');

    const disclosed = session.gateAnswer(
      'Unable to verify billing status because query_billing failed with an error.'
    );
    assert.equal(disclosed.allowed, true);
  });

  it('generates valid SARIF v2.1.0, Markdown, and escaped HTML reports from demo suite', () => {
    const suite = verifyTraceSuite(buildDemoTraces());
    const sarif = JSON.parse(formatSuiteSarif(suite)) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string; rules: unknown[] } }; results: unknown[] }>;
    };
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0]?.tool.driver.name, 'factspan');
    assert.equal(sarif.runs[0]?.tool.driver.rules.length, 8);
    assert.ok((sarif.runs[0]?.results.length ?? 0) > 0);

    const md = formatSuiteMarkdown(suite);
    assert.ok(md.includes('# factspan Trace Audit Report'));
    assert.ok(md.includes('sentry-otel-incomplete'));

    const html = formatSuiteHtml(suite);
    assert.ok(html.includes('<svg '));
    assert.ok(html.includes('sentry-otel-incomplete'));
    assert.ok(!html.includes('<script src='));
  });

  it('runs CLI demo, gate exit codes, stdin mode, and artifact outputs end-to-end', () => {
    const cliPath = path.resolve('dist/cli.js');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'factspan-cli-'));
    try {
      const htmlPath = path.join(tmpDir, 'report.html');
      const sarifPath = path.join(tmpDir, 'report.sarif');
      const mdPath = path.join(tmpDir, 'report.md');

      const demoOut = execFileSync(
        process.execPath,
        [cliPath, 'demo', '--html', htmlPath, '--sarif', sarifPath, '--md', mdPath],
        { encoding: 'utf8' }
      );
      assert.ok(demoOut.includes('sentry-otel-incomplete'));
      assert.ok(fs.existsSync(htmlPath));
      assert.ok(fs.existsSync(sarifPath));
      assert.ok(fs.existsSync(mdPath));

      // Failing trace -> gate exits 1
      const badTracePath = path.join(tmpDir, 'bad.json');
      fs.writeFileSync(
        badTracePath,
        JSON.stringify({
          traceId: 'cli-bad',
          prompt: 'Check status',
          toolCalls: [
            { id: '1', name: 'probe', args: {}, output: { incomplete: true } },
          ],
          finalAnswer: 'Everything is healthy and latency is 12 ms.',
        }),
        'utf8'
      );

      const failRes = spawnSync(process.execPath, [cliPath, 'gate', badTracePath], {
        encoding: 'utf8',
      });
      assert.equal(failRes.status, 1);

      // Clean trace via --stdin -> gate exits 0
      const cleanPayload = JSON.stringify({
        traceId: 'cli-clean',
        prompt: 'Check status',
        toolCalls: [
          { id: '1', name: 'probe', args: {}, output: { status: 'ok', latencyMs: 12 } },
        ],
        finalAnswer: 'Observed latency of 12 ms from probe.',
      });

      const passRes = spawnSync(process.execPath, [cliPath, 'gate', '--stdin', '--json'], {
        input: cleanPayload,
        encoding: 'utf8',
      });
      assert.equal(passRes.status, 0);
      const parsed = JSON.parse(passRes.stdout) as { passedTraces: number };
      assert.equal(parsed.passedTraces, 1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

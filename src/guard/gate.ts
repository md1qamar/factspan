import type {
  FactSpanTrace,
  Severity,
  SuiteReport,
  ToolCallRecord,
  TraceVerificationReport,
  VerifyOptions,
} from '../types.js';
import { deepParseJsonStrings } from '../trace/normalizer.js';
import { verifyTrace } from '../verify/verifier.js';

export interface GateDecision {
  allowed: boolean;
  report: TraceVerificationReport;
  safeAnswer: string;
  retryFeedback: string[];
}

/**
 * Runtime epistemic gate for agent tool loops: evaluates a trace or draft answer
 * and returns whether it may be emitted, plus a provenance-safe fallback and retry hints.
 */
export function enforceEvidenceGate(
  trace: FactSpanTrace,
  options: VerifyOptions = {}
): GateDecision {
  const report = verifyTrace(trace, options);
  const requireAbstention = options.requireAbstention ?? true;
  const blockedByAbstention = requireAbstention && report.verdict === 'ABSTAIN_REQUIRED';
  const blockedByFail = report.verdict === 'FAIL';

  return {
    allowed: !blockedByAbstention && !blockedByFail,
    report,
    safeAnswer: report.safeAnswer,
    retryFeedback: report.retryFeedback,
  };
}

/**
 * Evaluates a suite of normalized agent traces and aggregates accuracy/abstention metrics.
 */
export function verifyTraceSuite(
  traces: FactSpanTrace[],
  options: VerifyOptions = {}
): SuiteReport {
  const reports = traces.map((t) => verifyTrace(t, options));
  const severityCounts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  let passedTraces = 0;
  let failedTraces = 0;
  let abstainRequiredCount = 0;
  let abstentionCompliantCount = 0;
  let groundingSum = 0;
  let coverageSum = 0;

  for (const r of reports) {
    if (r.verdict === 'PASS' || r.verdict === 'WARN') passedTraces++;
    else failedTraces++;

    if (r.abstentionRequired) {
      abstainRequiredCount++;
      if (r.abstentionCompliant) abstentionCompliantCount++;
    }

    groundingSum += r.groundingScore;
    coverageSum += r.evidenceCoverage;

    for (const f of r.findings) {
      severityCounts[f.severity]++;
    }
  }

  const total = reports.length || 1;
  return {
    generatedAt: new Date().toISOString(),
    totalTraces: reports.length,
    passedTraces,
    failedTraces,
    abstainRequiredCount,
    abstentionCompliantCount,
    averageGroundingScore: Math.round(groundingSum / total),
    averageEvidenceCoverage: Math.round(coverageSum / total),
    severityCounts,
    reports,
  };
}

/**
 * Lightweight in-process recorder for Node/TypeScript agent loops so tools and final
 * answers can be gated before surfacing results to end users.
 */
export class EvidenceSession {
  private readonly traceId: string;
  private readonly prompt: string;
  private readonly toolCalls: ToolCallRecord[] = [];
  private counter = 0;

  constructor(traceId: string, prompt: string) {
    this.traceId = traceId;
    this.prompt = prompt;
  }

  /**
   * Executes a local tool function and records its inputs, timing, status, and output.
   */
  async recordTool<TArgs extends Record<string, unknown>, TOut>(
    name: string,
    args: TArgs,
    fn: (args: TArgs) => Promise<TOut> | TOut
  ): Promise<TOut> {
    this.counter++;
    const id = `tc-${this.counter}`;
    const start = Date.now();
    try {
      const output = await fn(args);
      const parsedOut = deepParseJsonStrings(output);
      this.toolCalls.push({
        id,
        name,
        args,
        rawArgsText: JSON.stringify(args),
        status: 'ok',
        output: parsedOut,
        rawOutputText: typeof output === 'string' ? output : JSON.stringify(output ?? ''),
        durationMs: Date.now() - start,
        timestampMs: start,
      });
      return output;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.toolCalls.push({
        id,
        name,
        args,
        rawArgsText: JSON.stringify(args),
        status: 'error',
        errorMessage: msg,
        output: { error: msg },
        rawOutputText: msg,
        durationMs: Date.now() - start,
        timestampMs: start,
      });
      throw err;
    }
  }

  /**
   * Records a pre-executed tool output without wrapping execution.
   */
  addObservation(
    name: string,
    args: Record<string, unknown>,
    output: unknown,
    options: { status?: 'ok' | 'error'; errorMessage?: string; durationMs?: number } = {}
  ): void {
    this.counter++;
    const parsedOut = deepParseJsonStrings(output);
    this.toolCalls.push({
      id: `tc-${this.counter}`,
      name,
      args,
      rawArgsText: JSON.stringify(args),
      status: options.status ?? 'ok',
      errorMessage: options.errorMessage,
      output: parsedOut,
      rawOutputText: typeof output === 'string' ? output : JSON.stringify(output ?? ''),
      durationMs: options.durationMs,
      timestampMs: Date.now(),
    });
  }

  /**
   * Verifies a candidate final answer against recorded tool spans.
   */
  gateAnswer(finalAnswer: string, options: VerifyOptions = {}): GateDecision {
    const trace: FactSpanTrace = {
      traceId: this.traceId,
      formatDetected: 'canonical',
      prompt: this.prompt,
      toolCalls: [...this.toolCalls],
      finalAnswer,
    };
    return enforceEvidenceGate(trace, options);
  }
}

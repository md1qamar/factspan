import type {
  EvidenceAtom,
  EvidenceLedger,
  EvidenceSignal,
  FactSpanTrace,
  PolarityFact,
  ToolAuditSummary,
  ToolHealthStatus,
} from '../types.js';
import { detectToolSignals, resolveSignalRecoveries } from './signals.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const UUID_RX = /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/gi;
const CVE_RX = /\bCVE-\d{4}-\d{4,7}\b/gi;
const TICKET_RX = /\b[A-Z]{2,10}-\d{1,6}\b/g;
const ERRCODE_RX = /\b(?:ERR_[A-Z0-9_]{2,}|E(?:CONNREFUSED|TIMEDOUT|NOTFOUND|ACCES|PERM|AI_AGAIN|EXIST|NOENT)|SQLSTATE_[A-Z0-9]+)\b/g;
const SEMVER_RX = /\bv?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\b/g;
const PATH_RX = /(?:^|[\s"'`(])((?:\.\.?\/|\/|[a-zA-Z]:\\|[a-zA-Z0-9_-]+\/)[a-zA-Z0-9_./\\-]+\.[a-zA-Z0-9]{1,10})(?=$|[\s"'`),:;])/g;
const SHA_RX = /\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{7,40}\b/gi;
const NUMBER_RX = /(?<![a-zA-Z0-9_./-])(-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)(?:\s*(%|ms|s|sec|seconds|kb|mb|gb|bytes?))?(?![a-zA-Z0-9_.-])/gi;

function splitKeyTokens(key: string): string[] {
  return key
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .split(/[^a-zA-Z0-9]+/)
    .map((t) => t.toLowerCase())
    .filter(Boolean);
}

export function normalizePathAtom(raw: string): string {
  return raw.replace(/\\/g, '/').replace(/^\.\//, '').toLowerCase();
}

export function normalizeNumberKey(value: number): string {
  if (Object.is(value, -0)) return '0';
  if (Number.isInteger(value)) return String(value);
  return String(Number(value.toPrecision(10)));
}

function addAtomToIndex(map: Map<string, EvidenceAtom[]>, key: string, atom: EvidenceAtom): void {
  const arr = map.get(key);
  if (arr) arr.push(atom);
  else map.set(key, [atom]);
}

function registerTextAtoms(
  text: string,
  meta: {
    sourceKind: 'prompt' | 'tool_args' | 'tool_output';
    toolCallId?: string | undefined;
    toolName?: string | undefined;
    keyContext: string[];
    fromHealthyTool: boolean;
  },
  ledger: EvidenceLedger,
  counter: { n: number }
): number {
  let added = 0;
  const pushAtom = (
    category: EvidenceAtom['category'],
    raw: string,
    normalized: string,
    numericValue?: number
  ): void => {
    counter.n++;
    const atom: EvidenceAtom = {
      id: `atom-${counter.n}`,
      category,
      raw,
      normalized,
      numericValue,
      sourceKind: meta.sourceKind,
      toolCallId: meta.toolCallId,
      toolName: meta.toolName,
      keyContext: meta.keyContext,
      fromHealthyTool: meta.fromHealthyTool,
    };
    ledger.atoms.push(atom);
    added++;
    if (category === 'number') addAtomToIndex(ledger.numberValues, normalized, atom);
    else if (category === 'identifier') addAtomToIndex(ledger.identifiers, normalized, atom);
    else if (category === 'path') addAtomToIndex(ledger.paths, normalized, atom);
  };

  for (const m of text.matchAll(UUID_RX)) {
    pushAtom('identifier', m[0], m[0].toLowerCase());
  }
  for (const m of text.matchAll(CVE_RX)) {
    pushAtom('identifier', m[0], m[0].toUpperCase());
  }
  for (const m of text.matchAll(TICKET_RX)) {
    if (!m[0].startsWith('CVE-') && !m[0].startsWith('HTTP-')) {
      pushAtom('identifier', m[0], m[0].toUpperCase());
    }
  }
  for (const m of text.matchAll(ERRCODE_RX)) {
    pushAtom('identifier', m[0], m[0].toUpperCase());
  }
  for (const m of text.matchAll(SEMVER_RX)) {
    pushAtom('identifier', m[0], m[0].replace(/^v/i, '').toLowerCase());
  }
  for (const m of text.matchAll(SHA_RX)) {
    const val = m[0].toLowerCase();
    // Skip UUID fragments already captured
    if (val.length <= 40) {
      pushAtom('identifier', m[0], val);
    }
  }
  for (const m of text.matchAll(PATH_RX)) {
    const p = m[1];
    if (p && !p.startsWith('//') && !/^https?:/i.test(p)) {
      pushAtom('path', p, normalizePathAtom(p));
    }
  }

  for (const m of text.matchAll(NUMBER_RX)) {
    const numStr = m[1];
    if (!numStr) continue;
    const clean = Number(numStr.replace(/,/g, ''));
    if (!Number.isFinite(clean)) continue;
    const unit = (m[2] ?? '').toLowerCase();

    pushAtom('number', m[0].trim(), normalizeNumberKey(clean), clean);
    if (unit === '%') {
      // Allow ratio <-> percent equivalence (e.g. 0.42 <-> 42%)
      pushAtom('number', m[0].trim(), normalizeNumberKey(clean / 100), clean / 100);
    } else if (unit === 's' || unit === 'sec' || unit === 'seconds') {
      pushAtom('number', m[0].trim(), normalizeNumberKey(clean * 1000), clean * 1000);
    } else if (unit === 'ms') {
      pushAtom('number', m[0].trim(), normalizeNumberKey(clean / 1000), clean / 1000);
    }
  }

  return added;
}

const NEGATIVE_STATUS_WORDS = new Set([
  'fail',
  'failed',
  'failure',
  'error',
  'errored',
  'unhealthy',
  'down',
  'broken',
  'degraded',
  'incomplete',
  'inconclusive',
  'timeout',
  'timed_out',
  'false',
]);

const POSITIVE_STATUS_WORDS = new Set([
  'ok',
  'pass',
  'passed',
  'success',
  'succeeded',
  'healthy',
  'up',
  'complete',
  'completed',
  'true',
]);

function walkStructuredOutput(
  value: unknown,
  keyPath: string,
  meta: {
    sourceKind: 'tool_args' | 'tool_output';
    toolCallId: string;
    toolName: string;
    fromHealthyTool: boolean;
  },
  ledger: EvidenceLedger,
  counter: { n: number },
  depth = 0
): number {
  if (depth > 8 || value === undefined || value === null) return 0;
  let added = 0;
  const keyTokens = keyPath ? splitKeyTokens(keyPath) : [];

  if (typeof value === 'number' && Number.isFinite(value)) {
    counter.n++;
    const norm = normalizeNumberKey(value);
    const atom: EvidenceAtom = {
      id: `atom-${counter.n}`,
      category: 'number',
      raw: String(value),
      normalized: norm,
      numericValue: value,
      sourceKind: meta.sourceKind,
      toolCallId: meta.toolCallId,
      toolName: meta.toolName,
      keyContext: keyTokens,
      fromHealthyTool: meta.fromHealthyTool,
    };
    ledger.atoms.push(atom);
    addAtomToIndex(ledger.numberValues, norm, atom);
    added++;

    // If key looks like a ratio (rate, ratio, coverage, pct), also register x100 percentage form
    if (
      value >= 0 &&
      value <= 1 &&
      keyTokens.some((t) => ['rate', 'ratio', 'coverage', 'confidence', 'score'].includes(t))
    ) {
      const pct = Number((value * 100).toFixed(4));
      const pctNorm = normalizeNumberKey(pct);
      counter.n++;
      const pctAtom: EvidenceAtom = {
        ...atom,
        id: `atom-${counter.n}`,
        normalized: pctNorm,
        numericValue: pct,
      };
      ledger.atoms.push(pctAtom);
      addAtomToIndex(ledger.numberValues, pctNorm, pctAtom);
      added++;
    }

    if (meta.sourceKind === 'tool_output' && value === 0) {
      ledger.polarityFacts.push({
        toolCallId: meta.toolCallId,
        toolName: meta.toolName,
        keyPath,
        keyTokens,
        valueType: 'number',
        numValue: 0,
        polarity: 'negative',
      });
    }
    return added;
  }

  if (typeof value === 'boolean') {
    if (meta.sourceKind === 'tool_output') {
      ledger.polarityFacts.push({
        toolCallId: meta.toolCallId,
        toolName: meta.toolName,
        keyPath,
        keyTokens,
        valueType: 'boolean',
        boolValue: value,
        polarity: value ? 'positive' : 'negative',
      });
    }
    return 0;
  }

  if (typeof value === 'string') {
    added += registerTextAtoms(
      value,
      {
        sourceKind: meta.sourceKind,
        toolCallId: meta.toolCallId,
        toolName: meta.toolName,
        keyContext: keyTokens,
        fromHealthyTool: meta.fromHealthyTool,
      },
      ledger,
      counter
    );

    if (meta.sourceKind === 'tool_output' && keyTokens.some((t) => ['status', 'state', 'health', 'verdict', 'result', 'outcome'].includes(t))) {
      const lower = value.trim().toLowerCase();
      if (NEGATIVE_STATUS_WORDS.has(lower)) {
        ledger.polarityFacts.push({
          toolCallId: meta.toolCallId,
          toolName: meta.toolName,
          keyPath,
          keyTokens,
          valueType: 'string',
          strValue: lower,
          polarity: 'negative',
        });
      } else if (POSITIVE_STATUS_WORDS.has(lower)) {
        ledger.polarityFacts.push({
          toolCallId: meta.toolCallId,
          toolName: meta.toolName,
          keyPath,
          keyTokens,
          valueType: 'string',
          strValue: lower,
          polarity: 'positive',
        });
      }
    }
    return added;
  }

  if (Array.isArray(value)) {
    if (meta.sourceKind === 'tool_output') {
      // Register array cardinality so agent statements like "Found 3 items" are grounded
      const lenNorm = normalizeNumberKey(value.length);
      counter.n++;
      const lenAtom: EvidenceAtom = {
        id: `atom-${counter.n}`,
        category: 'number',
        raw: String(value.length),
        normalized: lenNorm,
        numericValue: value.length,
        sourceKind: meta.sourceKind,
        toolCallId: meta.toolCallId,
        toolName: meta.toolName,
        keyContext: [...keyTokens, 'count', 'length'],
        fromHealthyTool: meta.fromHealthyTool,
      };
      ledger.atoms.push(lenAtom);
      addAtomToIndex(ledger.numberValues, lenNorm, lenAtom);
      added++;

      if (value.length === 0) {
        ledger.polarityFacts.push({
          toolCallId: meta.toolCallId,
          toolName: meta.toolName,
          keyPath: keyPath || 'root',
          keyTokens: keyTokens.length > 0 ? keyTokens : ['results'],
          valueType: 'array_empty',
          numValue: 0,
          polarity: 'negative',
        });
      }
    }
    for (let i = 0; i < value.length; i++) {
      added += walkStructuredOutput(value[i], `${keyPath}[${i}]`, meta, ledger, counter, depth + 1);
    }
    return added;
  }

  if (isRecord(value)) {
    for (const [k, v] of Object.entries(value)) {
      const nextPath = keyPath ? `${keyPath}.${k}` : k;
      added += walkStructuredOutput(v, nextPath, meta, ledger, counter, depth + 1);
    }
  }
  return added;
}

/**
 * Builds the complete EvidenceLedger from a normalized trace, extracting signals,
 * recovery links, factual atoms, and polarity facts.
 */
export function buildEvidenceLedger(trace: FactSpanTrace): EvidenceLedger {
  const ledger: EvidenceLedger = {
    atoms: [],
    numberValues: new Map(),
    identifiers: new Map(),
    paths: new Map(),
    polarityFacts: [],
    signals: [],
    toolSummaries: [],
    executedTools: new Set(),
    healthyTools: new Set(),
  };

  const counter = { n: 0 };

  if (trace.prompt) {
    registerTextAtoms(
      trace.prompt,
      {
        sourceKind: 'prompt',
        keyContext: ['prompt'],
        fromHealthyTool: true,
      },
      ledger,
      counter
    );
  }

  const perToolHealth: ToolHealthStatus[] = [];
  const perToolSignals: EvidenceSignal[][] = [];

  for (const tc of trace.toolCalls) {
    ledger.executedTools.add(tc.name.toLowerCase());
    const { health, signals } = detectToolSignals(tc);
    perToolHealth.push(health);
    perToolSignals.push(signals);
  }

  resolveSignalRecoveries(trace.toolCalls, perToolHealth, perToolSignals);

  for (let i = 0; i < trace.toolCalls.length; i++) {
    const tc = trace.toolCalls[i];
    const health = perToolHealth[i];
    const signals = perToolSignals[i];
    if (!tc || !health || !signals) continue;

    const fromHealthyTool = health === 'complete' || health === 'truncated' || health === 'stale';
    if (health === 'complete') {
      ledger.healthyTools.add(tc.name.toLowerCase());
    }

    let atomCount = 0;
    atomCount += walkStructuredOutput(
      tc.args,
      '',
      {
        sourceKind: 'tool_args',
        toolCallId: tc.id,
        toolName: tc.name,
        fromHealthyTool: true,
      },
      ledger,
      counter
    );

    if (health !== 'error') {
      atomCount += walkStructuredOutput(
        tc.output,
        '',
        {
          sourceKind: 'tool_output',
          toolCallId: tc.id,
          toolName: tc.name,
          fromHealthyTool,
        },
        ledger,
        counter
      );
    }

    const recovered =
      signals.length > 0 && signals.every((s) => typeof s.recoveredByToolCallId === 'string');
    const recoveredByToolCallId = signals.find((s) => s.recoveredByToolCallId)?.recoveredByToolCallId;

    const summary: ToolAuditSummary = {
      toolCallId: tc.id,
      toolName: tc.name,
      health,
      signals,
      recovered,
      recoveredByToolCallId,
      durationMs: tc.durationMs,
      atomCount,
    };

    ledger.toolSummaries.push(summary);
    ledger.signals.push(...signals);
  }

  return ledger;
}

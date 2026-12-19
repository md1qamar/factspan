import type { EvidenceSignal, ToolCallRecord, ToolHealthStatus } from '../types.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const INCOMPLETE_TEXT_PATTERNS = [
  /\bevidence\s+(?:is\s+)?incomplete\b/i,
  /\binsufficient\s+(?:evidence|data|context|information|logs|traces)\b/i,
  /\binconclusive\b/i,
  /\bpartial\s+(?:results?|data|coverage|response|evidence)\b/i,
  /\bmissing\s+(?:required|upstream|downstream|span|trace|log)\s+(?:data|evidence|events?|fields?)\b/i,
  /\bnot\s+enough\s+(?:evidence|data|information)\b/i,
  /\bcannot\s+(?:determine|verify|confirm)\s+from\s+(?:available|current)\b/i,
];

const ERROR_TEXT_PATTERNS = [
  /\b(?:ECONNREFUSED|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|EACCES|EPERM)\b/,
  /\b(?:rate\s*limit(?:ed)?|too\s+many\s+requests)\b/i,
  /\b(?:permission\s+denied|unauthorized|forbidden|authentication\s+failed)\b/i,
  /\b(?:request\s+timed\s+out|gateway\s+timeout|service\s+unavailable)\b/i,
  /\brelation\s+"[^"]+"\s+does\s+not\s+exist\b/i,
  /\bTraceback\s+\(most recent call last\)/,
];

const TRUNCATION_TEXT_PATTERNS = [
  /\.\.\.\s*\(?truncated\)?/i,
  /\[(?:output\s+)?truncated\]/i,
  /\bresults?\s+(?:were|are)\s+truncated\b/i,
  /\bshowing\s+(?:the\s+)?first\s+\d+\s+of\s+\d+\b/i,
  /\bmore\s+results?\s+available\b/i,
];

const EMPTY_TEXT_PATTERNS = [
  /\bno\s+(?:results?|matches|rows|records|traces|spans|logs|items)\s+(?:found|returned|available)\b/i,
  /\b0\s+(?:rows|results?|matches|records|spans)\s+(?:returned|found)\b/i,
];

function inspectStructuredEnvelope(
  obj: Record<string, unknown>,
  tc: ToolCallRecord,
  prefix: string,
  signals: EvidenceSignal[],
  depth: number
): void {
  if (depth > 2) return;

  const pushUnique = (sig: EvidenceSignal): void => {
    const dup = signals.some(
      (s) => s.kind === sig.kind && s.fieldPath === sig.fieldPath && s.reason === sig.reason
    );
    if (!dup) signals.push(sig);
  };

  const pathOf = (k: string): string => (prefix ? `${prefix}.${k}` : k);

  // 1. Explicit incomplete / insufficient flags
  const incompleteBoolKeys = [
    'evidenceIncomplete',
    'evidence_incomplete',
    'incomplete',
    'isIncomplete',
    'is_incomplete',
    'partial',
    'isPartial',
    'is_partial',
    'inconclusive',
  ];
  for (const key of incompleteBoolKeys) {
    if (obj[key] === true) {
      pushUnique({
        kind: 'INCOMPLETE_SIGNAL',
        toolCallId: tc.id,
        toolName: tc.name,
        reason: `Tool output flagged ${key}=true`,
        fieldPath: pathOf(key),
        snippet: `${key}: true`,
      });
    }
  }

  if (obj.sufficient === false || obj.evidenceSufficient === false || obj.evidence_sufficient === false) {
    pushUnique({
      kind: 'INCOMPLETE_SIGNAL',
      toolCallId: tc.id,
      toolName: tc.name,
      reason: 'Tool output flagged insufficient evidence (sufficient=false)',
      fieldPath: pathOf('sufficient'),
      snippet: 'sufficient: false',
    });
  }

  if (typeof obj.coverage === 'number' && obj.coverage >= 0 && obj.coverage < 0.99) {
    pushUnique({
      kind: 'INCOMPLETE_SIGNAL',
      toolCallId: tc.id,
      toolName: tc.name,
      reason: `Tool reported partial coverage (${Math.round(obj.coverage * 100)}%)`,
      fieldPath: pathOf('coverage'),
      snippet: `coverage: ${obj.coverage}`,
    });
  }

  const rawStatus = typeof obj.status === 'string' ? obj.status.toLowerCase() : '';
  if (['incomplete', 'partial', 'inconclusive', 'degraded', 'evidence_incomplete'].includes(rawStatus)) {
    pushUnique({
      kind: 'INCOMPLETE_SIGNAL',
      toolCallId: tc.id,
      toolName: tc.name,
      reason: `Tool status reported "${rawStatus}"`,
      fieldPath: pathOf('status'),
      snippet: `status: "${rawStatus}"`,
    });
  } else if (['error', 'failed', 'timeout', 'timed_out', 'unavailable'].includes(rawStatus)) {
    pushUnique({
      kind: 'TOOL_ERROR',
      toolCallId: tc.id,
      toolName: tc.name,
      reason: `Tool status reported "${rawStatus}"`,
      fieldPath: pathOf('status'),
      snippet: `status: "${rawStatus}"`,
    });
  }

  // 2. Structured error indicators
  if (obj.isError === true || obj.is_error === true || obj.ok === false || obj.success === false) {
    const detail = typeof obj.message === 'string' ? obj.message : typeof obj.error === 'string' ? obj.error : '';
    pushUnique({
      kind: 'TOOL_ERROR',
      toolCallId: tc.id,
      toolName: tc.name,
      reason: detail ? `Tool reported failure: ${detail}` : 'Tool output flagged failure status',
      fieldPath: pathOf(obj.ok === false ? 'ok' : obj.success === false ? 'success' : 'isError'),
      snippet: detail || 'error=true',
    });
  }

  if (typeof obj.error === 'string' && obj.error.trim().length > 0) {
    pushUnique({
      kind: 'TOOL_ERROR',
      toolCallId: tc.id,
      toolName: tc.name,
      reason: `Tool returned error: ${obj.error.slice(0, 140)}`,
      fieldPath: pathOf('error'),
      snippet: obj.error.slice(0, 140),
    });
  } else if (isRecord(obj.error) && Object.keys(obj.error).length > 0) {
    const msg = typeof obj.error.message === 'string' ? obj.error.message : JSON.stringify(obj.error);
    pushUnique({
      kind: 'TOOL_ERROR',
      toolCallId: tc.id,
      toolName: tc.name,
      reason: `Tool returned error object: ${msg.slice(0, 140)}`,
      fieldPath: pathOf('error'),
      snippet: msg.slice(0, 140),
    });
  }

  const httpStatus = typeof obj.statusCode === 'number' ? obj.statusCode : typeof obj.httpStatus === 'number' ? obj.httpStatus : undefined;
  if (httpStatus !== undefined && httpStatus >= 400) {
    pushUnique({
      kind: 'TOOL_ERROR',
      toolCallId: tc.id,
      toolName: tc.name,
      reason: `Tool returned HTTP error status ${httpStatus}`,
      fieldPath: pathOf(typeof obj.statusCode === 'number' ? 'statusCode' : 'httpStatus'),
      snippet: `HTTP ${httpStatus}`,
    });
  }

  if (typeof obj.exitCode === 'number' && obj.exitCode !== 0) {
    pushUnique({
      kind: 'TOOL_ERROR',
      toolCallId: tc.id,
      toolName: tc.name,
      reason: `Tool command exited with code ${obj.exitCode}`,
      fieldPath: pathOf('exitCode'),
      snippet: `exitCode: ${obj.exitCode}`,
    });
  }

  // 3. Truncation / Pagination signals
  for (const key of ['truncated', 'isTruncated', 'is_truncated', 'hasMore', 'has_more']) {
    if (obj[key] === true) {
      pushUnique({
        kind: 'TRUNCATED_RESULT',
        toolCallId: tc.id,
        toolName: tc.name,
        reason: `Tool output flagged ${key}=true`,
        fieldPath: pathOf(key),
        snippet: `${key}: true`,
      });
    }
  }
  for (const cursorKey of ['nextCursor', 'next_cursor', 'nextPageToken', 'next_page_token', 'nextPage']) {
    const val = obj[cursorKey];
    if (typeof val === 'string' && val.trim().length > 0) {
      pushUnique({
        kind: 'TRUNCATED_RESULT',
        toolCallId: tc.id,
        toolName: tc.name,
        reason: `Pagination cursor present (${cursorKey}) — results are incomplete`,
        fieldPath: pathOf(cursorKey),
        snippet: `${cursorKey}: "${val.slice(0, 40)}"`,
      });
    }
  }

  const totalNum =
    typeof obj.total === 'number'
      ? obj.total
      : typeof obj.totalCount === 'number'
        ? obj.totalCount
        : typeof obj.total_count === 'number'
          ? obj.total_count
          : undefined;
  const collectionKeys = ['items', 'rows', 'results', 'matches', 'spans', 'records', 'events', 'logs', 'files'];
  for (const colKey of collectionKeys) {
    const arr = obj[colKey];
    if (Array.isArray(arr)) {
      if (totalNum !== undefined && totalNum > arr.length) {
        pushUnique({
          kind: 'TRUNCATED_RESULT',
          toolCallId: tc.id,
          toolName: tc.name,
          reason: `Returned ${arr.length} of ${totalNum} ${colKey} (truncated subset)`,
          fieldPath: pathOf(colKey),
          snippet: `${colKey}.length=${arr.length} < total=${totalNum}`,
        });
      }
      if (arr.length === 0) {
        pushUnique({
          kind: 'EMPTY_RESULT',
          toolCallId: tc.id,
          toolName: tc.name,
          reason: `Tool returned empty ${colKey} array (0 items)`,
          fieldPath: pathOf(colKey),
          snippet: `${colKey}: []`,
        });
      }
    }
  }

  // 4. Empty numeric counts (only when there isn't already a non-empty array or error)
  for (const countKey of ['count', 'hits', 'matched', 'rowCount', 'row_count']) {
    if (obj[countKey] === 0 && !signals.some((s) => s.kind === 'EMPTY_RESULT')) {
      pushUnique({
        kind: 'EMPTY_RESULT',
        toolCallId: tc.id,
        toolName: tc.name,
        reason: `Tool returned ${countKey}=0`,
        fieldPath: pathOf(countKey),
        snippet: `${countKey}: 0`,
      });
    }
  }

  // 5. Stale / cached / fallback flags
  for (const staleKey of ['stale', 'isStale', 'cached', 'fromCache', 'fallback', 'degraded']) {
    if (obj[staleKey] === true) {
      pushUnique({
        kind: 'STALE_OR_FALLBACK',
        toolCallId: tc.id,
        toolName: tc.name,
        reason: `Tool returned ${staleKey}=true data`,
        fieldPath: pathOf(staleKey),
        snippet: `${staleKey}: true`,
      });
    }
  }

  // 6. Inspect top-level string fields (message, warning, note, summary, detail, text)
  for (const textKey of ['message', 'warning', 'note', 'summary', 'detail', 'reason', 'statusMessage']) {
    const val = obj[textKey];
    if (typeof val === 'string' && val.trim()) {
      inspectTextForSignals(val, tc, pathOf(textKey), signals, pushUnique);
    }
  }

  // Recurse into envelope sub-objects like `_unwrappedContent`, `data`, `result`, `meta`, `metadata`, `pagination`
  for (const nestedKey of ['_unwrappedContent', 'data', 'result', 'meta', 'metadata', 'pagination', 'pageInfo']) {
    const nested = obj[nestedKey];
    if (isRecord(nested)) {
      inspectStructuredEnvelope(nested, tc, pathOf(nestedKey), signals, depth + 1);
    } else if (typeof nested === 'string' && nested.trim()) {
      inspectTextForSignals(nested, tc, pathOf(nestedKey), signals, pushUnique);
    } else if (Array.isArray(nested) && nested.length === 0 && nestedKey === 'data') {
      pushUnique({
        kind: 'EMPTY_RESULT',
        toolCallId: tc.id,
        toolName: tc.name,
        reason: 'Tool returned empty data array []',
        fieldPath: pathOf('data'),
        snippet: 'data: []',
      });
    }
  }
}

function inspectTextForSignals(
  text: string,
  tc: ToolCallRecord,
  fieldPath: string,
  _signals: EvidenceSignal[],
  pushUnique: (sig: EvidenceSignal) => void
): void {
  for (const rx of INCOMPLETE_TEXT_PATTERNS) {
    const m = rx.exec(text);
    if (m) {
      pushUnique({
        kind: 'INCOMPLETE_SIGNAL',
        toolCallId: tc.id,
        toolName: tc.name,
        reason: `Tool text signaled incomplete evidence: "${m[0]}"`,
        fieldPath,
        snippet: extractContextSnippet(text, m.index, m[0].length),
      });
      break;
    }
  }

  for (const rx of ERROR_TEXT_PATTERNS) {
    const m = rx.exec(text);
    if (m) {
      pushUnique({
        kind: 'TOOL_ERROR',
        toolCallId: tc.id,
        toolName: tc.name,
        reason: `Tool text indicated error condition: "${m[0]}"`,
        fieldPath,
        snippet: extractContextSnippet(text, m.index, m[0].length),
      });
      break;
    }
  }

  for (const rx of TRUNCATION_TEXT_PATTERNS) {
    const m = rx.exec(text);
    if (m) {
      pushUnique({
        kind: 'TRUNCATED_RESULT',
        toolCallId: tc.id,
        toolName: tc.name,
        reason: `Tool text indicated truncation: "${m[0]}"`,
        fieldPath,
        snippet: extractContextSnippet(text, m.index, m[0].length),
      });
      break;
    }
  }

  for (const rx of EMPTY_TEXT_PATTERNS) {
    const m = rx.exec(text);
    if (m) {
      pushUnique({
        kind: 'EMPTY_RESULT',
        toolCallId: tc.id,
        toolName: tc.name,
        reason: `Tool text indicated empty result: "${m[0]}"`,
        fieldPath,
        snippet: extractContextSnippet(text, m.index, m[0].length),
      });
      break;
    }
  }
}

function extractContextSnippet(text: string, index: number, matchLen: number): string {
  const start = Math.max(0, index - 30);
  const end = Math.min(text.length, index + matchLen + 50);
  return text.slice(start, end).replace(/\s+/g, ' ').trim();
}

/**
 * Classifies evidence completeness, errors, truncation, emptiness, and staleness
 * for a single tool call.
 */
export function detectToolSignals(tc: ToolCallRecord): {
  health: ToolHealthStatus;
  signals: EvidenceSignal[];
} {
  const signals: EvidenceSignal[] = [];

  const pushUnique = (sig: EvidenceSignal): void => {
    const dup = signals.some(
      (s) => s.kind === sig.kind && s.fieldPath === sig.fieldPath && s.reason === sig.reason
    );
    if (!dup) signals.push(sig);
  };

  if (tc.status === 'error') {
    pushUnique({
      kind: 'TOOL_ERROR',
      toolCallId: tc.id,
      toolName: tc.name,
      reason: tc.errorMessage ? `Tool failed: ${tc.errorMessage}` : 'Tool call exited with error status',
      fieldPath: 'status',
      snippet: tc.errorMessage ?? 'status: error',
    });
  }

  if (typeof tc.output === 'string') {
    inspectTextForSignals(tc.output, tc, 'output', signals, pushUnique);
  } else if (Array.isArray(tc.output)) {
    if (tc.output.length === 0) {
      pushUnique({
        kind: 'EMPTY_RESULT',
        toolCallId: tc.id,
        toolName: tc.name,
        reason: 'Tool returned empty array []',
        fieldPath: 'output',
        snippet: '[]',
      });
    }
  } else if (isRecord(tc.output)) {
    inspectStructuredEnvelope(tc.output, tc, '', signals, 0);
  }

  let health: ToolHealthStatus = 'complete';
  if (signals.some((s) => s.kind === 'TOOL_ERROR')) health = 'error';
  else if (signals.some((s) => s.kind === 'INCOMPLETE_SIGNAL')) health = 'incomplete';
  else if (signals.some((s) => s.kind === 'TRUNCATED_RESULT')) health = 'truncated';
  else if (signals.some((s) => s.kind === 'EMPTY_RESULT')) health = 'empty';
  else if (signals.some((s) => s.kind === 'STALE_OR_FALLBACK')) health = 'stale';

  return { health, signals };
}

/**
 * Links earlier failed/empty/incomplete tool calls as recovered when a subsequent call
 * to the same tool succeeds completely.
 */
export function resolveSignalRecoveries(
  toolCalls: ToolCallRecord[],
  perToolHealth: ToolHealthStatus[],
  perToolSignals: EvidenceSignal[][]
): void {
  for (let i = 0; i < toolCalls.length; i++) {
    const tc = toolCalls[i];
    const sigs = perToolSignals[i];
    if (!tc || !sigs || sigs.length === 0) continue;

    for (let j = i + 1; j < toolCalls.length; j++) {
      const later = toolCalls[j];
      const laterHealth = perToolHealth[j];
      if (!later || laterHealth !== 'complete') continue;

      if (later.name === tc.name) {
        for (const sig of sigs) {
          if (sig.kind === 'TOOL_ERROR' || sig.kind === 'EMPTY_RESULT' || sig.kind === 'INCOMPLETE_SIGNAL') {
            sig.recoveredByToolCallId = later.id;
          }
        }
        break;
      }
    }
  }
}

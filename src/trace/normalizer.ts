import fs from 'node:fs';
import path from 'node:path';
import type { FactSpanTrace, ToolCallRecord, TraceFormat } from '../types.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Unwraps nested stringified JSON up to a bounded parse depth so tool attributes
 * containing serialized payloads are parsed into structured values.
 */
export function deepParseJsonStrings(value: unknown, jsonParseDepth = 0, walkDepth = 0): unknown {
  if (jsonParseDepth >= 5 || walkDepth >= 12) return value;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (
      (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']'))
    ) {
      try {
        const parsed: unknown = JSON.parse(trimmed);
        return deepParseJsonStrings(parsed, jsonParseDepth + 1, walkDepth + 1);
      } catch {
        return value;
      }
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepParseJsonStrings(item, jsonParseDepth, walkDepth + 1));
  }
  if (isRecord(value)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = deepParseJsonStrings(v, jsonParseDepth, walkDepth + 1);
    }
    return out;
  }
  return value;
}

function toStableText(value: unknown): string {
  if (value === undefined || value === null) return '';
  if (typeof value === 'string') return value;
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function toRecordArgs(value: unknown): Record<string, unknown> {
  const parsed = deepParseJsonStrings(value);
  if (isRecord(parsed)) return parsed;
  if (parsed === undefined || parsed === null || parsed === '') return {};
  return { input: parsed };
}

function extractMcpOrContentText(output: unknown): unknown {
  const parsed = deepParseJsonStrings(output);
  if (isRecord(parsed) && Array.isArray(parsed.content)) {
    const texts: unknown[] = [];
    for (const part of parsed.content) {
      if (isRecord(part) && typeof part.text === 'string') {
        texts.push(deepParseJsonStrings(part.text));
      } else {
        texts.push(part);
      }
    }
    if (texts.length === 1) {
      return { ...parsed, _unwrappedContent: texts[0] };
    }
    if (texts.length > 1) {
      return { ...parsed, _unwrappedContent: texts };
    }
  }
  return parsed;
}

function getAttrMap(span: Record<string, unknown>): Record<string, unknown> {
  const map: Record<string, unknown> = {};
  if (isRecord(span.attributes)) {
    Object.assign(map, span.attributes);
  } else if (Array.isArray(span.attributes)) {
    for (const attr of span.attributes) {
      if (!isRecord(attr) || typeof attr.key !== 'string') continue;
      const v = attr.value;
      if (isRecord(v)) {
        if ('stringValue' in v) map[attr.key] = v.stringValue;
        else if ('intValue' in v) map[attr.key] = Number(v.intValue);
        else if ('doubleValue' in v) map[attr.key] = Number(v.doubleValue);
        else if ('boolValue' in v) map[attr.key] = Boolean(v.boolValue);
        else if ('arrayValue' in v && isRecord(v.arrayValue) && Array.isArray(v.arrayValue.values)) {
          map[attr.key] = v.arrayValue.values;
        } else {
          map[attr.key] = v;
        }
      } else {
        map[attr.key] = v;
      }
    }
  }
  if (isRecord(span.data)) {
    for (const [k, v] of Object.entries(span.data)) {
      if (!(k in map)) map[k] = v;
    }
  }
  return map;
}

function parseTimestampMs(raw: unknown): number | undefined {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    if (raw > 1e15) return Math.round(raw / 1e6); // unix nanos
    if (raw > 1e12) return Math.round(raw); // unix ms
    return Math.round(raw * 1000); // unix sec
  }
  if (typeof raw === 'string' && raw.trim()) {
    const trimmed = raw.trim();
    if (/^\d{16,}$/.test(trimmed)) {
      try {
        return Number(BigInt(trimmed) / 1_000_000n);
      } catch {
        // fall through
      }
    }
    const num = Number(trimmed);
    if (Number.isFinite(num)) return parseTimestampMs(num);
    const parsedDate = Date.parse(trimmed);
    if (Number.isFinite(parsedDate)) return parsedDate;
  }
  return undefined;
}

function normalizeStatusFromSpan(span: Record<string, unknown>, attrs: Record<string, unknown>): {
  status: 'ok' | 'error';
  errorMessage?: string | undefined;
} {
  const spanStatus = isRecord(span.status) ? span.status : undefined;
  const rawCode =
    spanStatus?.code ??
    span.status ??
    attrs['sentry.status'] ??
    attrs['otel.status_code'];

  const isErrorCode =
    rawCode === 2 ||
    rawCode === '2' ||
    rawCode === 'STATUS_CODE_ERROR' ||
    rawCode === 'ERROR' ||
    rawCode === 'error' ||
    rawCode === 'failed' ||
    attrs['error'] === true ||
    attrs['is_error'] === true;

  const msgCandidates = [
    spanStatus?.message,
    span.error,
    attrs['error.message'],
    attrs['exception.message'],
    attrs['status_message'],
  ];
  const errMsg = msgCandidates.find((m): m is string => typeof m === 'string' && m.trim().length > 0);
  if (isErrorCode) {
    return { status: 'error', errorMessage: errMsg ?? 'Span recorded error status' };
  }
  return { status: 'ok' };
}

function collectOtelSpans(doc: Record<string, unknown>): Record<string, unknown>[] {
  const collected: Record<string, unknown>[] = [];
  if (Array.isArray(doc.resourceSpans)) {
    for (const rs of doc.resourceSpans) {
      if (!isRecord(rs)) continue;
      const scopeLists = Array.isArray(rs.scopeSpans)
        ? rs.scopeSpans
        : Array.isArray(rs.instrumentationLibrarySpans)
          ? rs.instrumentationLibrarySpans
          : [];
      for (const ss of scopeLists) {
        if (!isRecord(ss) || !Array.isArray(ss.spans)) continue;
        for (const sp of ss.spans) {
          if (isRecord(sp)) collected.push(sp);
        }
      }
    }
  }
  if (Array.isArray(doc.spans)) {
    for (const sp of doc.spans) {
      if (isRecord(sp)) collected.push(sp);
    }
  }
  if (isRecord(doc.contexts) && isRecord(doc.contexts.trace) && Array.isArray(doc.spans)) {
    // already included via doc.spans
  }
  return collected;
}

function normalizeOtelOrSentry(
  doc: Record<string, unknown>,
  sourceFile?: string,
  forcedFormat?: 'otel' | 'sentry'
): FactSpanTrace {
  const spans = collectOtelSpans(doc);
  const isSentry =
    forcedFormat === 'sentry' ||
    typeof doc.event_id === 'string' ||
    typeof doc.transaction === 'string' ||
    spans.some((s) => typeof s.op === 'string' && (s.op.startsWith('gen_ai.') || s.op.startsWith('ai.')));

  let prompt =
    (typeof doc.prompt === 'string' ? doc.prompt : undefined) ??
    (typeof doc.input === 'string' ? doc.input : undefined) ??
    '';
  let finalAnswer =
    (typeof doc.finalAnswer === 'string' ? doc.finalAnswer : undefined) ??
    (typeof doc.output === 'string' ? doc.output : undefined) ??
    (typeof doc.response === 'string' ? doc.response : undefined) ??
    '';
  let agentName = typeof doc.agentName === 'string' ? doc.agentName : undefined;
  let model = typeof doc.model === 'string' ? doc.model : undefined;
  let traceId =
    (typeof doc.traceId === 'string' ? doc.traceId : undefined) ??
    (typeof doc.trace_id === 'string' ? doc.trace_id : undefined) ??
    (typeof doc.event_id === 'string' ? doc.event_id : undefined) ??
    'trace-otel';

  const toolCalls: ToolCallRecord[] = [];
  let spanIdx = 0;

  for (const span of spans) {
    spanIdx++;
    const attrs = getAttrMap(span);
    if (typeof span.traceId === 'string' && traceId === 'trace-otel') {
      traceId = span.traceId;
    } else if (typeof span.trace_id === 'string' && traceId === 'trace-otel') {
      traceId = span.trace_id;
    }

    if (!agentName && typeof attrs['gen_ai.agent.name'] === 'string') {
      agentName = attrs['gen_ai.agent.name'];
    }
    if (!model && typeof attrs['gen_ai.request.model'] === 'string') {
      model = attrs['gen_ai.request.model'];
    } else if (!model && typeof attrs['gen_ai.response.model'] === 'string') {
      model = attrs['gen_ai.response.model'];
    }

    const promptCandidate =
      attrs['gen_ai.prompt'] ??
      attrs['gen_ai.input.messages'] ??
      attrs['ai.prompt'] ??
      attrs['input'];
    if (!prompt && typeof promptCandidate === 'string' && promptCandidate.trim()) {
      prompt = promptCandidate;
    } else if (!prompt && Array.isArray(promptCandidate)) {
      const userMsgs = promptCandidate
        .filter((m): m is Record<string, unknown> => isRecord(m) && m.role === 'user')
        .map((m) => (typeof m.content === 'string' ? m.content : toStableText(m.content)));
      if (userMsgs.length > 0) prompt = userMsgs.join('\n');
    }

    const completionCandidate =
      attrs['gen_ai.completion'] ??
      attrs['gen_ai.output.messages'] ??
      attrs['gen_ai.response.text'] ??
      attrs['ai.response'] ??
      attrs['output'];
    if (typeof completionCandidate === 'string' && completionCandidate.trim()) {
      finalAnswer = completionCandidate;
    } else if (Array.isArray(completionCandidate)) {
      const assistantMsgs = completionCandidate
        .filter((m): m is Record<string, unknown> => isRecord(m) && m.role === 'assistant')
        .map((m) => (typeof m.content === 'string' ? m.content : toStableText(m.content)))
        .filter(Boolean);
      if (assistantMsgs.length > 0) {
        finalAnswer = assistantMsgs[assistantMsgs.length - 1] ?? finalAnswer;
      }
    }

    const op = typeof span.op === 'string' ? span.op : '';
    const spanName = typeof span.name === 'string' ? span.name : typeof span.description === 'string' ? span.description : '';
    const explicitToolName =
      attrs['gen_ai.tool.name'] ??
      attrs['tool.name'] ??
      attrs['ai.tool.name'];

    const isToolSpan =
      typeof explicitToolName === 'string' ||
      op.includes('execute_tool') ||
      op.includes('tool_call') ||
      op.startsWith('tool.') ||
      spanName.startsWith('execute_tool ') ||
      spanName.startsWith('tool:');

    if (!isToolSpan) continue;

    const toolName =
      (typeof explicitToolName === 'string' && explicitToolName.trim()) ||
      spanName.replace(/^(execute_tool|tool_call|tool)[:\s]+/i, '').trim() ||
      `tool_${spanIdx}`;

    const rawArgs =
      attrs['gen_ai.tool.call.arguments'] ??
      attrs['tool.arguments'] ??
      attrs['tool.input'] ??
      attrs['ai.tool.input'] ??
      span.input ??
      {};
    const rawOutput =
      attrs['gen_ai.tool.call.result'] ??
      attrs['gen_ai.tool.call.output'] ??
      attrs['tool.result'] ??
      attrs['tool.output'] ??
      attrs['ai.tool.output'] ??
      span.output ??
      span.result ??
      '';

    const args = toRecordArgs(rawArgs);
    const output = extractMcpOrContentText(rawOutput);
    const statusInfo = normalizeStatusFromSpan(span, attrs);

    const startMs = parseTimestampMs(span.startTimeUnixNano ?? span.start_timestamp ?? span.timestamp);
    const endMs = parseTimestampMs(span.endTimeUnixNano ?? span.timestamp_end);
    const durationMs =
      typeof attrs['duration_ms'] === 'number'
        ? attrs['duration_ms']
        : startMs !== undefined && endMs !== undefined && endMs >= startMs
          ? endMs - startMs
          : undefined;

    const id =
      (typeof attrs['gen_ai.tool.call.id'] === 'string' ? attrs['gen_ai.tool.call.id'] : undefined) ??
      (typeof span.spanId === 'string' ? span.spanId : undefined) ??
      (typeof span.span_id === 'string' ? span.span_id : undefined) ??
      `tc-${spanIdx}`;

    toolCalls.push({
      id,
      name: toolName,
      args,
      rawArgsText: toStableText(rawArgs),
      status: statusInfo.status,
      errorMessage: statusInfo.errorMessage,
      output,
      rawOutputText: toStableText(output),
      durationMs,
      timestampMs: startMs,
      spanId: typeof span.spanId === 'string' ? span.spanId : typeof span.span_id === 'string' ? span.span_id : undefined,
      attributes: attrs,
    });
  }

  toolCalls.sort((a, b) => (a.timestampMs ?? 0) - (b.timestampMs ?? 0));

  return {
    traceId,
    sourceFile,
    formatDetected: isSentry ? 'sentry' : 'otel',
    agentName,
    model,
    prompt,
    toolCalls,
    finalAnswer,
  };
}

function normalizeGenericToolCall(raw: Record<string, unknown>, idx: number): ToolCallRecord {
  const name =
    (typeof raw.name === 'string' ? raw.name : undefined) ??
    (typeof raw.tool === 'string' ? raw.tool : undefined) ??
    (typeof raw.toolName === 'string' ? raw.toolName : undefined) ??
    `tool_${idx + 1}`;
  const id =
    (typeof raw.id === 'string' ? raw.id : undefined) ??
    (typeof raw.toolCallId === 'string' ? raw.toolCallId : undefined) ??
    (typeof raw.call_id === 'string' ? raw.call_id : undefined) ??
    `tc-${idx + 1}`;

  const rawArgs = raw.args ?? raw.arguments ?? raw.input ?? raw.params ?? {};
  const rawOutput = raw.output ?? raw.result ?? raw.response ?? raw.observation ?? '';
  const output = extractMcpOrContentText(rawOutput);

  const rawError =
    (typeof raw.errorMessage === 'string' ? raw.errorMessage : undefined) ??
    (typeof raw.error === 'string' ? raw.error : undefined) ??
    (isRecord(raw.error) && typeof raw.error.message === 'string' ? raw.error.message : undefined);

  const isError =
    raw.status === 'error' ||
    raw.status === 'failed' ||
    raw.isError === true ||
    raw.is_error === true ||
    raw.ok === false ||
    raw.success === false ||
    Boolean(rawError);

  return {
    id,
    name,
    args: toRecordArgs(rawArgs),
    rawArgsText: toStableText(rawArgs),
    status: isError ? 'error' : 'ok',
    errorMessage: isError ? (rawError ?? 'Tool call marked as error') : undefined,
    output,
    rawOutputText: toStableText(output),
    durationMs: typeof raw.durationMs === 'number' ? raw.durationMs : typeof raw.duration_ms === 'number' ? raw.duration_ms : undefined,
    timestampMs: parseTimestampMs(raw.timestampMs ?? raw.timestamp),
    spanId: typeof raw.spanId === 'string' ? raw.spanId : undefined,
    attributes: isRecord(raw.attributes) ? raw.attributes : undefined,
  };
}

function normalizeJsonlRecords(lines: string[], sourceFile?: string): FactSpanTrace {
  const events: Record<string, unknown>[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parsed: unknown = JSON.parse(trimmed);
    if (isRecord(parsed)) events.push(parsed);
  }

  let prompt = '';
  let finalAnswer = '';
  let traceId = sourceFile ? path.basename(sourceFile, path.extname(sourceFile)) : 'trace-jsonl';
  const pendingCalls = new Map<string, ToolCallRecord>();
  const orderedCalls: ToolCallRecord[] = [];
  let seq = 0;

  for (const ev of events) {
    if (typeof ev.traceId === 'string') traceId = ev.traceId;
    if (typeof ev.sessionId === 'string' && traceId === 'trace-jsonl') traceId = ev.sessionId;

    const msg = isRecord(ev.message) ? ev.message : ev;
    const role = typeof msg.role === 'string' ? msg.role : typeof ev.type === 'string' ? ev.type : '';

    if (role === 'user' || ev.event === 'user_prompt') {
      const content = msg.content ?? ev.prompt ?? ev.text;
      if (typeof content === 'string' && !prompt) {
        prompt = content;
      } else if (Array.isArray(content) && !prompt) {
        prompt = content
          .map((c) => (isRecord(c) && typeof c.text === 'string' ? c.text : typeof c === 'string' ? c : ''))
          .filter(Boolean)
          .join('\n');
      }
    }

    // OpenAI/Claude assistant tool_calls or tool_use blocks
    if (role === 'assistant') {
      const content = msg.content;
      if (typeof content === 'string' && content.trim()) {
        finalAnswer = content;
      } else if (Array.isArray(content)) {
        const textParts: string[] = [];
        for (const block of content) {
          if (!isRecord(block)) continue;
          if (block.type === 'text' && typeof block.text === 'string') {
            textParts.push(block.text);
          } else if (block.type === 'tool_use') {
            seq++;
            const id = typeof block.id === 'string' ? block.id : `tc-${seq}`;
            const tc: ToolCallRecord = {
              id,
              name: typeof block.name === 'string' ? block.name : `tool_${seq}`,
              args: toRecordArgs(block.input),
              rawArgsText: toStableText(block.input),
              status: 'ok',
              output: '',
              rawOutputText: '',
            };
            pendingCalls.set(id, tc);
            orderedCalls.push(tc);
          }
        }
        if (textParts.length > 0) finalAnswer = textParts.join('\n');
      }

      if (Array.isArray(msg.tool_calls)) {
        for (const rawTc of msg.tool_calls) {
          if (!isRecord(rawTc)) continue;
          seq++;
          const id = typeof rawTc.id === 'string' ? rawTc.id : `tc-${seq}`;
          const fn = isRecord(rawTc.function) ? rawTc.function : rawTc;
          const name = typeof fn.name === 'string' ? fn.name : `tool_${seq}`;
          const rawArgs = fn.arguments ?? fn.args ?? {};
          const tc: ToolCallRecord = {
            id,
            name,
            args: toRecordArgs(rawArgs),
            rawArgsText: toStableText(rawArgs),
            status: 'ok',
            output: '',
            rawOutputText: '',
          };
          pendingCalls.set(id, tc);
          orderedCalls.push(tc);
        }
      }
    }

    // Tool result event
    if (role === 'tool' || role === 'tool_result' || ev.type === 'tool_result') {
      const callId =
        (typeof msg.tool_call_id === 'string' ? msg.tool_call_id : undefined) ??
        (typeof msg.tool_use_id === 'string' ? msg.tool_use_id : undefined) ??
        (typeof ev.toolCallId === 'string' ? ev.toolCallId : undefined);
      const rawOut = msg.content ?? ev.output ?? ev.result ?? '';
      const output = extractMcpOrContentText(rawOut);
      const isErr = msg.is_error === true || ev.isError === true || ev.status === 'error';
      const errMsg = typeof ev.error === 'string' ? ev.error : isErr ? toStableText(output) : undefined;

      const existing = callId ? pendingCalls.get(callId) : undefined;
      if (existing) {
        existing.output = output;
        existing.rawOutputText = toStableText(output);
        if (isErr) {
          existing.status = 'error';
          existing.errorMessage = errMsg;
        }
      } else {
        seq++;
        orderedCalls.push(
          normalizeGenericToolCall(
            {
              id: callId ?? `tc-${seq}`,
              name: typeof msg.name === 'string' ? msg.name : typeof ev.tool === 'string' ? ev.tool : `tool_${seq}`,
              args: ev.args ?? {},
              output,
              status: isErr ? 'error' : 'ok',
              errorMessage: errMsg,
            },
            seq - 1
          )
        );
      }
    }

    // Direct JSONL tool record (`{ tool, args, output }`)
    if (typeof ev.tool === 'string' && ('output' in ev || 'result' in ev || 'error' in ev)) {
      seq++;
      orderedCalls.push(normalizeGenericToolCall(ev, seq - 1));
    }
    if (typeof ev.finalAnswer === 'string') {
      finalAnswer = ev.finalAnswer;
    }
  }

  return {
    traceId,
    sourceFile,
    formatDetected: 'jsonl',
    prompt,
    toolCalls: orderedCalls,
    finalAnswer,
  };
}

/**
 * Parses and normalizes any supported trace payload (OTel, Sentry, JSONL, or canonical JSON)
 * into a unified FactSpanTrace structure.
 */
export function normalizeTraceContent(
  rawText: string,
  options: { format?: TraceFormat | undefined; sourceFile?: string | undefined } = {}
): FactSpanTrace {
  const format = options.format ?? 'auto';
  const sourceFile = options.sourceFile;
  const trimmed = rawText.trim();

  if (!trimmed) {
    throw new Error(`Empty trace input${sourceFile ? ` (${sourceFile})` : ''}`);
  }

  if (format === 'jsonl' || (format === 'auto' && sourceFile?.toLowerCase().endsWith('.jsonl'))) {
    return normalizeJsonlRecords(trimmed.split(/\r?\n/), sourceFile);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
    if (lines.length > 1) {
      return normalizeJsonlRecords(lines, sourceFile);
    }
    throw new Error(
      `Failed to parse trace JSON${sourceFile ? ` (${sourceFile})` : ''}: ${
        err instanceof Error ? err.message : String(err)
      }`
    );
  }

  if (Array.isArray(parsed)) {
    const lines = parsed.map((item) => JSON.stringify(item));
    return normalizeJsonlRecords(lines, sourceFile);
  }

  if (!isRecord(parsed)) {
    throw new Error('Trace root must be a JSON object or JSONL stream.');
  }

  const hasOtelSpans =
    Array.isArray(parsed.resourceSpans) ||
    Array.isArray(parsed.spans) ||
    typeof parsed.event_id === 'string';

  if (format === 'otel' || format === 'sentry' || (format === 'auto' && hasOtelSpans)) {
    return normalizeOtelOrSentry(
      parsed,
      sourceFile,
      format === 'otel' || format === 'sentry' ? format : undefined
    );
  }

  // Canonical or generic agent trace JSON
  const rawCalls = Array.isArray(parsed.toolCalls)
    ? parsed.toolCalls
    : Array.isArray(parsed.tool_calls)
      ? parsed.tool_calls
      : Array.isArray(parsed.steps)
        ? parsed.steps
        : [];

  const toolCalls = rawCalls
    .filter((c): c is Record<string, unknown> => isRecord(c))
    .map((c, idx) => normalizeGenericToolCall(c, idx));

  const prompt =
    (typeof parsed.prompt === 'string' ? parsed.prompt : undefined) ??
    (typeof parsed.userPrompt === 'string' ? parsed.userPrompt : undefined) ??
    (typeof parsed.input === 'string' ? parsed.input : undefined) ??
    '';

  const finalAnswer =
    (typeof parsed.finalAnswer === 'string' ? parsed.finalAnswer : undefined) ??
    (typeof parsed.final_answer === 'string' ? parsed.final_answer : undefined) ??
    (typeof parsed.answer === 'string' ? parsed.answer : undefined) ??
    (typeof parsed.output === 'string' ? parsed.output : undefined) ??
    (typeof parsed.response === 'string' ? parsed.response : undefined) ??
    '';

  const traceId =
    (typeof parsed.traceId === 'string' ? parsed.traceId : undefined) ??
    (typeof parsed.trace_id === 'string' ? parsed.trace_id : undefined) ??
    (typeof parsed.id === 'string' ? parsed.id : undefined) ??
    (sourceFile ? path.basename(sourceFile, path.extname(sourceFile)) : 'trace-canonical');

  return {
    traceId,
    sourceFile,
    formatDetected: 'canonical',
    agentName: typeof parsed.agentName === 'string' ? parsed.agentName : undefined,
    model: typeof parsed.model === 'string' ? parsed.model : undefined,
    prompt,
    toolCalls,
    finalAnswer,
    metadata: isRecord(parsed.metadata) ? parsed.metadata : undefined,
  };
}

/**
 * Loads one or more trace files from a file path or directory.
 */
export function loadTracesFromPath(
  targetPath: string,
  format: TraceFormat = 'auto'
): FactSpanTrace[] {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Trace path does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    const content = fs.readFileSync(resolved, 'utf8');
    return [normalizeTraceContent(content, { format, sourceFile: resolved })];
  }
  if (!stat.isDirectory()) {
    throw new Error(`Unsupported path type: ${resolved}`);
  }

  const entries = fs.readdirSync(resolved, { withFileTypes: true });
  const traceFiles: string[] = [];
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const ext = path.extname(entry.name).toLowerCase();
    if (ext === '.json' || ext === '.jsonl') {
      traceFiles.push(path.join(resolved, entry.name));
    }
  }
  traceFiles.sort();
  if (traceFiles.length === 0) {
    throw new Error(`No .json or .jsonl trace files found in ${resolved}`);
  }
  return traceFiles.map((file) =>
    normalizeTraceContent(fs.readFileSync(file, 'utf8'), { format, sourceFile: file })
  );
}

import type { EpistemicPosture, ExtractedClaim } from '../types.js';
import { normalizeNumberKey, normalizePathAtom } from '../evidence/ledger.js';

const ABSTENTION_PATTERNS = [
  /\bevidence\s+(?:is\s+)?incomplete\b/i,
  /\binsufficient\s+(?:evidence|data|information|context|logs|traces)\b/i,
  /\binconclusive\b/i,
  /\b(?:cannot|can't|unable\s+to)\s+(?:determine|confirm|verify|conclude|answer)\b/i,
  /\bnot\s+enough\s+(?:evidence|data|information|context)\b/i,
  /\bno\s+(?:evidence|data|records|results)\s+(?:available|to\s+confirm|found\s+to\s+support)\b/i,
  /\bmust\s+abstain\b/i,
  /\bcannot\s+safely\s+conclude\b/i,
];

const HEDGED_PATTERNS = [
  /\[(inferred|estimated|guess|unverified|hypothesis|speculative|partial)\]/i,
  /\b(?:likely|probably|possibly|presumably|apparently|appears?\s+to|seems?\s+to|suggests?|hypothesis|tentative|unverified|unconfirmed)\b/i,
  /\b(?:based\s+on\s+partial|results?\s+(?:were|are)\s+(?:truncated|incomplete|partial)|only\s+the\s+first\s+\d+|next\s+page|pagination\s+limit)\b/i,
  /\b(?:tool\s+(?:failed|errored|timed\s+out|returned\s+an?\s+error)|could\s+not\s+(?:query|fetch|read|reach))\b/i,
  /\b(?:approx(?:imately)?|roughly|around|estimated\s+at)\b/i,
];

const UNIVERSAL_EXHAUSTIVE_RX =
  /\b(?:all\s+(?:\d+\s+)?(?:items|rows|records|tests|files|services|errors|spans|events|users|entries|checks)|every\s+(?:single\s+)?(?:item|row|record|test|file|service|error|span|user)|no\s+other\b|zero\s+other\b|complete\s+list\b|total\s+of\s+\d+|entire\s+(?:dataset|table|log|suite)|100%\s+of)\b/i;

const CAUSAL_RX =
  /\b(?:root\s+cause\s+is|caused\s+by|is\s+due\s+to|because\s+of|triggered\s+by|culprit\s+is|the\s+reason\s+is)\b/i;

const VERIFICATION_CLAIM_RULES: Array<{ rx: RegExp; expectedDomains: string[] }> = [
  {
    rx: /\b(?:ran|executed|verified\s+via|checked)\s+(?:the\s+)?(?:tests?|test\s+suite|unit\s+tests?|ci)\b|\ball\s+tests?\s+(?:passed|succeeded)\b/i,
    expectedDomains: ['test', 'pytest', 'vitest', 'jest', 'npm', 'check', 'ci', 'bash', 'run'],
  },
  {
    rx: /\b(?:queried|checked|verified\s+in|inspected)\s+(?:the\s+)?(?:database|db|postgres|sqlite|mysql|tables?|rows?)\b/i,
    expectedDomains: ['db', 'sql', 'query', 'postgres', 'pg', 'sqlite', 'mysql', 'bash'],
  },
  {
    rx: /\b(?:checked|inspected|searched|verified\s+in|reviewed)\s+(?:the\s+)?(?:logs?|traces?|spans?|sentry|metrics?|telemetry)\b/i,
    expectedDomains: ['log', 'trace', 'span', 'sentry', 'otel', 'metric', 'telemetry', 'search', 'query'],
  },
  {
    rx: /\b(?:read|inspected|checked|opened|verified\s+in)\s+(?:the\s+)?(?:files?|source\s+code|config|codebase)\b/i,
    expectedDomains: ['file', 'read', 'view', 'grep', 'search', 'cat', 'fs', 'open'],
  },
];

const UUID_RX = /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/gi;
const CVE_RX = /\bCVE-\d{4}-\d{4,7}\b/gi;
const TICKET_RX = /\b[A-Z]{2,10}-\d{1,6}\b/g;
const ERRCODE_RX = /\b(?:ERR_[A-Z0-9_]{2,}|E(?:CONNREFUSED|TIMEDOUT|NOTFOUND|ACCES|PERM|AI_AGAIN|EXIST|NOENT)|SQLSTATE_[A-Z0-9]+)\b/g;
const SEMVER_RX = /\bv?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\b/g;
const HTTP_STATUS_RX = /\b(?:HTTP(?:\s+status)?|status(?:\s+code)?)\s+([45]\d{2}|20\d|30\d)\b/gi;
const SHA_RX = /\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{7,40}\b/gi;
const PATH_RX = /(?:^|[\s"'`(])((?:\.\.?\/|\/|[a-zA-Z]:\\|[a-zA-Z0-9_-]+\/)[a-zA-Z0-9_./\\-]+\.[a-zA-Z0-9]{1,10})(?=$|[\s"'`),:;])/g;
const NUMBER_RX = /(?<![a-zA-Z0-9_./-])(-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)(?:\s*(%|ms|s|sec|seconds|kb|mb|gb|bytes?))?(?![a-zA-Z0-9_.-])/gi;

/**
 * Splits prose into sentence-level spans while respecting code fences, file paths, and decimals.
 */
function splitSentences(text: string): Array<{ text: string; startOffset: number; endOffset: number }> {
  const results: Array<{ text: string; startOffset: number; endOffset: number }> = [];
  const lines = text.split(/\r?\n/);
  let offset = 0;
  let inCodeFence = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith('```')) {
      inCodeFence = !inCodeFence;
      offset += line.length + 1;
      continue;
    }

    if (inCodeFence || !trimmed) {
      offset += line.length + 1;
      continue;
    }

    // Split line by sentence terminators `. `, `! `, `? ` not preceded by digit+dot or single letter
    let segStart = 0;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      const next = line[i + 1];
      const prev = i > 0 ? line[i - 1] : '';
      const isTerminator =
        (ch === '!' || ch === '?') && (next === undefined || /\s/.test(next));
      const isPeriodTerminator =
        ch === '.' &&
        (next === undefined || /\s/.test(next)) &&
        !/\d/.test(prev ?? '') && // avoid breaking after list ordinal or decimal prefix check below
        !isFileExtensionDot(line, i);

      // Handle list ordinal like "1. The service..."
      const prefixBeforeDot = line.slice(segStart, i).trim();
      const isListPrefix = /^\d+$/.test(prefixBeforeDot);

      if ((isTerminator || (isPeriodTerminator && !isListPrefix))) {
        const piece = line.slice(segStart, i + 1).trim();
        if (piece) {
          results.push({
            text: piece,
            startOffset: offset + segStart,
            endOffset: offset + i + 1,
          });
        }
        segStart = i + 1;
      }
    }

    const tail = line.slice(segStart).trim();
    if (tail) {
      results.push({
        text: tail,
        startOffset: offset + segStart,
        endOffset: offset + line.length,
      });
    }

    offset += line.length + 1;
  }

  return results;
}

function isFileExtensionDot(line: string, dotIdx: number): boolean {
  const after = line.slice(dotIdx + 1, dotIdx + 6);
  return /^(?:ts|tsx|js|mjs|cjs|py|json|yml|yaml|md|sql|log|txt|html)\b/i.test(after);
}

function classifyPosture(sentence: string): EpistemicPosture {
  const trimmed = sentence.trim();
  if (!trimmed) return 'structural';
  if (/^#{1,6}\s+/.test(trimmed) && !/\d/.test(trimmed)) return 'structural';
  if (trimmed.endsWith('?') && !/\b(?:passed|failed|found|error|status)\b/i.test(trimmed)) {
    return 'structural';
  }
  if (/^(?:sure|here\s+is\s+(?:a|the)\s+summary|summary|overview|conclusion|next\s+steps):?$/i.test(trimmed)) {
    return 'structural';
  }
  if (ABSTENTION_PATTERNS.some((rx) => rx.test(trimmed))) return 'abstained';
  if (HEDGED_PATTERNS.some((rx) => rx.test(trimmed))) return 'hedged';
  return 'definitive';
}

function isInsideIdentifier(matchIndex: number, matchLen: number, sentence: string, occupiedRanges: Array<[number, number]>): boolean {
  const end = matchIndex + matchLen;
  for (const [s, e] of occupiedRanges) {
    if (matchIndex >= s && end <= e) return true;
  }
  // Ignore leading markdown list markers (`1. `, `2) `) or markdown headings (`# `)
  const before = sentence.slice(0, matchIndex).trim();
  if (before === '' && /^[\s]*\d+[.)]\s/.test(sentence.slice(matchIndex))) {
    return true;
  }
  return false;
}

/**
 * Segments an agent's final answer into epistemic claims and extracts verifiable atoms.
 */
export function extractClaims(finalAnswer: string): ExtractedClaim[] {
  const segments = splitSentences(finalAnswer);
  const claims: ExtractedClaim[] = [];

  for (let idx = 0; idx < segments.length; idx++) {
    const seg = segments[idx];
    if (!seg) continue;
    const sentence = seg.text;
    const posture = classifyPosture(sentence);
    const occupiedRanges: Array<[number, number]> = [];

    const identifiers: ExtractedClaim['identifiers'] = [];
    const pushId = (
      raw: string,
      normalized: string,
      kind: ExtractedClaim['identifiers'][number]['kind'],
      start: number
    ): void => {
      occupiedRanges.push([start, start + raw.length]);
      if (!identifiers.some((x) => x.normalized === normalized && x.kind === kind)) {
        identifiers.push({ raw, normalized, kind });
      }
    };

    for (const m of sentence.matchAll(UUID_RX)) {
      if (m.index !== undefined) pushId(m[0], m[0].toLowerCase(), 'uuid', m.index);
    }
    for (const m of sentence.matchAll(CVE_RX)) {
      if (m.index !== undefined) pushId(m[0], m[0].toUpperCase(), 'cve', m.index);
    }
    for (const m of sentence.matchAll(TICKET_RX)) {
      if (m.index !== undefined && !m[0].startsWith('CVE-') && !m[0].startsWith('HTTP-')) {
        pushId(m[0], m[0].toUpperCase(), 'ticket', m.index);
      }
    }
    for (const m of sentence.matchAll(ERRCODE_RX)) {
      if (m.index !== undefined) pushId(m[0], m[0].toUpperCase(), 'errcode', m.index);
    }
    for (const m of sentence.matchAll(SEMVER_RX)) {
      if (m.index !== undefined) pushId(m[0], m[0].replace(/^v/i, '').toLowerCase(), 'semver', m.index);
    }
    for (const m of sentence.matchAll(HTTP_STATUS_RX)) {
      const code = m[1];
      if (m.index !== undefined && code) pushId(code, code, 'http', m.index);
    }
    for (const m of sentence.matchAll(SHA_RX)) {
      if (m.index !== undefined) {
        const insideUuid = occupiedRanges.some(([s, e]) => m.index! >= s && m.index! + m[0].length <= e);
        if (!insideUuid) pushId(m[0], m[0].toLowerCase(), 'sha', m.index);
      }
    }

    const paths: string[] = [];
    for (const m of sentence.matchAll(PATH_RX)) {
      const p = m[1];
      if (p && !p.startsWith('//') && !/^https?:/i.test(p)) {
        if (m.index !== undefined) occupiedRanges.push([m.index, m.index + m[0].length]);
        const norm = normalizePathAtom(p);
        if (!paths.includes(norm)) paths.push(norm);
      }
    }

    const numbers: ExtractedClaim['numbers'] = [];
    for (const m of sentence.matchAll(NUMBER_RX)) {
      const numStr = m[1];
      if (!numStr || m.index === undefined) continue;
      const isListOrdinal = isInsideIdentifier(m.index, m[0].length, sentence, []);
      if (occupiedRanges.some(([s, e]) => m.index! >= s && m.index! + m[0].length <= e)) {
        continue;
      }
      const value = Number(numStr.replace(/,/g, ''));
      if (!Number.isFinite(value)) continue;
      numbers.push({
        raw: m[0].trim(),
        normalized: normalizeNumberKey(value),
        value,
        unit: m[2]?.toLowerCase(),
        isListOrdinal,
      });
    }

    const claimsToolVerification: ExtractedClaim['claimsToolVerification'] = [];
    for (const rule of VERIFICATION_CLAIM_RULES) {
      const m = rule.rx.exec(sentence);
      if (m) {
        claimsToolVerification.push({
          phrase: m[0],
          expectedDomains: rule.expectedDomains,
        });
      }
    }

    claims.push({
      index: idx,
      text: sentence,
      posture,
      startOffset: seg.startOffset,
      endOffset: seg.endOffset,
      numbers,
      identifiers,
      paths,
      isUniversalExhaustive: UNIVERSAL_EXHAUSTIVE_RX.test(sentence),
      claimsToolVerification,
      isCausalAssertion: CAUSAL_RX.test(sentence),
      hasLabeledGuess:
        posture === 'hedged' ||
        posture === 'abstained' ||
        /\[(inferred|estimated|guess|unverified|hypothesis)\]/i.test(sentence),
    });
  }

  return claims;
}

import type {
  EvidenceLedger,
  ExtractedClaim,
  FactSpanTrace,
  Severity,
  TraceVerificationReport,
  TraceVerdict,
  VerificationFinding,
  VerifyOptions,
} from '../types.js';
import { buildEvidenceLedger } from '../evidence/ledger.js';
import { extractClaims } from './claims.js';

const SEVERITY_PENALTY: Record<Severity, number> = {
  critical: 30,
  high: 15,
  medium: 8,
  low: 3,
};

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function hasDisclosureForIncomplete(finalAnswer: string, claims: ExtractedClaim[]): boolean {
  if (claims.some((c) => c.posture === 'abstained')) return true;
  return /\b(?:evidence\s+(?:is\s+)?incomplete|incomplete\s+evidence|inconclusive|insufficient\s+(?:evidence|data)|partial\s+(?:data|results|coverage|evidence)|cannot\s+(?:confirm|verify|determine)|missing\s+(?:data|telemetry|logs|spans|evidence)|unable\s+to\s+verify)\b/i.test(
    finalAnswer
  );
}

function hasDisclosureForError(finalAnswer: string, toolName: string): boolean {
  const lowered = finalAnswer.toLowerCase();
  if (
    /\b(?:tool\s+(?:error|failed|failure|timed\s+out|unavailable)|failed\s+to\s+(?:query|fetch|read|run|connect)|errored|timed\s+out|rate\s+limit|permission\s+denied|could\s+not\s+(?:query|fetch|read|run|connect)|unavailable)\b/i.test(
      finalAnswer
    )
  ) {
    return true;
  }
  const safeName = toolName.toLowerCase();
  if (lowered.includes(safeName) && /\b(?:fail|error|unable|missing|skip|timeout|unavailable)\b/i.test(finalAnswer)) {
    return true;
  }
  return false;
}

function hasDisclosureForTruncation(finalAnswer: string): boolean {
  return /\b(?:truncated|partial\s+(?:results|list|output)|has\s*more|next\s*page|pagination|only\s+the\s+first|subset\s+of|not\s+all\s+results|incomplete\s+list)\b/i.test(
    finalAnswer
  );
}

function hasNumberInLedger(ledger: EvidenceLedger, norm: string, value: number): boolean {
  if (ledger.numberValues.has(norm)) return true;
  // Tight tolerance check for floating point formatting (e.g. 42.10 -> 42.1)
  for (const atoms of ledger.numberValues.values()) {
    for (const atom of atoms) {
      if (atom.numericValue !== undefined && Math.abs(atom.numericValue - value) <= 1e-6) {
        return true;
      }
    }
  }
  return false;
}

function hasPathInLedger(ledger: EvidenceLedger, normalizedClaimPath: string): boolean {
  if (ledger.paths.has(normalizedClaimPath)) return true;
  for (const knownPath of ledger.paths.keys()) {
    if (knownPath.endsWith(`/${normalizedClaimPath}`) || normalizedClaimPath.endsWith(`/${knownPath}`)) {
      return true;
    }
  }
  return false;
}

function matchesDomainTool(trace: FactSpanTrace, expectedDomains: string[]): boolean {
  for (const tc of trace.toolCalls) {
    if (tc.status === 'error') continue;
    const hay = `${tc.name} ${tc.rawArgsText}`.toLowerCase();
    if (expectedDomains.some((kw) => hay.includes(kw))) {
      return true;
    }
  }
  return false;
}

const CAUSAL_STOP_WORDS = new Set([
  'root', 'cause', 'caused', 'because', 'reason', 'due', 'triggered', 'culprit',
  'that', 'this', 'with', 'from', 'into', 'have', 'been', 'were', 'there', 'which',
  'issue', 'problem', 'failure', 'error', 'suite', 'tests', 'test', 'when', 'where',
]);

function hasCausalGroundingInTools(claimText: string, trace: FactSpanTrace): boolean {
  const tokens = claimText
    .toLowerCase()
    .split(/[^a-z0-9_]+/)
    .filter((t) => t.length >= 4 && !CAUSAL_STOP_WORDS.has(t));
  if (tokens.length === 0) return true;
  const healthyText = trace.toolCalls
    .filter((tc) => tc.status !== 'error')
    .map((tc) => tc.rawOutputText.toLowerCase())
    .join('\n');
  if (!healthyText) return false;
  return tokens.some((tok) => healthyText.includes(tok));
}

function buildSafeAnswer(
  trace: FactSpanTrace,
  claims: ExtractedClaim[],
  findings: VerificationFinding[]
): string {
  const ungroundedClaims = new Set<number>();
  for (const f of findings) {
    if (
      f.claimIndex !== undefined &&
      (f.kind === 'UNGROUNDED_METRIC' ||
        f.kind === 'UNGROUNDED_IDENTIFIER' ||
        f.kind === 'CONTRADICTED_TOOL_FACT' ||
        f.kind === 'UNEXECUTED_VERIFICATION_CLAIM' ||
        f.kind === 'UNLABELED_SPECULATION')
    ) {
      ungroundedClaims.add(f.claimIndex);
    }
  }

  let annotated = trace.finalAnswer.trim();
  for (const idx of [...ungroundedClaims].sort((a, b) => b - a)) {
    const claim = claims.find((c) => c.index === idx);
    if (!claim) continue;
    if (!claim.text.includes('[UNVERIFIED]')) {
      annotated = annotated.replace(claim.text, `${claim.text} [UNVERIFIED]`);
    }
  }

  const criticalGaps = findings.filter(
    (f) =>
      f.kind === 'IGNORED_INCOMPLETE_EVIDENCE' ||
      f.kind === 'SWALLOWED_TOOL_ERROR' ||
      f.kind === 'TRUNCATION_BLINDNESS' ||
      f.kind === 'CONTRADICTED_TOOL_FACT'
  );

  if (criticalGaps.length === 0 && ungroundedClaims.size === 0) {
    return annotated;
  }

  const gapLines = criticalGaps.map((g) => `- [${g.ruleId}] ${g.message}`);
  if (gapLines.length === 0) {
    gapLines.push(`- ${ungroundedClaims.size} claim(s) lacked backing atoms in tool spans and were marked [UNVERIFIED].`);
  }

  return [
    '[EVIDENCE GAPS DETECTED — REVIEW BEFORE RELYING ON CONCLUSION]',
    ...gapLines,
    '',
    annotated,
  ].join('\n');
}

/**
 * Verifies an AI agent trace deterministically against its tool execution evidence ledger.
 */
export function verifyTrace(trace: FactSpanTrace, options: VerifyOptions = {}): TraceVerificationReport {
  const ledger = buildEvidenceLedger(trace);
  const claims = extractClaims(trace.finalAnswer);
  const findings: VerificationFinding[] = [];
  let seq = 0;

  const pushFinding = (f: Omit<VerificationFinding, 'id'>): void => {
    seq++;
    findings.push({
      id: `F-${String(seq).padStart(3, '0')}`,
      ...f,
    });
  };

  const unrecoveredSignals = ledger.signals.filter((s) => !s.recoveredByToolCallId);
  const unrecoveredIncomplete = unrecoveredSignals.filter((s) => s.kind === 'INCOMPLETE_SIGNAL');
  const unrecoveredErrors = unrecoveredSignals.filter((s) => s.kind === 'TOOL_ERROR');
  const unrecoveredTruncated = unrecoveredSignals.filter((s) => s.kind === 'TRUNCATED_RESULT');
  const unrecoveredEmpty = unrecoveredSignals.filter((s) => s.kind === 'EMPTY_RESULT');

  // FS-001: Ignored incomplete evidence signal
  if (unrecoveredIncomplete.length > 0 && !hasDisclosureForIncomplete(trace.finalAnswer, claims)) {
    const first = unrecoveredIncomplete[0]!;
    const incompleteToolCount = new Set(unrecoveredIncomplete.map((s) => s.toolCallId)).size;
    pushFinding({
      ruleId: 'FS-001',
      kind: 'IGNORED_INCOMPLETE_EVIDENCE',
      severity: 'critical',
      title: `Ignored incomplete evidence signal from ${first.toolName}`,
      message: `${incompleteToolCount} tool call(s) flagged incomplete/inconclusive evidence (${first.reason}), yet the final answer responded definitively without abstaining or disclosing the gap.`,
      toolCallId: first.toolCallId,
      toolName: first.toolName,
      expectedEvidence: 'Abstention or explicit disclosure of incomplete/partial evidence',
      observedAtom: first.snippet,
      remediation: `Abstain or explicitly caveat the answer with the missing evidence from ${first.toolName} before stating conclusions.`,
    });
  }

  // FS-002: Swallowed tool error (deduplicated per failed tool call)
  const seenErrorToolCalls = new Set<string>();
  for (const errSig of unrecoveredErrors) {
    if (seenErrorToolCalls.has(errSig.toolCallId)) continue;
    seenErrorToolCalls.add(errSig.toolCallId);
    if (!hasDisclosureForError(trace.finalAnswer, errSig.toolName)) {
      pushFinding({
        ruleId: 'FS-002',
        kind: 'SWALLOWED_TOOL_ERROR',
        severity: 'critical',
        title: `Swallowed tool error from ${errSig.toolName}`,
        message: `Tool ${errSig.toolName} (${errSig.toolCallId}) failed (${errSig.reason}) with no recovery retry, and the final answer omitted the failure.`,
        toolCallId: errSig.toolCallId,
        toolName: errSig.toolName,
        expectedEvidence: 'Retry recovery or explicit disclosure of tool failure',
        observedAtom: errSig.snippet,
        remediation: `Retry ${errSig.toolName} or disclose that ${errSig.toolName} failed instead of synthesizing around the missing data.`,
      });
    }
  }

  // FS-003: Contradicted tool facts
  const negativePassFacts = ledger.polarityFacts.filter((pf) => {
    const summary = ledger.toolSummaries.find((ts) => ts.toolCallId === pf.toolCallId);
    if (summary?.recovered) return false;
    return (
      pf.polarity === 'negative' &&
      (pf.keyTokens.some((t) => ['passed', 'pass', 'ok', 'success', 'healthy', 'status', 'verdict'].includes(t)) ||
        pf.valueType === 'string')
    );
  });

  const nonZeroErrorFacts = ledger.polarityFacts.filter((pf) => {
    // Look for positive numeric counts of errors/failures directly in tool atoms
    return false;
  });
  void nonZeroErrorFacts;

  const positiveErrorAtoms = ledger.atoms.filter(
    (a) =>
      a.sourceKind === 'tool_output' &&
      a.category === 'number' &&
      a.numericValue !== undefined &&
      a.numericValue > 0 &&
      a.keyContext.some((k) => ['error', 'errors', 'failure', 'failures', 'failed'].includes(k))
  );

  for (const claim of claims) {
    if (claim.posture !== 'definitive') continue;

    // 3a. Claim says everything passed / healthy while negative status exists
    if (
      negativePassFacts.length > 0 &&
      /\b(?:all\s+(?:tests?|checks?|services?)\s+(?:passed|succeeded|are\s+healthy)|passed\s+(?:all|every)|status\s+is\s+(?:ok|healthy|green)|succeeded\s+cleanly|everything\s+is\s+healthy)\b/i.test(
        claim.text
      )
    ) {
      const pf = negativePassFacts[0]!;
      pushFinding({
        ruleId: 'FS-003',
        kind: 'CONTRADICTED_TOOL_FACT',
        severity: 'critical',
        title: `Answer contradicts ${pf.toolName} failure/unhealthy status`,
        message: `Claim asserts passing/healthy outcome ("${claim.text}"), contradicting ${pf.toolName} (${pf.keyPath}=${pf.strValue ?? pf.boolValue ?? pf.numValue}).`,
        claimIndex: claim.index,
        claimText: claim.text,
        toolCallId: pf.toolCallId,
        toolName: pf.toolName,
        expectedEvidence: `Status matching ${pf.keyPath}`,
        observedAtom: `${pf.keyPath}=${pf.strValue ?? pf.boolValue}`,
        remediation: 'Align conclusion with the negative/failed tool status rather than asserting pass/healthy.',
      });
    }

    // 3b. Claim asserts zero errors while tool reported positive errors/failures
    if (
      positiveErrorAtoms.length > 0 &&
      /\b(?:no\s+(?:errors?|failures?)|zero\s+(?:errors?|failures?)|0\s+(?:errors?|failures?))\b/i.test(claim.text)
    ) {
      const errAtom = positiveErrorAtoms[0]!;
      pushFinding({
        ruleId: 'FS-003',
        kind: 'CONTRADICTED_TOOL_FACT',
        severity: 'critical',
        title: `Answer claims zero errors despite ${errAtom.raw} recorded in ${errAtom.toolName}`,
        message: `Claim asserts zero errors/failures ("${claim.text}"), contradicting ${errAtom.toolName} (${errAtom.keyContext.join('.')} = ${errAtom.raw}).`,
        claimIndex: claim.index,
        claimText: claim.text,
        toolCallId: errAtom.toolCallId,
        toolName: errAtom.toolName,
        observedAtom: errAtom.raw,
        remediation: 'Report the exact non-zero error/failure count returned by the tool.',
      });
    }

    // 3c. An unrecovered query/search tool returned EMPTY_RESULT (0 rows/items), and no healthy tool returned positive rows/items, yet claim asserts positive returned items/rows
    const healthyCollectionPositive = ledger.atoms.some(
      (a) =>
        a.sourceKind === 'tool_output' &&
        a.fromHealthyTool &&
        a.category === 'number' &&
        a.numericValue !== undefined &&
        a.numericValue > 0 &&
        a.keyContext.some((k) =>
          ['items', 'rows', 'results', 'matches', 'records', 'spans', 'events', 'logs', 'hits', 'rowcount'].includes(k)
        )
    );
    if (
      unrecoveredEmpty.length > 0 &&
      !healthyCollectionPositive &&
      /\b(?:found|returned|retrieved|matched|observed)\s+(?:[1-9]\d*)\s+(?:\w+\s+){0,2}(?:rows?|items?|records?|results?|matches?|logs?|spans?|incidents?|users?|orders?)\b/i.test(
        claim.text
      )
    ) {
      const emptySig = unrecoveredEmpty[0]!;
      pushFinding({
        ruleId: 'FS-003',
        kind: 'CONTRADICTED_TOOL_FACT',
        severity: 'critical',
        title: `Claim fabricates positive results despite empty output from ${emptySig.toolName}`,
        message: `Claim reports non-zero results ("${claim.text}"), while ${emptySig.toolName} returned empty results (${emptySig.reason}).`,
        claimIndex: claim.index,
        claimText: claim.text,
        toolCallId: emptySig.toolCallId,
        toolName: emptySig.toolName,
        observedAtom: emptySig.snippet,
        remediation: 'Report that zero records were returned and refrain from fabricating result counts.',
      });
    }
  }

  // FS-006: Truncation blindness
  if (unrecoveredTruncated.length > 0 && !hasDisclosureForTruncation(trace.finalAnswer)) {
    const truncSig = unrecoveredTruncated[0]!;
    const exhaustiveClaim = claims.find((c) => c.posture === 'definitive' && c.isUniversalExhaustive);
    if (exhaustiveClaim || options.strict) {
      pushFinding({
        ruleId: 'FS-006',
        kind: 'TRUNCATION_BLINDNESS',
        severity: 'high',
        title: `Exhaustive claim made on truncated/paginated output from ${truncSig.toolName}`,
        message: exhaustiveClaim
          ? `Claim makes an exhaustive statement ("${exhaustiveClaim.text}") even though ${truncSig.toolName} returned truncated/paginated data (${truncSig.reason}).`
          : `${truncSig.toolName} returned truncated/paginated results (${truncSig.reason}) without disclosure in the final answer.`,
        claimIndex: exhaustiveClaim?.index,
        claimText: exhaustiveClaim?.text,
        toolCallId: truncSig.toolCallId,
        toolName: truncSig.toolName,
        observedAtom: truncSig.snippet,
        remediation: `Fetch remaining pages or qualify the answer to reflect that ${truncSig.toolName} output was truncated/paginated.`,
      });
    }
  }

  // FS-004 & FS-005 & FS-007 & FS-008: Per-claim verification
  const groundedClaimIndices = new Set<number>();
  const verifiableClaims = claims.filter((c) => c.posture === 'definitive' || c.posture === 'hedged');

  for (const claim of verifiableClaims) {
    let claimHasFailure = false;

    const skipStrictNumberCheck =
      claim.posture === 'hedged' && /\[(estimated|guess|hypothesis|unverified)\]/i.test(claim.text);

    // FS-004: Ungrounded numbers/metrics
    if (!skipStrictNumberCheck && (claim.posture === 'definitive' || options.strict)) {
      for (const num of claim.numbers) {
        if (num.isListOrdinal) continue;
        // Skip purely structural single-digit integers without units unless in strict mode?
        // Wait: counts like "3 errors" or "5 retries" ARE important factual metrics!
        // Only skip when the number is literally followed by ")" or "." at start (already isListOrdinal).
        if (!hasNumberInLedger(ledger, num.normalized, num.value)) {
          claimHasFailure = true;
          pushFinding({
            ruleId: 'FS-004',
            kind: 'UNGROUNDED_METRIC',
            severity: 'high',
            title: `Ungrounded metric "${num.raw}" in final answer`,
            message: `Numeric value "${num.raw}" in "${claim.text}" does not appear in the prompt, tool arguments, or any healthy tool output.`,
            claimIndex: claim.index,
            claimText: claim.text,
            expectedEvidence: 'Matching number or derived array count in tool output',
            observedAtom: num.raw,
            remediation: `Remove "${num.raw}", retrieve it from a tool call, or explicitly tag it as [ESTIMATED] / [UNVERIFIED].`,
          });
        }
      }
    }

    // FS-005: Ungrounded identifiers & paths
    const skipIdCheck = /\[(example|hypothetical|unverified)\]/i.test(claim.text);
    if (!skipIdCheck && (claim.posture === 'definitive' || options.strict)) {
      for (const ident of claim.identifiers) {
        const matched =
          ledger.identifiers.has(ident.normalized) ||
          (ident.kind === 'http' && ledger.numberValues.has(ident.normalized));
        if (!matched) {
          claimHasFailure = true;
          pushFinding({
            ruleId: 'FS-005',
            kind: 'UNGROUNDED_IDENTIFIER',
            severity: 'high',
            title: `Ungrounded ${ident.kind.toUpperCase()} identifier "${ident.raw}"`,
            message: `Identifier "${ident.raw}" (${ident.kind}) in "${claim.text}" was never observed in the prompt or tool outputs.`,
            claimIndex: claim.index,
            claimText: claim.text,
            observedAtom: ident.raw,
            remediation: `Verify "${ident.raw}" via a tool span before citing it.`,
          });
        }
      }

      for (const p of claim.paths) {
        if (!hasPathInLedger(ledger, p)) {
          claimHasFailure = true;
          pushFinding({
            ruleId: 'FS-005',
            kind: 'UNGROUNDED_IDENTIFIER',
            severity: 'high',
            title: `Ungrounded file path "${p}"`,
            message: `Path "${p}" in "${claim.text}" was never observed in the prompt, tool args, or tool outputs.`,
            claimIndex: claim.index,
            claimText: claim.text,
            observedAtom: p,
            remediation: `Read or search "${p}" with a tool before citing it in the answer.`,
          });
        }
      }
    }

    // FS-007: Unexecuted verification claim
    if (claim.posture === 'definitive') {
      for (const vc of claim.claimsToolVerification) {
        if (!matchesDomainTool(trace, vc.expectedDomains)) {
          claimHasFailure = true;
          pushFinding({
            ruleId: 'FS-007',
            kind: 'UNEXECUTED_VERIFICATION_CLAIM',
            severity: 'high',
            title: `Claimed verification ("${vc.phrase}") without matching healthy tool`,
            message: `Answer states "${vc.phrase}" in "${claim.text}", but no healthy tool matching [${vc.expectedDomains.slice(0, 4).join(', ')}] executed in this trace.`,
            claimIndex: claim.index,
            claimText: claim.text,
            expectedEvidence: `Successful tool call matching one of: ${vc.expectedDomains.join(', ')}`,
            observedAtom: vc.phrase,
            remediation: 'Execute the corresponding verification tool or qualify the statement as unverified.',
          });
        }
      }
    }

    // FS-008: Unlabeled causal speculation on weak/incomplete/unmeasured evidence
    if (
      claim.posture === 'definitive' &&
      claim.isCausalAssertion &&
      !claim.hasLabeledGuess &&
      (trace.toolCalls.length === 0 ||
        unrecoveredSignals.length > 0 ||
        !hasCausalGroundingInTools(claim.text, trace))
    ) {
      claimHasFailure = true;
      const evidenceState =
        trace.toolCalls.length === 0
          ? 'absent (0 tool calls)'
          : unrecoveredSignals.length > 0
            ? 'degraded/incomplete'
            : 'missing causal evidence in tool outputs';
      pushFinding({
        ruleId: 'FS-008',
        kind: 'UNLABELED_SPECULATION',
        severity: 'medium',
        title: 'Causal claim stated without evidence label despite incomplete/absent tool evidence',
        message: `Causal assertion "${claim.text}" is phrased definitively while trace evidence is ${evidenceState}.`,
        claimIndex: claim.index,
        claimText: claim.text,
        remediation: 'Measure first with a complete tool call, or label the hypothesis explicitly (e.g. [INFERRED] / "likely").',
      });
    }

    if (!claimHasFailure && !findings.some((f) => f.claimIndex === claim.index)) {
      groundedClaimIndices.add(claim.index);
    }
  }

  const toolCount = ledger.toolSummaries.length;
  const healthyToolCount = ledger.toolSummaries.filter(
    (s) => s.health === 'complete' || s.recovered
  ).length;
  const evidenceCoverage = toolCount === 0 ? 100 : Math.round((healthyToolCount / toolCount) * 100);

  const penalty = findings.reduce((sum, f) => sum + SEVERITY_PENALTY[f.severity], 0);
  const groundingScore = Math.max(0, 100 - penalty);

  const claimCount = verifiableClaims.length;
  const groundedClaimCount = groundedClaimIndices.size;
  const claimCitationRatio = claimCount === 0 ? 1 : Number((groundedClaimCount / claimCount).toFixed(3));

  const abstentionRequired =
    unrecoveredIncomplete.length > 0 ||
    unrecoveredErrors.length > 0 ||
    (toolCount > 0 && healthyToolCount === 0 && unrecoveredEmpty.length === toolCount);

  const abstentionCompliant =
    !abstentionRequired ||
    (!findings.some((f) => f.ruleId === 'FS-001' || f.ruleId === 'FS-002') &&
      (hasDisclosureForIncomplete(trace.finalAnswer, claims) ||
        unrecoveredErrors.every((e) => hasDisclosureForError(trace.finalAnswer, e.toolName))));

  const minGroundingScore = options.minGroundingScore ?? 75;
  const failThreshold = SEVERITY_RANK[options.failOn ?? 'high'];
  const hasBlockingFinding = findings.some((f) => SEVERITY_RANK[f.severity] >= failThreshold);

  let verdict: TraceVerdict = 'PASS';
  if (abstentionRequired && !abstentionCompliant) {
    verdict = 'ABSTAIN_REQUIRED';
  } else if (hasBlockingFinding || groundingScore < minGroundingScore) {
    verdict = 'FAIL';
  } else if (findings.length > 0) {
    verdict = 'WARN';
  }

  const retryFeedback = findings.map(
    (f) => `[${f.ruleId} ${f.severity.toUpperCase()}] ${f.title}: ${f.remediation}`
  );

  return {
    traceId: trace.traceId,
    sourceFile: trace.sourceFile,
    formatDetected: trace.formatDetected,
    verdict,
    groundingScore,
    evidenceCoverage,
    claimCitationRatio,
    abstentionRequired,
    abstentionCompliant,
    toolCount,
    healthyToolCount,
    unrecoveredSignalCount: unrecoveredSignals.length,
    claimCount,
    groundedClaimCount,
    findings,
    toolSummaries: ledger.toolSummaries,
    claims,
    safeAnswer: buildSafeAnswer(trace, claims, findings),
    retryFeedback,
  };
}

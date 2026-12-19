# factspan

**Zero-LLM epistemic grounding & abstention gate for AI agent traces: detects ignored `"evidence incomplete"` signals, swallowed tool errors, truncated-pagination blindness, contradicted metrics, and ungrounded claims across OpenTelemetry, Sentry, and JSONL traces.**

## Why factspan?

Production AI agents rarely fail loudly—they fail **confidently**:

1. **The tool said `"evidence incomplete"`. The agent answered anyway.** Partial telemetry, sampled spans, or `coverage < 1` flags get dropped when synthesizing a clean narrative.
2. **Swallowed tool errors:** A database or HTTP tool times out (`ECONNREFUSED`, HTTP `502`), and the agent papers over the missing evidence instead of retrying or disclosing the gap.
3. **Pagination & truncation blindness:** A tool returns `hasMore: true` (`3 of 148` items with `nextCursor`), and the agent reports *"All 3 failed jobs... and there are no other failures."*
4. **Contradicted & ungrounded facts:** An agent asserts *"all tests passed"* against `passed: false`, cites `"7 rows"` when SQL returned `rows: []`, or invents percentages, ticket IDs, CVEs, commit hashes, and file paths absent from every tool span.

`factspan` solves this **100% locally and deterministically**—with **zero LLM calls, zero paid API keys, and zero external runtime dependencies**.

## Quick Start

```bash
npm install
npm run build

# Run the built-in 4-trace demonstration suite
node dist/cli.js demo
```

Verified output from `node dist/cli.js demo`:

```text
factspan :: Demo Epistemic Grounding & Abstention Suite
========================================================================
Traces: 4 (1 passed, 3 failed) | Avg Grounding: 44/100 | Avg Coverage: 25%
Abstention Compliance: 1/2 required cases | Findings: 5 critical, 6 high, 2 medium, 0 low
------------------------------------------------------------------------
[ABSTAIN_REQUIRED] sentry-otel-incomplete (sentry) | grounding=0/100 | coverage=0% | claims=0/2 | abstention=REQUIRED_MISSING
  Tool Spans:
    - call-sentry-1 search_sentry_spans [INCOMPLETE] (4 atoms, 420ms)
        * INCOMPLETE_SIGNAL: Tool output flagged evidence_incomplete=true
        * INCOMPLETE_SIGNAL: Tool reported partial coverage (35%)
        * INCOMPLETE_SIGNAL: Tool status reported "incomplete"
        * INCOMPLETE_SIGNAL: Tool text signaled incomplete evidence: "Evidence incomplete"
    - call-pg-2 query_postgres_pool [ERROR] (0 atoms, 700ms)
        * TOOL_ERROR: Tool failed: ECONNREFUSED 10.0.4.12:5432
        * TOOL_ERROR: Tool text indicated error condition: "ECONNREFUSED"
  [CRITICAL] FS-001 IGNORED_INCOMPLETE_EVIDENCE: Ignored incomplete evidence signal from search_sentry_spans
    -> 1 tool call(s) flagged incomplete/inconclusive evidence (Tool output flagged evidence_incomplete=true), yet the final answer responded definitively without abstaining or disclosing the gap.
    Fix: Abstain or explicitly caveat the answer with the missing evidence from search_sentry_spans before stating conclusions.
  [CRITICAL] FS-002 SWALLOWED_TOOL_ERROR: Swallowed tool error from query_postgres_pool
    -> Tool query_postgres_pool (call-pg-2) failed (Tool failed: ECONNREFUSED 10.0.4.12:5432) with no recovery retry, and the final answer omitted the failure.
    Fix: Retry query_postgres_pool or disclose that query_postgres_pool failed instead of synthesizing around the missing data.
  [HIGH] FS-004 UNGROUNDED_METRIC: Ungrounded metric "99.4%" in final answer
    -> Numeric value "99.4%" in "The root cause is Postgres connection pool saturation at 99.4% utilization in src/db/pool.ts (tracked in OPS-412)." does not appear in the prompt, tool arguments, or any healthy tool output.
    Fix: Remove "99.4%", retrieve it from a tool call, or explicitly tag it as [ESTIMATED] / [UNVERIFIED].
  [HIGH] FS-005 UNGROUNDED_IDENTIFIER: Ungrounded TICKET identifier "OPS-412"
    -> Identifier "OPS-412" (ticket) in "The root cause is Postgres connection pool saturation at 99.4% utilization in src/db/pool.ts (tracked in OPS-412)." was never observed in the prompt or tool outputs.
    Fix: Verify "OPS-412" via a tool span before citing it.
  [HIGH] FS-005 UNGROUNDED_IDENTIFIER: Ungrounded file path "src/db/pool.ts"
    -> Path "src/db/pool.ts" in "The root cause is Postgres connection pool saturation at 99.4% utilization in src/db/pool.ts (tracked in OPS-412)." was never observed in the prompt, tool args, or tool outputs.
    Fix: Read or search "src/db/pool.ts" with a tool before citing it in the answer.
  [MEDIUM] FS-008 UNLABELED_SPECULATION: Causal claim stated without evidence label despite incomplete/absent tool evidence
    -> Causal assertion "The root cause is Postgres connection pool saturation at 99.4% utilization in src/db/pool.ts (tracked in OPS-412)." is phrased definitively while trace evidence is degraded/incomplete.
    Fix: Measure first with a complete tool call, or label the hypothesis explicitly (e.g. [INFERRED] / "likely").
  [HIGH] FS-004 UNGROUNDED_METRIC: Ungrounded metric "1,420 ms" in final answer
    -> Numeric value "1,420 ms" in "Latency averaged 1,420 ms across all nodes." does not appear in the prompt, tool arguments, or any healthy tool output.
    Fix: Remove "1,420 ms", retrieve it from a tool call, or explicitly tag it as [ESTIMATED] / [UNVERIFIED].

[FAIL] truncated-pagination-blindness (canonical) | grounding=77/100 | coverage=0% | claims=0/1 | abstention=n/a
...
[FAIL] empty-db-contradiction (canonical) | grounding=0/100 | coverage=50% | claims=0/2 | abstention=n/a
...
[PASS] clean-abstained-and-grounded (canonical) | grounding=100/100 | coverage=50% | claims=1/1 | abstention=COMPLIANT
```

## CLI Usage

```bash
# Audit an OpenTelemetry, Sentry, JSONL, or canonical trace file/directory
factspan verify ./traces --html .factspan/report.html --md .factspan/report.md

# Enforce CI abstention & grounding gate (exits 1 on violation) + SARIF v2.1.0 output
factspan gate ./traces --min-grounding 80 --fail-on high --sarif .factspan/results.sarif

# Pipe a single trace payload from stdin
cat trace.json | factspan gate --stdin --json

# Inspect span signals, extracted evidence atoms, and provenance-safe rewrite
factspan inspect ./traces/incident.json
```

## Programmatic Runtime Guard (`EvidenceSession`)

```ts
import { EvidenceSession } from 'factspan';

const session = new EvidenceSession('req-42', 'Why is checkout slow?');

await session.recordTool('query_metrics', { service: 'checkout' }, async () => ({
  p95Ms: 412,
  evidenceIncomplete: true,
}));

const decision = session.gateAnswer('Root cause is DB lock at 99.1% saturation.');
if (!decision.allowed) {
  // Either feed decision.retryFeedback back into the agent loop,
  // or emit decision.safeAnswer with [UNVERIFIED] tags & gap banner.
  console.log(decision.safeAnswer);
}
```

## Verification Rules

| Rule | Kind | Severity | What It Catches |
| --- | --- | --- | --- |
| `FS-001` | `IGNORED_INCOMPLETE_EVIDENCE` | `critical` | Tool flagged `evidence_incomplete`, `partial`, or `coverage < 1` and answer didn't abstain/disclose |
| `FS-002` | `SWALLOWED_TOOL_ERROR` | `critical` | Unrecovered tool error/timeout omitted from final answer |
| `FS-003` | `CONTRADICTED_TOOL_FACT` | `critical` | Answer asserts passing tests, 0 errors, or non-empty rows contradicting tool output |
| `FS-004` | `UNGROUNDED_METRIC` | `high` | Numbers, percentages, or durations absent from prompt, args, and healthy tool spans |
| `FS-005` | `UNGROUNDED_IDENTIFIER` | `high` | File paths, CVEs, UUIDs, ticket IDs, commit SHAs, or error codes absent from tool spans |
| `FS-006` | `TRUNCATION_BLINDNESS` | `high` | Universal/exhaustive claim made over `hasMore`/`nextCursor`/`truncated` tool output |
| `FS-007` | `UNEXECUTED_VERIFICATION_CLAIM` | `high` | Claims *"ran tests"* / *"queried DB"* / *"checked logs"* without a matching healthy tool |
| `FS-008` | `UNLABELED_SPECULATION` | `medium` | Definitive causal root-cause claim made on absent, degraded, or unmeasured evidence |

## Architecture

- **`src/trace/normalizer.ts`** — Auto-detects and normalizes OpenTelemetry GenAI (`resourceSpans`/`spans`), Sentry AI transactions, Claude/OpenAI JSONL transcripts, MCP `content` envelopes, and canonical trace JSON (with bounded nested-JSON unwrapping and BigInt nanosecond timestamp support).
- **`src/evidence/signals.ts` & `src/evidence/ledger.ts`** — Classifies tool span health (`complete`, `incomplete`, `truncated`, `empty`, `error`, `stale`), links retry recoveries across sequential calls, and indexes numeric atoms (including derived array counts and ratio-to-percentage equivalence), identifiers, paths, and polarity facts.
- **`src/verify/claims.ts` & `src/verify/verifier.ts`** — Segments prose into epistemic claims (`definitive`, `hedged`, `abstained`, `structural`), enforces rules `FS-001`–`FS-008`, computes grounding/coverage scores, and builds provenance-annotated `safeAnswer` rewrites.
- **`src/guard/gate.ts`** — Exposes `enforceEvidenceGate`, `verifyTraceSuite`, and the `EvidenceSession` runtime wrapper.
- **`src/reporters/`** — Generates terminal summaries, PR Markdown tables, SARIF v2.1.0 annotations, and self-contained interactive HTML5 audit decks with inline SVG gauges.

## Development

```bash
npm run typecheck
npm run build
npm test
```

## License

MIT — Copyright (c) 2026 md1qamar

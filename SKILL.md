---
name: factspan
description: Verify that AI agent answers are grounded in tool execution spans, abstain when tools return incomplete or errored evidence, avoid pagination truncation blindness, and label inferences before emitting final responses or PR reports.
---

# factspan Agent Skill

Use `factspan` whenever building, auditing, or gating AI agent workflows (OpenTelemetry GenAI spans, Sentry AI traces, JSONL transcripts, or tool loops) so incomplete or failed tool evidence never turns into a confident hallucination.

## Rules for Coding & Observability Agents

1. **Never ignore `"evidence incomplete"` or degraded tool spans (`FS-001`, `FS-002`)**:
   - Inspect tool responses for `evidence_incomplete`, `incomplete`, `partial`, `coverage < 1`, timeouts, or non-zero exit codes.
   - If a failed or empty call cannot be recovered by a follow-up retry, **abstain or explicitly disclose the missing evidence** instead of fabricating root causes or counts.
2. **Never make exhaustive claims over truncated or paginated outputs (`FS-006`)**:
   - When a tool returns `hasMore: true`, `truncated: true`, `nextCursor`, or `items.length < total`, fetch the remaining pages or qualify your answer as a partial subset.
3. **Measure first and label guesses (`FS-004`, `FS-005`, `FS-008`)**:
   - Only cite numbers, percentages, CVEs, commit hashes, ticket IDs, and file paths observed in healthy tool outputs or the user prompt.
   - Tag hypotheses or rough estimates explicitly with `[INFERRED]`, `[ESTIMATED]`, or `[UNVERIFIED]`.
4. **Gate agent traces in CI & runtime (`factspan gate` / `EvidenceSession`)**:
   - Wrap tool loops with `EvidenceSession` and call `gateAnswer(draft)` before replying to users, or run `factspan gate` on trace suites in CI.

## Quick Workflow

```bash
# Audit an OpenTelemetry, Sentry, or JSONL agent trace suite
npx factspan verify ./traces --html .factspan/report.html --md .factspan/report.md

# Enforce CI abstention & grounding gate with SARIF output
npx factspan gate ./traces --min-grounding 80 --sarif .factspan/results.sarif

# Inspect a single trace with span-by-span provenance & safe rewrite
npx factspan inspect ./traces/incident-42.json
```

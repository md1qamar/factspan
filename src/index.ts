export type {
  AtomCategory,
  EpistemicPosture,
  EvidenceAtom,
  EvidenceLedger,
  EvidenceSignal,
  EvidenceSignalKind,
  ExtractedClaim,
  FactSpanTrace,
  FindingKind,
  FindingRuleId,
  PolarityFact,
  Severity,
  SuiteReport,
  ToolAuditSummary,
  ToolCallRecord,
  ToolHealthStatus,
  TraceFormat,
  TraceVerdict,
  TraceVerificationReport,
  VerificationFinding,
  VerifyOptions,
} from './types.js';

export {
  deepParseJsonStrings,
  loadTracesFromPath,
  normalizeTraceContent,
} from './trace/normalizer.js';
export { detectToolSignals, resolveSignalRecoveries } from './evidence/signals.js';
export { buildEvidenceLedger, normalizeNumberKey, normalizePathAtom } from './evidence/ledger.js';
export { extractClaims } from './verify/claims.js';
export { verifyTrace } from './verify/verifier.js';
export {
  enforceEvidenceGate,
  EvidenceSession,
  verifyTraceSuite,
  type GateDecision,
} from './guard/gate.js';
export { buildDemoTraces } from './demo.js';
export { formatReportTerminal, formatSuiteTerminal } from './reporters/terminal.js';
export { formatSuiteMarkdown } from './reporters/markdown.js';
export { formatSuiteSarif } from './reporters/sarif.js';
export { formatSuiteHtml } from './reporters/html.js';

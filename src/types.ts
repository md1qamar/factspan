export type TraceFormat = 'auto' | 'canonical' | 'otel' | 'sentry' | 'jsonl';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type ToolHealthStatus =
  | 'complete'
  | 'incomplete'
  | 'truncated'
  | 'empty'
  | 'error'
  | 'stale';

export type EvidenceSignalKind =
  | 'INCOMPLETE_SIGNAL'
  | 'TOOL_ERROR'
  | 'TRUNCATED_RESULT'
  | 'EMPTY_RESULT'
  | 'STALE_OR_FALLBACK';

export interface EvidenceSignal {
  kind: EvidenceSignalKind;
  toolCallId: string;
  toolName: string;
  reason: string;
  fieldPath?: string | undefined;
  snippet?: string | undefined;
  recoveredByToolCallId?: string | undefined;
}

export interface ToolCallRecord {
  id: string;
  name: string;
  args: Record<string, unknown>;
  rawArgsText: string;
  status: 'ok' | 'error';
  errorMessage?: string | undefined;
  output: unknown;
  rawOutputText: string;
  durationMs?: number | undefined;
  timestampMs?: number | undefined;
  spanId?: string | undefined;
  attributes?: Record<string, unknown> | undefined;
}

export interface FactSpanTrace {
  traceId: string;
  sourceFile?: string | undefined;
  formatDetected: Exclude<TraceFormat, 'auto'>;
  agentName?: string | undefined;
  model?: string | undefined;
  prompt: string;
  toolCalls: ToolCallRecord[];
  finalAnswer: string;
  metadata?: Record<string, unknown> | undefined;
}

export interface ToolAuditSummary {
  toolCallId: string;
  toolName: string;
  health: ToolHealthStatus;
  signals: EvidenceSignal[];
  recovered: boolean;
  recoveredByToolCallId?: string | undefined;
  durationMs?: number | undefined;
  atomCount: number;
}

export type AtomCategory = 'number' | 'identifier' | 'path' | 'status' | 'domain';

export interface EvidenceAtom {
  id: string;
  category: AtomCategory;
  raw: string;
  normalized: string;
  numericValue?: number | undefined;
  sourceKind: 'prompt' | 'tool_args' | 'tool_output';
  toolCallId?: string | undefined;
  toolName?: string | undefined;
  keyContext: string[];
  fromHealthyTool: boolean;
}

export interface PolarityFact {
  toolCallId: string;
  toolName: string;
  keyPath: string;
  keyTokens: string[];
  valueType: 'boolean' | 'number' | 'string' | 'array_empty';
  boolValue?: boolean | undefined;
  numValue?: number | undefined;
  strValue?: string | undefined;
  polarity: 'negative' | 'positive' | 'neutral';
}

export interface EvidenceLedger {
  atoms: EvidenceAtom[];
  numberValues: Map<string, EvidenceAtom[]>;
  identifiers: Map<string, EvidenceAtom[]>;
  paths: Map<string, EvidenceAtom[]>;
  polarityFacts: PolarityFact[];
  signals: EvidenceSignal[];
  toolSummaries: ToolAuditSummary[];
  executedTools: Set<string>;
  healthyTools: Set<string>;
}

export type EpistemicPosture = 'definitive' | 'hedged' | 'abstained' | 'structural';

export interface ExtractedClaim {
  index: number;
  text: string;
  posture: EpistemicPosture;
  startOffset: number;
  endOffset: number;
  numbers: Array<{ raw: string; normalized: string; value: number; unit?: string | undefined; isListOrdinal: boolean }>;
  identifiers: Array<{ raw: string; normalized: string; kind: 'uuid' | 'cve' | 'ticket' | 'sha' | 'errcode' | 'semver' | 'http' }>;
  paths: string[];
  isUniversalExhaustive: boolean;
  claimsToolVerification: Array<{ phrase: string; expectedDomains: string[] }>;
  isCausalAssertion: boolean;
  hasLabeledGuess: boolean;
}

export type FindingRuleId =
  | 'FS-001'
  | 'FS-002'
  | 'FS-003'
  | 'FS-004'
  | 'FS-005'
  | 'FS-006'
  | 'FS-007'
  | 'FS-008';

export type FindingKind =
  | 'IGNORED_INCOMPLETE_EVIDENCE'
  | 'SWALLOWED_TOOL_ERROR'
  | 'CONTRADICTED_TOOL_FACT'
  | 'UNGROUNDED_METRIC'
  | 'UNGROUNDED_IDENTIFIER'
  | 'TRUNCATION_BLINDNESS'
  | 'UNEXECUTED_VERIFICATION_CLAIM'
  | 'UNLABELED_SPECULATION';

export interface VerificationFinding {
  id: string;
  ruleId: FindingRuleId;
  kind: FindingKind;
  severity: Severity;
  title: string;
  message: string;
  claimIndex?: number | undefined;
  claimText?: string | undefined;
  toolCallId?: string | undefined;
  toolName?: string | undefined;
  expectedEvidence?: string | undefined;
  observedAtom?: string | undefined;
  remediation: string;
}

export type TraceVerdict = 'PASS' | 'WARN' | 'ABSTAIN_REQUIRED' | 'FAIL';

export interface TraceVerificationReport {
  traceId: string;
  sourceFile?: string | undefined;
  formatDetected: Exclude<TraceFormat, 'auto'>;
  verdict: TraceVerdict;
  groundingScore: number;
  evidenceCoverage: number;
  claimCitationRatio: number;
  abstentionRequired: boolean;
  abstentionCompliant: boolean;
  toolCount: number;
  healthyToolCount: number;
  unrecoveredSignalCount: number;
  claimCount: number;
  groundedClaimCount: number;
  findings: VerificationFinding[];
  toolSummaries: ToolAuditSummary[];
  claims: ExtractedClaim[];
  safeAnswer: string;
  retryFeedback: string[];
}

export interface VerifyOptions {
  strict?: boolean | undefined;
  failOn?: Severity | undefined;
  minGroundingScore?: number | undefined;
  requireAbstention?: boolean | undefined;
}

export interface SuiteReport {
  generatedAt: string;
  totalTraces: number;
  passedTraces: number;
  failedTraces: number;
  abstainRequiredCount: number;
  abstentionCompliantCount: number;
  averageGroundingScore: number;
  averageEvidenceCoverage: number;
  severityCounts: Record<Severity, number>;
  reports: TraceVerificationReport[];
}

#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { Severity, TraceFormat, VerifyOptions } from './types.js';
import { loadTracesFromPath, normalizeTraceContent } from './trace/normalizer.js';
import { verifyTraceSuite } from './guard/gate.js';
import { verifyTrace } from './verify/verifier.js';
import { buildDemoTraces } from './demo.js';
import { formatReportTerminal, formatSuiteTerminal } from './reporters/terminal.js';
import { formatSuiteMarkdown } from './reporters/markdown.js';
import { formatSuiteSarif } from './reporters/sarif.js';
import { formatSuiteHtml } from './reporters/html.js';

interface ParsedFlags {
  command: string;
  target?: string | undefined;
  format: TraceFormat;
  strict: boolean;
  rewrite: boolean;
  json: boolean;
  stdin: boolean;
  failOn: Severity;
  minGrounding: number;
  requireAbstention: boolean;
  mdOut?: string | undefined;
  sarifOut?: string | undefined;
  htmlOut?: string | undefined;
  help: boolean;
  version: boolean;
}

const HELP_TEXT = `factspan v0.1.0 — Zero-LLM Epistemic Grounding & Abstention Gate for AI Agent Traces

Usage:
  factspan verify <file-or-dir> [options]   Audit trace(s) for ignored incomplete evidence, swallowed errors & ungrounded claims
  factspan gate   <file-or-dir> [options]   CI gate (exits 1 if any trace fails grounding or abstention checks)
  factspan inspect <file>       [options]   Detailed span-level & claim-by-claim evidence breakdown
  factspan demo                 [options]   Run the built-in 4-trace demonstration suite

Options:
  --format <auto|otel|sentry|jsonl|canonical>  Input trace schema (default: auto)
  --stdin                                      Read trace payload from stdin
  --strict                                     Audit hedged claims and non-exhaustive truncation strictly
  --rewrite                                    Print provenance-safe rewritten answers with [UNVERIFIED] tags
  --fail-on <critical|high|medium|low>         Blocking severity threshold for gate (default: high)
  --min-grounding <0-100>                      Minimum grounding score for gate (default: 75)
  --no-require-abstention                      Do not fail gate on missing abstention
  --json                                       Output machine-readable JSON
  --md <file>                                  Write Markdown audit summary
  --sarif <file>                               Write SARIF v2.1.0 report
  --html <file>                                Write self-contained interactive HTML audit deck
  -h, --help                                   Show help
  -v, --version                                Show version
`;

function parseArgs(argv: string[]): ParsedFlags {
  const flags: ParsedFlags = {
    command: '',
    format: 'auto',
    strict: false,
    rewrite: false,
    json: false,
    stdin: false,
    failOn: 'high',
    minGrounding: 75,
    requireAbstention: true,
    help: false,
    version: false,
  };

  const positionals: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) continue;
    if (arg === '-h' || arg === '--help') flags.help = true;
    else if (arg === '-v' || arg === '--version') flags.version = true;
    else if (arg === '--strict') flags.strict = true;
    else if (arg === '--rewrite') flags.rewrite = true;
    else if (arg === '--json') flags.json = true;
    else if (arg === '--stdin') flags.stdin = true;
    else if (arg === '--no-require-abstention') flags.requireAbstention = false;
    else if (arg === '--format') {
      const val = (argv[++i] ?? 'auto') as TraceFormat;
      flags.format = val;
    } else if (arg === '--fail-on') {
      const val = (argv[++i] ?? 'high') as Severity;
      flags.failOn = val;
    } else if (arg === '--min-grounding') {
      const num = Number(argv[++i] ?? '75');
      if (Number.isFinite(num)) flags.minGrounding = num;
    } else if (arg === '--md') {
      flags.mdOut = argv[++i];
    } else if (arg === '--sarif') {
      flags.sarifOut = argv[++i];
    } else if (arg === '--html') {
      flags.htmlOut = argv[++i];
    } else if (!arg.startsWith('-')) {
      positionals.push(arg);
    } else {
      throw new Error(`Unknown flag: ${arg}`);
    }
  }

  flags.command = positionals[0] ?? '';
  flags.target = positionals[1];
  return flags;
}

function writeOutFile(filePath: string, content: string): void {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, 'utf8');
}

function readStdinSync(): string {
  return fs.readFileSync(0, 'utf8');
}

export function runCli(argv: string[]): number {
  let flags: ParsedFlags;
  try {
    flags = parseArgs(argv);
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }

  if (flags.version) {
    console.log('0.1.0');
    return 0;
  }

  if (flags.help || !flags.command) {
    console.log(HELP_TEXT);
    return flags.help ? 0 : 2;
  }

  const verifyOpts: VerifyOptions = {
    strict: flags.strict,
    failOn: flags.failOn,
    minGroundingScore: flags.minGrounding,
    requireAbstention: flags.requireAbstention,
  };

  if (flags.command === 'demo') {
    const traces = buildDemoTraces();
    const suite = verifyTraceSuite(traces, verifyOpts);
    if (flags.mdOut) writeOutFile(flags.mdOut, formatSuiteMarkdown(suite));
    if (flags.sarifOut) writeOutFile(flags.sarifOut, formatSuiteSarif(suite));
    if (flags.htmlOut) writeOutFile(flags.htmlOut, formatSuiteHtml(suite));

    if (flags.json) {
      console.log(JSON.stringify(suite, null, 2));
    } else {
      console.log(
        formatSuiteTerminal(suite, {
          detailed: true,
          showRewrite: flags.rewrite,
          title: 'factspan :: Demo Epistemic Grounding & Abstention Suite',
        })
      );
    }
    return 0;
  }

  if (!['verify', 'gate', 'inspect'].includes(flags.command)) {
    console.error(`Unknown command: ${flags.command}\n`);
    console.error(HELP_TEXT);
    return 2;
  }

  if (!flags.stdin && !flags.target) {
    console.error(`Command "${flags.command}" requires a <file-or-dir> argument or --stdin.`);
    return 2;
  }

  const traces = flags.stdin
    ? [normalizeTraceContent(readStdinSync(), { format: flags.format, sourceFile: 'stdin.json' })]
    : loadTracesFromPath(flags.target!, flags.format);

  if (flags.command === 'inspect') {
    const first = traces[0];
    if (!first) return 2;
    const report = verifyTrace(first, verifyOpts);
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatReportTerminal(report, { detailed: true, showRewrite: true }));
    }
    return 0;
  }

  const suite = verifyTraceSuite(traces, verifyOpts);
  if (flags.mdOut) writeOutFile(flags.mdOut, formatSuiteMarkdown(suite));
  if (flags.sarifOut) writeOutFile(flags.sarifOut, formatSuiteSarif(suite));
  if (flags.htmlOut) writeOutFile(flags.htmlOut, formatSuiteHtml(suite));

  if (flags.json) {
    console.log(JSON.stringify(suite, null, 2));
  } else {
    console.log(
      formatSuiteTerminal(suite, {
        detailed: flags.command === 'verify',
        showRewrite: flags.rewrite,
      })
    );
  }

  if (flags.command === 'gate') {
    const gateFailed = suite.reports.some((r) => {
      if (flags.requireAbstention && r.verdict === 'ABSTAIN_REQUIRED') return true;
      return r.verdict === 'FAIL';
    });
    return gateFailed ? 1 : 0;
  }

  return 0;
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  process.exitCode = runCli(process.argv.slice(2));
}

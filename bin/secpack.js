#!/usr/bin/env node
// secpack CLI — deterministic security scan with an optional LLM verdict layer.
import { scanRepo, scanUrl } from '../src/engine/runScan.js';
import { toJson, toMarkdown } from '../src/report/render.js';
import { explain } from '../src/report/llmHook.js';
import { DECISION } from '../src/report/verdict.js';

const out = (s) => process.stdout.write(s + '\n');
const err = (s) => process.stderr.write(s + '\n');

function parseArgs(argv) {
  const args = { _: [], format: 'md', explain: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--url') args.url = argv[++i];
    else if (a === '--format') args.format = argv[++i];
    else if (a === '--json') args.format = 'json';
    else if (a === '--explain') args.explain = true;
    else if (a === '--help' || a === '-h') args.help = true;
    else args._.push(a);
  }
  return args;
}

function usage() {
  out(`secpack 0.2.0 — security check service pack

Usage:
  secpack scan <path>        Scan a repo / monorepo on disk
  secpack scan --url <url>   Passive web posture check (headers/TLS/cookies)

Options:
  --format md|json           Output format (default: md)
  --json                     Shorthand for --format json
  --explain                  Add an LLM narrative verdict (needs SECPACK_LLM_* env,
                             otherwise prints a prompt you can paste into an agent)
  -h, --help                 Show this help

Exit codes: 0 = PASS, 1 = REVIEW, 2 = BLOCK, 3 = usage error

Active scanning (Nuclei/Strix-style) is intentionally NOT in v0.1. For URL checks,
only passive observation is performed. Scan systems you own or are authorized to test.`);
}

function exitCodeFor(decision) {
  if (decision === DECISION.BLOCK) return 2;
  if (decision === DECISION.REVIEW) return 1;
  return 0;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || args._[0] !== 'scan') {
    usage();
    process.exit(args.help ? 0 : 3);
  }

  let result;
  if (args.url) {
    result = scanUrl(args.url);
  } else {
    const path = args._[1] || '.';
    result = scanRepo(path);
  }

  if (args.format === 'json') out(toJson(result));
  else out(toMarkdown(result));

  if (args.explain) {
    const e = await explain(result);
    out('\n---\n## LLM verdict (' + e.mode + ')');
    out(e.text);
    if (e.prompt) out('\n```\n' + e.prompt + '\n```');
  }

  process.exit(exitCodeFor(result.verdict.decision));
}

main().catch((e) => {
  err('secpack failed: ' + (e && e.message ? e.message : e));
  process.exit(3);
});

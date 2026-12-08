// gitleaks adapter — content-based secret detection (API keys, tokens, high-entropy
// strings) that the filename-based `secrets.js` sweep cannot catch.
//
// gitleaks is MIT-licensed. Values are never surfaced: we pass --redact and report
// only rule id + file:line. Degrades gracefully when gitleaks is not on PATH.
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { has, run } from '../util/sh.js';
import { isGitRepo } from '../util/git.js';
import { makeFinding, SEVERITY } from '../engine/finding.js';

function severityForRule(ruleId = '') {
  const r = ruleId.toLowerCase();
  if (r.includes('private-key') || r.includes('private_key') || r.includes('privatekey')) {
    return SEVERITY.CRITICAL;
  }
  return SEVERITY.HIGH;
}

function parseReport(path) {
  try {
    if (!existsSync(path)) return [];
    const data = JSON.parse(readFileSync(path, 'utf8'));
    return Array.isArray(data) ? data : [];
  } catch {
    return [];
  }
}

export function scanGitleaks(project) {
  const findings = [];

  if (!has('gitleaks')) {
    findings.push(makeFinding({
      severity: SEVERITY.INFO,
      category: 'secret',
      title: 'gitleaks not installed — content secret scan skipped',
      location: project.name,
      remediation: 'Install gitleaks (bundled in the Docker image) for in-content secret detection.',
    }));
    return findings;
  }

  const useGit = project.markers.includes('git') && isGitRepo(project.dir);
  const tmp = mkdtempSync(join(tmpdir(), 'secpack-gl-'));
  const reportPath = join(tmp, 'report.json');
  const args = [
    'detect',
    '--source', project.dir,
    '--report-format', 'json',
    '--report-path', reportPath,
    '--redact',
    '--no-banner',
    '--exit-code', '0',
  ];
  if (!useGit) args.push('--no-git');

  const r = run('gitleaks', args);
  const results = parseReport(reportPath);
  rmSync(tmp, { recursive: true, force: true });

  if (!r.ok && !results.length) {
    findings.push(makeFinding({
      severity: SEVERITY.INFO,
      category: 'secret',
      title: 'gitleaks did not complete',
      detail: (r.err || 'unknown error').slice(0, 200),
      location: project.name,
    }));
    return findings;
  }

  const seen = new Set();
  for (const res of results) {
    const file = res.File || res.file || '';
    const line = res.StartLine || res.startLine || '';
    const rule = res.RuleID || res.ruleID || res.Description || 'secret';
    const key = `${rule}|${file}|${line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push(makeFinding({
      severity: severityForRule(rule),
      category: 'secret',
      title: `Secret detected: ${res.Description || rule}`,
      detail: `Rule "${rule}" (value redacted).`,
      location: `${project.name}/${file}${line ? `:${line}` : ''}`,
      remediation: 'Rotate the secret, remove it from code and git history, move it to a secret store.',
    }));
  }

  if (!results.length) {
    findings.push(makeFinding({
      severity: SEVERITY.INFO,
      category: 'secret',
      title: 'gitleaks: no content secrets detected',
      location: project.name,
    }));
  }

  return findings;
}

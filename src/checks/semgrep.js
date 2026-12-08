// Semgrep adapter — static analysis (SAST) for insecure code patterns.
// Semgrep CLI is LGPL (OSS); community rules via --config auto. Code snippets are
// never surfaced — findings carry rule id + file:line + the rule's message only.
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { has, run } from '../util/sh.js';
import { makeFinding, SEVERITY } from '../engine/finding.js';

const MAX_FINDINGS = 50;

export function mapSemgrepSeverity(sev = '') {
  const s = String(sev).toUpperCase();
  if (s === 'ERROR' || s === 'HIGH' || s === 'CRITICAL') return SEVERITY.HIGH;
  if (s === 'WARNING' || s === 'MEDIUM') return SEVERITY.MEDIUM;
  return SEVERITY.LOW;
}

function shortRule(id = '') {
  const parts = String(id).split('.');
  return parts[parts.length - 1] || id;
}

// Pure, testable: Semgrep JSON -> normalized findings.
export function parseSemgrepResults(json, projectName) {
  const results = json && Array.isArray(json.results) ? json.results : [];
  const findings = [];
  const seen = new Set();
  for (const r of results) {
    const rule = r.check_id || 'rule';
    const path = r.path || '';
    const line = (r.start && r.start.line) || '';
    const key = `${rule}|${path}|${line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const extra = r.extra || {};
    const sev = (extra.metadata && extra.metadata.severity) || extra.severity;
    findings.push(makeFinding({
      severity: mapSemgrepSeverity(sev),
      category: 'sast',
      title: `SAST: ${shortRule(rule)}`,
      detail: String(extra.message || '').slice(0, 300),
      location: `${projectName}/${path}${line ? `:${line}` : ''}`,
      remediation: "Review the flagged pattern and apply the rule's guidance.",
    }));
    if (findings.length >= MAX_FINDINGS) break;
  }
  return findings;
}

export function scanSemgrep(project) {
  if (!project.markers.includes('node') && !project.markers.includes('php')) return [];

  if (!has('semgrep')) {
    return [makeFinding({
      severity: SEVERITY.INFO,
      category: 'sast',
      title: 'semgrep not installed — SAST scan skipped',
      location: project.name,
      remediation: 'Install semgrep (`pip install semgrep`) to enable static analysis.',
    })];
  }

  const cfg = process.env.SECPACK_SEMGREP_CONFIG || 'auto';
  const tmp = mkdtempSync(join(tmpdir(), 'secpack-sg-'));
  const reportPath = join(tmp, 'report.json');
  const r = run('semgrep', [
    'scan', '--quiet', '--config', cfg,
    '--json', '--output', reportPath,
    '--timeout', '120', project.dir,
  ]);
  let json = null;
  try {
    if (existsSync(reportPath)) json = JSON.parse(readFileSync(reportPath, 'utf8'));
  } catch {
    json = null;
  }
  rmSync(tmp, { recursive: true, force: true });

  if (!json) {
    return [makeFinding({
      severity: SEVERITY.INFO, category: 'sast',
      title: 'semgrep did not complete',
      detail: (r.err || 'unknown error').slice(0, 200),
      location: project.name,
    })];
  }

  const findings = parseSemgrepResults(json, project.name);
  if (!findings.length) {
    return [makeFinding({
      severity: SEVERITY.INFO, category: 'sast',
      title: 'semgrep: no findings', location: project.name,
    })];
  }
  return findings;
}

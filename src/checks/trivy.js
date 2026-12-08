// Trivy adapter — OS/package vulnerabilities (incl. non-npm ecosystems like
// composer.lock) and IaC misconfigurations (Dockerfile, compose, k8s, terraform).
// Trivy is Apache-2.0. Complements npm audit (JS) and gitleaks (secrets).
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { has, run } from '../util/sh.js';
import { makeFinding, SEVERITY } from '../engine/finding.js';

const MAX_MISCONFIG = 40;

export function mapTrivySeverity(sev = '') {
  const s = String(sev).toUpperCase();
  if (s === 'CRITICAL') return SEVERITY.CRITICAL;
  if (s === 'HIGH') return SEVERITY.HIGH;
  if (s === 'MEDIUM') return SEVERITY.MEDIUM;
  if (s === 'LOW') return SEVERITY.LOW;
  return SEVERITY.INFO;
}

function severityFromCounts(c) {
  if (c.critical) return SEVERITY.CRITICAL;
  if (c.high) return SEVERITY.HIGH;
  if (c.medium) return SEVERITY.MEDIUM;
  return SEVERITY.LOW;
}

// Pure, testable: Trivy JSON -> normalized findings.
export function parseTrivyResults(json, projectName) {
  const results = json && Array.isArray(json.Results) ? json.Results : [];
  const findings = [];

  for (const res of results) {
    const target = res.Target || '';

    const vulns = Array.isArray(res.Vulnerabilities) ? res.Vulnerabilities : [];
    if (vulns.length) {
      const counts = { critical: 0, high: 0, medium: 0, low: 0 };
      for (const v of vulns) {
        const k = String(v.Severity || '').toLowerCase();
        if (counts[k] != null) counts[k] += 1;
      }
      findings.push(makeFinding({
        severity: severityFromCounts(counts),
        category: 'dependency',
        title: `${vulns.length} package vulnerabilities in ${target}`,
        detail: `critical=${counts.critical} high=${counts.high} medium=${counts.medium} low=${counts.low}`,
        location: `${projectName}/${target}`,
        remediation: 'Update affected packages to their fixed versions.',
      }));
    }

    const miscs = Array.isArray(res.Misconfigurations) ? res.Misconfigurations : [];
    let n = 0;
    for (const m of miscs) {
      if (String(m.Status || '').toUpperCase() === 'PASS') continue;
      findings.push(makeFinding({
        severity: mapTrivySeverity(m.Severity),
        category: 'iac',
        title: `IaC misconfig: ${m.ID || m.Title || 'issue'}`,
        detail: String(m.Title || m.Message || '').slice(0, 300),
        location: `${projectName}/${target}`,
        remediation: String(m.Resolution || 'Apply the recommended secure configuration.').slice(0, 200),
      }));
      n += 1;
      if (n >= MAX_MISCONFIG) break;
    }
  }

  return findings;
}

export function scanTrivy(project) {
  if (!has('trivy')) {
    return [makeFinding({
      severity: SEVERITY.INFO, category: 'iac',
      title: 'trivy not installed — IaC/package scan skipped',
      location: project.name,
      remediation: 'Install trivy (bundled in the Docker image) for IaC + OS/package scanning.',
    })];
  }

  const tmp = mkdtempSync(join(tmpdir(), 'secpack-tv-'));
  const reportPath = join(tmp, 'report.json');
  const r = run('trivy', [
    'fs', '--scanners', 'vuln,misconfig',
    '--format', 'json', '--output', reportPath,
    '--quiet', '--no-progress', project.dir,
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
      severity: SEVERITY.INFO, category: 'iac',
      title: 'trivy did not complete',
      detail: (r.err || 'unknown error').slice(0, 200),
      location: project.name,
    })];
  }

  const findings = parseTrivyResults(json, project.name);
  if (!findings.length) {
    return [makeFinding({
      severity: SEVERITY.INFO, category: 'iac',
      title: 'trivy: no vuln/misconfig findings', location: project.name,
    })];
  }
  return findings;
}

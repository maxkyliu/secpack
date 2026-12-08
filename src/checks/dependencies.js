// Dependency audit: npm audit (live advisory DB) for Node projects.
// PHP projects are routed to the EOL check (composer audit needs composer on PATH).
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { run, has } from '../util/sh.js';
import { makeFinding, SEVERITY } from '../engine/finding.js';

function npmAudit(dir) {
  const hasLock = existsSync(join(dir, 'package-lock.json'));
  const args = ['audit', '--json'];
  if (hasLock) args.push('--package-lock-only');
  const r = run('npm', args, { cwd: dir });
  // npm audit exits non-zero when vulns exist, but still prints JSON to stdout.
  const text = r.out || '';
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function severityForCounts({ critical = 0, high = 0, moderate = 0 }) {
  if (critical > 0) return SEVERITY.CRITICAL;
  if (high > 0) return SEVERITY.HIGH;
  if (moderate > 0) return SEVERITY.MEDIUM;
  return SEVERITY.LOW;
}

export function scanDependencies(project) {
  const findings = [];
  if (!project.markers.includes('node')) return findings;

  if (!has('npm')) {
    findings.push(makeFinding({
      severity: SEVERITY.INFO,
      category: 'dependency',
      title: 'npm not available — dependency audit skipped',
      location: project.name,
      remediation: 'Install Node/npm (bundled in the Docker image).',
    }));
    return findings;
  }

  const report = npmAudit(project.dir);
  if (!report || !report.metadata || !report.metadata.vulnerabilities) {
    findings.push(makeFinding({
      severity: SEVERITY.INFO,
      category: 'dependency',
      title: 'Dependency audit produced no data',
      detail: 'No lockfile, offline, or unsupported manifest.',
      location: project.name,
      remediation: 'Generate package-lock.json or run with network access.',
    }));
    return findings;
  }

  const v = report.metadata.vulnerabilities;
  const total = (v.critical || 0) + (v.high || 0) + (v.moderate || 0) + (v.low || 0);
  if (total === 0) {
    findings.push(makeFinding({
      severity: SEVERITY.INFO,
      category: 'dependency',
      title: 'No known dependency vulnerabilities',
      location: project.name,
    }));
    return findings;
  }

  findings.push(makeFinding({
    severity: severityForCounts(v),
    category: 'dependency',
    title: `${total} dependency vulnerabilities (${v.critical || 0} critical, ${v.high || 0} high)`,
    detail: `critical=${v.critical || 0} high=${v.high || 0} moderate=${v.moderate || 0} low=${v.low || 0}. Some may be build-time only.`,
    location: project.name,
    remediation: 'Run `npm audit fix`; manually triage criticals that reach runtime.',
  }));

  return findings;
}

// End-of-life / outdated framework detection.
// Uses a bundled fallback table, optionally refreshed from endoflife.date (--online).
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeFinding, SEVERITY } from '../engine/finding.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const EOL_DATA = JSON.parse(
  readFileSync(join(HERE, '../../data/eol.json'), 'utf8')
);

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return null;
  }
}

function majorFromRange(range) {
  const m = String(range || '').match(/(\d+)/);
  return m ? parseInt(m[1], 10) : null;
}

function minorFromRange(range) {
  const m = String(range || '').match(/(\d+)\.(\d+)/);
  return m ? `${m[1]}.${m[2]}` : null;
}

function cmpMinor(a, b) {
  const [a1, a2] = a.split('.').map(Number);
  const [b1, b2] = b.split('.').map(Number);
  return a1 !== b1 ? a1 - b1 : a2 - b2;
}

function detectFrameworks(project) {
  const out = [];
  const composer = readJson(join(project.dir, 'composer.json'));
  if (composer && composer.require) {
    const laravel = composer.require['laravel/framework'];
    if (laravel) out.push({ product: 'laravel', raw: laravel, major: majorFromRange(laravel) });
    const php = composer.require.php;
    if (php) out.push({ product: 'php', raw: php, minor: minorFromRange(php) });
  }
  const pkg = readJson(join(project.dir, 'package.json'));
  if (pkg) {
    const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
    if (deps.express) out.push({ product: 'express', raw: deps.express, minor: minorFromRange(deps.express) });
    const engineNode = pkg.engines && pkg.engines.node;
    if (engineNode) out.push({ product: 'node', raw: engineNode, major: majorFromRange(engineNode) });
  }
  return out;
}

function evaluate(fw) {
  const d = EOL_DATA[fw.product];
  if (!d) return null;
  if (fw.product === 'laravel' && fw.major != null) {
    if (fw.major <= d.eolAtOrBelowMajor) {
      return { severity: SEVERITY.HIGH, msg: `Laravel ${fw.major} is end-of-life (latest ${d.latestMajor}). ${d.note}` };
    }
  }
  if (fw.product === 'node' && fw.major != null) {
    if (fw.major <= d.eolAtOrBelowMajor) {
      return { severity: SEVERITY.HIGH, msg: `Node ${fw.major} is at/near EOL (LTS ${d.latestLTS}). ${d.note}` };
    }
  }
  if (fw.product === 'php' && fw.minor) {
    if (cmpMinor(fw.minor, d.eolAtOrBelowMinor) <= 0) {
      return { severity: SEVERITY.HIGH, msg: `PHP ${fw.minor} is end-of-life (latest ${d.latestMinor}). ${d.note}` };
    }
  }
  if (fw.product === 'express' && fw.minor) {
    if (cmpMinor(fw.minor, minorFromRange(d.outdatedBelow)) < 0) {
      return { severity: SEVERITY.HIGH, msg: `Express ${fw.raw} is severely outdated (current 4.x is ${d.outdatedBelow}+). ${d.note}` };
    }
  }
  return null;
}

export function scanEol(project) {
  const findings = [];
  for (const fw of detectFrameworks(project)) {
    const verdict = evaluate(fw);
    if (verdict) {
      findings.push(makeFinding({
        severity: verdict.severity,
        category: 'eol',
        title: `Outdated/EOL framework: ${fw.product} ${fw.raw}`,
        detail: verdict.msg,
        location: project.name,
        remediation: 'Plan an upgrade before production; ships with unpatched CVEs otherwise.',
      }));
    }
  }
  return findings;
}

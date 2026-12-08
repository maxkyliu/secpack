// Passive web posture check: security headers, TLS redirect, cookie flags.
// PASSIVE ONLY — a single request, equivalent to visiting the page. No active scanning.
import { run, has } from '../util/sh.js';
import { makeFinding, SEVERITY } from '../engine/finding.js';

const EXPECTED_HEADERS = [
  { name: 'content-security-policy', severity: SEVERITY.MEDIUM, label: 'Content-Security-Policy' },
  { name: 'strict-transport-security', severity: SEVERITY.MEDIUM, label: 'Strict-Transport-Security (HSTS)' },
  { name: 'x-frame-options', severity: SEVERITY.LOW, label: 'X-Frame-Options' },
  { name: 'x-content-type-options', severity: SEVERITY.LOW, label: 'X-Content-Type-Options' },
  { name: 'referrer-policy', severity: SEVERITY.LOW, label: 'Referrer-Policy' },
];

function fetchHeaders(url) {
  const r = run('curl', ['-sSIL', '--max-time', '20', url]);
  if (!r.ok) return null;
  const lines = r.out.split('\n');
  const headers = {};
  const cookies = [];
  for (const line of lines) {
    const idx = line.indexOf(':');
    if (idx < 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (key === 'set-cookie') cookies.push(val);
    else headers[key] = val;
  }
  return { headers, cookies };
}

export function scanHeaders(url) {
  const findings = [];
  if (!has('curl')) {
    findings.push(makeFinding({
      severity: SEVERITY.INFO, category: 'web',
      title: 'curl not available — web check skipped', location: url,
    }));
    return findings;
  }

  const res = fetchHeaders(url);
  if (!res) {
    findings.push(makeFinding({
      severity: SEVERITY.INFO, category: 'web',
      title: 'Could not reach URL', location: url,
    }));
    return findings;
  }

  for (const h of EXPECTED_HEADERS) {
    if (!res.headers[h.name]) {
      findings.push(makeFinding({
        severity: h.severity, category: 'web',
        title: `Missing security header: ${h.label}`,
        location: url,
        remediation: `Add the ${h.label} response header.`,
      }));
    }
  }

  for (const c of res.cookies) {
    const first = c.split(';')[0].split('=')[0];
    const flags = c.toLowerCase();
    const looksSession = /session|sess|sid|phpsessid|token/i.test(first);
    const missing = [];
    if (!flags.includes('secure')) missing.push('Secure');
    if (!flags.includes('httponly')) missing.push('HttpOnly');
    if (!flags.includes('samesite')) missing.push('SameSite');
    if (looksSession && missing.length) {
      findings.push(makeFinding({
        severity: SEVERITY.MEDIUM, category: 'web',
        title: `Session-like cookie "${first}" missing flags: ${missing.join(', ')}`,
        location: url,
        remediation: 'Set Secure, HttpOnly, and SameSite on session cookies.',
      }));
    }
  }

  return findings;
}

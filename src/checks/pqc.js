// Passive post-quantum (PQC) TLS readiness check.
//
// Observes which TLS 1.3 key-exchange group gets negotiated with a URL and reports
// whether it is a PQC hybrid (e.g. X25519MLKEM768) or classical (quantum-vulnerable).
//
// HONEST LIMITATION: a passive client can only observe PQC if the LOCAL openssl is
// itself able to offer PQC groups (OpenSSL >= 3.5). When it cannot, server PQC support
// is unobservable and we report "indeterminate" rather than a false "not ready".
import { run, has } from '../util/sh.js';
import { makeFinding, SEVERITY } from '../engine/finding.js';

const PQC_HINTS = ['mlkem', 'ml-kem', 'kyber', 'frodo', 'bikel', 'hqc', 'sntrup'];

// Pure/testable: does this openssl advertise any PQC key-exchange group?
export function opensslSupportsPqc(listTlsGroupsOutput) {
  const text = String(listTlsGroupsOutput || '').toLowerCase();
  return PQC_HINTS.some((h) => text.includes(h));
}

// Pure/testable: classify a group name.
export function classifyGroup(group) {
  const g = String(group || '').toLowerCase();
  if (!g) return null;
  return PQC_HINTS.some((h) => g.includes(h)) ? 'pqc' : 'classical';
}

// Pure/testable: pull the negotiated group from `openssl s_client` output.
// Newer openssl prints "Negotiated TLS1.3 group: <g>"; older ones only
// "Server Temp Key: <g>, ...".
export function parseNegotiatedGroup(opensslOutput) {
  const text = String(opensslOutput || '');
  const neg = text.match(/Negotiated TLS1\.3 group:\s*(\S+)/i);
  if (neg) return neg[1];
  const temp = text.match(/Server Temp Key:\s*([^,\n]+)/i);
  return temp ? temp[1].trim() : '';
}

function hostFromUrl(url) {
  try {
    const u = new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`);
    return { host: u.hostname, port: u.port || '443' };
  } catch {
    return null;
  }
}

export function scanPqc(url) {
  if (!has('openssl')) {
    return [makeFinding({
      severity: SEVERITY.INFO, category: 'pqc',
      title: 'openssl not available — PQC TLS check skipped', location: url,
    })];
  }

  const parsed = hostFromUrl(url);
  if (!parsed) {
    return [makeFinding({
      severity: SEVERITY.INFO, category: 'pqc',
      title: 'Could not parse host for PQC check', location: url,
    })];
  }

  const { host, port } = parsed;
  const clientPqc = opensslSupportsPqc(run('openssl', ['list', '-tls-groups']).out);
  const handshake = run('bash', [
    '-c',
    `echo | openssl s_client -connect ${host}:${port} -servername ${host} -tls1_3 2>/dev/null`,
  ]);
  const group = parseNegotiatedGroup(handshake.out);
  const kind = classifyGroup(group);
  const version = (run('openssl', ['version']).out || '').trim();

  if (kind === 'pqc') {
    return [makeFinding({
      severity: SEVERITY.INFO, category: 'pqc',
      title: `PQC-ready: hybrid key exchange negotiated (${group})`,
      detail: 'A post-quantum hybrid TLS 1.3 group was negotiated — resistant to "harvest-now, decrypt-later".',
      location: url,
    })];
  }

  if (!clientPqc) {
    return [makeFinding({
      severity: SEVERITY.INFO, category: 'pqc',
      title: 'PQC readiness indeterminate (local openssl cannot offer PQC groups)',
      detail: `This scanner's openssl (${version}) advertises no PQC groups, so the server's PQC support cannot be observed. Use OpenSSL >= 3.5 (or the Docker image) to assess. Negotiated: ${group || 'unknown'}.`,
      location: url,
      remediation: 'Re-run with an OpenSSL build that supports ML-KEM to get a real reading.',
    })];
  }

  if (kind === 'classical') {
    return [makeFinding({
      severity: SEVERITY.LOW, category: 'pqc',
      title: `Classical-only TLS key exchange (${group}) — not quantum-ready`,
      detail: 'The server did not negotiate a post-quantum hybrid group despite the client offering one. Classical key exchange is exposed to "harvest-now, decrypt-later".',
      location: url,
      remediation: 'Enable a PQC hybrid group (e.g. X25519MLKEM768) on the server/edge.',
    })];
  }

  return [makeFinding({
    severity: SEVERITY.INFO, category: 'pqc',
    title: 'PQC readiness not determined (no TLS 1.3 group observed)',
    detail: `Negotiated group could not be read${version ? ` (openssl ${version})` : ''}.`,
    location: url,
  })];
}

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { mapSemgrepSeverity, parseSemgrepResults } from '../src/checks/semgrep.js';
import { mapTrivySeverity, parseTrivyResults } from '../src/checks/trivy.js';
import { computeVerdict, DECISION } from '../src/report/verdict.js';
import { SEVERITY } from '../src/engine/finding.js';

test('semgrep severity mapping', () => {
  assert.equal(mapSemgrepSeverity('ERROR'), SEVERITY.HIGH);
  assert.equal(mapSemgrepSeverity('WARNING'), SEVERITY.MEDIUM);
  assert.equal(mapSemgrepSeverity('INFO'), SEVERITY.LOW);
  assert.equal(mapSemgrepSeverity(undefined), SEVERITY.LOW);
});

test('semgrep parser maps and dedupes results', () => {
  const sample = {
    results: [
      { check_id: 'rules.js.sqli', path: 'a.js', start: { line: 10 }, extra: { severity: 'ERROR', message: 'SQL injection' } },
      { check_id: 'rules.js.sqli', path: 'a.js', start: { line: 10 }, extra: { severity: 'ERROR', message: 'dup' } },
      { check_id: 'rules.js.weak', path: 'b.js', start: { line: 2 }, extra: { severity: 'WARNING', message: 'weak hash' } },
    ],
  };
  const out = parseSemgrepResults(sample, 'proj');
  assert.equal(out.length, 2, 'duplicate rule+path+line collapsed');
  assert.equal(out[0].severity, SEVERITY.HIGH);
  assert.equal(out[0].location, 'proj/a.js:10');
  assert.equal(out[0].category, 'sast');
  assert.equal(out[1].severity, SEVERITY.MEDIUM);
});

test('semgrep parser tolerates empty/garbage', () => {
  assert.deepEqual(parseSemgrepResults(null, 'p'), []);
  assert.deepEqual(parseSemgrepResults({}, 'p'), []);
});

test('trivy severity mapping', () => {
  assert.equal(mapTrivySeverity('CRITICAL'), SEVERITY.CRITICAL);
  assert.equal(mapTrivySeverity('HIGH'), SEVERITY.HIGH);
  assert.equal(mapTrivySeverity('unknown'), SEVERITY.INFO);
});

test('trivy parser summarizes vulns and lists misconfigs', () => {
  const sample = {
    Results: [
      {
        Target: 'composer.lock',
        Vulnerabilities: [
          { Severity: 'CRITICAL' }, { Severity: 'HIGH' }, { Severity: 'HIGH' }, { Severity: 'LOW' },
        ],
      },
      {
        Target: 'Dockerfile',
        Misconfigurations: [
          { ID: 'DS002', Title: 'root user', Severity: 'HIGH', Status: 'FAIL' },
          { ID: 'DS001', Title: 'passed', Severity: 'LOW', Status: 'PASS' },
        ],
      },
    ],
  };
  const out = parseTrivyResults(sample, 'proj');
  assert.equal(out.length, 2, 'one vuln summary + one failing misconfig (PASS skipped)');
  const vuln = out.find((f) => f.category === 'dependency');
  assert.equal(vuln.severity, SEVERITY.CRITICAL);
  assert.match(vuln.title, /4 package vulnerabilities/);
  const iac = out.find((f) => f.category === 'iac');
  assert.equal(iac.severity, SEVERITY.HIGH);
  assert.match(iac.title, /DS002/);
});

test('verdict blocks on critical, reviews on high', () => {
  const crit = computeVerdict([{ severity: SEVERITY.CRITICAL }]);
  assert.equal(crit.decision, DECISION.BLOCK);
  const high = computeVerdict([{ severity: SEVERITY.HIGH }]);
  assert.equal(high.decision, DECISION.REVIEW);
  const clean = computeVerdict([{ severity: SEVERITY.INFO }]);
  assert.equal(clean.decision, DECISION.PASS);
});

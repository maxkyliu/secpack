// Orchestrator: discovers projects, runs the enabled checks, builds the result.
import { resolve } from 'node:path';
import { discoverProjects } from './discover.js';
import { scanSecrets } from '../checks/secrets.js';
import { scanGitleaks } from '../checks/gitleaks.js';
import { scanDependencies } from '../checks/dependencies.js';
import { scanEol } from '../checks/eol.js';
import { scanSemgrep } from '../checks/semgrep.js';
import { scanTrivy } from '../checks/trivy.js';
import { scanHeaders } from '../checks/headers.js';
import { scanPqc } from '../checks/pqc.js';
import { computeVerdict } from '../report/verdict.js';

const REPO_CHECKS = [
  scanSecrets,
  scanGitleaks,
  scanDependencies,
  scanEol,
  scanSemgrep,
  scanTrivy,
];

export function scanRepo(root) {
  const absRoot = resolve(root);
  const projects = discoverProjects(absRoot);
  const findings = projects.flatMap((project) =>
    REPO_CHECKS.flatMap((check) => check(project))
  );
  return buildResult(absRoot, projects, findings);
}

export function scanUrl(url) {
  const findings = [...scanHeaders(url), ...scanPqc(url)];
  return buildResult(url, [], findings);
}

function buildResult(target, projects, findings) {
  return Object.freeze({
    tool: 'secpack',
    version: '0.2.1',
    target,
    generatedAt: new Date().toISOString(),
    projects,
    findings,
    verdict: computeVerdict(findings),
  });
}

// Secret sweep: finds private keys, cert bundles, and committed .env files.
// Mirrors the manual TruffleHog/gitleaks-equivalent sweep used in the trial.
import { readFileSync, existsSync } from 'node:fs';
import { join, basename } from 'node:path';
import { isGitRepo, trackedFiles, firstCommitDate } from '../util/git.js';
import { makeFinding, SEVERITY } from '../engine/finding.js';

const KEY_EXTS = ['.key', '.pem', '.pfx', '.p12', '.jks', '.keystore'];
const CERT_EXTS = ['.crt', '.cer'];

function extOf(file) {
  const i = file.lastIndexOf('.');
  return i >= 0 ? file.slice(i).toLowerCase() : '';
}

function isExampleEnv(name) {
  return /example|sample|template|dist/i.test(name);
}

function isRealEnv(name) {
  return (name === '.env' || /^\.env\./.test(name)) && !isExampleEnv(name);
}

// Standard Android debug keystore is a publicly shared key — not a secret.
function isBenignKeystore(name) {
  return name === 'debug.keystore';
}

function containsPrivateKey(absPath) {
  try {
    const head = readFileSync(absPath, 'utf8').slice(0, 200);
    return /-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/.test(head);
  } catch {
    return false;
  }
}

function listFiles(project) {
  if (project.markers.includes('git') && isGitRepo(project.dir)) {
    return { files: trackedFiles(project.dir), tracked: true };
  }
  // Non-git fallback would need a full walk; for v0.1 we report tracked files only.
  return { files: [], tracked: false };
}

export function scanSecrets(project) {
  const findings = [];
  const { files, tracked } = listFiles(project);
  if (!tracked) return findings;

  for (const rel of files) {
    const name = basename(rel);
    const ext = extOf(rel);
    const abs = join(project.dir, rel);
    const where = `${project.name}/${rel}`;

    if (KEY_EXTS.includes(ext)) {
      if (isBenignKeystore(name)) {
        findings.push(makeFinding({
          severity: SEVERITY.INFO,
          category: 'secret',
          title: 'Android debug keystore committed',
          detail: 'The standard shared Android debug key — not sensitive.',
          location: where,
          remediation: 'No action required.',
        }));
        continue;
      }
      const isPem = ext === '.key' || ext === '.pem';
      const confirmed = isPem && existsSync(abs) && containsPrivateKey(abs);
      const age = firstCommitDate(project.dir, rel);
      const exposed = age ? ` Committed to git history since ${age.slice(0, 10)}.` : '';
      findings.push(makeFinding({
        severity: SEVERITY.CRITICAL,
        category: 'secret',
        title: confirmed
          ? 'Private key committed to git'
          : `Key/cert bundle committed to git (${ext})`,
        detail: `${confirmed ? 'File contains a PEM PRIVATE KEY block.' : 'Likely contains private key material.'}${exposed}`,
        location: where,
        remediation: 'Rotate/revoke the key, remove from the tree, inject at deploy time, then purge from history.',
      }));
      continue;
    }

    if (CERT_EXTS.includes(ext)) {
      findings.push(makeFinding({
        severity: SEVERITY.LOW,
        category: 'secret',
        title: `Certificate committed (${ext})`,
        detail: 'Public certificate — low sensitivity, but check for an adjacent private key.',
        location: where,
        remediation: 'Keep certs out of the repo as a hygiene practice.',
      }));
      continue;
    }

    if (isRealEnv(name)) {
      findings.push(makeFinding({
        severity: SEVERITY.HIGH,
        category: 'secret',
        title: 'Real .env file committed to git',
        detail: 'A non-example environment file is tracked. Verify it holds config only and no live secrets.',
        location: where,
        remediation: 'Remove from git, add to .gitignore, commit only .env.example templates.',
      }));
    }
  }

  return findings;
}

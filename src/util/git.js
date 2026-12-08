// Thin, read-only git helpers. All return plain data; nothing mutates a repo.
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { run } from './sh.js';

export function isGitRepo(dir) {
  return existsSync(join(dir, '.git'));
}

export function trackedFiles(dir) {
  const r = run('git', ['-C', dir, 'ls-files']);
  return r.ok ? r.out.split('\n').filter(Boolean) : [];
}

// Oldest commit date touching a file = how long it has been exposed in history.
export function firstCommitDate(dir, file) {
  const r = run('git', ['-C', dir, 'log', '--follow', '--format=%ci', '--', file]);
  if (!r.ok) return null;
  const lines = r.out.trim().split('\n').filter(Boolean);
  return lines.length ? lines[lines.length - 1] : null;
}

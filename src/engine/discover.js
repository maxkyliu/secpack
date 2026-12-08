// Discover scannable sub-projects under a root (handles monorepos like `inspection`).
import { readdirSync, existsSync } from 'node:fs';
import { join, relative } from 'node:path';

const SKIP_DIRS = new Set([
  'node_modules', 'vendor', '.git', 'ios', 'android',
  '.expo', 'dist', 'build', 'coverage', '.next',
]);

function markersFor(dir) {
  const markers = [];
  if (existsSync(join(dir, '.git'))) markers.push('git');
  if (existsSync(join(dir, 'package.json'))) markers.push('node');
  if (existsSync(join(dir, 'composer.json'))) markers.push('php');
  return markers;
}

export function discoverProjects(root, maxDepth = 2) {
  const found = [];

  function walk(dir, depth) {
    const markers = markersFor(dir);
    if (markers.length) {
      found.push(Object.freeze({
        dir,
        name: relative(root, dir) || '.',
        markers: Object.freeze(markers),
      }));
    }
    if (depth >= maxDepth) return;
    let entries = [];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (!e.isDirectory() || SKIP_DIRS.has(e.name) || e.name.startsWith('.')) continue;
      walk(join(dir, e.name), depth + 1);
    }
  }

  walk(root, 0);
  return found;
}

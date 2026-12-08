// Renders a scan result to JSON or Markdown. Pure functions; no side effects.
import { sortBySeverity } from '../engine/finding.js';

const ICON = {
  critical: '🔴', high: '🟠', medium: '🟡', low: '🔵', info: '⚪',
};

export function toJson(result) {
  return JSON.stringify(result, null, 2);
}

export function toMarkdown(result) {
  const { target, generatedAt, projects, findings, verdict } = result;
  const sorted = sortBySeverity(findings);
  const lines = [];

  lines.push(`# secpack report`);
  lines.push('');
  lines.push(`**Target:** ${target}`);
  lines.push(`**Generated:** ${generatedAt}`);
  if (projects && projects.length) {
    lines.push(`**Projects:** ${projects.map((p) => `${p.name} [${p.markers.join(',')}]`).join(', ')}`);
  }
  lines.push('');
  lines.push(`## Verdict: ${verdict.decision}`);
  for (const r of verdict.reasons) lines.push(`- ${r}`);
  const c = verdict.counts;
  lines.push('');
  lines.push(`**Totals:** 🔴 ${c.critical} · 🟠 ${c.high} · 🟡 ${c.medium} · 🔵 ${c.low} · ⚪ ${c.info}`);
  lines.push('');
  lines.push('## Findings');
  if (!sorted.length) {
    lines.push('_No findings._');
  }
  for (const f of sorted) {
    lines.push('');
    lines.push(`### ${ICON[f.severity]} [${f.severity.toUpperCase()}] ${f.title}`);
    lines.push(`- **Where:** ${f.location || '—'}`);
    if (f.detail) lines.push(`- **Detail:** ${f.detail}`);
    if (f.remediation) lines.push(`- **Fix:** ${f.remediation}`);
    lines.push(`- _id: ${f.id} · category: ${f.category}_`);
  }
  lines.push('');
  return lines.join('\n');
}

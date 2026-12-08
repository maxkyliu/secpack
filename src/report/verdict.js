// Deterministic, rules-based verdict. No LLM required.
// The LLM hook (optional) adds narrative triage on top of this.
import { countBySeverity } from '../engine/finding.js';

export const DECISION = Object.freeze({
  BLOCK: 'BLOCK',
  REVIEW: 'REVIEW',
  PASS: 'PASS',
});

export function computeVerdict(findings) {
  const counts = countBySeverity(findings);
  const reasons = [];
  let decision = DECISION.PASS;

  if (counts.critical > 0) {
    decision = DECISION.BLOCK;
    reasons.push(`${counts.critical} critical finding(s) — must fix before deploy/redeploy.`);
  } else if (counts.high > 0) {
    decision = DECISION.REVIEW;
    reasons.push(`${counts.high} high finding(s) — review before deploy.`);
  } else if (counts.medium > 0) {
    decision = DECISION.REVIEW;
    reasons.push(`${counts.medium} medium finding(s) — worth addressing.`);
  } else {
    reasons.push('No blocking findings.');
  }

  return Object.freeze({ decision, counts, reasons: Object.freeze(reasons) });
}

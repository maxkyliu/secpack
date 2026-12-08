// Immutable finding model. Every check emits these; nothing is mutated after creation.

export const SEVERITY = Object.freeze({
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  INFO: 'info',
});

export const SEVERITY_ORDER = Object.freeze({
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
});

let counter = 0;

export function makeFinding({
  severity,
  category,
  title,
  detail = '',
  location = '',
  remediation = '',
}) {
  counter += 1;
  return Object.freeze({
    id: `SP-${String(counter).padStart(4, '0')}`,
    severity,
    category,
    title,
    detail,
    location,
    remediation,
  });
}

export function sortBySeverity(findings) {
  // Returns a new array; does not mutate the input.
  return [...findings].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
  );
}

export function countBySeverity(findings) {
  const base = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  return findings.reduce(
    (acc, f) => Object.freeze({ ...acc, [f.severity]: acc[f.severity] + 1 }),
    Object.freeze(base)
  );
}

// Triage marks: a project member records that a finding is a false positive or an accepted risk.
// Marks are keyed by the finding key, so they carry across retests. They never hide a finding:
// every view shows it, with the mark attached. An expired mark no longer applies (the finding is open).

export const TRIAGE_STATES = ['false-positive', 'accepted-risk'];
export const TRIAGE_LABELS = { 'false-positive': 'false positive', 'accepted-risk': 'accepted risk' };
const MAX_REASON = 500;
const MAX_KEY = 400;

export class TriageError extends Error {}

/**
 * Applies `{ key, state, reason?, expiresAt? }` to `project.triage` (an array of marks) and returns the
 * new mark, or null when `state` is "open" (the mark is removed). `keys` is every finding key in the
 * project's scans: a mark for a finding that does not exist is refused. Fails closed on anything unexpected.
 */
export function setTriage(project, body, { keys, user, now = Date.now() }) {
  const { key, state } = body || {};
  if (typeof key !== 'string' || !key || key.length > MAX_KEY || !keys.has(key)) throw new TriageError('There is no finding with that key in this project.');
  // Validate everything before changing anything: a refused request leaves the existing mark in place.
  const others = (project.triage || []).filter((t) => t.key !== key);
  if (state === 'open') {
    project.triage = others;
    return null;
  }
  if (!TRIAGE_STATES.includes(state)) throw new TriageError('Choose "false-positive", "accepted-risk" or "open".');
  const reason = typeof body.reason === 'string' ? body.reason.trim() : '';
  if (!reason) throw new TriageError('A reason is required.');
  if (reason.length > MAX_REASON) throw new TriageError(`Keep the reason under ${MAX_REASON} characters.`);
  let expiresAt = null;
  if (body.expiresAt !== undefined && body.expiresAt !== null && body.expiresAt !== '') {
    const t = typeof body.expiresAt === 'string' && /^\d{4}-\d{2}-\d{2}([T ][\d:.]+(Z|[+-]\d{2}:?\d{2})?)?$/.test(body.expiresAt) ? Date.parse(body.expiresAt) : NaN;
    if (Number.isNaN(t)) throw new TriageError('The expiry must be a date (YYYY-MM-DD).');
    if (t <= now) throw new TriageError('The expiry must be in the future.');
    expiresAt = new Date(t).toISOString();
  }
  const mark = { key, state, reason, by: user.email, byId: user.id, at: new Date(now).toISOString(), expiresAt };
  project.triage = [...others, mark];
  return mark;
}

const active = (t, now) => !t.expiresAt || Date.parse(t.expiresAt) > now;

/** The scan with each finding's active mark attached as `triage`. Nothing is removed. */
export function withTriage(project, scan, now = Date.now()) {
  const marks = new Map((project?.triage || []).filter((t) => active(t, now)).map((t) => [t.key, t]));
  if (!marks.size) return scan;
  return {
    ...scan,
    findings: scan.findings.map((f) => {
      const t = marks.get(f.key);
      return t ? { ...f, triage: { state: t.state, reason: t.reason, by: t.by, at: t.at, expiresAt: t.expiresAt } } : f;
    }),
  };
}

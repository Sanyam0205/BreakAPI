// Scan tokens (docs/plans.md P9): a project-scoped credential for CI. It can only start, read and stop scans
// of one project, under an authorization a person already recorded; it can never create or widen consent.
// This file holds the pure parts: the format, the limits (constants, not settings) and the validity rules.
import { randomToken } from './auth.js';

export const TOKEN_DEFAULT_DAYS = 30;
export const TOKEN_MAX_DAYS = 90;
export const TOKEN_MAX_LIVE_PER_PROJECT = 5;
export const TOKEN_SCAN_STARTS_PER_HOUR = 10;
export const TOKEN_CALLS_PER_MINUTE = 120;
/** Unknown or malformed tokens per address per 15 minutes, so a leaked-token guesser gets nowhere. */
export const TOKEN_FAILURES_PER_15_MIN = 30;
export const TOKEN_NAME_MAX = 60;

// The prefix lets secret scanners recognise it; the project hint is only a label and is never trusted.
const FORMAT = /^bapi_[A-Za-z0-9]{1,12}_[A-Za-z0-9_-]{43}$/;
export const looksLikeScanToken = (s) => typeof s === 'string' && FORMAT.test(s);

export function newScanToken(projectId) {
  const hint = String(projectId).replace(/[^A-Za-z0-9]/g, '').slice(-6) || 'p';
  return `bapi_${hint}_${randomToken(32)}`;
}

/** Days of life for a new token: a whole number from 1 to TOKEN_MAX_DAYS, or the default when omitted. */
export function parseDays(value) {
  if (value === undefined) return TOKEN_DEFAULT_DAYS;
  const ok = (typeof value === 'number' && Number.isInteger(value)) || (typeof value === 'string' && /^\d{1,3}$/.test(value));
  const days = ok ? Number(value) : NaN;
  if (!(days >= 1 && days <= TOKEN_MAX_DAYS)) throw new RangeError(`Days must be a whole number from 1 to ${TOKEN_MAX_DAYS}.`);
  return days;
}

/**
 * Why a token cannot be used right now, or null if it can. Checked on every request, so revoking,
 * replacing an authorization or losing the creator takes effect at once.
 */
export function tokenProblem(rec, { project, creator, accessEnded, now = Date.now() }) {
  if (rec.revokedAt) return 'it was revoked';
  if (new Date(rec.expiresAt).getTime() <= now) return 'it has expired';
  if (!project) return 'its project no longer exists';
  const a = project.authorization;
  if (!a || a.id !== rec.authorizationId || a.revokedAt) return 'its authorization was revoked or replaced';
  if (!creator || creator.disabledAt || accessEnded(creator)) return 'its creator’s account is no longer active';
  if (project.members?.find((m) => m.userId === rec.createdBy)?.role !== 'owner') return 'its creator is no longer the project owner';
  return null;
}

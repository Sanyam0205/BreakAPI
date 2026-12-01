import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

const bool = (v, fallback) => (v === undefined || v === '' ? fallback : /^(1|true|yes|on)$/i.test(String(v)));
const int = (v, fallback) => (Number.isFinite(Number(v)) && v !== '' && v !== undefined ? Math.round(Number(v)) : fallback);

/**
 * Reads configuration from the environment. Production defaults are the safe ones:
 * local and private-network targets are refused, and the server
 * refuses to start without the settings a public deployment needs.
 */
export function loadConfig(env = process.env, overrides = {}) {
  const production = (env.BREAKAPI_ENV || env.NODE_ENV) === 'production';
  // Reachable by other people: production, any https public URL, or a Replit instance (which may run in
  // development mode because production needs SMTP). Hosted servers refuse local and private targets by
  // default, so forgetting a setting can never turn the scanner against its own network.
  const hosted = production || /^https:\/\//i.test(env.BREAKAPI_PUBLIC_URL || '') || !!(env.REPL_ID || env.REPLIT_DEPLOYMENT);
  const c = {
    env: production ? 'production' : 'development',
    production,
    port: int(env.PORT, 7300),
    host: env.HOST || (production ? '0.0.0.0' : '127.0.0.1'),
    dataDir: env.BREAKAPI_DATA || join(ROOT, 'data'),
    publicUrl: (env.BREAKAPI_PUBLIC_URL || '').replace(/\/$/, ''),
    secretKey: env.BREAKAPI_SECRET_KEY || '',
    trustProxy: bool(env.BREAKAPI_TRUST_PROXY, false),
    // Targets on this machine or its private network. Fine on a laptop, an SSRF risk on a shared server.
    hosted,
    allowLocalTargets: bool(env.BREAKAPI_ALLOW_LOCAL_TARGETS, !hosted),
    allowPrivateTargets: bool(env.BREAKAPI_ALLOW_PRIVATE_TARGETS, !hosted),
    // The public demo lab: fixed examples against a built-in API. It never takes a target from a visitor.
    lab: bool(env.BREAKAPI_LAB, true),
    // Most lab runs (examples, playground runs and retests together) the server starts per UTC day.
    labDailyRuns: int(env.BREAKAPI_LAB_DAILY_RUNS, 300),
    // The simulation backend (separate repo, breakapi-sim). Both set = the lab playground is on.
    simUrl: (env.BREAKAPI_SIM_URL || '').replace(/\/$/, ''),
    simControlKey: env.BREAKAPI_SIM_CONTROL_KEY || '',
    // Alternative for hosts that run one app only: a checkout of breakapi-sim in this folder runs inside
    // this process, reached at <simPublicUrl>/sim. simPublicUrl is the address of THIS server as the
    // scanner reaches it (on Replit with a Netlify front end: the Replit address, not the Netlify one).
    simEmbedDir: env.BREAKAPI_SIM_EMBED_DIR || '',
    simPublicUrl: (env.BREAKAPI_SIM_PUBLIC_URL || env.BREAKAPI_PUBLIC_URL || '').replace(/\/$/, ''),
    sessionHours: int(env.BREAKAPI_SESSION_HOURS, 12),
    maxConcurrentScans: int(env.BREAKAPI_MAX_CONCURRENT_SCANS, 4),
    mail: {
      mode: env.SMTP_HOST ? 'smtp' : 'outbox',
      from: env.BREAKAPI_MAIL_FROM || 'breakAPI <no-reply@breakapi.invalid>',
      host: env.SMTP_HOST || '',
      port: int(env.SMTP_PORT, 465),
      secure: bool(env.SMTP_SECURE, int(env.SMTP_PORT, 465) === 465),
      startTls: bool(env.SMTP_STARTTLS, int(env.SMTP_PORT, 465) === 587),
      user: env.SMTP_USER || '',
      pass: env.SMTP_PASS || '',
    },
    ...overrides,
  };
  if (overrides.mail) c.mail = { ...c.mail, ...overrides.mail };
  // On a laptop (not hosted, bound to loopback) the embedded sim is reached on this server's own address.
  // Anything reachable by others must still set BREAKAPI_SIM_PUBLIC_URL explicitly.
  if (c.simEmbedDir && !c.simPublicUrl && !c.hosted && ['127.0.0.1', 'localhost'].includes(c.host)) c.simPublicUrl = `http://127.0.0.1:${c.port}`;
  return c;
}

/** Problems with the simulation settings. They stop any server from starting, hosted or not. */
function simProblems(c) {
  const problems = [];
  if (c.simEmbedDir) {
    if (c.simUrl || c.simControlKey) problems.push('Use either BREAKAPI_SIM_EMBED_DIR (sim inside this server) or BREAKAPI_SIM_URL with BREAKAPI_SIM_CONTROL_KEY (sim elsewhere), not both.');
    let u;
    try {
      u = new URL(c.simPublicUrl);
    } catch {
      problems.push('BREAKAPI_SIM_EMBED_DIR needs BREAKAPI_SIM_PUBLIC_URL (or BREAKAPI_PUBLIC_URL): the address the scanner reaches this server on.');
    }
    if (u && u.protocol !== 'https:' && !(c.allowLocalTargets && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname))) {
      problems.push('BREAKAPI_SIM_PUBLIC_URL must use https:// (plain http is only allowed on a laptop).');
    }
    if (u && u.pathname !== '/' && u.pathname !== '') problems.push('BREAKAPI_SIM_PUBLIC_URL must be the bare origin, without a path.');
    return problems;
  }
  if (!!c.simUrl !== !!c.simControlKey) problems.push('Set both BREAKAPI_SIM_URL and BREAKAPI_SIM_CONTROL_KEY, or neither.');
  if (c.simUrl) {
    let u;
    try {
      u = new URL(c.simUrl);
    } catch {
      problems.push('BREAKAPI_SIM_URL is not a valid URL.');
    }
    // The control key travels in a header: never over plain HTTP to another machine.
    if (u && u.protocol !== 'https:' && !(c.allowLocalTargets && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname))) {
      problems.push('BREAKAPI_SIM_URL must use https:// (plain http is only allowed for a local sim during development).');
    }
    if (u && u.pathname !== '/' && u.pathname !== '') problems.push('BREAKAPI_SIM_URL must be the bare origin, without a path.');
  }
  if (c.simControlKey && c.simControlKey.length < 24) problems.push('BREAKAPI_SIM_CONTROL_KEY must be at least 24 characters (generate one with: openssl rand -base64 32).');
  return problems;
}

/** Problems that must stop a server from starting. */
export function configProblems(c) {
  const problems = simProblems(c);
  if (!c.production) return problems;
  if (!/^https:\/\//.test(c.publicUrl)) problems.push('BREAKAPI_PUBLIC_URL must be the https:// address users reach the app on.');
  if (!/^[A-Za-z0-9+/]{43}=$/.test(c.secretKey)) problems.push('BREAKAPI_SECRET_KEY must be a base64-encoded 32-byte key (generate one with: openssl rand -base64 32).');
  if (c.mail.mode !== 'smtp') problems.push('SMTP_HOST (and SMTP_USER / SMTP_PASS) must be set so verification and reset emails can be delivered.');
  return problems;
}

/** Non-secret view of the configuration for the admin page and startup log. */
export function publicConfig(c) {
  return {
    env: c.env,
    publicUrl: c.publicUrl || null,
    lab: c.lab,
    simulation: c.simEmbedDir ? `embedded, ${(() => { try { return new URL(c.simPublicUrl).host; } catch { return 'no public URL'; } })()}/sim` : c.simUrl ? new URL(c.simUrl).host : 'off',
    labDailyRuns: c.labDailyRuns,
    allowLocalTargets: c.allowLocalTargets,
    allowPrivateTargets: c.allowPrivateTargets,
    trustProxy: c.trustProxy,
    sessionHours: c.sessionHours,
    maxConcurrentScans: c.maxConcurrentScans,
    mail: c.mail.mode === 'smtp' ? `smtp://${c.mail.host}:${c.mail.port}` : 'outbox (written to the data directory, not delivered)',
    secretKey: c.secretKey ? 'from environment' : 'generated file in the data directory',
  };
}

let current = loadConfig({}, {});
export const getConfig = () => current;
export const setConfig = (c) => { current = c; };

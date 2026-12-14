import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { createClient } from '@libsql/client/web';

type Bindings = {
  SESSIONS: KVNamespace;
  TURSO_DATABASE_URL: string;
  TURSO_AUTH_TOKEN: string;
  OWNER_KEY: string;
  SESSION_TTL_SECONDS?: string;
};

type Variables = { projectId: string; clientId: string };

type Session = { jwt: string; token: string; roleid: string; zoneid: string; savedAt: number };

type SessionBody = { role_id?: unknown; zone_id?: unknown; vc?: unknown; cdk?: unknown };

const app = new Hono<{ Bindings: Bindings; Variables: Variables }>();

app.use('*', cors({
  origin: '*',
  allowMethods: ['GET', 'POST', 'OPTIONS'],
  allowHeaders: ['Content-Type', 'Authorization', 'X-API-Key', 'X-Owner-Key', 'X-Client-ID', 'X-Project-ID'],
  maxAge: 86400,
}));

function db(c: { env: Bindings }) {
  return createClient({ url: c.env.TURSO_DATABASE_URL, authToken: c.env.TURSO_AUTH_TOKEN });
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function sessionKey(projectId: string, clientId: string, roleId: string, zoneId: string): string {
  return `session:${encodeURIComponent(projectId)}:${encodeURIComponent(clientId)}:${encodeURIComponent(roleId)}:${encodeURIComponent(zoneId)}`;
}

async function sha256Hex(value: string): Promise<string> {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}

function constantTimeEqual(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const aa = encoder.encode(a);
  const bb = encoder.encode(b);
  let diff = aa.length ^ bb.length;
  const length = Math.max(aa.length, bb.length);
  for (let i = 0; i < length; i++) diff |= (aa[i] ?? 0) ^ (bb[i] ?? 0);
  return diff === 0;
}

function generateApiKey(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

async function readJsonResponse(response: Response): Promise<any> {
  const text = await response.text();
  try { return text ? JSON.parse(text) : {}; }
  catch { return { raw: text }; }
}

function upstreamError(data: any, fallback: string): string {
  return typeof data?.msg === 'string' && data.msg ? data.msg : fallback;
}

function errDetail(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

// Read the `exp` claim (seconds) from a JWT without verifying it.
function decodeJwtExp(jwt: string): number | null {
  try {
    const parts = jwt.split('.');
    if (parts.length !== 3) return null;
    let b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4 !== 0) b64 += '=';
    const bytes = Uint8Array.from(atob(b64), ch => ch.charCodeAt(0));
    const payload = JSON.parse(new TextDecoder().decode(bytes));
    return typeof payload?.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp : null;
  } catch {
    return null;
  }
}

// Auth:
//  - /api/owner/* : requires OWNER_KEY.
//  - OWNER_KEY also works as a MASTER API key on every /api route (skips Turso).
//  - Minted keys: lifetime, locked to first (project, user).
app.use('/api/*', async (c, next) => {
  const path = new URL(c.req.url).pathname;

  const supplied = c.req.header('x-api-key') ??
    c.req.header('authorization')?.replace(/^Bearer\s+/i, '') ??
    c.req.header('x-owner-key') ?? '';
  const isOwner = !!c.env.OWNER_KEY && constantTimeEqual(supplied, c.env.OWNER_KEY);

  if (path.startsWith('/api/owner/')) {
    if (!isOwner) return c.json({ success: false, message: 'Owner authorization required.' }, 401);
    return next();
  }

  if (!supplied) return c.json({ success: false, message: 'API key required.' }, 401);

  const projectId = c.req.header('x-project-id')?.trim() ?? '';
  if (!projectId || projectId.length > 128) {
    return c.json({ success: false, message: 'A stable X-Project-ID (1-128 characters) is required.' }, 400);
  }
  const clientId = c.req.header('x-client-id')?.trim() ?? '';
  if (!clientId || clientId.length > 128) {
    return c.json({ success: false, message: 'A stable X-Client-ID (1-128 characters) is required.' }, 400);
  }

  if (isOwner) {
    c.set('projectId', projectId);
    c.set('clientId', clientId);
    return next();
  }

  let client;
  try {
    client = db(c);
    const keyHash = await sha256Hex(supplied);
    const now = new Date().toISOString();

    const claim = await client.execute({
      sql: `UPDATE api_keys
            SET claimed_project_id = COALESCE(claimed_project_id, ?),
                claimed_user_id    = COALESCE(claimed_user_id, ?),
                claimed_at         = COALESCE(claimed_at, ?)
            WHERE key_hash = ?
              AND (claimed_project_id IS NULL OR claimed_project_id = ?)
              AND (claimed_user_id IS NULL OR claimed_user_id = ?)`,
      args: [projectId, clientId, now, keyHash, projectId, clientId],
    });

    if (Number(claim.rowsAffected ?? 0) === 0) {
      const exists = await client.execute({
        sql: 'SELECT claimed_project_id, claimed_user_id FROM api_keys WHERE key_hash = ? LIMIT 1',
        args: [keyHash],
      });
      if (exists.rows.length === 0) return c.json({ success: false, message: 'Invalid API key.' }, 401);
      const boundUser = exists.rows[0].claimed_user_id as string | null;
      const boundProject = exists.rows[0].claimed_project_id as string | null;
      if (boundUser !== null && boundUser !== clientId) return c.json({ success: false, message: 'This API key is already assigned to another user.', code: 'API_KEY_ALREADY_CLAIMED' }, 403);
      if (boundProject !== null && boundProject !== projectId) return c.json({ success: false, message: 'This API key is already assigned to another project.', code: 'API_KEY_PROJECT_MISMATCH' }, 403);
      return c.json({ success: false, message: 'API-key validation is temporarily unavailable.' }, 503);
    }

    c.set('projectId', projectId);
    c.set('clientId', clientId);
    return next();
  } catch (error) {
    console.error('API-key validation/Turso error:', error);
    return c.json({ success: false, message: 'API-key validation is temporarily unavailable.' }, 503);
  } finally {
    await client?.close();
  }
});

app.get('/', (c) => c.json({
  name: 'Mobile Legends CDK API',
  status: 'ok',
  clients: 'Any HTTP client: Telegram bots, websites, and mobile apps.',
  auth: {
    owner: 'X-Owner-Key — server-side only. Also works as a MASTER X-API-Key on every /api route.',
    api: 'X-API-Key (or Bearer) + X-Project-ID + X-Client-ID on every /api call',
    binding: 'Minted keys are lifetime and lock to the first (project, user). The owner master key bypasses locking.',
  },
  endpoints: [
    'GET  /api/owner/status (owner only; environment + Turso diagnostics)',
    'POST /api/owner/generate-key (owner only; mint lifetime keys)',
    'POST /api/session  (merged: send-vc / login / redeem — phase chosen by body)',
  ],
}));

app.get('/api/owner/status', async (c) => {
  const env = c.env;
  const report: Record<string, unknown> = {
    env: {
      TURSO_DATABASE_URL: !!env.TURSO_DATABASE_URL,
      TURSO_AUTH_TOKEN: !!env.TURSO_AUTH_TOKEN,
      OWNER_KEY: !!env.OWNER_KEY,
      SESSIONS_KV: !!env.SESSIONS,
      SESSION_TTL_SECONDS: env.SESSION_TTL_SECONDS ?? '3600 (default)',
    },
    turso_host: null as string | null,
    turso: 'not tested',
    api_keys_table: 'unknown',
    columns: [] as string[],
  };

  try { report.turso_host = env.TURSO_DATABASE_URL ? new URL(env.TURSO_DATABASE_URL).hostname : null; }
  catch { report.turso_host = 'INVALID URL'; }

  if (!env.TURSO_DATABASE_URL || !env.TURSO_AUTH_TOKEN) {
    report.turso = 'MISSING CREDENTIALS — set TURSO_DATABASE_URL and TURSO_AUTH_TOKEN on this worker';
    return c.json({ success: false, diagnostics: report });
  }

  let client;
  try {
    client = db(c);
    const ping = await client.execute({
      sql: "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'api_keys'",
      args: [],
    });
    report.turso = 'ok';
    report.api_keys_table = ping.rows.length > 0 ? 'present' : 'MISSING — run schema.sql';
    if (ping.rows.length > 0) {
      const cols = await client.execute({ sql: 'PRAGMA table_info(api_keys)', args: [] });
      report.columns = cols.rows.map(r => String(r.name));
    }
    return c.json({ success: report.api_keys_table === 'present', diagnostics: report });
  } catch (error) {
    report.turso = `error: ${errDetail(error)}`;
    return c.json({ success: false, diagnostics: report });
  } finally {
    await client?.close();
  }
});

app.post('/api/owner/generate-key', async (c) => {
  let client;
  try {
    client = db(c);
    const apiKey = generateApiKey();
    const keyHash = await sha256Hex(apiKey);
    const keyId = crypto.randomUUID();
    await client.execute({
      sql: `INSERT INTO api_keys (id, key_hash, created_at, claimed_project_id, claimed_user_id, claimed_at)
            VALUES (?, ?, ?, NULL, NULL, NULL)`,
      args: [keyId, keyHash, new Date().toISOString()],
    });
    return c.json({
      success: true,
      message: 'Lifetime API key generated. On first use it locks permanently to that project (X-Project-ID) and user (X-Client-ID). Save it now; it will not be shown again.',
      data: { key_id: keyId, api_key: apiKey, expires_at: null, lifetime: true, claimed: false },
    }, 201);
  } catch (error) {
    console.error('generate-key error:', error);
    return c.json({ success: false, message: 'Could not generate API key. Check the Turso schema and credentials.', detail: errDetail(error) }, 500);
  } finally {
    await client?.close();
  }
});

// Single merged endpoint. Phase is chosen by the body:
//   only role_id + zone_id      -> vc_sent: mail the in-game verification code
//   role_id + zone_id + vc      -> logged_in: return only {jwt, token, time} + expiry
//   role_id + zone_id + cdk     -> redeemed: redeem a CDK using the saved session
//   vc AND cdk together         -> 400
app.post('/api/session', async (c) => {
  let body: SessionBody;
  try { body = await c.req.json<SessionBody>(); }
  catch { return c.json({ success: false, message: 'Request body must be valid JSON.' }, 400); }

  const { role_id, zone_id, vc, cdk } = body;
  if (!isNonEmptyString(role_id) || !isNonEmptyString(zone_id)) {
    return c.json({ success: false, message: 'role_id and zone_id are required strings.' }, 400);
  }

  const hasVc = isNonEmptyString(vc);
  const hasCdk = isNonEmptyString(cdk);

  if (hasVc && hasCdk) {
    return c.json({ success: false, message: 'Provide either vc (for login) or cdk (for redeem), not both.' }, 400);
  }

  // ---------- Phase 1: send verification code ----------
  if (!hasVc && !hasCdk) {
    try {
      const upstream = await fetch('https://arena.rone.dev/api/user/auth/send-vc', {
        method: 'POST',
        headers: { accept: '*/*', 'Content-Type': 'application/json', 'User-Agent': 'rone-cdk-api/1.0 (+https://rone.dev)' },
        body: JSON.stringify({ role_id, zone_id }),
      });
      const data = await readJsonResponse(upstream);
      if (!upstream.ok) return c.json({ success: false, message: upstreamError(data, 'Verification request failed.'), upstream: data }, upstream.status as any);
      return c.json({
        success: true,
        phase: 'vc_sent',
        message: 'Verification code sent to your in-game mail. Next: POST to /api/session with role_id, zone_id, and the vc you received.',
      });
    } catch (error) {
      console.error('session vc error:', error);
      return c.json({ success: false, message: 'Could not reach the verification service.' }, 502);
    }
  }

  // ---------- Phase 2: login (parse only jwt/token/time, compute expiry) ----------
  if (hasVc && !hasCdk) {
    try {
      const upstream = await fetch('https://arena.rone.dev/api/user/auth/login', {
        method: 'POST',
        headers: { accept: '*/*', 'Content-Type': 'application/json', 'User-Agent': 'rone-cdk-api/1.0 (+https://rone.dev)' },
        body: JSON.stringify({ role_id, zone_id, vc }),
      });
      const data = await readJsonResponse(upstream);
      if (!upstream.ok || data?.code !== 0 || !isNonEmptyString(data?.data?.jwt) || !isNonEmptyString(data?.data?.token)) {
        return c.json({ success: false, message: upstreamError(data, 'Login failed or upstream response did not contain a valid session.'), upstream: data }, upstream.ok ? 401 : upstream.status as any);
      }

      const upstreamData = data.data;
      const jwt = String(upstreamData.jwt);
      const token = String(upstreamData.token);
      const time = typeof upstreamData.time === 'number' ? upstreamData.time : Math.floor(Date.now() / 1000);

      const now = Date.now();
      const session: Session = { jwt, token, roleid: role_id, zoneid: zone_id, savedAt: now };

      // Session lives as long as the JWT does (or SESSION_TTL_SECONDS, whichever is smaller).
      let ttl = Math.floor(Number(c.env.SESSION_TTL_SECONDS ?? '3600'));
      if (!Number.isFinite(ttl) || ttl < 60) ttl = 3600;
      const jwtExpSec = decodeJwtExp(jwt);
      if (jwtExpSec !== null) {
        const secsLeft = jwtExpSec - Math.floor(now / 1000);
        ttl = Math.min(ttl, Math.max(60, secsLeft));
      }

      await c.env.SESSIONS.put(
        sessionKey(c.get('projectId'), c.get('clientId'), role_id, zone_id),
        JSON.stringify(session),
        { expirationTtl: ttl },
      );

      const expiresAt = new Date(now + ttl * 1000).toISOString();

      return c.json({
        success: true,
        code: 0,
        msg: 'ok',
        phase: 'logged_in',
        data: { jwt, token, time },
        expires_at: expiresAt,
        expires_in_seconds: ttl,
        message: `Session started, ready for redemption. Valid until ${expiresAt}.`,
      });
    } catch (error) {
      console.error('session login error:', error);
      return c.json({ success: false, message: 'Could not complete login.' }, 502);
    }
  }

  // ---------- Phase 3: redeem a CDK using the saved session ----------
  if (hasCdk && !hasVc) {
    try {
      const saved = await c.env.SESSIONS.get<Session>(
        sessionKey(c.get('projectId'), c.get('clientId'), role_id, zone_id),
        'json',
      );
      if (!saved?.token) return c.json({ success: false, message: 'No saved login session. Run /api/session with role_id, zone_id, and vc first.' }, 401);

      const upstream = await fetch('https://api.mobilelegends.com/mlweb/sendCdk', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
          'Referer': 'https://www.mobilelegends.com/',
          'Accept': 'application/json',
        },
        body: JSON.stringify({ redeemCode: cdk, roleId: role_id, zoneId: zone_id, token: String(saved.token), language: 'en' }),
      });
      const data = await readJsonResponse(upstream);
      if (!upstream.ok) return c.json({ success: false, message: 'Redemption request failed.', upstream: data }, upstream.status as any);
      return c.json({ success: true, phase: 'redeemed', data });
    } catch (error) {
      console.error('session redeem error:', error);
      return c.json({ success: false, message: 'Could not complete the redemption request.' }, 502);
    }
  }

  return c.json({ success: false, message: 'Invalid request.' }, 400);
});

app.notFound((c) => c.json({ success: false, message: 'Endpoint not found.' }, 404));
app.onError((error, c) => {
  console.error('unhandled error:', error);
  return c.json({ success: false, message: 'Internal server error.' }, 500);
});

export default app;
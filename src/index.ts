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

// Stored in KV after successful verification
type Session = {
  jwt: string;
  token: string;
  roleid: string;
  zoneid: string;
  time: number;       // parsed from upstream login data.time (unix seconds)
  savedAt: number;    // our server timestamp
};

// Unified body for the single /api/redeem endpoint
type RedeemBody = {
  role_id?: unknown;
  zone_id?: unknown;
  vc?: unknown;
  cdk?: unknown;
};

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

// ==========================================================================
// AUTH MIDDLEWARE
//  - /api/owner/* : requires the OWNER_KEY.
//  - OWNER_KEY also doubles as a MASTER API key on every /api route: it skips
//    Turso entirely (no claim, no project/user lock). Server-side use only.
//  - Minted keys: lifetime, permanently locked to the first (project, user).
// ==========================================================================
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

  // Owner master key: no Turso needed, works even if the DB is misconfigured.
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

    // Atomic dual claim in one statement.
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
      if (exists.rows.length === 0) {
        return c.json({ success: false, message: 'Invalid API key.' }, 401);
      }
      const boundUser = exists.rows[0].claimed_user_id as string | null;
      const boundProject = exists.rows[0].claimed_project_id as string | null;
      if (boundUser !== null && boundUser !== clientId) {
        return c.json({ success: false, message: 'This API key is already assigned to another user.', code: 'API_KEY_ALREADY_CLAIMED' }, 403);
      }
      if (boundProject !== null && boundProject !== projectId) {
        return c.json({ success: false, message: 'This API key is already assigned to another project.', code: 'API_KEY_PROJECT_MISMATCH' }, 403);
      }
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

// ==========================================================================
// ROOT — service info
// ==========================================================================
app.get('/', (c) => c.json({
  name: 'Mobile Legends CDK API',
  status: 'ok',
  clients: 'Any HTTP client: Telegram bots, websites, and mobile apps.',
  auth: {
    owner: 'X-Owner-Key — server-side only. Also works as a MASTER X-API-Key on every /api route.',
    api: 'X-API-Key (or Bearer) + X-Project-ID + X-Client-ID on every /api call',
    binding: 'Minted keys are lifetime and lock to the first (project, user). The owner master key bypasses locking.',
  },
  client_id_examples: {
    telegram_bot: 'tg-<telegram_user_id>',
    website: 'user-<your authenticated account id>',
    mobile_app: 'user-<account id>, or a Keystore/Keychain-persisted installation id',
  },
  endpoints: [
    'GET  /api/owner/status (owner only; environment + Turso diagnostics)',
    'POST /api/owner/generate-key (owner only; mint lifetime keys)',
    'POST /api/redeem (unified: send-vc -> verify -> redeem)',
  ],
}));

// ==========================================================================
// OWNER DIAGNOSTICS — see exactly what is misconfigured, from any client.
// Never returns secret values — only presence flags, the DB hostname, errors.
// ==========================================================================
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

// ==========================================================================
// OWNER — mint lifetime keys (locked to one project + one user on first use).
// ==========================================================================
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
    return c.json({
      success: false,
      message: 'Could not generate API key. Check the Turso schema and credentials.',
      detail: errDetail(error),
    }, 500);
  } finally {
    await client?.close();
  }
});

// ==========================================================================
// UNIFIED REDEEM ENDPOINT — merges send-vc, login, and redeem.
//
// Step 1 (send VC):   { role_id, zone_id }
// Step 2 (verify):    { role_id, zone_id, vc }
// Step 3 (redeem):    { role_id, zone_id, cdk }
//
// The session is valid for exactly 7 days from the upstream `time` value.
// ==========================================================================
app.post('/api/redeem', async (c) => {
  let body: RedeemBody;
  try { body = await c.req.json<RedeemBody>(); }
  catch { return c.json({ success: false, message: 'Request body must be valid JSON.' }, 400); }

  const { role_id, zone_id, vc, cdk } = body;

  if (!isNonEmptyString(role_id) || !isNonEmptyString(zone_id)) {
    return c.json({ success: false, message: 'role_id and zone_id are required strings.' }, 400);
  }

  const projectId = c.get('projectId');
  const clientId = c.get('clientId');
  const kvKey = sessionKey(projectId, clientId, role_id, zone_id);

  const hasVc = isNonEmptyString(vc);
  const hasCdk = isNonEmptyString(cdk);

  // --- STEP 1: Send Verification Code ---
  if (!hasVc && !hasCdk) {
    try {
      const upstream = await fetch('https://arena.rone.dev/api/user/auth/send-vc', {
        method: 'POST',
        headers: { accept: '*/*', 'Content-Type': 'application/json', 'User-Agent': 'rone-cdk-api/1.0 (+https://rone.dev)' },
        body: JSON.stringify({ role_id, zone_id }),
      });
      const data = await readJsonResponse(upstream);
      if (!upstream.ok) {
        return c.json({ success: false, message: upstreamError(data, 'Verification request failed.'), upstream: data }, upstream.status as any);
      }
      return c.json({
        success: true,
        step: 'send-vc',
        message: 'Verification code sent to in-game mailbox. Call this endpoint again with the "vc" field to verify.',
      });
    } catch (error) {
      console.error('send-vc error:', error);
      return c.json({ success: false, message: 'Could not reach the verification service.' }, 502);
    }
  }

  // --- STEP 2: Verify Code & Start Session (valid 7 days) ---
  if (hasVc && !hasCdk) {
    try {
      const upstream = await fetch('https://arena.rone.dev/api/user/auth/login', {
        method: 'POST',
        headers: { accept: '*/*', 'Content-Type': 'application/json', 'User-Agent': 'rone-cdk-api/1.0 (+https://rone.dev)' },
        body: JSON.stringify({ role_id, zone_id, vc }),
      });
      const data = await readJsonResponse(upstream);

      // Parse ONLY token, jwt, and time from the upstream response
      const parsedJwt = data?.data?.jwt;
      const parsedToken = data?.data?.token;
      const parsedTime = data?.data?.time;

      if (!upstream.ok || data?.code !== 0 || !isNonEmptyString(parsedJwt) || !isNonEmptyString(parsedToken) || typeof parsedTime !== 'number') {
        return c.json({
          success: false,
          message: upstreamError(data, 'Login failed or upstream response did not contain a valid session.'),
          upstream: data,
        }, upstream.ok ? 401 : upstream.status as any);
      }

      // Upstream `time` is a Unix timestamp (seconds).
      // Add exactly 7 days (604800 seconds) to it for the expiry.
      const SEVEN_DAYS_SECONDS = 7 * 24 * 60 * 60;
      const expiresAtMs = (parsedTime + SEVEN_DAYS_SECONDS) * 1000;
      const now = Date.now();
      const remainingSeconds = Math.max(0, Math.floor((expiresAtMs - now) / 1000));

      // Use the exact remaining seconds as the KV TTL.
      // Cloudflare KV minimum TTL is 60 seconds.
      const effectiveTtl = Math.max(60, remainingSeconds);

      const session: Session = {
        jwt: parsedJwt,
        token: parsedToken,
        roleid: role_id,
        zoneid: zone_id,
        time: parsedTime,
        savedAt: now,
      };

      await c.env.SESSIONS.put(kvKey, JSON.stringify(session), { expirationTtl: effectiveTtl });

      // Simplified response
      return c.json({
        success: true,
        step: 'verified',
        message: 'Session started, ready for redemption.',
        valid_until: new Date(expiresAtMs).toISOString(),
      });
    } catch (error) {
      console.error('login/verify error:', error);
      return c.json({ success: false, message: 'Could not complete verification.' }, 502);
    }
  }

  // --- STEP 3: Redeem CDK ---
  if (hasCdk) {
    try {
      const saved = await c.env.SESSIONS.get<Session>(kvKey, 'json');
      if (!saved?.token) {
        return c.json({
          success: false,
          message: 'No active session. Please verify first by sending role_id, zone_id, and vc.',
        }, 401);
      }

      const upstream = await fetch('https://api.mobilelegends.com/mlweb/sendCdk', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
          'Referer': 'https://www.mobilelegends.com/',
          'Accept': 'application/json',
        },
        body: JSON.stringify({
          redeemCode: cdk,
          roleId: role_id,
          zoneId: zone_id,
          token: String(saved.token),
          language: 'en',
        }),
      });
      const data = await readJsonResponse(upstream);
      if (!upstream.ok) {
        return c.json({ success: false, message: 'Redemption request failed.', upstream: data }, upstream.status as any);
      }
      return c.json({ success: true, step: 'redeemed', data });
    } catch (error) {
      console.error('redeem error:', error);
      return c.json({ success: false, message: 'Could not complete the redemption request.' }, 502);
    }
  }

  return c.json({ success: false, message: 'Invalid request combination.' }, 400);
});

app.notFound((c) => c.json({ success: false, message: 'Endpoint not found.' }, 404));
app.onError((error, c) => {
  console.error('unhandled error:', error);
  return c.json({ success: false, message: 'Internal server error.' }, 500);
});

export default app;
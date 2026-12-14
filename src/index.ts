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

type Variables = {
  projectId: string;
  clientId: string;
};

type Session = {
  jwt: string;
  token: string;
  roleid: string;
  zoneid: string;
  savedAt: number;
};

type AuthBody = { role_id?: unknown; zone_id?: unknown; vc?: unknown };
type RedeemBody = { role_id?: unknown; zone_id?: unknown; cdk?: unknown };

const app = new Hono<{ Bindings: Bindings; Variables: Variables }>();

app.use('*', cors({
  origin: '*',
  allowMethods: ['GET', 'POST', 'OPTIONS'],
  allowHeaders: ['Content-Type', 'Authorization', 'X-API-Key', 'X-Owner-Key', 'X-Client-ID', 'X-Project-ID'],
  maxAge: 86400, // browsers cache the preflight for a day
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

// Owner routes use OWNER_KEY. Every other /api route requires a LIFETIME key
// plus a stable X-Project-ID and X-Client-ID. The first (project, user) pair
// to use a key locks it to them permanently: no expiry, unlimited redemptions,
// but never any other project or user. Works for bots, websites, and apps.
app.use('/api/*', async (c, next) => {
  const path = new URL(c.req.url).pathname;

  if (path === '/api/owner/generate-key') {
    const ownerKey = c.req.header('x-owner-key') ?? '';
    if (!c.env.OWNER_KEY || !constantTimeEqual(ownerKey, c.env.OWNER_KEY)) {
      return c.json({ success: false, message: 'Owner authorization required.' }, 401);
    }
    return next();
  }

  const supplied = c.req.header('x-api-key') ??
    c.req.header('authorization')?.replace(/^Bearer\s+/i, '') ?? '';
  if (!supplied) return c.json({ success: false, message: 'API key required.' }, 401);

  // One stable identifier per consuming deployment, set in its config
  // (e.g. "rone-cdk-telegram-bot", "rone-cdk-web", "rone-cdk-app").
  // Not a secret — a binding namespace.
  const projectId = c.req.header('x-project-id')?.trim() ?? '';
  if (!projectId || projectId.length > 128) {
    return c.json({ success: false, message: 'A stable X-Project-ID (1-128 characters) is required.' }, 400);
  }

  // One stable identifier per end user: Telegram user ID for bots, your
  // authenticated account ID for websites/apps (never a per-device random).
  const clientId = c.req.header('x-client-id')?.trim() ?? '';
  if (!clientId || clientId.length > 128) {
    return c.json({ success: false, message: 'A stable X-Client-ID (1-128 characters) is required.' }, 400);
  }

  let client;
  try {
    client = db(c);
    const keyHash = await sha256Hex(supplied);
    const now = new Date().toISOString();

    // Atomic dual claim in one statement:
    // - fresh key   -> binds project AND user (exactly one concurrent winner)
    // - legacy key  -> user already bound, first matching project binds it
    // - steady use  -> both match, passes through with no changes
    // - any mismatch-> zero rows affected, rejected below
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
        return c.json({
          success: false,
          message: 'This API key is already assigned to another user.',
          code: 'API_KEY_ALREADY_CLAIMED',
        }, 403);
      }
      if (boundProject !== null && boundProject !== projectId) {
        return c.json({
          success: false,
          message: 'This API key is already assigned to another project.',
          code: 'API_KEY_PROJECT_MISMATCH',
        }, 403);
      }
      // Lost a claim race but bindings now match us; safe to retry.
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
    owner: 'X-Owner-Key — server-side only, never ship in a website or app',
    api: 'X-API-Key (or Authorization: Bearer) + X-Project-ID + X-Client-ID on every /api call',
    binding: 'The first (X-Project-ID, X-Client-ID) pair permanently locks a lifetime key.',
  },
  client_id_examples: {
    telegram_bot: 'tg-<telegram_user_id>',
    website: 'user-<your authenticated account id> (stable across browsers/devices)',
    mobile_app: 'user-<account id>, or a Keystore/Keychain-persisted installation id',
  },
  endpoints: [
    'POST /api/owner/generate-key (owner only; lifetime keys, locked to one project + one user)',
    'POST /api/auth/send-vc',
    'POST /api/auth/login',
    'POST /api/redeem',
  ],
}));

// Owner-only: mint lifetime keys. Each key is returned once; only its SHA-256
// hash is stored. The first (X-Project-ID, X-Client-ID) pair to use it locks
// it to that project and user permanently. No expiry, no usage limit.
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
      message: 'Lifetime API key generated. On first use it locks permanently to that project (X-Project-ID) and user (X-Client-ID). It never expires, but no other project or user can ever use it. Save it now; it will not be shown again.',
      data: { key_id: keyId, api_key: apiKey, expires_at: null, lifetime: true, claimed: false },
    }, 201);
  } catch (error) {
    console.error('generate-key error:', error);
    return c.json({ success: false, message: 'Could not generate API key. Check the Turso schema and credentials.' }, 500);
  } finally {
    await client?.close();
  }
});

// Request verification code (sent to the player's in-game mailbox).
app.post('/api/auth/send-vc', async (c) => {
  let body: AuthBody;
  try { body = await c.req.json<AuthBody>(); }
  catch { return c.json({ success: false, message: 'Request body must be valid JSON.' }, 400); }

  const { role_id, zone_id } = body;
  if (!isNonEmptyString(role_id) || !isNonEmptyString(zone_id)) {
    return c.json({ success: false, message: 'role_id and zone_id are required strings.' }, 400);
  }

  try {
    const upstream = await fetch('https://arena.rone.dev/api/user/auth/send-vc', {
      method: 'POST',
      headers: {
        accept: '*/*',
        'Content-Type': 'application/json',
        'User-Agent': 'rone-cdk-api/1.0 (+https://rone.dev)',
      },
      body: JSON.stringify({ role_id, zone_id }),
    });
    const data = await readJsonResponse(upstream);
    if (!upstream.ok) return c.json({ success: false, message: upstreamError(data, 'Verification request failed.'), upstream: data }, upstream.status as any);
    return c.json({ success: true, message: 'Verification-code request submitted.', data });
  } catch (error) {
    console.error('send-vc error:', error);
    return c.json({ success: false, message: 'Could not reach the verification service.' }, 502);
  }
});

// Login, return only jwt/token, and save the session in KV for redemption.
app.post('/api/auth/login', async (c) => {
  let body: AuthBody;
  try { body = await c.req.json<AuthBody>(); }
  catch { return c.json({ success: false, message: 'Request body must be valid JSON.' }, 400); }

  const { role_id, zone_id, vc } = body;
  if (!isNonEmptyString(role_id) || !isNonEmptyString(zone_id) || !isNonEmptyString(vc)) {
    return c.json({ success: false, message: 'role_id, zone_id, and vc are required strings.' }, 400);
  }

  try {
    const upstream = await fetch('https://arena.rone.dev/api/user/auth/login', {
      method: 'POST',
      headers: {
        accept: '*/*',
        'Content-Type': 'application/json',
        'User-Agent': 'rone-cdk-api/1.0 (+https://rone.dev)',
      },
      body: JSON.stringify({ role_id, zone_id, vc }),
    });
    const data = await readJsonResponse(upstream);
    if (!upstream.ok || data?.code !== 0 || !isNonEmptyString(data?.data?.jwt) || !isNonEmptyString(data?.data?.token)) {
      return c.json({ success: false, message: upstreamError(data, 'Login failed or upstream response did not contain a valid session.'), upstream: data }, upstream.ok ? 401 : upstream.status as any);
    }

    const session: Session = { jwt: data.data.jwt, token: data.data.token, roleid: role_id, zoneid: zone_id, savedAt: Date.now() };
    // The KEY is lifetime; the Moonton login session is not — it still expires.
    const configuredTtl = Number(c.env.SESSION_TTL_SECONDS ?? '3600');
    const ttl = Number.isFinite(configuredTtl) && configuredTtl >= 60 ? Math.floor(configuredTtl) : 3600;
    await c.env.SESSIONS.put(
      sessionKey(c.get('projectId'), c.get('clientId'), role_id, zone_id),
      JSON.stringify(session),
      { expirationTtl: ttl },
    );

    return c.json({ success: true, code: 0, msg: 'ok', data: { jwt: session.jwt, token: session.token } });
  } catch (error) {
    console.error('login error:', error);
    return c.json({ success: false, message: 'Could not complete login.' }, 502);
  }
});

// Redeem a CDK using the token saved by /api/auth/login. Unlimited redemptions
// over the key's lifetime — the middleware already enforced project + user.
app.post('/api/redeem', async (c) => {
  let body: RedeemBody;
  try { body = await c.req.json<RedeemBody>(); }
  catch { return c.json({ success: false, message: 'Request body must be valid JSON.' }, 400); }

  const { role_id, zone_id, cdk } = body;
  if (!isNonEmptyString(role_id) || !isNonEmptyString(zone_id) || !isNonEmptyString(cdk)) {
    return c.json({ success: false, message: 'role_id, zone_id, and cdk are required strings.' }, 400);
  }

  try {
    const saved = await c.env.SESSIONS.get<Session>(
      sessionKey(c.get('projectId'), c.get('clientId'), role_id, zone_id),
      'json',
    );
    if (!saved?.token) return c.json({ success: false, message: 'No saved login session. Request a verification code and log in first.' }, 401);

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
    return c.json({ success: true, data });
  } catch (error) {
    console.error('redeem error:', error);
    return c.json({ success: false, message: 'Could not complete the redemption request.' }, 502);
  }
});

app.notFound((c) => c.json({ success: false, message: 'Endpoint not found.' }, 404));
app.onError((error, c) => {
  console.error('unhandled error:', error);
  return c.json({ success: false, message: 'Internal server error.' }, 500);
});

export default app;
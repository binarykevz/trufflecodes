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

type Session = {
  jwt: string;
  token: string;
  roleid: string;
  zoneid: string;
  savedAt: number;
};

type AuthBody = { role_id?: unknown; zone_id?: unknown; vc?: unknown };
type RedeemBody = { role_id?: unknown; zone_id?: unknown; cdk?: unknown };

const app = new Hono<{ Bindings: Bindings }>();

app.use('*', cors({
  origin: '*',
  allowMethods: ['GET', 'POST', 'OPTIONS'],
  allowHeaders: ['Content-Type', 'Authorization', 'X-API-Key', 'X-Owner-Key', 'X-Client-ID'],
}));

function db(c: { env: Bindings }) {
  return createClient({ url: c.env.TURSO_DATABASE_URL, authToken: c.env.TURSO_AUTH_TOKEN });
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function sessionKey(roleId: string, zoneId: string, clientId: string): string {
  return `session:${encodeURIComponent(clientId)}:${encodeURIComponent(roleId)}:${encodeURIComponent(zoneId)}`;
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

// Owner routes use OWNER_KEY. Every other /api route requires an API key
// and a stable X-Client-ID. The first client ID to use a key claims it.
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

  // This must be a stable identifier generated/stored by the consuming app,
  // or preferably the authenticated Telegram/application user ID.
  const clientId = c.req.header('x-client-id')?.trim() ?? '';
  if (!clientId || clientId.length > 128) {
    return c.json({ success: false, message: 'A stable X-Client-ID (1-128 characters) is required.' }, 400);
  }

  let client;
  try {
    client = db(c);
    const keyHash = await sha256Hex(supplied);
    const now = new Date().toISOString();

    // Atomic claim: a key can be claimed once, and thereafter only by the
    // same client ID. Concurrent first-use attempts cannot both win.
    const claim = await client.execute({
      sql: `UPDATE api_keys
            SET claimed_user_id = COALESCE(claimed_user_id, ?),
                claimed_at = COALESCE(claimed_at, ?)
            WHERE key_hash = ?
              AND (claimed_user_id IS NULL OR claimed_user_id = ?)`,
      args: [clientId, now, keyHash, clientId],
    });

    if (Number(claim.rowsAffected ?? 0) === 0) {
      const exists = await client.execute({
        sql: 'SELECT id, claimed_user_id FROM api_keys WHERE key_hash = ? LIMIT 1',
        args: [keyHash],
      });
      if (exists.rows.length === 0) {
        return c.json({ success: false, message: 'Invalid API key.' }, 401);
      }
      return c.json({
        success: false,
        message: 'This API key is already assigned to another user.',
        code: 'API_KEY_ALREADY_CLAIMED',
      }, 403);
    }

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
  endpoints: [
    'POST /api/owner/generate-key (owner only; unlimited lifetime keys)',
    'POST /api/auth/send-vc',
    'POST /api/auth/login',
    'POST /api/redeem',
  ],
}));

// Owner-only: create an unlimited number of permanent API keys. Each key is
// returned once; only its SHA-256 hash is stored. First X-Client-ID to use it
// claims the key permanently. No expiry is configured.
app.post('/api/owner/generate-key', async (c) => {
  let client;
  try {
    client = db(c);
    const apiKey = generateApiKey();
    const keyHash = await sha256Hex(apiKey);
    const keyId = crypto.randomUUID();
    await client.execute({
      sql: `INSERT INTO api_keys (id, key_hash, created_at, claimed_user_id, claimed_at)
            VALUES (?, ?, ?, NULL, NULL)`,
      args: [keyId, keyHash, new Date().toISOString()],
    });

    return c.json({
      success: true,
      message: 'Lifetime API key generated. It will be permanently assigned to the first client ID that uses it. Save it now; it will not be shown again.',
      data: { key_id: keyId, api_key: apiKey, expires_at: null, claimed: false },
    }, 201);
  } catch (error) {
    console.error('generate-key error:', error);
    return c.json({ success: false, message: 'Could not generate API key. Check the Turso schema and credentials.' }, 500);
  } finally {
    await client?.close();
  }
});

// Request verification code.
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
      method: 'POST', headers: { accept: '*/*', 'Content-Type': 'application/json' },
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
      method: 'POST', headers: { accept: '*/*', 'Content-Type': 'application/json' },
      body: JSON.stringify({ role_id, zone_id, vc }),
    });
    const data = await readJsonResponse(upstream);
    if (!upstream.ok || data?.code !== 0 || !isNonEmptyString(data?.data?.jwt) || !isNonEmptyString(data?.data?.token)) {
      return c.json({ success: false, message: upstreamError(data, 'Login failed or upstream response did not contain a valid session.'), upstream: data }, upstream.ok ? 401 : upstream.status as any);
    }

    const session: Session = { jwt: data.data.jwt, token: data.data.token, roleid: role_id, zoneid: zone_id, savedAt: Date.now() };
    const configuredTtl = Number(c.env.SESSION_TTL_SECONDS ?? '3600');
    const ttl = Number.isFinite(configuredTtl) && configuredTtl >= 60 ? Math.floor(configuredTtl) : 3600;
    const clientId = c.req.header('x-client-id')!.trim();
    await c.env.SESSIONS.put(sessionKey(role_id, zone_id, clientId), JSON.stringify(session), { expirationTtl: ttl });

    return c.json({ success: true, code: 0, msg: 'ok', data: { jwt: session.jwt, token: session.token } });
  } catch (error) {
    console.error('login error:', error);
    return c.json({ success: false, message: 'Could not complete login.' }, 502);
  }
});

// Redeem a CDK using the token saved by /api/auth/login.
app.post('/api/redeem', async (c) => {
  let body: RedeemBody;
  try { body = await c.req.json<RedeemBody>(); }
  catch { return c.json({ success: false, message: 'Request body must be valid JSON.' }, 400); }

  const { role_id, zone_id, cdk } = body;
  if (!isNonEmptyString(role_id) || !isNonEmptyString(zone_id) || !isNonEmptyString(cdk)) {
    return c.json({ success: false, message: 'role_id, zone_id, and cdk are required strings.' }, 400);
  }

  try {
    const clientId = c.req.header('x-client-id')!.trim();
    const saved = await c.env.SESSIONS.get<Session>(sessionKey(role_id, zone_id, clientId), 'json');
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

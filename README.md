# Mobile Legends CDK API (Cloudflare Workers + Hono)

## Endpoints

All `/api/*` endpoints require your API key using either `X-API-Key: YOUR_API_KEY` or `Authorization: Bearer YOUR_API_KEY`.

### 1. Request verification code

`POST /api/auth/send-vc`

```json
{ "role_id": "535380998", "zone_id": "8153" }
```

### 2. Login and save session

`POST /api/auth/login`

```json
{ "role_id": "535380998", "zone_id": "8153", "vc": "123456" }
```

Successful response contains only the two requested session values:

```json
{ "success": true, "code": 0, "msg": "ok", "data": { "jwt": "...", "token": "..." } }
```

The `jwt` and `token` are stored in KV using the role/server pair as the key. The session expires after 3600 seconds by default.

### 3. Redeem CDK

`POST /api/redeem`

```json
{ "role_id": "535380998", "zone_id": "8153", "cdk": "YOUR_CDK" }
```

The Worker retrieves the saved token and sends `role_id` as `roleId`, `zone_id` as `zoneId`, and the saved token as `token` to the Mobile Legends redemption endpoint.

## Deploy

1. Install dependencies: `npm install`
2. Authenticate Wrangler: `npx wrangler login`
3. Create a KV namespace: `npx wrangler kv namespace create SESSIONS`
4. Copy the returned namespace ID into `wrangler.toml`, replacing `REPLACE_WITH_YOUR_KV_NAMESPACE_ID`.
5. Set a long random API key as a Worker secret:

   `npx wrangler secret put API_KEY`

6. Run locally: `npm run dev`
7. Deploy: `npm run deploy`

For local development, put `API_KEY="your-local-key"` in `.dev.vars` (do not commit it).

## Example calls

```bash
curl -X POST 'https://YOUR-WORKER.workers.dev/api/auth/send-vc' \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: YOUR_API_KEY' \
  -d '{"role_id":"535380998","zone_id":"8153"}'

curl -X POST 'https://YOUR-WORKER.workers.dev/api/auth/login' \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: YOUR_API_KEY' \
  -d '{"role_id":"535380998","zone_id":"8153","vc":"123456"}'

curl -X POST 'https://YOUR-WORKER.workers.dev/api/redeem' \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: YOUR_API_KEY' \
  -d '{"role_id":"535380998","zone_id":"8153","cdk":"YOUR_CDK"}'
```

## Notes

- This project stores login tokens in Cloudflare KV. Anyone holding your API key can use the API, so keep the key private and rotate it if exposed.
- The session TTL is configurable with `SESSION_TTL_SECONDS`; the default is one hour. Set it to a duration that matches the upstream token lifetime.
- The upstream services may change their response formats or reject requests independently of this Worker.
- The JWT is returned to the caller but is not sent to the CDK endpoint; the redemption request uses the saved `token`, as in your supplied code.

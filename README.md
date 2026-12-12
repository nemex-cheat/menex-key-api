# MENEX KEY API (Cloudflare Workers)

## Secrets
Set these with `npx wrangler secret put NAME`:
- `FIREBASE_DATABASE_URL` = `https://plane-gr-default-rtdb.firebaseio.com`
- `FIREBASE_API_KEY` = Firebase Web API key for project `plane-gr`
- `FIREBASE_SERVICE_ACCOUNT_JSON` = entire service-account JSON (never commit or expose it)
- `ADMIN_UIDS` = comma-separated Firebase Auth UIDs of initial administrators

Set `ALLOWED_ORIGIN` in `wrangler.toml` to the exact Render site origin. `APP_ID` is a custom identifier shared with the authorized client; it is not a secret.

## Local setup
```bash
npm install
npm run typecheck
npx wrangler dev
```

## Deploy
```bash
npx wrangler deploy
```

## Routes
- `GET /health`
- `POST /auth/register` `{email,password,username,referenceCode}`
- `POST /auth/login` `{email,password}`
- `GET /me` with `Authorization: Bearer FIREBASE_ID_TOKEN`
- `POST /admin/references` `{code,maxUses}` (admin)
- `POST /admin/references/update` `{code,active?,maxUses?}` (admin)
- `POST /admin/users/balance` `{uid,balance}` (admin)
- `POST /admin/users/ban` `{uid,banned}` (admin)
- `POST /keys/create` `{name,durationDays,limit,note?}` (one balance unit for non-admin; durationDays 0 means no expiry)
- `POST /admin/keys/revoke` `{key}` (admin)
- `POST /admin/keys/hwid-reset` `{key}` (admin)
- `POST /connect` `{key,deviceId,appId}`

## Important
This is a starter backend, not a completed security audit. Add Cloudflare rate limiting, abuse monitoring, account email verification, stronger device attestation where appropriate, and a reviewed session lifecycle before production. Android ID/device IDs can be spoofed; they are not cryptographic proof of a physical device. Never put the Firebase service-account JSON in the website or native client. Keep database rules closed to direct client access.

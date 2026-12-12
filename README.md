# MENEX KEY API v6

Cloudflare Worker + Firebase Realtime Database REST API.

## Required Worker variables/secrets

- `FIREBASE_DATABASE_URL` (Variable): `https://plane-gr-default-rtdb.firebaseio.com`
- `FIREBASE_PROJECT_ID` (Variable): `plane-gr`
- `FIREBASE_SERVICE_ACCOUNT_JSON` (Secret): entire downloaded Firebase service-account JSON contents
- `ALLOWED_ORIGIN` (Variable): `https://menexpanel.vercel.app`

No Firebase Authentication is used for end-user accounts in this API.
The service account is only the server-to-Firebase credential. Never put it in GitHub, HTML, JavaScript served to browsers, or the Android .so.

## Firebase Rules

Use locked rules:
```json
{
  "rules": {
    ".read": false,
    ".write": false
  }
}
```

## Build / deploy

```bash
npm install
npm run typecheck
npx wrangler deploy
```

## Endpoint

`POST /connect`
```json
{ "key": "MENEX-XXXX", "deviceId": "device-id-12345678" }
```

The API hashes the submitted KEY with SHA-256 and reads only `keys/{hash}`.
Expected key record fields:
- `active: true` (or `status: "active"`)
- `expiresAt`: Unix milliseconds, or null/0 for no expiry
- `limit`: maximum devices
- `devices`: array of device IDs (or legacy `hwids`)

This API is the license-validation service only. It does not create keys, change balances, register users, or provide admin endpoints. The management panel needs a separate authenticated API implementation.

Important: `FIREBASE_SERVICE_ACCOUNT_JSON` must be entered as a Cloudflare Secret. Do not upload the private JSON to GitHub or share it in chat.

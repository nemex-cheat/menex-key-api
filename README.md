# MENEX KEY API v4

Cloudflare Worker API + Firebase Realtime Database REST. Browser panel routes use username/password sessions stored in RTDB. The shared `CONNECT_SECRET` is required only for the native `/connect` route; it is never sent to browser JavaScript.

## Cloudflare production variables
- `FIREBASE_DATABASE_URL` (Variable): `https://plane-gr-default-rtdb.firebaseio.com`
- `FIREBASE_PROJECT_ID` (Variable): `plane-gr`
- `ALLOWED_ORIGIN` (Variable): `https://menexpanel.vercel.app`
- `CONNECT_SECRET` (Secret): keep the existing secret in Worker secrets; do not put it in the panel.

`FIREBASE_API_KEY` is not required by the unauthenticated Realtime Database REST calls in this version. No Firebase Auth or service account is used.

## Deploy
```sh
npm install
npm run typecheck
npx wrangler deploy
```

## Routes
- `GET /health` public health check
- `POST /auth/register` username/password/reference registration
- `POST /auth/login`
- `POST /auth/logout`
- `GET /me`
- `POST /keys/create`
- Admin routes require a session whose `users/{uid}.role` is `admin`
- `POST /connect` requires `X-MENEX-SECRET`, key, and deviceId

## Important
This version assumes public RTDB rules. Anyone can bypass this Worker and directly read/write public RTDB data. Do not use public write rules for valuable licenses, balances, or credentials in production. The shared secret in a distributed native binary can be extracted; use it as an additional gate, not as the sole security boundary.

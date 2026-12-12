export interface Env {
  FIREBASE_DATABASE_URL: string;
  FIREBASE_API_KEY: string;
  FIREBASE_SERVICE_ACCOUNT_JSON: string;
  ADMIN_UIDS: string;
  ALLOWED_ORIGIN: string;
  APP_ID: string;
}

type Json = Record<string, any>;
type DbResult<T> = { value: T; etag: string | null };

const json = (data: unknown, status = 200, headers: HeadersInit = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", ...headers } });
const fail = (message: string, status = 400) => json({ ok: false, error: message }, status);
const enc = new TextEncoder();
const b64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
const strB64url = (s: string) => b64url(enc.encode(s));

function cors(request: Request, env: Env): Headers {
  const h = new Headers({ "Vary": "Origin", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "Authorization,Content-Type" });
  const origin = request.headers.get("Origin");
  if (origin && origin === env.ALLOWED_ORIGIN) h.set("Access-Control-Allow-Origin", origin);
  return h;
}
function withCors(response: Response, headers: Headers): Response {
  const merged = new Headers(response.headers); headers.forEach((v, k) => merged.set(k, v));
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers: merged });
}
async function body(request: Request): Promise<Json> {
  try { const x = await request.json(); return x && typeof x === "object" ? x as Json : {}; } catch { return {}; }
}
function requiredString(v: unknown, max = 512): v is string { return typeof v === "string" && v.trim().length > 0 && v.length <= max; }
function adminSet(env: Env): Set<string> { return new Set((env.ADMIN_UIDS || "").split(",").map(x => x.trim()).filter(Boolean)); }

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(value));
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
}
function makeKey(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  const raw = [...bytes].map(x => x.toString(16).padStart(2, "0")).join("").toUpperCase();
  return `MENEX-${raw.match(/.{1,8}/g)!.join("-")}`;
}

let cachedAdminToken: { token: string; expiresAt: number } | null = null;
async function serviceToken(env: Env): Promise<string> {
  if (cachedAdminToken && cachedAdminToken.expiresAt > Date.now() + 60_000) return cachedAdminToken.token;
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  if (!sa.client_email || !sa.private_key || !sa.project_id) throw new Error("Service account secret is incomplete");
  const now = Math.floor(Date.now() / 1000);
  const header = strB64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = strB64url(JSON.stringify({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 }));
  const unsigned = `${header}.${claim}`;
  const pem = sa.private_key.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g, "");
  const binary = Uint8Array.from(atob(pem), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", binary, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(unsigned)));
  const assertion = `${unsigned}.${b64url(sig)}`;
  const tokenRes = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }) });
  const tokenData = await tokenRes.json() as any;
  if (!tokenRes.ok || !tokenData.access_token) throw new Error("Could not obtain Firebase service token");
  cachedAdminToken = { token: tokenData.access_token, expiresAt: Date.now() + (tokenData.expires_in || 3600) * 1000 };
  return tokenData.access_token;
}

function dbUrl(env: Env, path: string): string {
  const base = env.FIREBASE_DATABASE_URL.replace(/\/$/, "");
  return `${base}/${path.replace(/^\//, "")}.json`;
}
async function dbGet<T>(env: Env, path: string, etag = false): Promise<DbResult<T | null>> {
  const token = await serviceToken(env);
  const res = await fetch(dbUrl(env, path) + (etag ? "?print=silent" : ""), { headers: { Authorization: `Bearer ${token}`, ...(etag ? { "X-Firebase-ETag": "true" } : {}) } });
  if (!res.ok) throw new Error(`Firebase read failed (${res.status})`);
  return { value: await res.json() as T | null, etag: res.headers.get("ETag") };
}
async function dbPut(env: Env, path: string, value: unknown): Promise<void> {
  const token = await serviceToken(env);
  const res = await fetch(dbUrl(env, path), { method: "PUT", headers: { Authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(value) });
  if (!res.ok) throw new Error(`Firebase write failed (${res.status})`);
}
async function dbPatch(env: Env, path: string, value: unknown): Promise<void> {
  const token = await serviceToken(env);
  const res = await fetch(dbUrl(env, path), { method: "PATCH", headers: { Authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(value) });
  if (!res.ok) throw new Error(`Firebase update failed (${res.status})`);
}
async function dbTryTransaction<T>(env: Env, path: string, mutate: (current: T | null) => T | null): Promise<{ value: T | null; committed: boolean }> {
  const token = await serviceToken(env);
  for (let attempt = 0; attempt < 6; attempt++) {
    const get = await fetch(dbUrl(env, path), { headers: { Authorization: `Bearer ${token}`, "X-Firebase-ETag": "true" } });
    if (!get.ok) throw new Error(`Firebase transaction read failed (${get.status})`);
    const current = await get.json() as T | null;
    const etag = get.headers.get("ETag");
    if (!etag) throw new Error("Firebase did not return an ETag");
    const next = mutate(current);
    if (next === null) return { value: current, committed: false };
    const put = await fetch(dbUrl(env, path), { method: "PUT", headers: { Authorization: `Bearer ${token}`, "content-type": "application/json", "if-match": etag }, body: JSON.stringify(next) });
    if (put.status === 412) continue;
    if (!put.ok) throw new Error(`Firebase transaction write failed (${put.status})`);
    return { value: next, committed: true };
  }
  throw new Error("Database is busy; retry the request");
}
async function dbTransaction<T>(env: Env, path: string, mutate: (current: T | null) => T | null): Promise<T | null> {
  return (await dbTryTransaction(env, path, mutate)).value;
}

async function firebaseAuthLookup(env: Env, idToken: string): Promise<{ uid: string; email?: string }> {
  const res = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(env.FIREBASE_API_KEY)}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ idToken }) });
  const data = await res.json() as any;
  const user = data.users?.[0];
  if (!res.ok || !user?.localId) throw new Error("Invalid or expired login token");
  return { uid: user.localId, email: user.email };
}
async function auth(request: Request, env: Env): Promise<{ uid: string; email?: string }> {
  const value = request.headers.get("Authorization") || "";
  if (!value.startsWith("Bearer ")) throw new Error("Authorization token required");
  return firebaseAuthLookup(env, value.slice(7));
}
async function isAdmin(request: Request, env: Env, uid: string): Promise<boolean> {
  const user = await dbGet<Json>(env, `users/${uid}`);
  return adminSet(env).has(uid) || user.value?.role === "admin";
}
async function adminAuth(request: Request, env: Env): Promise<{ uid: string; email?: string }> {
  const u = await auth(request, env);
  if (!await isAdmin(request, env, u.uid)) throw new Error("Admin permission required");
  return u;
}
async function audit(env: Env, uid: string, action: string, detail: Json = {}) {
  const id = crypto.randomUUID();
  await dbPut(env, `audit/${id}`, { uid, action, detail, createdAt: Date.now() });
}

async function handle(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/$/, "") || "/";
  if (request.method === "OPTIONS") return new Response(null, { status: 204 });
  if (request.method === "GET" && path === "/health") return json({ ok: true, service: "MENEX KEY API", version: "1.0.0" });

  if (request.method === "POST" && path === "/auth/register") {
    const b = await body(request);
    if (!requiredString(b.email, 254) || !requiredString(b.password, 128) || b.password.length < 8 || !requiredString(b.username, 32) || !requiredString(b.referenceCode, 64)) return fail("Email, kullanıcı adı, en az 8 karakterli şifre ve referans kodu gerekli.");
    const refCode = b.referenceCode.trim().toUpperCase();
    const refResult = await dbTryTransaction<Json>(env, `references/${refCode}`, cur => cur && cur.active === true && Number(cur.used || 0) < Number(cur.maxUses || 0) ? { ...cur, used: Number(cur.used || 0) + 1 } : null);
    if (!refResult.committed) return fail("Referans kodu geçersiz veya kullanım sınırına ulaşmış.", 403);
    const signup = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${encodeURIComponent(env.FIREBASE_API_KEY)}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: b.email.trim(), password: b.password, returnSecureToken: true }) });
    const authData = await signup.json() as any;
    if (!signup.ok || !authData.localId) {
      await dbTransaction<Json>(env, `references/${refCode}`, cur => cur ? { ...cur, used: Math.max(0, Number(cur.used || 0) - 1) } : null);
      return fail(authData.error?.message || "Kayıt oluşturulamadı.", 400);
    }
    await dbPut(env, `users/${authData.localId}`, { username: b.username.trim(), email: b.email.trim(), balance: 0, role: "user", banned: false, referenceId: refCode, createdAt: Date.now() });
    return json({ ok: true, idToken: authData.idToken, refreshToken: authData.refreshToken, expiresIn: authData.expiresIn, uid: authData.localId });
  }

  if (request.method === "POST" && path === "/auth/login") {
    const b = await body(request);
    if (!requiredString(b.email, 254) || !requiredString(b.password, 128)) return fail("Email ve şifre gerekli.");
    const res = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${encodeURIComponent(env.FIREBASE_API_KEY)}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: b.email.trim(), password: b.password, returnSecureToken: true }) });
    const data = await res.json() as any;
    if (!res.ok || !data.localId) return fail("E-posta veya şifre hatalı.", 401);
    const user = await dbGet<Json>(env, `users/${data.localId}`);
    if (!user.value || user.value.banned) return fail("Hesap bulunamadı veya engellenmiş.", 403);
    return json({ ok: true, idToken: data.idToken, refreshToken: data.refreshToken, expiresIn: data.expiresIn, uid: data.localId, user: user.value });
  }

  if (request.method === "GET" && path === "/me") {
    const u = await auth(request, env); const user = await dbGet<Json>(env, `users/${u.uid}`);
    if (!user.value || user.value.banned) return fail("Hesap kullanılamıyor.", 403);
    return json({ ok: true, uid: u.uid, user: user.value, admin: await isAdmin(request, env, u.uid) });
  }

  if (request.method === "POST" && path === "/admin/references") {
    const a = await adminAuth(request, env); const b = await body(request);
    const code = requiredString(b.code, 64) ? b.code.trim().toUpperCase() : "";
    const maxUses = Number(b.maxUses);
    if (!code || !Number.isInteger(maxUses) || maxUses < 1 || maxUses > 100000) return fail("Kod ve geçerli maxUses gerekli.");
    const old = await dbGet<Json>(env, `references/${code}`);
    if (old.value) return fail("Bu referans kodu zaten var.", 409);
    await dbPut(env, `references/${code}`, { code, active: true, maxUses, used: 0, createdAt: Date.now(), createdBy: a.uid });
    await audit(env, a.uid, "reference.create", { code, maxUses });
    return json({ ok: true, code });
  }

  if (request.method === "POST" && path === "/admin/references/update") {
    const a = await adminAuth(request, env); const b = await body(request);
    if (!requiredString(b.code, 64)) return fail("Kod gerekli.");
    const code = b.code.trim().toUpperCase();
    const updated = await dbTransaction<Json>(env, `references/${code}`, cur => cur ? { ...cur, ...(typeof b.active === "boolean" ? { active: b.active } : {}), ...(Number.isInteger(b.maxUses) && b.maxUses >= Number(cur.used || 0) ? { maxUses: b.maxUses } : {}) } : null);
    if (!updated) return fail("Referans bulunamadı.", 404);
    await audit(env, a.uid, "reference.update", { code }); return json({ ok: true, reference: updated });
  }

  if (request.method === "POST" && path === "/admin/users/balance") {
    const a = await adminAuth(request, env); const b = await body(request);
    if (!requiredString(b.uid, 128) || !Number.isInteger(b.balance) || b.balance < 0) return fail("UID ve sıfır veya daha büyük tam sayı bakiye gerekli.");
    const updated = await dbTransaction<Json>(env, `users/${b.uid}`, cur => cur ? { ...cur, balance: b.balance } : null);
    if (!updated) return fail("Kullanıcı bulunamadı.", 404);
    await audit(env, a.uid, "user.balance", { targetUid: b.uid, balance: b.balance }); return json({ ok: true, balance: updated.balance });
  }

  if (request.method === "POST" && path === "/admin/users/ban") {
    const a = await adminAuth(request, env); const b = await body(request);
    if (!requiredString(b.uid, 128) || typeof b.banned !== "boolean") return fail("UID ve banned true/false gerekli.");
    const updated = await dbTransaction<Json>(env, `users/${b.uid}`, cur => cur ? { ...cur, banned: b.banned } : null);
    if (!updated) return fail("Kullanıcı bulunamadı.", 404);
    await audit(env, a.uid, "user.ban", { targetUid: b.uid, banned: b.banned }); return json({ ok: true, banned: updated.banned });
  }

  if (request.method === "POST" && path === "/keys/create") {
    const u = await auth(request, env); const b = await body(request);
    if (!requiredString(b.name, 64)) return fail("KEY adı gerekli.");
    const user = await dbGet<Json>(env, `users/${u.uid}`);
    if (!user.value || user.value.banned) return fail("Hesap kullanılamıyor.", 403);
    const admin = await isAdmin(request, env, u.uid);
    const durationDays = Number(b.durationDays); const limit = Number(b.limit ?? 1);
    if (!Number.isInteger(durationDays) || durationDays < 0 || durationDays > 36500 || !Number.isInteger(limit) || limit < 1 || limit > 20) return fail("Süre veya cihaz limiti geçersiz.");
    if (!admin) {
      const debit = await dbTryTransaction<Json>(env, `users/${u.uid}`, cur => cur && !cur.banned && Number(cur.balance || 0) >= 1 ? { ...cur, balance: Number(cur.balance || 0) - 1 } : null);
      if (!debit.committed) return fail("Yetersiz bakiye.", 402);
    }
    const key = makeKey(); const hash = await sha256(key); const now = Date.now();
    const record = { owner: u.uid, name: b.name.trim(), durationDays, createdAt: now, expiresAt: durationDays === 0 ? null : now + durationDays * 86400000, limit, hwids: {}, status: "active", note: requiredString(b.note, 300) ? b.note.trim() : "", keyPreview: key.slice(-8) };
    try { await dbPut(env, `keys/${hash}`, record); }
    catch (e) { if (!admin) await dbTransaction<Json>(env, `users/${u.uid}`, cur => cur ? { ...cur, balance: Number(cur.balance || 0) + 1 } : null); throw e; }
    await audit(env, u.uid, "key.create", { keyHash: hash, name: record.name });
    return json({ ok: true, key, details: { name: record.name, durationDays, expiresAt: record.expiresAt, limit } });
  }

  if (request.method === "POST" && path === "/admin/keys/revoke") {
    const a = await adminAuth(request, env); const b = await body(request);
    if (!requiredString(b.key, 160)) return fail("KEY gerekli.");
    const hash = await sha256(b.key.trim());
    const updated = await dbTransaction<Json>(env, `keys/${hash}`, cur => cur ? { ...cur, status: "revoked", revokedAt: Date.now(), revokedBy: a.uid } : null);
    if (!updated) return fail("KEY bulunamadı.", 404);
    await audit(env, a.uid, "key.revoke", { keyHash: hash }); return json({ ok: true });
  }

  if (request.method === "POST" && path === "/admin/keys/hwid-reset") {
    const a = await adminAuth(request, env); const b = await body(request);
    if (!requiredString(b.key, 160)) return fail("KEY gerekli.");
    const hash = await sha256(b.key.trim());
    const updated = await dbTransaction<Json>(env, `keys/${hash}`, cur => cur ? { ...cur, hwids: {}, hwidResetAt: Date.now(), hwidResetBy: a.uid } : null);
    if (!updated) return fail("KEY bulunamadı.", 404);
    await audit(env, a.uid, "key.hwid_reset", { keyHash: hash }); return json({ ok: true });
  }

  if (request.method === "POST" && path === "/connect") {
    const b = await body(request);
    if (!requiredString(b.key, 160) || !requiredString(b.deviceId, 128) || !requiredString(b.appId, 128)) return fail("KEY, deviceId ve appId gerekli.");
    if (b.appId !== env.APP_ID) return fail("Uygulama kimliği geçersiz.", 403);
    if (!/^[a-fA-F0-9-]{16,128}$/.test(b.deviceId)) return fail("Cihaz kimliği biçimi geçersiz.");
    const hash = await sha256(b.key.trim());
    const keyResult = await dbTryTransaction<Json>(env, `keys/${hash}`, cur => {
      if (!cur || cur.status !== "active" || (cur.expiresAt && Number(cur.expiresAt) <= Date.now())) return null;
      const hwids = cur.hwids && typeof cur.hwids === "object" ? cur.hwids : {};
      if (!hwids[b.deviceId] && Object.keys(hwids).length >= Number(cur.limit || 1)) return null;
      return { ...cur, hwids: { ...hwids, [b.deviceId]: { firstSeenAt: hwids[b.deviceId]?.firstSeenAt || Date.now(), lastSeenAt: Date.now() } } };
    });
    const key = keyResult.value;
    if (!keyResult.committed || !key || key.status !== "active" || (key.expiresAt && Number(key.expiresAt) <= Date.now())) return fail("KEY geçersiz, süresi dolmuş veya cihaz limiti dolu.", 403);
    const session = crypto.randomUUID();
    await dbPut(env, `sessions/${await sha256(session)}`, { keyHash: hash, deviceId: b.deviceId, createdAt: Date.now(), expiresAt: Date.now() + 5 * 60_000 });
    return json({ ok: true, authorized: true, sessionToken: session, expiresIn: 300, keyName: key.name, expiresAt: key.expiresAt ?? null });
  }

  return fail("Endpoint bulunamadı.", 404);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const headers = cors(request, env);
    try {
      if (request.method === "OPTIONS") return withCors(new Response(null, { status: 204 }), headers);
      const response = await handle(request, env);
      return withCors(response, headers);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unexpected server error";
      return withCors(fail(message, 500), headers);
    }
  }
};

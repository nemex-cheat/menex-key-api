interface Env {
  FIREBASE_DATABASE_URL: string;
  FIREBASE_PROJECT_ID: string;
  FIREBASE_SERVICE_ACCOUNT_JSON: string;
  ALLOWED_ORIGIN: string;
  SESSION_SIGNING_PRIVATE_KEY_PEM: string;
  SESSION_PUBLIC_KEY_PEM: string;
  REFERENCE_ADMIN_SECRET: string;
  ADMIN_BOOTSTRAP_SECRET: string;
}

type SA = { client_email: string; private_key: string; token_uri?: string };
type User = {
  username: string; usernameLower: string; passwordHash: string; salt: string;
  balance: number; role: "user" | "admin"; banned: boolean; createdAt: number;
  referenceCode?: string;
};
type KeyRecord = {
  name: string; active: boolean; status: string; expiresAt: number | null;
  durationDays: number; limit: number; devices: string[]; hwids?: string[];
  owner: string; note: string; createdAt: number;
};

const te = new TextEncoder();

const json = (data: unknown, status = 200, origin = "*") =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "access-control-allow-origin": origin,
      "vary": "Origin",
      "access-control-allow-methods": "GET,POST,OPTIONS",
      "access-control-allow-headers": "content-type,authorization,x-reference-admin-secret"
    }
  });

const b64u = (v: Uint8Array | string) => {
  const a = typeof v === "string" ? te.encode(v) : v;
  let s = "";
  for (const b of a) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};

const unb64u = (s: string) => {
  const x = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(x, c => c.charCodeAt(0));
};

async function hash(v: string) {
  const d = await crypto.subtle.digest("SHA-256", te.encode(v));
  return [...new Uint8Array(d)].map(x => x.toString(16).padStart(2, "0")).join("");
}

function pemToBytes(input: string, label: string): Uint8Array {
  if (typeof input !== "string" || !input.trim()) {
    throw new Error(label + " Worker Secret bulunamadı veya boş.");
  }

  // Accept standard PEM, PEM with literal escaped newlines, or raw base64 DER.
  const normalized = input.trim().replace(/\\n/g, "\n").replace(/\r/g, "");
  const begin = "-----BEGIN " + label + "-----";
  const finish = "-----END " + label + "-----";

  let base64: string;
  if (normalized.includes(begin) && normalized.includes(finish)) {
    base64 = normalized
      .replace(begin, "")
      .replace(finish, "")
      .replace(/\s/g, "");
  } else {
    // Raw base64 is also accepted, so users do not need to paste PEM headers.
    base64 = normalized.replace(/\s/g, "");
  }

  if (!base64 || !/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) {
    throw new Error(label + " anahtarının içeriği geçersiz. PEM'in tamamını veya yalnızca Base64 DER içeriğini girin.");
  }

  try {
    const binary = atob(base64);
    return Uint8Array.from(binary, c => c.charCodeAt(0));
  } catch {
    throw new Error(label + " anahtarı Base64 olarak çözülemedi.");
  }
}
function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function importSessionPrivateKey(env: Env): Promise<CryptoKey> {
  const der = toArrayBuffer(pemToBytes(env.SESSION_SIGNING_PRIVATE_KEY_PEM, "PRIVATE KEY"));
  return crypto.subtle.importKey(
    "pkcs8", der, { name: "Ed25519" }, false, ["sign"]
  );
}

async function importSessionPublicKey(env: Env): Promise<CryptoKey> {
  const der = toArrayBuffer(pemToBytes(env.SESSION_PUBLIC_KEY_PEM, "PUBLIC KEY"));
  return crypto.subtle.importKey(
    "spki", der, { name: "Ed25519" }, false, ["verify"]
  );
}

async function makeToken(env: Env, uid: string) {
  const payload = b64u(JSON.stringify({ uid, exp: Date.now() + 30 * 60 * 1000 }));
  const key = await importSessionPrivateKey(env);
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, key, te.encode(payload))
  );
  return payload + "." + b64u(signature);
}

async function verifyToken(env: Env, req: Request) {
  const raw = req.headers.get("authorization") || "";
  const token = raw.startsWith("Bearer ") ? raw.slice(7) : "";
  const [payload, signature, extra] = token.split(".");
  if (!payload || !signature || extra !== undefined) {
    throw new Error("Oturum bulunamadı. Yeniden giriş yap.");
  }

  let data: any;
  try {
    data = JSON.parse(new TextDecoder().decode(unb64u(payload)));
  } catch {
    throw new Error("Oturum bozuk.");
  }
  if (!data.uid || !Number.isFinite(data.exp) || data.exp < Date.now()) {
    throw new Error("Oturum süresi dolmuş.");
  }

  let valid = false;
  try {
    const key = await importSessionPublicKey(env);
    valid = await crypto.subtle.verify(
      { name: "Ed25519" }, key, unb64u(signature), te.encode(payload)
    );
  } catch {
    throw new Error("Oturum imza anahtarı Worker ortamında eksik veya hatalı.");
  }
  if (!valid) throw new Error("Oturum geçersiz. Yeniden giriş yap.");
  return String(data.uid);
}

async function passwordHash(password: string, salt: string) {
  const key = await crypto.subtle.importKey("raw", te.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: te.encode(salt), iterations: 100000, hash: "SHA-256" },
    key,
    256
  );
  return b64u(new Uint8Array(bits));
}

let cachedGoogleToken = "";
let cachedGoogleUntil = 0;

async function googleToken(env: Env) {
  if (cachedGoogleToken && Date.now() < cachedGoogleUntil - 60000) return cachedGoogleToken;

  if (!env.FIREBASE_SERVICE_ACCOUNT_JSON) throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON Secret eksik.");
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON) as SA;
  if (!sa.client_email || !sa.private_key) throw new Error("Firebase service account JSON eksik veya hatalı.");

  const now = Math.floor(Date.now() / 1000);
  const head = b64u(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = b64u(JSON.stringify({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email",
    aud: sa.token_uri || "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  }));

  const unsigned = head + "." + claim;
  const pem = sa.private_key.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g, "");
  const bin = atob(pem);
  const der = Uint8Array.from(bin, c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey(
    "pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, te.encode(unsigned)));
  const assertion = unsigned + "." + b64u(sig);
  const uri = sa.token_uri || "https://oauth2.googleapis.com/token";

  const r = await fetch(uri, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });
  const d: any = await r.json();
  if (!r.ok || !d.access_token) throw new Error("Google OAuth başarısız: " + (d.error || r.status));

  cachedGoogleToken = d.access_token;
  cachedGoogleUntil = Date.now() + (Number(d.expires_in) || 3600) * 1000;
  return cachedGoogleToken;
}

async function fb(env: Env, path: string, init: RequestInit = {}) {
  const token = await googleToken(env);
  const root = env.FIREBASE_DATABASE_URL.replace(/\/+$/, "");
  return fetch(root + "/" + path.split("/").map(encodeURIComponent).join("/") + ".json", {
    ...init,
    headers: {
      ...(init.headers || {}),
      authorization: "Bearer " + token,
      "content-type": "application/json"
    }
  });
}

async function get<T>(env: Env, path: string): Promise<T | null> {
  const r = await fb(env, path);
  if (!r.ok) throw new Error("Firebase okuma hatası " + r.status);
  return await r.json() as T | null;
}

async function getWithEtag<T>(env: Env, path: string): Promise<{ value: T | null; etag: string | null }> {
  const r = await fb(env, path, { headers: { "X-Firebase-ETag": "true" } });
  if (!r.ok) throw new Error("Firebase ETag okuma hatası " + r.status);
  return { value: await r.json() as T | null, etag: r.headers.get("ETag") };
}

async function put(env: Env, path: string, value: unknown) {
  const r = await fb(env, path, { method: "PUT", body: JSON.stringify(value) });
  if (!r.ok) throw new Error("Firebase yazma hatası " + r.status);
  return r;
}

async function patch(env: Env, path: string, value: unknown) {
  const r = await fb(env, path, { method: "PATCH", body: JSON.stringify(value) });
  if (!r.ok) throw new Error("Firebase güncelleme hatası " + r.status);
  return r;
}

function originFor(req: Request, env: Env) {
  const o = req.headers.get("Origin") || "";
  if (!o) return "*";
  const allowed = String(env.ALLOWED_ORIGIN || "")
    .split(",")
    .map(x => x.trim().replace(/\/$/, ""))
    .filter(Boolean);
  return allowed.includes(o.replace(/\/$/, "")) ? o : "";
}

async function body(req: Request) {
  return await req.json().catch(() => null) as any;
}

function fail(message: string, status = 400, origin = "*") {
  return json({ ok: false, error: message }, status, origin);
}

async function currentUser(env: Env, req: Request) {
  const uid = await verifyToken(env, req);
  const user = await get<User>(env, "users/" + uid);
  if (!user || user.banned) throw new Error("Hesap bulunamadı veya engellenmiş.");
  return { uid, user };
}

async function requireAdmin(env: Env, req: Request) {
  const x = await currentUser(env, req);
  if (x.user.role !== "admin") throw new Error("Bu işlem için yönetici yetkisi gerekli.");
  return x;
}

async function handle(req: Request, env: Env): Promise<Response> {
  const origin = originFor(req, env);
  if (req.headers.has("Origin") && !origin) return fail("Origin izinli değil.", 403, "");
  if (req.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "access-control-allow-origin": origin,
        "access-control-allow-methods": "GET,POST,OPTIONS",
        "access-control-allow-headers": "content-type,authorization,x-reference-admin-secret",
        "access-control-max-age": "86400",
        "vary": "Origin"
      }
    });
  }

  const u = new URL(req.url);
  const p = u.pathname.replace(/\/+$/, "") || "/";

  if (p === "/health" && req.method === "GET") {
    const privateValue = typeof env.SESSION_SIGNING_PRIVATE_KEY_PEM === "string" ? env.SESSION_SIGNING_PRIVATE_KEY_PEM.trim() : "";
    const publicValue = typeof env.SESSION_PUBLIC_KEY_PEM === "string" ? env.SESSION_PUBLIC_KEY_PEM.trim() : "";
    let sessionKeyPairValid = false;
    if (privateValue && publicValue) {
      try {
        const privateKey = await importSessionPrivateKey(env);
        const publicKey = await importSessionPublicKey(env);
        const probe = te.encode("MENEX-KEY-SESSION-KEY-PAIR-CHECK");
        const signature = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, probe);
        sessionKeyPairValid = await crypto.subtle.verify({ name: "Ed25519" }, publicKey, signature, probe);
      } catch {
        sessionKeyPairValid = false;
      }
    }
    return json({
      ok: true,
      service: "MENEX KEY API",
      version: "8.1.0",
      sessionSigningKeyLoaded: privateValue.length > 0,
      sessionSigningKeyLength: privateValue.length,
      sessionSigningKeyHasPemHeader: privateValue.replace(/\\n/g, "\n").includes("-----BEGIN PRIVATE KEY-----"),
      sessionVerificationKeyLoaded: publicValue.length > 0,
      sessionVerificationKeyLength: publicValue.length,
      sessionVerificationKeyHasPemHeader: publicValue.replace(/\\n/g, "\n").includes("-----BEGIN PUBLIC KEY-----"),
      sessionKeyPairValid
    }, 200, origin);
  }

  if (p === "/connect") return await connect(req, env, origin);

  if (req.method !== "POST" && p !== "/me") return fail("POST gerekli.", 405, origin);

  if (p === "/auth/register") {
    const b = await body(req);
    const username = String(b?.username || "").trim();
    const lower = username.toLowerCase();
    const password = String(b?.password || "");
    const ref = String(b?.referenceCode || "").trim();

    if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) return fail("Kullanıcı adı 3-24 karakter olmalı; harf, rakam ve _ kullan.", 400, origin);
    if (password.length < 8 || password.length > 128) return fail("Şifre en az 8 karakter olmalı.", 400, origin);
    if (!ref) return fail("Referans kodu gerekli.", 400, origin);

    const refHash = await hash(ref.toUpperCase());
    const reference = await get<any>(env, "references/" + refHash);
    if (!reference || reference.active === false || Number(reference.uses || 0) >= Number(reference.maxUses || 1)) {
      return fail("Referans kodu geçersiz veya kullanım sınırına ulaşmış.", 400, origin);
    }

    const usernameHash = await hash(lower);
    const indexPath = "usernames/" + usernameHash;
    const index = await getWithEtag<string>(env, indexPath);
    if (index.value) {
      const indexedUser = await get<User>(env, "users/" + index.value);
      if (indexedUser) return fail("Bu kullanıcı adı zaten kullanılıyor.", 409, origin);

      // Sahipsiz indeks kaydını yalnızca okuduğumuz ETag hâlâ geçerliyse temizle.
      if (!index.etag) return fail("Kullanıcı adı kaydı güvenli biçimde kontrol edilemedi.", 502, origin);
      const cleanup = await fb(env, indexPath, {
        method: "DELETE",
        headers: { "if-match": index.etag }
      });
      if (cleanup.status === 412) return fail("Kullanıcı adı kaydı aynı anda değişti. Tekrar dene.", 409, origin);
      if (!cleanup.ok) return fail("Eski kullanıcı adı kaydı temizlenemedi.", 502, origin);
    }

    const uid = crypto.randomUUID();
    const salt = b64u(crypto.getRandomValues(new Uint8Array(16)));
    const user: User = {
      username, usernameLower: lower, passwordHash: await passwordHash(password, salt),
      salt, balance: 0, role: "user", banned: false, createdAt: Date.now(), referenceCode: refHash
    };

    const claim = await fb(env, indexPath, {
      method: "PUT",
      headers: { "if-match": "null" },
      body: JSON.stringify(uid)
    });
    if (claim.status === 412) return fail("Bu kullanıcı adı zaten kullanılıyor.", 409, origin);
    if (!claim.ok) return fail("Kullanıcı adı kaydedilemedi.", 502, origin);

    try {
      await put(env, "users/" + uid, user);
      await patch(env, "references/" + refHash, { uses: Number(reference.uses || 0) + 1 });
    } catch (e) {
      // Rollback only our own claim; never delete a newer registration's index.
      const claimed = await getWithEtag<string>(env, indexPath);
      if (claimed.value === uid && claimed.etag) {
        await fb(env, indexPath, { method: "DELETE", headers: { "if-match": claimed.etag } });
      }
      throw e;
    }

    return json({ ok: true, token: await makeToken(env, uid) }, 201, origin);
  }

  if (p === "/auth/login") {
    const b = await body(req);
    const username = String(b?.username || "").trim().toLowerCase();
    const password = String(b?.password || "");
    const uid = await get<string>(env, "usernames/" + await hash(username));
    if (!uid) return fail("Kullanıcı adı veya şifre hatalı.", 401, origin);

    const user = await get<User>(env, "users/" + uid);
    if (!user || user.banned) return fail("Hesap bulunamadı veya engellenmiş.", 403, origin);

    const check = await passwordHash(password, user.salt);
    if (check !== user.passwordHash) return fail("Kullanıcı adı veya şifre hatalı.", 401, origin);
    return json({ ok: true, token: await makeToken(env, uid) }, 200, origin);
  }

  if (p === "/auth/logout") return json({ ok: true }, 200, origin);

  if (p === "/me") {
    try {
      const x = await currentUser(env, req);
      return json({
        ok: true, uid: x.uid,
        user: { username: x.user.username, balance: x.user.balance, role: x.user.role },
        admin: x.user.role === "admin"
      }, 200, origin);
    } catch (e) {
      return fail((e as Error).message, 401, origin);
    }
  }

  if (p === "/admin/bootstrap") {
    const b = await body(req);
    if (!env.ADMIN_BOOTSTRAP_SECRET || String(b?.setupSecret || "") !== env.ADMIN_BOOTSTRAP_SECRET) {
      return fail("Kurulum anahtarı geçersiz.", 403, origin);
    }

    const all = await get<Record<string, User>>(env, "users") || {};
    if (Object.values(all).some(x => x.role === "admin")) {
      return fail("Yönetici zaten oluşturulmuş. Bu uç nokta kapalı.", 409, origin);
    }

    const username = String(b?.username || "").trim();
    const password = String(b?.password || "");
    if (!/^[a-zA-Z0-9_]{3,24}$/.test(username) || password.length < 12) {
      return fail("Yönetici kullanıcı adı geçersiz veya şifre 12 karakterden kısa.", 400, origin);
    }

    const lower = username.toLowerCase();
    const nameHash = await hash(lower);
    if (await get(env, "usernames/" + nameHash)) return fail("Kullanıcı adı kullanımda.", 409, origin);

    const uid = crypto.randomUUID();
    const salt = b64u(crypto.getRandomValues(new Uint8Array(16)));
    const user: User = {
      username, usernameLower: lower, passwordHash: await passwordHash(password, salt),
      salt, balance: 100000000, role: "admin", banned: false, createdAt: Date.now()
    };

    await put(env, "usernames/" + nameHash, uid);
    await put(env, "users/" + uid, user);
    return json({ ok: true, message: "İlk yönetici oluşturuldu. ADMIN_BOOTSTRAP_SECRET değerini Cloudflare'den silin." }, 201, origin);
  }

  if (p === "/admin/references") {
    const supplied = req.headers.get("x-reference-admin-secret") || "";
    if (!env.REFERENCE_ADMIN_SECRET || supplied !== env.REFERENCE_ADMIN_SECRET) {
      return fail("Referans yönetim anahtarı geçersiz.", 403, origin);
    }

    const b = await body(req);
    const code = String(b?.code || "").trim().toUpperCase();
    const maxUses = Math.max(1, Math.min(10000, Number(b?.maxUses) || 1));
    if (!/^[A-Z0-9_-]{4,64}$/.test(code)) return fail("Referans kodu 4-64 karakter olmalı.", 400, origin);

    const h = await hash(code);
    if (await get(env, "references/" + h)) return fail("Bu referans kodu zaten var.", 409, origin);

    await put(env, "references/" + h, {
      active: true, uses: 0, maxUses, createdAt: Date.now(), createdBy: "reference-admin-secret"
    });
    return json({ ok: true, message: "Referans kodu oluşturuldu.", code }, 201, origin);
  }

  if (p === "/admin/users/balance") {
    await requireAdmin(env, req);
    const b = await body(req);
    const uid = String(b?.uid || "");
    const balance = Number(b?.balance);
    if (!uid || !Number.isFinite(balance) || balance < 0 || balance > 1e9) return fail("UID veya bakiye geçersiz.", 400, origin);
    const user = await get<User>(env, "users/" + uid);
    if (!user) return fail("Kullanıcı bulunamadı.", 404, origin);
    await patch(env, "users/" + uid, { balance });
    return json({ ok: true }, 200, origin);
  }

  if (p === "/admin/users/ban") {
    await requireAdmin(env, req);
    const b = await body(req);
    const uid = String(b?.uid || "");
    const user = await get<User>(env, "users/" + uid);
    if (!user) return fail("Kullanıcı bulunamadı.", 404, origin);
    await patch(env, "users/" + uid, { banned: !!b?.banned });
    return json({ ok: true }, 200, origin);
  }

  if (p === "/keys/create") {
    const x = await currentUser(env, req);
    const b = await body(req);
    const days = Number(b?.durationDays);
    const limit = Number(b?.limit);

    if (!Number.isInteger(days) || days < 0 || days > 3650 || !Number.isInteger(limit) || limit < 1 || limit > 20) {
      return fail("Süre veya cihaz limiti geçersiz.", 400, origin);
    }

    const cost = days === 0 ? 30 : Math.max(1, Math.ceil(days / 7)) * 2;
    if (x.user.role !== "admin" && x.user.balance < cost) {
      return fail("Yetersiz bakiye. Gerekli kredi: " + cost, 400, origin);
    }

    const key = "MNX-" + crypto.randomUUID().replace(/-/g, "").toUpperCase();
    const keyHash = await hash(key);
    const record: KeyRecord = {
      name: String(b?.name || "MENEX KEY").slice(0, 64),
      active: true, status: "active",
      expiresAt: days === 0 ? null : Date.now() + days * 86400000,
      durationDays: days, limit, devices: [], owner: x.uid,
      note: String(b?.note || "").slice(0, 300), createdAt: Date.now()
    };

    await put(env, "keys/" + keyHash, record);
    if (x.user.role !== "admin") await patch(env, "users/" + x.uid, { balance: x.user.balance - cost });

    return json({
      ok: true, key, cost,
      balance: x.user.role === "admin" ? x.user.balance : x.user.balance - cost
    }, 201, origin);
  }

  if (p === "/admin/keys/revoke" || p === "/admin/keys/hwid-reset") {
    await requireAdmin(env, req);
    const b = await body(req);
    const key = String(b?.key || "").trim();
    if (!key) return fail("KEY gerekli.", 400, origin);

    const path = "keys/" + await hash(key);
    const record = await get<any>(env, path);
    if (!record) return fail("KEY bulunamadı.", 404, origin);

    if (p.endsWith("revoke")) await patch(env, path, { active: false, status: "revoked" });
    else await patch(env, path, { devices: [], hwids: [] });
    return json({ ok: true }, 200, origin);
  }

  return fail("Endpoint bulunamadı.", 404, origin);
}

async function connect(req: Request, env: Env, origin: string) {
  if (req.method !== "POST") return fail("POST gerekli.", 405, origin);
  const b = await body(req);
  const key = String(b?.key || "").trim();
  const deviceId = String(b?.deviceId || "").trim();

  if (key.length < 8 || key.length > 256 || !/^[a-zA-Z0-9._:-]{8,128}$/.test(deviceId)) {
    return json({ ok: false, authorized: false, error: "KEY veya cihaz kimliği geçersiz." }, 400, origin);
  }

  const path = "keys/" + await hash(key);
  const r = await fb(env, path, { headers: { "X-Firebase-ETag": "true" } });
  if (!r.ok) return fail("Veritabanı sorgusu başarısız.", 502, origin);

  const rec = await r.json() as KeyRecord | null;
  const etag = r.headers.get("ETag");
  if (!rec) return json({ ok: true, authorized: false, error: "KEY bulunamadı." }, 200, origin);
  if (!(rec.active === true || rec.status === "active")) return json({ ok: true, authorized: false, error: "KEY aktif değil." }, 200, origin);
  if (rec.expiresAt && Date.now() > rec.expiresAt) return json({ ok: true, authorized: false, error: "KEY süresi dolmuş." }, 200, origin);

  const devices = Array.isArray(rec.devices) ? rec.devices : (Array.isArray(rec.hwids) ? rec.hwids : []);
  const limit = Math.max(1, Math.min(Number(rec.limit) || 1, 100));
  if (!devices.includes(deviceId) && devices.length >= limit) {
    return json({ ok: true, authorized: false, error: "Cihaz limiti dolmuş." }, 200, origin);
  }

  if (!devices.includes(deviceId)) {
    if (!etag) return fail("ETag alınamadı.", 502, origin);
    const wr = await fb(env, path, {
      method: "PUT",
      headers: { "if-match": etag },
      body: JSON.stringify({ ...rec, devices: [...devices, deviceId] })
    });
    if (wr.status === 412) return fail("Cihaz kaydı çakıştı, tekrar dene.", 409, origin);
    if (!wr.ok) return fail("Cihaz kaydedilemedi.", 502, origin);
  }

  return json({ ok: true, authorized: true, message: "KEY doğrulandı.", expiresAt: rec.expiresAt ?? null }, 200, origin);
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    try {
      return await handle(req, env);
    } catch (e) {
      return fail(e instanceof Error ? e.message : "Sunucu hatası.", 500, originFor(req, env) || "*");
    }
  }
};

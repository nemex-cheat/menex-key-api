interface Env {
  FIREBASE_DATABASE_URL: string;
  FIREBASE_PROJECT_ID: string;
  FIREBASE_SERVICE_ACCOUNT_JSON: string;
  ALLOWED_ORIGIN: string;
}

type ServiceAccount = {
  client_email: string;
  private_key: string;
  token_uri?: string;
};

type KeyRecord = {
  status?: string;
  active?: boolean;
  expiresAt?: number | null;
  durationDays?: number;
  limit?: number;
  hwids?: string[];
  devices?: string[];
  owner?: string;
  note?: string;
};

const enc = new TextEncoder();

function json(data: unknown, status = 200, origin = "*") {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": origin,
      "access-control-allow-methods": "GET,POST,OPTIONS",
      "access-control-allow-headers": "content-type",
      "cache-control": "no-store"
    }
  });
}

function b64url(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? enc.encode(input) : input;
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const body = pem.replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "").replace(/\s/g, "");
  const raw = atob(body);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes.buffer;
}

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(value));
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
}

async function googleAccessToken(env: Env): Promise<string> {
  const account = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON) as ServiceAccount;
  if (!account.client_email || !account.private_key) throw new Error("Service account JSON eksik.");
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = b64url(JSON.stringify({
    iss: account.client_email,
    scope: "https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email",
    aud: account.token_uri || "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  }));
  const unsigned = `${header}.${claim}`;
  const key = await crypto.subtle.importKey(
    "pkcs8", pemToArrayBuffer(account.private_key),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(unsigned)));
  const assertion = `${unsigned}.${b64url(signature)}`;
  const tokenUrl = account.token_uri || "https://oauth2.googleapis.com/token";
  const response = await fetch(tokenUrl, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });
  const data = await response.json() as { access_token?: string; error?: string };
  if (!response.ok || !data.access_token) throw new Error(`Google token alınamadı: ${data.error || response.status}`);
  return data.access_token;
}

async function firebaseRequest(env: Env, path: string, token: string, init: RequestInit = {}) {
  const root = env.FIREBASE_DATABASE_URL.replace(/\/+$/, "");
  const safePath = path.split("/").map(encodeURIComponent).join("/");
  return fetch(`${root}/${safePath}.json`, {
    ...init,
    headers: {
      ...(init.headers || {}),
      authorization: `Bearer ${token}`,
      "content-type": "application/json"
    }
  });
}

function allowedOrigin(request: Request, env: Env): string {
  const origin = request.headers.get("Origin") || "";
  if (env.ALLOWED_ORIGIN === "*" || origin === env.ALLOWED_ORIGIN) return env.ALLOWED_ORIGIN === "*" ? "*" : origin;
  return "";
}

async function handleConnect(request: Request, env: Env, origin: string) {
  if (request.method !== "POST") return json({ ok: false, error: "POST gerekli." }, 405, origin);
  const body = await request.json().catch(() => null) as { key?: string; deviceId?: string } | null;
  const key = body?.key?.trim();
  const deviceId = body?.deviceId?.trim();
  if (!key || key.length < 8 || key.length > 256) return json({ ok: false, authorized: false, error: "KEY formatı geçersiz." }, 400, origin);
  if (!deviceId || !/^[a-zA-Z0-9._:-]{8,128}$/.test(deviceId)) return json({ ok: false, authorized: false, error: "Cihaz kimliği geçersiz." }, 400, origin);

  const token = await googleAccessToken(env);
  const keyHash = await sha256(key);
  const response = await firebaseRequest(env, `keys/${keyHash}`, token, { headers: { "X-Firebase-ETag": "true" } });
  if (!response.ok) return json({ ok: false, authorized: false, error: "Veritabanı sorgusu başarısız." }, 502, origin);
  const record = await response.json() as KeyRecord | null;
  const etag = response.headers.get("ETag");
  if (!record) return json({ ok: true, authorized: false, error: "KEY bulunamadı." }, 200, origin);

  const active = record.active === true || record.status === "active";
  if (!active) return json({ ok: true, authorized: false, error: "KEY aktif değil." }, 200, origin);
  if (typeof record.expiresAt === "number" && record.expiresAt > 0 && Date.now() > record.expiresAt) {
    return json({ ok: true, authorized: false, error: "KEY süresi dolmuş." }, 200, origin);
  }

  const devices = Array.isArray(record.devices) ? record.devices : (Array.isArray(record.hwids) ? record.hwids : []);
  const limit = Math.max(1, Math.min(Number(record.limit || 1), 100));
  if (!devices.includes(deviceId) && devices.length >= limit) {
    return json({ ok: true, authorized: false, error: "Cihaz limiti dolmuş." }, 200, origin);
  }

  if (!devices.includes(deviceId)) {
    if (!etag) return json({ ok: false, authorized: false, error: "Güvenli cihaz kaydı için ETag alınamadı." }, 502, origin);
    const updated = { ...record, devices: [...devices, deviceId] };
    const write = await firebaseRequest(env, `keys/${keyHash}`, token, {
      method: "PUT",
      headers: { "if-match": etag },
      body: JSON.stringify(updated)
    });
    if (write.status === 412) return json({ ok: false, authorized: false, error: "Cihaz kaydı çakıştı, tekrar dene." }, 409, origin);
    if (!write.ok) return json({ ok: false, authorized: false, error: "Cihaz kaydedilemedi." }, 502, origin);
  }

  return json({ ok: true, authorized: true, message: "KEY doğrulandı.", expiresAt: record.expiresAt ?? null }, 200, origin);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const origin = allowedOrigin(request, env);
    if (request.method === "OPTIONS") {
      if (!origin) return new Response(null, { status: 403 });
      return new Response(null, { status: 204, headers: {
        "access-control-allow-origin": origin,
        "access-control-allow-methods": "GET,POST,OPTIONS",
        "access-control-allow-headers": "content-type",
        "access-control-max-age": "86400"
      }});
    }
    const url = new URL(request.url);
    if (!origin && request.headers.has("Origin")) return json({ ok: false, error: "Origin izinli değil." }, 403, "");
    try {
      if (url.pathname === "/health" && request.method === "GET") {
        return json({ ok: true, service: "MENEX KEY API", version: "6.0.0" }, 200, origin || "*");
      }
      if (url.pathname === "/connect") return await handleConnect(request, env, origin || "*");
      return json({ ok: false, error: "Endpoint bulunamadı." }, 404, origin || "*");
    } catch (error) {
      return json({ ok: false, error: error instanceof Error ? error.message : "Sunucu hatası." }, 500, origin || "*");
    }
  }
};

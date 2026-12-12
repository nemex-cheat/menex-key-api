export interface Env {
  FIREBASE_DATABASE_URL: string;
  FIREBASE_API_KEY: string;
  FIREBASE_PROJECT_ID: string;
  CONNECT_SECRET: string;
  ALLOWED_ORIGIN?: string;
}

type Obj = Record<string, any>;
const enc = new TextEncoder();
const json = (data: unknown, status = 200, headers: HeadersInit = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", ...headers } });
const fail = (message: string, status = 400) => json({ ok: false, error: message }, status);
const str = (v: unknown, max = 256): v is string => typeof v === "string" && v.trim().length > 0 && v.length <= max;
const hex = (b: Uint8Array) => [...b].map(x => x.toString(16).padStart(2, "0")).join("");
const randomHex = (n = 32) => hex(crypto.getRandomValues(new Uint8Array(n)));
async function sha256(s: string) { return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)))); }
function cors(req: Request, env: Env) {
  const h = new Headers({
    Vary: "Origin",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Authorization,Content-Type,X-MENEX-SECRET",
    "Access-Control-Max-Age": "86400"
  });
  const origin = req.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGIN || "").split(",").map(x => x.trim()).filter(Boolean);
  if (origin && (allowed.includes("*") || allowed.includes(origin))) {
    h.set("Access-Control-Allow-Origin", allowed.includes("*") ? "*" : origin);
  }
  return h;
}
function merge(res: Response, h: Headers) { const x = new Headers(res.headers); h.forEach((v,k)=>x.set(k,v)); return new Response(res.body,{status:res.status,statusText:res.statusText,headers:x}); }
async function readBody(req: Request): Promise<Obj> { try { const x=await req.json(); return x && typeof x === "object" ? x as Obj : {}; } catch { return {}; } }

function dbUrl(env:Env,path:string){return `${env.FIREBASE_DATABASE_URL.replace(/\/$/,"")}/${path.replace(/^\//,"")}.json`;}
async function dbGet<T>(env:Env,path:string):Promise<T|null>{const r=await fetch(dbUrl(env,path));if(!r.ok)throw new Error(`Firebase okuma hatası: ${r.status}`);return await r.json() as T|null;}
async function dbPut(env:Env,path:string,value:unknown){const r=await fetch(dbUrl(env,path),{method:"PUT",headers:{"content-type":"application/json"},body:JSON.stringify(value)});if(!r.ok)throw new Error(`Firebase yazma hatası: ${r.status}`);}
async function dbPatch(env:Env,path:string,value:unknown){const r=await fetch(dbUrl(env,path),{method:"PATCH",headers:{"content-type":"application/json"},body:JSON.stringify(value)});if(!r.ok)throw new Error(`Firebase güncelleme hatası: ${r.status}`);}
async function tx<T>(env:Env,path:string,mutate:(v:T|null)=>T|null):Promise<{value:T|null;committed:boolean}>{for(let i=0;i<8;i++){const g=await fetch(dbUrl(env,path),{headers:{"X-Firebase-ETag":"true"}});if(!g.ok)throw new Error(`Firebase transaction read ${g.status}`);const cur=await g.json() as T|null;const etag=g.headers.get("ETag");if(!etag)throw new Error("Firebase ETag alınamadı.");const next=mutate(cur);if(next===null)return{value:cur,committed:false};const p=await fetch(dbUrl(env,path),{method:"PUT",headers:{"content-type":"application/json","if-match":etag},body:JSON.stringify(next)});if(p.status===412)continue;if(!p.ok)throw new Error(`Firebase transaction write ${p.status}`);return{value:next,committed:true};}throw new Error("Veritabanı yoğun, tekrar dene.");}

async function passwordHash(password:string,salt:string){const material=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:enc.encode(salt),iterations:210000,hash:"SHA-256"},material,256);return hex(new Uint8Array(bits));}
function usernameKey(name:string){return name.normalize("NFKC").trim().toLowerCase();}
function keyString(v:unknown,max=160):v is string{return str(v,max);}
function makeKey(){return `MENEX-${randomHex(24).toUpperCase().match(/.{1,8}/g)!.join("-")}`;}
async function audit(env:Env,uid:string,action:string,detail:Obj={}){await dbPut(env,`audit/${crypto.randomUUID()}`,{uid,action,detail,createdAt:Date.now()});}

async function sessionUser(req:Request,env:Env):Promise<{uid:string;user:Obj}>{const h=req.headers.get("Authorization")||"";if(!h.startsWith("Bearer "))throw new Error("Oturum anahtarı gerekli.");const token=h.slice(7);const sid=await sha256(token);const s=await dbGet<Obj>(env,`sessions/${sid}`);if(!s||s.expiresAt<=Date.now())throw new Error("Oturum geçersiz veya süresi dolmuş.");const u=await dbGet<Obj>(env,`users/${s.uid}`);if(!u||u.banned)throw new Error("Hesap bulunamadı veya engellenmiş.");return{uid:s.uid,user:u};}
async function adminUser(req:Request,env:Env){const u=await sessionUser(req,env);if(u.user.role!=="admin")throw new Error("Yönetici yetkisi gerekli.");return u;}
async function handle(req:Request,env:Env):Promise<Response>{
 const url=new URL(req.url),path=url.pathname.replace(/\/$/,"")||"/";
 if(req.method==="OPTIONS")return new Response(null,{status:204});
 if(req.method==="GET"&&path==="/health")return json({ok:true,service:"MENEX KEY API",version:"3.1.0",auth:"username-password-realtime-db"});
 // The shared client secret is reserved for the native game connector only.
 // Browser panel routes use per-user sessions and must never embed CONNECT_SECRET.
 if(path==="/connect"){
   const supplied=req.headers.get("X-MENEX-SECRET")||"";
   if(!env.CONNECT_SECRET||supplied!==env.CONNECT_SECRET)return fail("Oyun bağlantı anahtarı geçersiz.",401);
 }

 if(req.method==="POST"&&path==="/auth/register"){
  const b=await readBody(req);const username=str(b.username,32)?b.username.trim():"";const password=str(b.password,128)?b.password:"";const ref=str(b.referenceCode,64)?b.referenceCode.trim().toUpperCase():"";
  if(!/^[\p{L}\p{N}_\.]{3,24}$/u.test(username))return fail("Kullanıcı adı 3-24 karakter olmalı; harf, rakam, _ ve . kullanılabilir.");
  if(password.length<8)return fail("Şifre en az 8 karakter olmalı.");if(!ref)return fail("Referans kodu gerekli.");
  const uname=usernameKey(username),unameHash=await sha256(uname);const refTx=await tx<Obj>(env,`references/${ref}`,c=>c&&c.active===true&&Number(c.used||0)<Number(c.maxUses||0)?{...c,used:Number(c.used||0)+1}:null);if(!refTx.committed)return fail("Referans kodu geçersiz veya kullanım limiti dolmuş.",403);
  const uid=crypto.randomUUID(),salt=randomHex(16),hash=await passwordHash(password,salt);
  const reserved=await tx<string>(env,`usernames/${unameHash}`,c=>c===null?uid:null);if(!reserved.committed){await tx<Obj>(env,`references/${ref}`,c=>c?{...c,used:Math.max(0,Number(c.used||0)-1)}:null);return fail("Bu kullanıcı adı zaten alınmış.",409);}
  try{await dbPut(env,`users/${uid}`,{username,usernameKey:uname,passwordHash:hash,passwordSalt:salt,balance:0,role:"user",banned:false,referenceCode:ref,createdAt:Date.now()});}
  catch(e){await dbPut(env,`usernames/${unameHash}`,null);await tx<Obj>(env,`references/${ref}`,c=>c?{...c,used:Math.max(0,Number(c.used||0)-1)}:null);throw e;}
  const session=randomHex(32),sessionHash=await sha256(session);await dbPut(env,`sessions/${sessionHash}`,{uid,createdAt:Date.now(),expiresAt:Date.now()+7*86400000});return json({ok:true,token:session,expiresIn:604800,uid,user:{username,balance:0,role:"user"}});
 }
 if(req.method==="POST"&&path==="/auth/login"){
  const b=await readBody(req);if(!str(b.username,32)||!str(b.password,128))return fail("Kullanıcı adı ve şifre gerekli.");const unameHash=await sha256(usernameKey(b.username));const uid=await dbGet<string>(env,`usernames/${unameHash}`);if(!uid)return fail("Kullanıcı adı veya şifre hatalı.",401);const user=await dbGet<Obj>(env,`users/${uid}`);if(!user||user.banned)return fail("Hesap bulunamadı veya engellenmiş.",403);const hash=await passwordHash(b.password,user.passwordSalt);if(hash!==user.passwordHash)return fail("Kullanıcı adı veya şifre hatalı.",401);const token=randomHex(32);await dbPut(env,`sessions/${await sha256(token)}`,{uid,createdAt:Date.now(),expiresAt:Date.now()+7*86400000});return json({ok:true,token,expiresIn:604800,uid,user:{username:user.username,balance:user.balance,role:user.role}});
 }
 if(req.method==="POST"&&path==="/auth/logout"){const h=req.headers.get("Authorization")||"";if(h.startsWith("Bearer "))await dbPut(env,`sessions/${await sha256(h.slice(7))}`,null);return json({ok:true});}
 if(req.method==="GET"&&path==="/me"){const u=await sessionUser(req,env);return json({ok:true,uid:u.uid,user:{username:u.user.username,balance:u.user.balance,role:u.user.role},admin:u.user.role==="admin"});}

 if(req.method==="POST"&&path==="/admin/references"){const a=await adminUser(req,env),b=await readBody(req);const code=str(b.code,64)?b.code.trim().toUpperCase():"",maxUses=Number(b.maxUses);if(!code||!Number.isInteger(maxUses)||maxUses<1||maxUses>100000)return fail("Kod ve geçerli maxUses gerekli.");const r=await tx<Obj>(env,`references/${code}`,c=>c===null?{code,active:true,maxUses,used:0,createdAt:Date.now(),createdBy:a.uid}:null);if(!r.committed)return fail("Referans kodu zaten var.",409);await audit(env,a.uid,"reference.create",{code,maxUses});return json({ok:true,reference:r.value});}
 if(req.method==="POST"&&path==="/admin/references/update"){const a=await adminUser(req,env),b=await readBody(req);if(!str(b.code,64))return fail("Kod gerekli.");const code=b.code.trim().toUpperCase();const r=await tx<Obj>(env,`references/${code}`,c=>c?{...c,...(typeof b.active==="boolean"?{active:b.active}:{}),...(Number.isInteger(b.maxUses)&&b.maxUses>=Number(c.used||0)?{maxUses:b.maxUses}:{})}:null);if(!r.value)return fail("Referans bulunamadı.",404);await audit(env,a.uid,"reference.update",{code});return json({ok:true,reference:r.value});}
 if(req.method==="POST"&&path==="/admin/users/balance"){const a=await adminUser(req,env),b=await readBody(req);if(!str(b.uid,64)||!Number.isInteger(b.balance)||b.balance<0)return fail("UID ve geçerli bakiye gerekli.");const r=await tx<Obj>(env,`users/${b.uid}`,c=>c?{...c,balance:b.balance}:null);if(!r.value)return fail("Kullanıcı bulunamadı.",404);await audit(env,a.uid,"user.balance",{targetUid:b.uid,balance:b.balance});return json({ok:true,balance:r.value.balance});}
 if(req.method==="POST"&&path==="/admin/users/ban"){const a=await adminUser(req,env),b=await readBody(req);if(!str(b.uid,64)||typeof b.banned!=="boolean")return fail("UID ve banned true/false gerekli.");const r=await tx<Obj>(env,`users/${b.uid}`,c=>c?{...c,banned:b.banned}:null);if(!r.value)return fail("Kullanıcı bulunamadı.",404);await audit(env,a.uid,"user.ban",{targetUid:b.uid,banned:b.banned});return json({ok:true,banned:r.value.banned});}
 if(req.method==="POST"&&path==="/keys/create"){const u=await sessionUser(req,env),b=await readBody(req);if(!str(b.name,64))return fail("KEY adı gerekli.");const admin=u.user.role==="admin",days=Number(b.durationDays),limit=Number(b.limit??1);if(!Number.isInteger(days)||days<0||days>36500||!Number.isInteger(limit)||limit<1||limit>20)return fail("Süre veya cihaz limiti geçersiz.");if(!admin){const debit=await tx<Obj>(env,`users/${u.uid}`,c=>c&&!c.banned&&Number(c.balance||0)>=1?{...c,balance:Number(c.balance||0)-1}:null);if(!debit.committed)return fail("Yetersiz bakiye.",402);}const key=makeKey(),hash=await sha256(key),now=Date.now(),record={owner:u.uid,name:b.name.trim(),durationDays:days,createdAt:now,expiresAt:days===0?null:now+days*86400000,limit,hwids:{},status:"active",note:str(b.note,300)?b.note.trim():"",keyPreview:key.slice(-8)};try{await dbPut(env,`keys/${hash}`,record);}catch(e){if(!admin)await tx<Obj>(env,`users/${u.uid}`,c=>c?{...c,balance:Number(c.balance||0)+1}:null);throw e;}await audit(env,u.uid,"key.create",{keyHash:hash,name:record.name});return json({ok:true,key,details:{name:record.name,durationDays:days,expiresAt:record.expiresAt,limit}});}
 if(req.method==="POST"&&path==="/admin/keys/revoke"){const a=await adminUser(req,env),b=await readBody(req);if(!keyString(b.key))return fail("KEY gerekli.");const hash=await sha256(b.key.trim());const r=await tx<Obj>(env,`keys/${hash}`,c=>c?{...c,status:"revoked",revokedAt:Date.now(),revokedBy:a.uid}:null);if(!r.value)return fail("KEY bulunamadı.",404);await audit(env,a.uid,"key.revoke",{keyHash:hash});return json({ok:true});}
 if(req.method==="POST"&&path==="/admin/keys/hwid-reset"){const a=await adminUser(req,env),b=await readBody(req);if(!keyString(b.key))return fail("KEY gerekli.");const hash=await sha256(b.key.trim());const r=await tx<Obj>(env,`keys/${hash}`,c=>c?{...c,hwids:{},hwidResetAt:Date.now(),hwidResetBy:a.uid}:null);if(!r.value)return fail("KEY bulunamadı.",404);await audit(env,a.uid,"key.hwid_reset",{keyHash:hash});return json({ok:true});}
 if(req.method==="POST"&&path==="/connect"){const b=await readBody(req);if(!keyString(b.key)||!str(b.deviceId,128))return fail("KEY ve deviceId gerekli.");if(!/^[a-fA-F0-9-]{16,128}$/.test(b.deviceId))return fail("Cihaz kimliği biçimi geçersiz.");const hash=await sha256(b.key.trim());const result=await tx<Obj>(env,`keys/${hash}`,c=>{if(!c||c.status!=="active"||(c.expiresAt&&Number(c.expiresAt)<=Date.now()))return null;const hwids=c.hwids&&typeof c.hwids==="object"?c.hwids:{};if(!hwids[b.deviceId]&&Object.keys(hwids).length>=Number(c.limit||1))return null;return{...c,hwids:{...hwids,[b.deviceId]:{firstSeenAt:hwids[b.deviceId]?.firstSeenAt||Date.now(),lastSeenAt:Date.now()}}};});const k=result.value;if(!result.committed||!k||k.status!=="active"||(k.expiresAt&&Number(k.expiresAt)<=Date.now()))return fail("KEY geçersiz, süresi dolmuş veya cihaz limiti dolu.",403);const session=randomHex(32);await dbPut(env,`sessions/${await sha256(session)}`,{uid:k.owner,keyHash:hash,deviceId:b.deviceId,createdAt:Date.now(),expiresAt:Date.now()+5*60000,kind:"game"});return json({ok:true,authorized:true,sessionToken:session,expiresIn:300,keyName:k.name,expiresAt:k.expiresAt??null});}
 return fail("Endpoint bulunamadı.",404);
}
export default {async fetch(req:Request,env:Env){const h=cors(req,env);try{if(req.method==="OPTIONS")return merge(new Response(null,{status:204}),h);return merge(await handle(req,env),h);}catch(e){const m=e instanceof Error?e.message:"Sunucu hatası";return merge(fail(m,500),h);}}};

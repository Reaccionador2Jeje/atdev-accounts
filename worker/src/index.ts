import { Client } from "pg";
import { handleMgoaRegistry } from "./mgoa_registry";
import { scrypt } from "scrypt-js";
import { SignJWT, importPKCS8, importSPKI, exportJWK, jwtVerify } from "jose";

interface Env {
  HYPERDRIVE: { connectionString: string };
  ISSUER: string;
  ALLOWED_ORIGINS: string;
  SESSION_COOKIE?: string;
  SESSION_TTL_DAYS?: string;
  REMEMBER_TTL_DAYS?: string;
  ACCESS_TOKEN_TTL_MINUTES?: string;
  REFRESH_TOKEN_TTL_DAYS?: string;
  ALLOW_REGISTRATION?: string;
  ADMIN_TOKEN?: string;
  ASSETS?: { fetch(request: Request): Promise<Response> };
}

const SCOPES = ["openid", "profile", "email", "offline_access"];
const encoder = new TextEncoder();
const b64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
const unb64url = (value: string) => Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4)), c => c.charCodeAt(0));
const nowIso = () => new Date().toISOString().replace(/\.\d{3}Z$/, "+00:00");
const future = (seconds: number) => new Date(Date.now() + seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "+00:00");
const digest = async (value: string) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)))].map(x => x.toString(16).padStart(2, "0")).join("");
const token = (bytes = 32) => { const data = crypto.getRandomValues(new Uint8Array(bytes)); return b64url(data); };
const cookieName = (env: Env) => env.SESSION_COOKIE || "atdev_session";
const userOut = (u: any) => ({ id: Number(u.id), name: u.name, email: u.email, email_verified: Boolean(u.email_verified), created_at: u.created_at });

async function db<T>(env: Env, fn: (client: Client) => Promise<T>): Promise<T> {
  const client = new Client({ connectionString: env.HYPERDRIVE.connectionString });
  await client.connect();
  try { return await fn(client); } finally { await client.end(); }
}
function response(data: unknown, status = 200, headers: HeadersInit = {}) {
  const h = new Headers(headers); h.set("content-type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(data), { status, headers: h });
}
function fail(detail: string, status = 400) { return response({ detail }, status); }
function noStore(data: unknown, status = 200) { return response(data, status, { "cache-control": "no-store", pragma: "no-cache" }); }
function getCookie(request: Request, name: string) {
  const raw = request.headers.get("cookie") || "";
  for (const part of raw.split(";")) { const [k, ...v] = part.trim().split("="); if (k === name) return decodeURIComponent(v.join("=")); }
  return null;
}
function setCookie(env: Env, value: string, maxAge: number) {
  return `${cookieName(env)}=${encodeURIComponent(value)}; Max-Age=${maxAge}; Path=/; HttpOnly; Secure; SameSite=Lax`;
}
function clearCookie(env: Env) { return `${cookieName(env)}=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax`; }
function originAllowed(origin: string | null, env: Env) {
  if (!origin) return false;
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map(x => x.trim()).filter(Boolean);
  let issuerOrigin = "";
  try { issuerOrigin = new URL(env.ISSUER).origin; } catch {}
  return allowed.includes(origin) || origin === issuerOrigin;
}
function cors(request: Request, env: Env, headers = new Headers()) {
  const origin = request.headers.get("origin");
  if (origin && originAllowed(origin, env)) {
    headers.set("access-control-allow-origin", origin);
    headers.set("access-control-allow-credentials", "true");
    headers.append("vary", "Origin");
  }
  headers.set("access-control-allow-methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
  headers.set("access-control-allow-headers", "Authorization,Content-Type,X-Admin-Token");
  headers.set("x-content-type-options", "nosniff");
  headers.set("x-frame-options", "DENY");
  headers.set("referrer-policy", "strict-origin-when-cross-origin");
  return headers;
}
async function passwordHash(password: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const derived = new Uint8Array(await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:100000,hash:"SHA-256"},key,256));
  return ["pbkdf2","sha256","100000",b64url(salt),b64url(derived)].join("$");
}
async function passwordVerify(password: string, encoded: string) {
  try {
    const parts=encoded.split("$");
    if(parts[0]==="pbkdf2" && parts[1]==="sha256") {
      const iterations=Number(parts[2]), salt=unb64url(parts[3]), expected=unb64url(parts[4]);
      if(!Number.isInteger(iterations)||iterations<100000||iterations>1000000||expected.length!==32) return false;
      const key=await crypto.subtle.importKey("raw",encoder.encode(password),"PBKDF2",false,["deriveBits"]);
      const actual=new Uint8Array(await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations,hash:"SHA-256"},key,256));
      return actual.length===expected.length && actual.every((v,i)=>v===expected[i]);
    }
    const [scheme,n,r,p,salt,expected]=parts;
    if(scheme!=="scrypt") return false;
    const actual=await scrypt(encoder.encode(password),unb64url(salt),Number(n),Number(r),Number(p),unb64url(expected).length);
    const a=new Uint8Array(actual), b=unb64url(expected);
    return a.length===b.length && a.every((v,i)=>v===b[i]);
  } catch { return false; }
}
async function sessionUser(request: Request, env: Env, client: Client) {
  const raw = getCookie(request, cookieName(env));
  if (!raw) return null;
  const result = await client.query(
    "SELECT u.*, s.id AS session_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at > $2",
    [await digest(raw), nowIso()]
  );
  if (!result.rows[0]) return null;
  await client.query("UPDATE sessions SET last_seen_at=$1 WHERE id=$2", [nowIso(), result.rows[0].session_id]);
  return result.rows[0];
}
async function oauthUser(request: Request, env: Env, client: Client, clientId: string) {
  const raw=(request.headers.get("authorization")||"").replace(/^Bearer\s+/i,"").trim();
  if(!raw) return null;
  try {
    const signing=await loadSigningKey(client);
    const verified=await jwtVerify(raw,signing.verifyKey,{issuer:env.ISSUER.replace(/\/$/,""),audience:clientId});
    const claims=verified.payload, scopes=String(claims.scope||"").split(/\s+/);
    if(claims.token_use!=="access" || !scopes.includes("openid") || !scopes.includes("profile")) return null;
    const id=Number(claims.sub);
    if(!Number.isSafeInteger(id)||id<1) return null;
    const result=await client.query("SELECT id,name FROM users WHERE id=$1",[id]);
    return result.rows[0] || null;
  } catch { return null; }
}
async function createSession(request: Request, env: Env, client: Client, userId: number, remember: boolean) {
  const ttl = (Number(remember ? env.REMEMBER_TTL_DAYS : env.SESSION_TTL_DAYS) || (remember ? 30 : 14)) * 86400;
  const raw = token();
  await client.query(
    "INSERT INTO sessions(user_id,token_hash,user_agent,ip,created_at,last_seen_at,expires_at) VALUES($1,$2,$3,$4,$5,$5,$6)",
    [userId, await digest(raw), (request.headers.get("user-agent") || "").slice(0, 512), request.headers.get("cf-connecting-ip") || "", nowIso(), future(ttl)]
  );
  return { raw, ttl };
}
async function loadSigningKey(client: Client) {
  const found = await client.query("SELECT setting_value FROM app_settings WHERE setting_name='oidc_private_key_pem'");
  let pem = found.rows[0]?.setting_value as string | undefined;
  if (!pem) {
    const pair = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1,0,1]), hash: "SHA-256" }, true, ["sign", "verify"]);
    const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
    const b64 = btoa(String.fromCharCode(...der));
    pem = "-----BEGIN PRIVATE KEY-----\n" + b64.match(/.{1,64}/g)!.join("\n") + "\n-----END PRIVATE KEY-----";
    await client.query("INSERT INTO app_settings(setting_name,setting_value,updated_at) VALUES('oidc_private_key_pem',$1,$2) ON CONFLICT(setting_name) DO NOTHING", [pem, nowIso()]);
    const reread = await client.query("SELECT setting_value FROM app_settings WHERE setting_name='oidc_private_key_pem'");
    pem = reread.rows[0].setting_value;
  }
  if (!pem) throw new Error("OIDC signing key could not be loaded");
  const pemValue: string = pem;
  const key = await importPKCS8(pemValue, "RS256");
  const der = pemValue.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
  const privateBytes = Uint8Array.from(atob(der), c => c.charCodeAt(0));
  const privateKey = await crypto.subtle.importKey("pkcs8", privateBytes, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["sign"]);
  const privateJwk = await crypto.subtle.exportKey("jwk", privateKey);
  const publicJwk = { kty: "RSA", n: privateJwk.n!, e: privateJwk.e!, alg: "RS256", ext: true, key_ops: ["verify"] };
  const publicKey = await crypto.subtle.importKey("jwk", publicJwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["verify"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", publicKey));
  const keyHash = new Uint8Array(await crypto.subtle.digest("SHA-256", spki)).slice(0, 12);
  return { key, verifyKey: publicKey, jwk: { kty: "RSA", use: "sig", alg: "RS256", kid: b64url(keyHash), n: privateJwk.n, e: privateJwk.e } };
}
async function signed(key: CryptoKey, payload: Record<string, any>, kid: string) {
  return new SignJWT(payload).setProtectedHeader({ alg: "RS256", kid, typ: "JWT" }).sign(key);
}
function parseScopes(value: string | null) { return [...new Set((value || "openid").replace(/,/g, " ").split(/\s+/).filter(Boolean))]; }
function redirect(uri: string, params: Record<string, string>) {
  const target = new URL(uri); for (const [k,v] of Object.entries(params)) target.searchParams.set(k,v);
  return new Response(null, { status: 303, headers: { location: target.toString(), "cache-control": "no-store" } });
}
async function getClient(client: Client, id: string) {
  const r = await client.query("SELECT * FROM oauth_clients WHERE client_id=$1", [id]); return r.rows[0] || null;
}
async function issueTokens(env: Env, client: Client, user: any, clientId: string, scopes: string[], nonce = "") {
  const signing = await loadSigningKey(client);
  const issuer = env.ISSUER.replace(/\/$/, "");
  const accessTtl = (Number(env.ACCESS_TOKEN_TTL_MINUTES) || 60) * 60;
  const now = Math.floor(Date.now()/1000);
  const access = await signed(signing.key, { iss:issuer, sub:String(user.id), aud:clientId, iat:now, nbf:now, exp:now+accessTtl, scope:scopes.join(" "), token_use:"access", client_id:clientId }, signing.jwk.kid);
  const out: any = { access_token:access, token_type:"Bearer", expires_in:accessTtl, scope:scopes.join(" ") };
  if (scopes.includes("openid")) {
    const claims: any = { iss:issuer, sub:String(user.id), aud:clientId, iat:now, exp:now+accessTtl, auth_time:now };
    if (nonce) claims.nonce = nonce;
    if (scopes.includes("profile")) { claims.name=user.name; claims.preferred_username=user.email.split("@")[0]; }
    if (scopes.includes("email")) { claims.email=user.email; claims.email_verified=Boolean(user.email_verified); }
    out.id_token = await signed(signing.key, claims, signing.jwk.kid);
  }
  if (scopes.includes("offline_access")) {
    const refresh = token(40), ttl=(Number(env.REFRESH_TOKEN_TTL_DAYS)||30)*86400;
    await client.query("INSERT INTO oauth_refresh_tokens(token_hash,client_id,user_id,scopes,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6)", [await digest(refresh),clientId,user.id,scopes.join(" "),nowIso(),future(ttl)]);
    out.refresh_token=refresh;
  }
  return out;
}

function urlIsApi(value: string) { const p=new URL(value).pathname; return p.startsWith("/api/") || p.startsWith("/oauth/") || p.startsWith("/.well-known/") || p === "/healthz"; }

async function handle(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url), path = url.pathname, method = request.method;
  if (method === "OPTIONS") return new Response(null, { status:204, headers:cors(request,env) });
  if (path === "/healthz") {
    try { await db(env, async c => { await c.query("SELECT 1"); }); return response({status:"ok",database:"ok"}); }
    catch { return response({status:"unavailable",database:"error"},503); }
  }
  if (path === "/.well-known/openid-configuration") {
    const issuer=env.ISSUER.replace(/\/$/,"");
    return response({issuer,authorization_endpoint:issuer+"/oauth/authorize",token_endpoint:issuer+"/oauth/token",userinfo_endpoint:issuer+"/oauth/userinfo",jwks_uri:issuer+"/.well-known/jwks.json",revocation_endpoint:issuer+"/oauth/revoke",scopes_supported:SCOPES,response_types_supported:["code"],response_modes_supported:["query"],grant_types_supported:["authorization_code","refresh_token"],subject_types_supported:["public"],id_token_signing_alg_values_supported:["RS256"],token_endpoint_auth_methods_supported:["client_secret_basic","client_secret_post","none"],code_challenge_methods_supported:["S256","plain"]});
  }
  if (path === "/.well-known/jwks.json") {
    return db(env, async c => { const k=await loadSigningKey(c); return response({keys:[k.jwk]}); });
  }
  return db(env, async client => {
    const mgoaResponse = await handleMgoaRegistry(request, client, env.ISSUER, () => oauthUser(request, env, client, "mgoa-registry"));
    if (mgoaResponse) return mgoaResponse;
    if (path === "/api/auth/config" && method === "GET") return response({app_name:"AtDev Accounts",issuer:env.ISSUER,allow_registration:env.ALLOW_REGISTRATION!=="false",session_cookie:cookieName(env)});
    if (path === "/api/auth/register" && method === "POST") {
      if (env.ALLOW_REGISTRATION === "false") return fail("Registration is disabled",403);
      const body:any=await request.json().catch(()=>null);
      const name=String(body?.name||"").trim().replace(/\s+/g," "), email=String(body?.email||"").trim().toLowerCase(), password=String(body?.password||"");
      if (!name || name.length>80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length>254 || password.length<8 || password.length>256) return fail("Invalid registration data");
      try {
        const inserted=await client.query("INSERT INTO users(name,email,password_hash,email_verified,created_at,updated_at) VALUES($1,$2,$3,0,$4,$4) RETURNING *",[name,email,await passwordHash(password),nowIso()]);
        const u=inserted.rows[0], s=await createSession(request,env,client,Number(u.id),Boolean(body.remember));
        return response(userOut(u),201,{"set-cookie":setCookie(env,s.raw,s.ttl)});
      } catch(e:any) { if (e?.code==="23505") return fail("An account with this email already exists",409); throw e; }
    }
    if (path === "/api/auth/login" && method === "POST") {
      const body:any=await request.json().catch(()=>null), email=String(body?.email||"").trim().toLowerCase(), password=String(body?.password||"");
      const r=await client.query("SELECT * FROM users WHERE lower(email)=lower($1)",[email]), u=r.rows[0];
      if (!u || !(await passwordVerify(password,u.password_hash))) return fail("Incorrect email or password",401);
      const s=await createSession(request,env,client,Number(u.id),Boolean(body?.remember));
      return response(userOut(u),200,{"set-cookie":setCookie(env,s.raw,s.ttl)});
    }
    if (path === "/api/auth/me" && method === "GET") {
      const u=await sessionUser(request,env,client); return u?response(userOut(u)):fail("Authentication required",401);
    }
    if (path === "/api/auth/logout" && method === "POST") {
      const raw=getCookie(request,cookieName(env)); if(raw) await client.query("UPDATE sessions SET revoked_at=$1 WHERE token_hash=$2 AND revoked_at IS NULL",[nowIso(),await digest(raw)]);
      return response({ok:true},200,{"set-cookie":clearCookie(env)});
    }
    if (path === "/api/auth/logout-all" && method === "POST") {
      const u=await sessionUser(request,env,client); if(!u) return fail("Sign in required",401);
      const r=await client.query("UPDATE sessions SET revoked_at=$1 WHERE user_id=$2 AND revoked_at IS NULL",[nowIso(),u.id]);
      await client.query("UPDATE oauth_refresh_tokens SET revoked_at=$1 WHERE user_id=$2 AND revoked_at IS NULL",[nowIso(),u.id]);
      return response({ok:true,revoked:r.rowCount},200,{"set-cookie":clearCookie(env)});
    }
    if (path === "/api/account" && method === "GET") {
      const u=await sessionUser(request,env,client); return u?response(userOut(u)):fail("Authentication required",401);
    }
    if (path === "/api/account" && method === "PATCH") {
      const u=await sessionUser(request,env,client); if(!u) return fail("Authentication required",401);
      const body:any=await request.json().catch(()=>null), name=String(body?.name||"").trim().replace(/\\s+/g," ");
      if(!name||name.length>80) return fail("Name must contain 1 to 80 characters");
      await client.query("UPDATE users SET name=$1,updated_at=$2 WHERE id=$3",[name,nowIso(),u.id]);
      const updated=(await client.query("SELECT * FROM users WHERE id=$1",[u.id])).rows[0]; return response(userOut(updated));
    }
    if (path === "/api/account/password" && method === "POST") {
      const u=await sessionUser(request,env,client); if(!u) return fail("Authentication required",401);
      const body:any=await request.json().catch(()=>null), current=String(body?.current_password||""), next=String(body?.new_password||"");
      if(next.length<8||next.length>256) return fail("New password must contain 8 to 256 characters");
      const full=(await client.query("SELECT * FROM users WHERE id=$1",[u.id])).rows[0];
      if(!await passwordVerify(current,full.password_hash)) return fail("Current password is incorrect",400);
      await client.query("UPDATE users SET password_hash=$1,updated_at=$2 WHERE id=$3",[await passwordHash(next),nowIso(),u.id]);
      await client.query("UPDATE sessions SET revoked_at=$1 WHERE user_id=$2 AND id<>$3 AND revoked_at IS NULL",[nowIso(),u.id,u.session_id]);
      await client.query("UPDATE oauth_refresh_tokens SET revoked_at=$1 WHERE user_id=$2 AND revoked_at IS NULL",[nowIso(),u.id]);
      return response({ok:true});
    }
    if (path === "/api/account/sessions" && method === "GET") {
      const u=await sessionUser(request,env,client); if(!u) return fail("Authentication required",401);
      const rows=await client.query("SELECT id,created_at,last_seen_at,expires_at,user_agent,ip FROM sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>$2 ORDER BY last_seen_at DESC",[u.id,nowIso()]);
      return response(rows.rows.map((s:any)=>({...s,id:Number(s.id),current:Number(s.id)===Number(u.session_id)})));
    }
    if (path === "/api/account/sessions" && method === "DELETE") {
      const u=await sessionUser(request,env,client); if(!u) return fail("Authentication required",401);
      const keep=new URL(request.url).searchParams.get("keep_current")!=="false";
      const q=keep?await client.query("UPDATE sessions SET revoked_at=$1 WHERE user_id=$2 AND id<>$3 AND revoked_at IS NULL",[nowIso(),u.id,u.session_id]):await client.query("UPDATE sessions SET revoked_at=$1 WHERE user_id=$2 AND revoked_at IS NULL",[nowIso(),u.id]);
      return response({ok:true,revoked:q.rowCount},200,keep?{}:{"set-cookie":clearCookie(env)});
    }
    const sessionMatch=path.match(/^\/api\/account\/sessions\/(\\d+)$/);
    if(sessionMatch && method==="DELETE") {
      const u=await sessionUser(request,env,client); if(!u) return fail("Authentication required",401);
      const q=await client.query("UPDATE sessions SET revoked_at=$1 WHERE id=$2 AND user_id=$3 AND revoked_at IS NULL",[nowIso(),Number(sessionMatch[1]),u.id]);
      return q.rowCount?response({ok:true}):fail("Session not found",404);
    }
    if (path === "/api/account/api-keys" && method === "GET") {
      const u=await sessionUser(request,env,client); if(!u) return fail("Authentication required",401);
      const q=await client.query("SELECT id,name,key_prefix AS prefix,created_at,last_used_at FROM api_keys WHERE user_id=$1 AND revoked_at IS NULL ORDER BY created_at DESC",[u.id]);
      return response(q.rows.map((x:any)=>({...x,id:Number(x.id)})));
    }
    if (path === "/api/account/api-keys" && method === "POST") {
      const u=await sessionUser(request,env,client); if(!u) return fail("Authentication required",401);
      const body:any=await request.json().catch(()=>null), name=String(body?.name||"").trim().replace(/\\s+/g," ");
      if(!name||name.length>80) return fail("API key name must contain 1 to 80 characters");
      const raw="atdev_"+token(32), prefix=raw.slice(0,16), created=nowIso();
      const q=await client.query("INSERT INTO api_keys(user_id,name,key_prefix,key_hash,created_at) VALUES($1,$2,$3,$4,$5) RETURNING id",[u.id,name,prefix,await digest(raw),created]);
      return response({id:Number(q.rows[0].id),name,prefix,created_at:created,last_used_at:null,key:raw},201);
    }
    const keyMatch=path.match(/^\/api\/account\/api-keys\/(\\d+)$/);
    if(keyMatch && method==="DELETE") {
      const u=await sessionUser(request,env,client); if(!u) return fail("Authentication required",401);
      const q=await client.query("UPDATE api_keys SET revoked_at=$1 WHERE id=$2 AND user_id=$3 AND revoked_at IS NULL",[nowIso(),Number(keyMatch[1]),u.id]);
      return q.rowCount?response({ok:true}):fail("API key not found",404);
    }
    if (path === "/api/account/connections" && method === "GET") {
      const u=await sessionUser(request,env,client); if(!u) return fail("Authentication required",401);
      const q=await client.query("SELECT g.client_id,g.scopes,g.updated_at,c.name FROM oauth_grants g LEFT JOIN oauth_clients c ON c.client_id=g.client_id WHERE g.user_id=$1 ORDER BY g.updated_at DESC",[u.id]);
      return response(q.rows.map((x:any)=>({client_id:x.client_id,name:x.name||x.client_id,scopes:String(x.scopes).split(/\\s+/).filter(Boolean),updated_at:x.updated_at})));
    }
    const connectionMatch=path.match(/^\/api\/account\/connections\/(.+)$/);
    if(connectionMatch && method==="DELETE") {
      const u=await sessionUser(request,env,client); if(!u) return fail("Authentication required",401);
      const clientId=decodeURIComponent(connectionMatch[1]);
      const q=await client.query("DELETE FROM oauth_grants WHERE user_id=$1 AND client_id=$2",[u.id,clientId]);
      await client.query("UPDATE oauth_refresh_tokens SET revoked_at=$1 WHERE user_id=$2 AND client_id=$3 AND revoked_at IS NULL",[nowIso(),u.id,clientId]);
      return q.rowCount?response({ok:true}):fail("Connection not found",404);
    }
    if ((path === "/api/account" || path === "/api/account/delete") && (method === "DELETE" || method === "POST")) {
      const u=await sessionUser(request,env,client); if(!u) return fail("Authentication required",401);
      const body:any=await request.json().catch(()=>null), full=(await client.query("SELECT * FROM users WHERE id=$1",[u.id])).rows[0];
      if(!await passwordVerify(String(body?.password||""),full.password_hash)) return fail("Password is incorrect",400);
      await client.query("DELETE FROM users WHERE id=$1",[u.id]);
      return response({ok:true},200,{"set-cookie":clearCookie(env)});
    }
    if (path === "/api/apps/elemgirls-link/sync" && (method === "GET" || method === "PUT")) {
      const u=await oauthUser(request,env,client,"elemgirls-link");
      if(!u) return fail("Inicia sesión con AtDev Accounts para usar Link Sync.",401);
      await client.query("CREATE TABLE IF NOT EXISTS app_sync_data (user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, app_id TEXT NOT NULL, payload JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY(user_id,app_id))");
      if(method==="GET") {
        const stored=await client.query("SELECT payload,updated_at FROM app_sync_data WHERE user_id=$1 AND app_id=$2",[u.id,"elemgirls-link"]);
        return noStore(stored.rows[0]?{payload:stored.rows[0].payload,updated_at:stored.rows[0].updated_at}:{payload:null,updated_at:null});
      }
      const body:any=await request.json().catch(()=>null), payload=body?.payload;
      if(!payload||typeof payload!=="object"||Array.isArray(payload)||payload.schemaVersion!==1) return fail("El formato de sincronización no es válido.");
      const serialized=JSON.stringify(payload);
      if(serialized.length>1000000) return fail("Los datos superan el límite de 1 MB. Reduce el historial antes de sincronizar.",413);
      await client.query("INSERT INTO app_sync_data(user_id,app_id,payload,updated_at) VALUES($1,$2,$3::jsonb,NOW()) ON CONFLICT(user_id,app_id) DO UPDATE SET payload=EXCLUDED.payload,updated_at=NOW()",[u.id,"elemgirls-link",serialized]);
      return noStore({ok:true,updated_at:nowIso(),bytes:serialized.length});
    }
    const chatMessagesMatch=path.match(/^\/api\/chat\/messages(?:\/(\d+))?$/);
    if(chatMessagesMatch) {
      const u=await oauthUser(request,env,client,"librecoding");
      if(!u) return fail("Sign in to LibreCoding to use the chat",401);
      if(method==="GET" && !chatMessagesMatch[1]) {
        const rows=await client.query("SELECT m.id,m.user_id,m.body,m.created_at FROM chat_messages m WHERE m.deleted_at IS NULL ORDER BY m.created_at DESC LIMIT 100");
        return response(rows.rows.reverse().map((m:any)=>({id:Number(m.id),user_id:Number(m.user_id),author:"Aprendiz-"+Number(m.user_id).toString(36).toUpperCase(),body:m.body,created_at:m.created_at,mine:Number(m.user_id)===Number(u.id)})));
      }
      if(method==="POST" && !chatMessagesMatch[1]) {
        const body:any=await request.json().catch(()=>null);
        const message=String(body?.message||"").replace(/\r\n?/g,"\n").replace(/\u0000/g,"").trim();
        if(!message || message.length>500) return fail("Messages must contain 1 to 500 characters");
        const rate=await client.query("SELECT COUNT(*)::int AS count FROM chat_messages WHERE user_id=$1 AND created_at>NOW()-INTERVAL '1 minute'",[u.id]);
        if(Number(rate.rows[0]?.count||0)>=5) return fail("Please wait before sending another message",429);
        const inserted=await client.query("INSERT INTO chat_messages(user_id,body) VALUES($1,$2) RETURNING id,user_id,body,created_at",[u.id,message]);
        const m=inserted.rows[0];
        return response({id:Number(m.id),user_id:Number(m.user_id),author:"Aprendiz-"+Number(u.id).toString(36).toUpperCase(),body:m.body,created_at:m.created_at,mine:true},201);
      }
      if(method==="DELETE" && chatMessagesMatch[1]) {
        const removed=await client.query("UPDATE chat_messages SET deleted_at=NOW() WHERE id=$1 AND user_id=$2 AND deleted_at IS NULL RETURNING id",[Number(chatMessagesMatch[1]),u.id]);
        return removed.rowCount?response({ok:true}):fail("Message not found",404);
      }
    }
    if(path==="/api/chat/reports" && method==="POST") {
      const u=await oauthUser(request,env,client,"librecoding");
      if(!u) return fail("Sign in to LibreCoding to report a message",401);
      const body:any=await request.json().catch(()=>null), messageId=Number(body?.message_id);
      const reason=String(body?.reason||"").trim().slice(0,250);
      if(!Number.isSafeInteger(messageId)||messageId<1||!reason) return fail("A message and report reason are required");
      const exists=await client.query("SELECT id FROM chat_messages WHERE id=$1 AND deleted_at IS NULL",[messageId]);
      if(!exists.rowCount) return fail("Message not found",404);
      await client.query("INSERT INTO chat_reports(message_id,reporter_id,reason) VALUES($1,$2,$3) ON CONFLICT(message_id,reporter_id) DO NOTHING",[messageId,u.id,reason]);
      return response({ok:true});
    }
    if (path === "/oauth/authorize" && method === "GET") {
      const clientId=url.searchParams.get("client_id")||"", redirectUri=url.searchParams.get("redirect_uri")||"";
      if (clientId === "elemgirls-link" && redirectUri === "https://reaccionador2jeje.github.io/ElemGirls-Link/") {
        await client.query("INSERT INTO oauth_clients(client_id,client_secret_hash,name,redirect_uris,scopes,is_confidential,created_at) VALUES($1,NULL,$2,$3,$4,0,$5) ON CONFLICT(client_id) DO NOTHING", ["elemgirls-link","ElemGirls Link",JSON.stringify([redirectUri]),"openid profile email offline_access",nowIso()]);
      }
      // Use an explicit file URL for GitHub Pages callbacks. This avoids directory
      // redirect / trailing-slash edge cases when OAuth query parameters are present.
      const mgoaWebRedirect = "https://reaccionador2jeje.github.io/Memingo/mgoa/index.html";
      const mgoaLegacyWebRedirect = "https://reaccionador2jeje.github.io/Memingo/mgoa/";
      const mgoaLoopbackBase = "http://127.0.0.1/callback";
      let mgoaLoopbackRequest = false;
      if (clientId === "mgoa-registry") {
        try {
          const callback = new URL(redirectUri);
          mgoaLoopbackRequest = callback.protocol === "http:" &&
            callback.hostname === "127.0.0.1" &&
            callback.pathname === "/callback" &&
            callback.username === "" && callback.password === "" &&
            callback.search === "" && callback.hash === "" &&
            Boolean(callback.port) && Number(callback.port) >= 1 && Number(callback.port) <= 65535;
        } catch {}
      }
      if (clientId === "mgoa-registry" && ([mgoaWebRedirect, mgoaLegacyWebRedirect].includes(redirectUri) || mgoaLoopbackRequest)) {
        await client.query(
          "INSERT INTO oauth_clients(client_id,client_secret_hash,name,redirect_uris,scopes,is_confidential,created_at) VALUES($1,NULL,$2,$3,$4,0,$5) ON CONFLICT(client_id) DO UPDATE SET redirect_uris=EXCLUDED.redirect_uris,scopes=EXCLUDED.scopes",
          ["mgoa-registry","MGOA Registry",JSON.stringify([mgoaWebRedirect,mgoaLegacyWebRedirect,mgoaLoopbackBase]),"openid profile email",nowIso()]
        );
      }
      const c=await getClient(client,clientId);
      if(!c) return fail("Unknown client_id");
      let registered:string[]=[]; try{registered=JSON.parse(c.redirect_uris)}catch{}
      const dynamicLoopbackAllowed = clientId === "mgoa-registry" && mgoaLoopbackRequest && registered.includes(mgoaLoopbackBase);
      if(!registered.includes(redirectUri) && !dynamicLoopbackAllowed) return fail("redirect_uri is not registered");
      const state=url.searchParams.get("state")||"", scope=parseScopes(url.searchParams.get("scope")), methodPkce=url.searchParams.get("code_challenge_method")||(url.searchParams.has("code_challenge")?"S256":""), challenge=url.searchParams.get("code_challenge")||"";
      const err=(code:string,description:string)=>redirect(redirectUri,{error:code,error_description:description,...(state?{state}:{})});
      if(url.searchParams.get("response_type")!=="code") return err("unsupported_response_type","Only response_type=code is supported");
      if(scope.some(s=>!SCOPES.includes(s)||!c.scopes.split(/\s+/).includes(s))) return err("invalid_scope","Requested scope is not allowed");
      if((!Number(c.is_confidential)||c.is_confidential===0)&&!challenge) return err("invalid_request","PKCE is required");
      if(challenge && !["S256","plain"].includes(methodPkce.toUpperCase())) return err("invalid_request","Unsupported PKCE method");
      const u=await sessionUser(request,env,client);
      if(!u) { if(url.searchParams.get("prompt")==="none") return err("login_required","Sign-in required"); return Response.redirect(env.ISSUER.replace(/\/$/,"")+"/?next="+encodeURIComponent(path+url.search),303); }
      const grant=await client.query("SELECT scopes FROM oauth_grants WHERE user_id=$1 AND client_id=$2",[u.id,clientId]);
      if(grant.rows[0] && scope.every(s=>grant.rows[0].scopes.split(/\s+/).includes(s))) {
        const code=token(32);
        await client.query("INSERT INTO oauth_codes(code_hash,client_id,user_id,redirect_uri,scopes,code_challenge,code_challenge_method,nonce,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",[await digest(code),clientId,u.id,redirectUri,scope.join(" "),challenge,methodPkce,url.searchParams.get("nonce")||"",nowIso(),future(600)]);
        return redirect(redirectUri,{code,...(state?{state}:{})});
      }
      const requestId=token(24);
      await client.query("INSERT INTO oauth_authorize_requests(request_id,user_id,client_id,redirect_uri,scopes,state,nonce,code_challenge,code_challenge_method,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",[requestId,u.id,clientId,redirectUri,scope.join(" "),state,url.searchParams.get("nonce")||"",challenge,methodPkce,nowIso(),future(600)]);
      const html=`<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorize ${String(c.name).replace(/[<>&"]/g,"")}</title><style>body{font:16px system-ui;background:#0b1026;color:#fff;display:grid;place-items:center;min-height:100vh;margin:0;padding:20px;box-sizing:border-box}.card{max-width:460px;width:100%;background:#131a33;border:1px solid #334155;border-radius:18px;padding:26px;box-sizing:border-box}button{padding:12px 18px;border:0;border-radius:9px;margin:6px;cursor:pointer}.yes{background:#7c3aed;color:white}</style><main class="card"><h1>Authorize ${String(c.name).replace(/[<>&"]/g,"")}</h1><p>Signed in as ${String(u.name).replace(/[<>&"]/g,"")}</p><p>This app requests: ${scope.join(", ")}</p><form method="post" action="/oauth/authorize/consent"><input type="hidden" name="request_id" value="${requestId}"><button name="decision" value="deny">Cancel</button><button class="yes" name="decision" value="approve">Authorize</button></form></main>`;
      return new Response(html,{headers:{"content-type":"text/html;charset=utf-8","cache-control":"no-store"}});
    }
    if (path === "/oauth/authorize/consent" && method === "POST") {
      const form=await request.formData(), requestId=String(form.get("request_id")||""), decision=String(form.get("decision")||"");
      const u=await sessionUser(request,env,client); if(!u) return fail("Session expired",401);
      const r=await client.query("SELECT * FROM oauth_authorize_requests WHERE request_id=$1 AND user_id=$2 AND used_at IS NULL AND expires_at>$3",[requestId,u.id,nowIso()]);
      const ar=r.rows[0]; if(!ar) return fail("Authorization request invalid or expired",400);
      await client.query("UPDATE oauth_authorize_requests SET used_at=$1 WHERE request_id=$2",[nowIso(),requestId]);
      if(decision!=="approve") return redirect(ar.redirect_uri,{error:"access_denied",error_description:"The user denied the request",...(ar.state?{state:ar.state}:{})});
      await client.query("INSERT INTO oauth_grants(user_id,client_id,scopes,created_at,updated_at) VALUES($1,$2,$3,$4,$4) ON CONFLICT(user_id,client_id) DO UPDATE SET scopes=EXCLUDED.scopes,updated_at=EXCLUDED.updated_at",[u.id,ar.client_id,ar.scopes,nowIso()]);
      const code=token(32);
      await client.query("INSERT INTO oauth_codes(code_hash,client_id,user_id,redirect_uri,scopes,code_challenge,code_challenge_method,nonce,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",[await digest(code),ar.client_id,u.id,ar.redirect_uri,ar.scopes,ar.code_challenge,ar.code_challenge_method,ar.nonce,nowIso(),future(600)]);
      return redirect(ar.redirect_uri,{code,...(ar.state?{state:ar.state}:{})});
    }
    if (path === "/oauth/token" && method === "POST") {
      const form=await request.formData(); let clientId=String(form.get("client_id")||""), secret=String(form.get("client_secret")||"");
      const auth=request.headers.get("authorization")||"";
      if(auth.startsWith("Basic ")) { try { const [a,b]=atob(auth.slice(6)).split(":"); clientId=decodeURIComponent(a); secret=decodeURIComponent(b); } catch {} }
      const c=await getClient(client,clientId); if(!c) return noStore({error:"invalid_client"},401);
      if(Boolean(c.is_confidential) && (!secret || await digest(secret)!==c.client_secret_hash)) return noStore({error:"invalid_client"},401);
      const grantType=String(form.get("grant_type")||"");
      if(grantType==="authorization_code") {
        const raw=String(form.get("code")||""), redirectUri=String(form.get("redirect_uri")||"");
        const r=await client.query("SELECT * FROM oauth_codes WHERE code_hash=$1",[await digest(raw)]), code=r.rows[0];
        if(!code||code.used_at||code.expires_at<=nowIso()||code.client_id!==clientId||code.redirect_uri!==redirectUri) return noStore({error:"invalid_grant"},400);
        const verifier=String(form.get("code_verifier")||"");
        if(code.code_challenge) {
          const actual=code.code_challenge_method.toUpperCase()==="S256"?b64url(new Uint8Array(await crypto.subtle.digest("SHA-256",encoder.encode(verifier)))):verifier;
          if(actual!==code.code_challenge) return noStore({error:"invalid_grant",error_description:"PKCE verification failed"},400);
        }
        const used=await client.query("UPDATE oauth_codes SET used_at=$1 WHERE id=$2 AND used_at IS NULL",[nowIso(),code.id]);
        if(!used.rowCount) return noStore({error:"invalid_grant"},400);
        const u=(await client.query("SELECT * FROM users WHERE id=$1",[code.user_id])).rows[0]; if(!u) return noStore({error:"invalid_grant"},400);
        return noStore(await issueTokens(env,client,u,clientId,code.scopes.split(/\s+/),code.nonce));
      }
      if(grantType==="refresh_token") {
        const raw=String(form.get("refresh_token")||""), r=await client.query("SELECT * FROM oauth_refresh_tokens WHERE token_hash=$1",[await digest(raw)]), old=r.rows[0];
        if(!old||old.client_id!==clientId||old.revoked_at||old.expires_at<=nowIso()) return noStore({error:"invalid_grant"},400);
        const scopes: string[] = form.has("scope") ? parseScopes(String(form.get("scope"))) : String(old.scopes).split(/\s+/);
        if(scopes.some((s: string)=>!old.scopes.split(/\s+/).includes(s))) return noStore({error:"invalid_scope"},400);
        await client.query("UPDATE oauth_refresh_tokens SET revoked_at=$1 WHERE id=$2",[nowIso(),old.id]);
        const u=(await client.query("SELECT * FROM users WHERE id=$1",[old.user_id])).rows[0]; if(!u) return noStore({error:"invalid_grant"},400);
        return noStore(await issueTokens(env,client,u,clientId,scopes));
      }
      return noStore({error:"unsupported_grant_type"},400);
    }
    if (path === "/oauth/userinfo" && method === "GET") {
      const raw=(request.headers.get("authorization")||"").replace(/^Bearer\s+/i,"");
      try {
        const signing=await loadSigningKey(client);
        const verified=await jwtVerify(raw,signing.verifyKey,{issuer:env.ISSUER.replace(/\/$/,"")});
        const claims=verified.payload, scopes=String(claims.scope||"").split(/\s+/);
        if(claims.token_use!=="access"||!scopes.includes("openid")) return noStore({error:"invalid_token"},401);
        const u=(await client.query("SELECT * FROM users WHERE id=$1",[Number(claims.sub)])).rows[0]; if(!u) return noStore({error:"invalid_token"},401);
        const out:any={sub:String(u.id)};
        if(scopes.includes("profile")) Object.assign(out,{name:u.name,preferred_username:u.email.split("@")[0],updated_at:u.updated_at});
        if(scopes.includes("email")) Object.assign(out,{email:u.email,email_verified:Boolean(u.email_verified)});
        return noStore(out);
      } catch { return noStore({error:"invalid_token"},401); }
    }
    if (path === "/oauth/revoke" && method === "POST") {
      const form=await request.formData(), raw=String(form.get("token")||"");
      if(raw) await client.query("UPDATE oauth_refresh_tokens SET revoked_at=$1 WHERE token_hash=$2 AND revoked_at IS NULL",[nowIso(),await digest(raw)]);
      return noStore({ok:true});
    }
    return fail("Not found",404);
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const origin=request.headers.get("origin");
    if(origin && !originAllowed(origin,env) && ["POST","PATCH","DELETE","PUT"].includes(request.method)) return new Response(JSON.stringify({detail:"Cross-origin request blocked"}),{status:403,headers:cors(request,env)});
    try {
      if (!urlIsApi(request.url) && env.ASSETS) {
        const asset = await env.ASSETS.fetch(request);
        return new Response(asset.body,{status:asset.status,statusText:asset.statusText,headers:cors(request,env,new Headers(asset.headers))});
      }
      const result=await handle(request,env);
      return new Response(result.body,{status:result.status,statusText:result.statusText,headers:cors(request,env,new Headers(result.headers))});
    } catch (error) {
      console.error("AtDev Accounts request failed", error instanceof Error ? error.message : "unknown error");
      return response({detail:"Internal server error"},500,cors(request,env));
    }
  }
};

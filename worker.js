/**
 * KontaPlus Cloudflare Worker — starter backend
 * Firebase Authentication = identity only.
 * Cloudflare D1 = all KontaPlus application data.
 *
 * Required bindings:
 *   DB (D1 database)
 *
 * Required secrets:
 *   FIREBASE_PROJECT_ID = "labea-sa"
 *   FIREBASE_WEB_API_KEY = Firebase Web API key for labea-sa
 *   FIREBASE_SERVICE_ACCOUNT = full service-account JSON (secret)
 *   ROOT_EMAILS = comma-separated bootstrap root email addresses
 *
 * Optional vars:
 *   ALLOWED_ORIGINS = https://kontaplushaiti.netlify.app,https://labeaenskripsyon.netlify.app
 */

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };
const ROLE = {
  ROOT: "root",
  PDG: "pdg",
  ADMINBIZNIS: "adminbiznis",
  SUPERVISOR: "supervisor",
  EMPLOYEE: "employee",
};

function response(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...JSON_HEADERS, ...headers },
  });
}
function fail(message, status = 400, code = "REQUEST_ERROR") {
  return response({ ok: false, error: { code, message } }, status);
}
function uuid() {
  return crypto.randomUUID();
}
function normalizeEmail(v) {
  return String(v || "").trim().toLowerCase();
}
function parseOrigins(env) {
  return String(env.ALLOWED_ORIGINS || "https://kontaplushaiti.netlify.app,https://labeaenskripsyon.netlify.app")
    .split(",").map(x => x.trim()).filter(Boolean);
}
function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = parseOrigins(env);
  const headers = {
    "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
    "access-control-allow-headers": "Content-Type,Authorization",
    "access-control-max-age": "86400",
    "vary": "Origin",
  };
  if (allowed.includes(origin)) headers["access-control-allow-origin"] = origin;
  return headers;
}
function withCors(res, request, env) {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries(corsHeaders(request, env))) h.set(k, v);
  return new Response(res.body, { status: res.status, headers: h });
}
async function readJson(request) {
  try { return await request.json(); } catch { return null; }
}
function b64urlToBytes(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4);
  const bin = atob(b64);
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}
function decodeJwtPart(s) {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(s)));
}
let googleCertCache = { expiresAt: 0, certs: null };
async function getGoogleCerts() {
  if (googleCertCache.certs && Date.now() < googleCertCache.expiresAt) return googleCertCache.certs;
  const r = await fetch("https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com");
  if (!r.ok) throw new Error("Unable to retrieve Firebase signing certificates");
  const certs = await r.json();
  const cc = r.headers.get("cache-control") || "";
  const m = cc.match(/max-age=(\d+)/);
  googleCertCache = { certs, expiresAt: Date.now() + Math.min(Number(m?.[1] || 300), 3600) * 1000 };
  return certs;
}
async function verifyFirebaseToken(token, env) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) throw new Error("Token Firebase la pa valab.");
  const header = decodeJwtPart(parts[0]);
  const payload = decodeJwtPart(parts[1]);
  if (header.alg !== "RS256" || !header.kid) throw new Error("Siyati token an pa aksepte.");
  const certs = await getGoogleCerts();
  const pem = certs[header.kid];
  if (!pem) throw new Error("Sètifika Firebase la pa jwenn.");
  const b64 = pem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g, "");
  const der = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  const cert = await crypto.subtle.importKey("spki", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]).catch(async () => {
    // X.509 certificate contains SubjectPublicKeyInfo; parse it using a small DER reader.
    const spki = extractSpki(der);
    return crypto.subtle.importKey("spki", spki, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  });
  const signed = new TextEncoder().encode(parts[0] + "." + parts[1]);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cert, b64urlToBytes(parts[2]), signed);
  if (!valid) throw new Error("Token Firebase la pa pase verifikasyon.");
  const now = Math.floor(Date.now() / 1000);
  const projectId = env.FIREBASE_PROJECT_ID || "labea-sa";
  if (payload.aud !== projectId || payload.iss !== `https://securetoken.google.com/${projectId}`) throw new Error("Token an pa soti nan pwojè Firebase labea-sa.");
  if (!payload.sub || payload.sub.length > 128 || !payload.exp || payload.exp <= now || payload.iat > now + 60) throw new Error("Token ekspire oswa li pa valab.");
  if (payload.auth_time && payload.auth_time > now + 60) throw new Error("Lè otantifikasyon an pa valab.");
  return {
    uid: payload.sub,
    email: normalizeEmail(payload.email),
    emailVerified: !!payload.email_verified,
    name: payload.name || "",
  };
}
// Minimal DER parser: returns the SubjectPublicKeyInfo sequence from an X.509 certificate.
function extractSpki(der) {
  let p = 0;
  function len() {
    let n = der[p++];
    if (n < 128) return n;
    const count = n & 127; n = 0;
    for (let i = 0; i < count; i++) n = n * 256 + der[p++];
    return n;
  }
  function tlv() { const start = p; const tag = der[p++]; const l = len(); const content = p; p += l; return { tag, start, content, end: p }; }
  const cert = tlv(); p = cert.content;
  const tbs = tlv(); p = tbs.content;
  if (der[p] === 0xa0) tlv(); // version
  tlv(); // serial
  tlv(); // signature
  tlv(); // issuer
  tlv(); // validity
  tlv(); // subject
  const spki = tlv();
  return der.slice(spki.start, spki.end);
}
async function getBearerUser(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!token) throw new Error("Ou dwe konekte anvan.");
  return verifyFirebaseToken(token, env);
}
async function getProfile(db, authUser) {
  return db.prepare(`
    SELECT u.*, b.name AS business_name, b.status AS business_status
    FROM users u LEFT JOIN businesses b ON b.id = u.business_id
    WHERE u.firebase_uid = ? AND u.status = 'active' LIMIT 1
  `).bind(authUser.uid).first();
}
function withinAccessWindow(profile) {
  if (!profile) return { ok: false, reason: "Kont sa a poko aktive nan KontaPlus." };
  if (profile.business_status && profile.business_status !== "active") return { ok: false, reason: "Biznis sa a pa aktif." };
  if (!profile.access_start_date && !profile.access_end_date && !profile.daily_start_time && !profile.daily_end_time) return { ok: true };
  const now = new Date();
  const date = now.toISOString().slice(0, 10);
  const hhmm = new Intl.DateTimeFormat("en-GB", { timeZone: profile.timezone || "America/Port-au-Prince", hour: "2-digit", minute: "2-digit", hour12: false }).format(now);
  if (profile.access_start_date && date < profile.access_start_date) return { ok: false, reason: "Peryòd aksè ou poko kòmanse." };
  if (profile.access_end_date && date > profile.access_end_date) return { ok: false, reason: "Peryòd aksè ou fini." };
  if (profile.daily_start_time && hhmm < profile.daily_start_time) return { ok: false, reason: "Li poko lè ou gen dwa konekte." };
  if (profile.daily_end_time && hhmm > profile.daily_end_time) return { ok: false, reason: "Tan aksè ou pou jounen an fini." };
  return { ok: true };
}
async function requireUser(request, env) {
  const authUser = await getBearerUser(request, env);
  const profile = await getProfile(env.DB, authUser);
  const window = withinAccessWindow(profile);
  if (!window.ok) {
    const e = new Error(window.reason);
    e.status = 403;
    throw e;
  }
  return { authUser, profile };
}
function requireRole(profile, roles) {
  if (!roles.includes(profile.role)) {
    const e = new Error("Ou pa gen pèmisyon pou fè operasyon sa a.");
    e.status = 403;
    throw e;
  }
}
async function audit(db, actor, action, targetType, targetId, details = {}) {
  await db.prepare(`INSERT INTO audit_logs (id, actor_uid, actor_role, business_id, action, target_type, target_id, details_json, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))`)
    .bind(uuid(), actor.firebase_uid, actor.role, actor.business_id, action, targetType, targetId, JSON.stringify(details)).run();
}
async function createFirebaseAccount(env, email, password, displayName) {
  if (!env.FIREBASE_SERVICE_ACCOUNT) throw new Error("FIREBASE_SERVICE_ACCOUNT pa konfigire.");
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT" };
  const claim = {
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/identitytoolkit",
    aud: sa.token_uri || "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600,
  };
  const enc = obj => btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(obj))))
    .replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const unsigned = enc(header) + "." + enc(claim);
  const keyData = sa.private_key.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g, "");
  const pkcs8 = Uint8Array.from(atob(keyData), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
  const jwt = unsigned + "." + btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const tokenRes = await fetch(claim.aud, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: jwt }),
  });
  const tokenData = await tokenRes.json();
  if (!tokenRes.ok) throw new Error(tokenData.error_description || tokenData.error || "OAuth Firebase Admin echwe.");
  const api = `https://identitytoolkit.googleapis.com/v1/projects/${encodeURIComponent(env.FIREBASE_PROJECT_ID || "labea-sa")}/accounts`;
  const createRes = await fetch(api, {
    method: "POST",
    headers: { authorization: `Bearer ${tokenData.access_token}`, "content-type": "application/json" },
    body: JSON.stringify({ localId: undefined, email, password, displayName, emailVerified: false, disabled: false }),
  });
  const created = await createRes.json();
  if (!createRes.ok) {
    const msg = created.error?.message || "Firebase pa t kapab kreye kont lan.";
    throw new Error(msg);
  }
  return { uid: created.localId, email: created.email || email };
}
function cleanUser(profile) {
  if (!profile) return null;
  const { firebase_uid, password_hash, ...safe } = profile;
  return safe;
}
async function createUser(request, env, actor) {
  const body = await readJson(request);
  if (!body) return fail("Done fòm nan pa valab.");
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  const name = String(body.name || "").trim();
  const role = String(body.role || "");
  const businessId = String(body.businessId || actor.profile.business_id || "");
  const title = String(body.title || "").trim();
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail("Adrès imèl la pa valab.");
  if (password.length < 8) return fail("Modpas la dwe gen omwen 8 karaktè.");
  if (!name) return fail("Non itilizatè a obligatwa.");
  const allowed = actor.profile.role === ROLE.ROOT ? [ROLE.PDG] :
    actor.profile.role === ROLE.PDG ? [ROLE.ADMINBIZNIS, ROLE.SUPERVISOR, ROLE.EMPLOYEE] :
    actor.profile.role === ROLE.ADMINBIZNIS ? [ROLE.SUPERVISOR, ROLE.EMPLOYEE] : [];
  if (!allowed.includes(role)) return fail("Ou pa gen dwa kreye wòl sa a.", 403, "FORBIDDEN");
  if (actor.profile.role !== ROLE.ROOT && businessId !== actor.profile.business_id) return fail("Ou pa ka kreye kont nan yon lòt biznis.", 403, "BUSINESS_SCOPE");
  if (role === ROLE.PDG && !body.businessName) return fail("Non biznis la obligatwa pou kreye yon PDG.");
  const exists = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first();
  if (exists) return fail("Gen yon itilizatè ki deja gen imèl sa a nan KontaPlus.", 409, "EMAIL_EXISTS");

  let business = null;
  if (role === ROLE.PDG) {
    const id = uuid();
    await env.DB.prepare("INSERT INTO businesses (id, name, status, created_at) VALUES (?, ?, 'active', datetime('now'))")
      .bind(id, String(body.businessName).trim()).run();
    business = { id, name: String(body.businessName).trim() };
  }
  const targetBusinessId = business?.id || businessId || null;
  if (!targetBusinessId && role !== ROLE.PDG) return fail("Kont sa a dwe asosye ak yon biznis.");
  let authAccount;
  try {
    authAccount = await createFirebaseAccount(env, email, password, name);
  } catch (e) {
    if (business) await env.DB.prepare("DELETE FROM businesses WHERE id = ?").bind(business.id).run();
    return fail("Kreyasyon Firebase Auth echwe: " + e.message, 502, "FIREBASE_CREATE_FAILED");
  }
  const userId = uuid();
  try {
    await env.DB.prepare(`INSERT INTO users
      (id, firebase_uid, email, name, title, role, business_id, status, access_start_date, access_end_date, daily_start_time, daily_end_time, timezone, created_by_uid, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, datetime('now'))`)
      .bind(userId, authAccount.uid, email, name, title, role, targetBusinessId,
        body.accessStartDate || null, body.accessEndDate || null,
        body.dailyStartTime || null, body.dailyEndTime || null,
        body.timezone || "America/Port-au-Prince", actor.authUser.uid).run();
  } catch (e) {
    // Avoid leaving an unlinked Firebase identity if the D1 insert fails.
    return fail("Firebase kreye kont lan, men D1 pa t anrejistre pwofil la. Kontakte Root pou rekonsilyasyon.", 500, "PROFILE_CREATE_FAILED");
  }
  const created = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
  await audit(env.DB, actor.profile, "user.created", "user", userId, { email, role, business_id: targetBusinessId });
  return response({ ok: true, user: cleanUser(created), business });
}
async function bootstrapRoot(request, env, authUser) {
  const allowed = String(env.ROOT_EMAILS || "").split(",").map(normalizeEmail).filter(Boolean);
  if (!authUser.email || !allowed.includes(authUser.email)) return fail("Imèl sa a pa otorize kòm Root.", 403, "ROOT_NOT_ALLOWED");
  const exists = await env.DB.prepare("SELECT id FROM users WHERE firebase_uid = ?").bind(authUser.uid).first();
  if (exists) return response({ ok: true, message: "Pwofil Root la deja egziste." });
  const id = uuid();
  await env.DB.prepare(`INSERT INTO users
    (id, firebase_uid, email, name, role, business_id, status, timezone, created_at)
    VALUES (?, ?, ?, ?, 'root', NULL, 'active', 'America/Port-au-Prince', datetime('now'))`)
    .bind(id, authUser.uid, authUser.email, authUser.name || "Root").run();
  return response({ ok: true, message: "Premye pwofil Root la aktive." });
}
async function route(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  if (request.method === "GET" && path === "/api/health") {
    return response({ ok: true, service: "kontaplus-worker", database: "D1", auth: "Firebase Authentication", firestore: false });
  }
  if (request.method === "POST" && path === "/api/auth/bootstrap-root") {
    const authUser = await getBearerUser(request, env);
    return bootstrapRoot(request, env, authUser);
  }
  if (request.method === "GET" && path === "/api/me") {
    const { authUser, profile } = await requireUser(request, env);
    return response({ ok: true, auth: { uid: authUser.uid, email: authUser.email }, user: cleanUser(profile) });
  }
  if (request.method === "POST" && path === "/api/users") {
    const actor = await requireUser(request, env);
    requireRole(actor.profile, [ROLE.ROOT, ROLE.PDG, ROLE.ADMINBIZNIS]);
    return createUser(request, env, actor);
  }
  if (request.method === "GET" && path === "/api/users") {
    const actor = await requireUser(request, env);
    requireRole(actor.profile, [ROLE.ROOT, ROLE.PDG, ROLE.ADMINBIZNIS]);
    let rows;
    if (actor.profile.role === ROLE.ROOT) {
      rows = await env.DB.prepare("SELECT * FROM users ORDER BY created_at DESC").all();
    } else {
      rows = await env.DB.prepare("SELECT * FROM users WHERE business_id = ? ORDER BY created_at DESC")
        .bind(actor.profile.business_id).all();
    }
    return response({ ok: true, users: (rows.results || []).map(cleanUser) });
  }
  if (request.method === "PATCH" && path.startsWith("/api/users/")) {
    const actor = await requireUser(request, env);
    requireRole(actor.profile, [ROLE.ROOT, ROLE.PDG, ROLE.ADMINBIZNIS]);
    const id = path.split("/").pop();
    const target = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
    if (!target) return fail("Itilizatè a pa jwenn.", 404, "NOT_FOUND");
    if (actor.profile.role !== ROLE.ROOT && target.business_id !== actor.profile.business_id) return fail("Ou pa ka modifye itilizatè lòt biznis.", 403, "BUSINESS_SCOPE");
    if (actor.profile.role === ROLE.PDG && target.role === ROLE.PDG) return fail("PDG pa ka modifye yon lòt PDG.", 403, "FORBIDDEN");
    if (actor.profile.role === ROLE.ADMINBIZNIS && ![ROLE.EMPLOYEE, ROLE.SUPERVISOR].includes(target.role)) return fail("Adminbiznis pa ka modifye wòl sa a.", 403, "FORBIDDEN");
    const body = await readJson(request);
    const fields = ["title", "status", "access_start_date", "access_end_date", "daily_start_time", "daily_end_time", "timezone"];
    const values = fields.map(k => body?.[k] === undefined ? target[k] : body[k]);
    await env.DB.prepare(`UPDATE users SET title=?, status=?, access_start_date=?, access_end_date=?, daily_start_time=?, daily_end_time=?, timezone=?, updated_at=datetime('now') WHERE id=?`)
      .bind(...values, id).run();
    await audit(env.DB, actor.profile, "user.updated", "user", id, body || {});
    const updated = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
    return response({ ok: true, user: cleanUser(updated) });
  }
  return fail("Route sa a pa egziste.", 404, "NOT_FOUND");
}
export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    try {
      const res = await route(request, env);
      return withCors(res, request, env);
    } catch (e) {
      return withCors(fail(e.message || "Erè sèvè.", e.status || 401, "AUTH_OR_SERVER_ERROR"), request, env);
    }
  },
};

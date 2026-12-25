

const APP_NAME = "KontaPlus";
const ROLE = {
  ROOT: "root",
  PDG: "pdg",
  ADMIN: "adminbiznis",
  SUPERVISOR: "supervisor",
  EMPLOYEE: "employee"
};

const ALLOWED_ROLES = Object.values(ROLE);

const FIREBASE_CERT_URL =
  "https://www.googleapis.com/service_accounts/v1/metadata/x509/securetoken@system.gserviceaccount.com";

let firebaseCertCache = {
  certs: null,
  expiresAt: 0
};

/* =========================
   2. REPONS HTTP AK JSON
========================= */

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function error(message, status = 400, code = "ERROR") {
  return json({
    ok: false,
    error: code,
    message
  }, status);
}

function nowISO() {
  return new Date().toISOString();
}

function makeId(prefix = "kp") {
  return `${prefix}_${crypto.randomUUID()}`;
}

function cleanText(value, max = 500) {
  return String(value ?? "").trim().slice(0, max);
}

function toNumber(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function parseJSON(value, fallback = {}) {
  try {
    return JSON.parse(value || "{}");
  } catch {
    return fallback;
  }
}

function getEnvList(value) {
  return String(value || "")
    .split(",")
    .map(x => x.trim())
    .filter(Boolean);
}

/* =========================
   3. CORS
========================= */

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = getEnvList(env.ALLOWED_ORIGINS);

  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, PATCH, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers":
      "Content-Type, Authorization, X-Mutation-ID",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };

  if (allowed.includes(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }

  return headers;
}

function withCors(response, request, env) {
  const headers = new Headers(response.headers);

  for (const [key, value] of Object.entries(corsHeaders(request, env))) {
    headers.set(key, value);
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

/* =========================
   4. DER / PEM FIREBASE
   EXTRACT PUBLIC KEY
========================= */

function base64UrlDecode(value) {
  let text = value.replace(/-/g, "+").replace(/_/g, "/");
  while (text.length % 4) text += "=";

  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

function decodeBase64(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

function readDerLength(bytes, offset) {
  let length = bytes[offset];
  let next = offset + 1;

  if (length & 0x80) {
    const count = length & 0x7f;
    length = 0;

    for (let i = 0; i < count; i++) {
      length = (length * 256) + bytes[next++];
    }
  }

  return {
    length,
    contentOffset: next,
    end: next + length
  };
}

function extractCertificateSPKI(certificate) {
  const pem = certificate
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s/g, "");

  const der = decodeBase64(pem);

  // Certificate ::= SEQUENCE {
  //   tbsCertificate SEQUENCE,
  //   signatureAlgorithm SEQUENCE,
  //   signatureValue BIT STRING
  // }

  let offset = 0;

  if (der[offset++] !== 0x30) {
    throw new Error("Sètifika Firebase pa valab.");
  }

  const certSequence = readDerLength(der, offset);
  offset = certSequence.contentOffset;

  if (der[offset++] !== 0x30) {
    throw new Error("TBS Certificate pa valab.");
  }

  const tbs = readDerLength(der, offset);
  let pos = tbs.contentOffset;

  // Optional version [0]
  if (der[pos] === 0xa0) {
    const version = readDerLength(der, pos + 1);
    pos = version.end;
  }

  // serialNumber
  let field = readDerLength(der, pos + 1);
  pos = field.end;

  // signature
  field = readDerLength(der, pos + 1);
  pos = field.end;

  // issuer
  field = readDerLength(der, pos + 1);
  pos = field.end;

  // validity
  field = readDerLength(der, pos + 1);
  pos = field.end;

  // subject
  field = readDerLength(der, pos + 1);
  pos = field.end;

  // subjectPublicKeyInfo
  if (der[pos] !== 0x30) {
    throw new Error("Public key Firebase pa jwenn.");
  }

  const spki = readDerLength(der, pos + 1);
  const start = pos;
  const end = spki.end;

  return der.slice(start, end);
}

/* =========================
   5. CHAJMAN SÈTIFIKA GOOGLE
========================= */

async function getFirebaseCerts() {
  const now = Date.now();

  if (
    firebaseCertCache.certs &&
    firebaseCertCache.expiresAt > now
  ) {
    return firebaseCertCache.certs;
  }

  const response = await fetch(FIREBASE_CERT_URL);

  if (!response.ok) {
    throw new Error("Nou pa kapab verifye sètifika Firebase yo.");
  }

  const certs = await response.json();

  const cacheControl = response.headers.get("Cache-Control") || "";
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const maxAge = maxAgeMatch
    ? Number(maxAgeMatch[1])
    : 3600;

  firebaseCertCache = {
    certs,
    expiresAt: now + Math.max(60, maxAge) * 1000
  };

  return certs;
}

/* =========================
   6. VERIFYE FIREBASE TOKEN
========================= */

async function verifyFirebaseToken(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    throw new Error("Token Firebase obligatwa.");
  }

  const token = match[1];
  const parts = token.split(".");

  if (parts.length !== 3) {
    throw new Error("Token Firebase pa gen bon fòma.");
  }

  const header = JSON.parse(
    new TextDecoder().decode(base64UrlDecode(parts[0]))
  );

  const payload = JSON.parse(
    new TextDecoder().decode(base64UrlDecode(parts[1]))
  );

  if (header.alg !== "RS256" || !header.kid) {
    throw new Error("Siyati token an pa aksepte.");
  }

  const projectId = env.FIREBASE_PROJECT_ID;

  if (!projectId) {
    throw new Error("FIREBASE_PROJECT_ID pa konfigire.");
  }

  const now = Math.floor(Date.now() / 1000);

  if (
    payload.aud !== projectId ||
    payload.iss !== `https://securetoken.google.com/${projectId}`
  ) {
    throw new Error("Token an pa soti nan bon pwojè Firebase la.");
  }

  if (
    !payload.sub ||
    typeof payload.sub !== "string" ||
    payload.sub.length > 128
  ) {
    throw new Error("ID itilizatè Firebase la pa valab.");
  }

  if (
    !payload.exp ||
    payload.exp <= now ||
    !payload.iat ||
    payload.iat > now + 300 ||
    !payload.auth_time ||
    payload.auth_time > now + 300
  ) {
    throw new Error("Token Firebase la ekspire oswa li pa valab.");
  }

  const certs = await getFirebaseCerts();
  const certificate = certs[header.kid];

  if (!certificate) {
    // Fòse yon nouvo chajman sètifika si kid la pa nan cache.
    firebaseCertCache.expiresAt = 0;
    const freshCerts = await getFirebaseCerts();

    if (!freshCerts[header.kid]) {
      throw new Error("Sètifika siyati Firebase la pa jwenn.");
    }

    firebaseCertCache.certs = freshCerts;
  }

  const activeCerts = firebaseCertCache.certs || certs;
  const spki = extractCertificateSPKI(activeCerts[header.kid]);

  const publicKey = await crypto.subtle.importKey(
    "spki",
    spki,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  const signedData = new TextEncoder().encode(
    `${parts[0]}.${parts[1]}`
  );

  const signature = base64UrlDecode(parts[2]);

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    signature,
    signedData
  );

  if (!valid) {
    throw new Error("Siyati token Firebase la pa kòrèk.");
  }

  return payload;
}

/* =========================
   7. JWENN PWOFIL NAN D1
========================= */

async function getProfile(env, firebaseUid) {
  const result = await env.DB.prepare(`
    SELECT
      id,
      firebase_uid,
      email,
      name,
      title,
      role,
      business_id,
      status,
      access_start_date,
      access_end_date,
      daily_start_time,
      daily_end_time,
      timezone,
      permissions_json,
      created_by_uid,
      created_at,
      updated_at
    FROM kp_users
    WHERE firebase_uid = ?
    LIMIT 1
  `).bind(firebaseUid).first();

  return result || null;
}

/* =========================
   8. LÈ AK DAT NAN ZÒN TAN
========================= */

function getLocalDateTime(timezone = "America/Port-au-Prince") {
  const date = new Date();

  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: timezone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23"
  }).formatToParts(date);

  const values = {};

  for (const part of parts) {
    values[part.type] = part.value;
  }

  return {
    date: `${values.year}-${values.month}-${values.day}`,
    time: `${values.hour}:${values.minute}`,
    timestamp: date.toISOString()
  };
}

/* =========================
   DAT: DONE YO SERE AN UTC, JOU YO SE JOU LOKAL
========================= */

const MAX_BACKDATE_DAYS = 30; // konbyen jou yon lavant offline ka an reta

function isRealDay(day) {
  const d = new Date(`${day}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(day);
}

// "2026-12-24" + "00:00:00.000" lè lokal -> ISO UTC
function localToUtc(day, time, timezone) {
  const wall = Date.parse(`${day}T${time}Z`);
  const format = new Intl.DateTimeFormat("en-CA", {
    timeZone: timezone, hourCycle: "h23",
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit"
  });
  const offset = at => {
    const v = Object.fromEntries(format.formatToParts(at).map(x => [x.type, x.value]));
    return Date.parse(`${v.year}-${v.month}-${v.day}T${v.hour}:${v.minute}:${v.second}Z`)
      - Math.floor(at / 1000) * 1000;
  };
  const guess = wall - offset(wall);
  return new Date(wall - offset(guess)).toISOString();
}

function rangeBound(value, end, timezone = "America/Port-au-Prince") {
  if (/^\d{4}-\d{2}-\d{2}$/.test(value) && isRealDay(value)) {
    return localToUtc(value, end ? "23:59:59.999" : "00:00:00.000", timezone);
  }
  const d = new Date(value);
  if (!/^\d{4}-\d{2}-\d{2}T.+(Z|[+-]\d{2}:\d{2})$/.test(value) || Number.isNaN(d.getTime())) {
    throw new Error("Dat la pa valab. Sèvi ak YYYY-MM-DD.");
  }
  return d.toISOString();
}

// Dat yon lavant: ISO ak zòn tan, ni nan tan kap vini, ni twò ansyen.
function parseSaleDate(value) {
  // Aksepte fòma ISO UTC, dat lokal Ayiti, dat senp, oswa timestamp.
  // Tout rezilta yo estoke kòm ISO UTC; limit 30 jou yo toujou aplike.
  if (value === null || value === undefined || value === "") return nowISO();

  let time = NaN;
  const timezone = "America/Port-au-Prince";

  if (typeof value === "number" && Number.isFinite(value)) {
    // Timestamp an segonn oswa milisgond.
    time = new Date(value < 1e12 ? value * 1000 : value).getTime();
  } else {
    const raw = String(value).trim();

    // YYYY-MM-DD: konsidere l kòm dat lokal Ayiti, midi.
    if (/^\d{4}-\d{2}-\d{2}$/.test(raw) && isRealDay(raw)) {
      time = Date.parse(localToUtc(raw, "12:00:00.000", timezone));
    }
    // Dat/è lokal san timezone: entèprete l nan America/Port-au-Prince.
    else {
      const localMatch = raw.match(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(?::(\d{2})(\.\d{1,3})?)?$/);
      if (localMatch && isRealDay(localMatch[1])) {
        const seconds = localMatch[3] || "00";
        const millis = (localMatch[4] || ".000").slice(1).padEnd(3, "0");
        const localTime = `${localMatch[2]}:${seconds}.${millis}`;
        time = Date.parse(localToUtc(localMatch[1], localTime, timezone));
      } else {
        // ISO datetime ki gen Z oswa offset.
        const isoMatch = raw.match(/^(\d{4}-\d{2}-\d{2})T\d{2}:\d{2}(?::\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:\d{2})$/i);
        if (isoMatch && isRealDay(isoMatch[1])) time = Date.parse(raw);
      }
    }
  }

  if (!Number.isFinite(time)) {
    throw new Error("Dat lavant lan pa rekonèt. Fòma aksepte: ISO, YYYY-MM-DD, oswa dat/è lokal.");
  }

  const age = Date.now() - time;
  if (age < -5 * 60000) {
    throw new Error("Dat lavant lan twò lwen nan lavni. Verifye dat ak lè telefòn nan.");
  }
  if (age > MAX_BACKDATE_DAYS * 86400000) {
    throw new Error(`Dat lavant lan depase limit ${MAX_BACKDATE_DAYS} jou pou senkronizasyon.`);
  }

  return new Date(time).toISOString();
}

/* =========================
   9. KONTWÒL LÈ AK AKSÈ
========================= */

function checkAccessWindow(profile) {
  if (!profile) {
    return {
      allowed: false,
      message: "Pwofil itilizatè a pa egziste."
    };
  }

  if (profile.status !== "active") {
    return {
      allowed: false,
      message: "Kont sa a dezaktive oswa li pa aktif."
    };
  }

  const timezone =
    profile.timezone || "America/Port-au-Prince";

  let local;

  try {
    local = getLocalDateTime(timezone);
  } catch {
    local = getLocalDateTime("America/Port-au-Prince");
  }

  if (
    profile.access_start_date &&
    local.date < profile.access_start_date
  ) {
    return {
      allowed: false,
      message: "Dat kòmansman aksè a poko rive."
    };
  }

  if (
    profile.access_end_date &&
    local.date > profile.access_end_date
  ) {
    return {
      allowed: false,
      message: "Peryòd aksè kont sa a fini."
    };
  }

  const start = profile.daily_start_time;
  const end = profile.daily_end_time;

  if (start && end) {
    const current = local.time;

    let insideWindow;

    if (start <= end) {
      insideWindow = current >= start && current <= end;
    } else {
      // Sipòte orè ki travèse minwi.
      insideWindow = current >= start || current <= end;
    }

    if (!insideWindow) {
      return {
        allowed: false,
        message: `Aksè disponib sèlman ant ${start} ak ${end}.`
      };
    }
  }

  return {
    allowed: true,
    local
  };
}

/* =========================
   10. PERMISYON PA WÒL
========================= */

const DEFAULT_PERMISSIONS = {
  [ROLE.ROOT]: {
    users: ["read", "create", "update", "delete"],
    businesses: ["read", "create", "update"],
    products: ["read", "create", "update", "delete"],
    categories: ["read", "create", "update", "delete"],
    customers: ["read", "create", "update", "delete"],
    sales: ["read", "create", "cancel"],
    stock: ["read", "adjust"],
    transactions: ["read", "create"],
    reports: ["read"],
    settings: ["read", "update"],
    audit: ["read"]
  },

  [ROLE.PDG]: {
    users: ["read", "create", "update", "delete"],
    businesses: ["read", "update"],
    products: ["read", "create", "update", "delete"],
    categories: ["read", "create", "update", "delete"],
    customers: ["read", "create", "update", "delete"],
    sales: ["read", "create", "cancel"],
    stock: ["read", "adjust"],
    transactions: ["read", "create"],
    reports: ["read"],
    settings: ["read", "update"],
    audit: ["read"]
  },

  [ROLE.ADMIN]: {
    users: ["read", "create", "update"],
    products: ["read", "create", "update", "delete"],
    categories: ["read", "create", "update", "delete"],
    customers: ["read", "create", "update"],
    sales: ["read", "create", "cancel"],
    stock: ["read", "adjust"],
    transactions: ["read", "create"],
    reports: ["read"],
    settings: ["read", "update"],
    audit: ["read"]
  },

  [ROLE.SUPERVISOR]: {
    users: ["read"],
    products: ["read"],
    categories: ["read"],
    customers: ["read"],
    sales: ["read"],
    stock: ["read"],
    transactions: ["read"],
    reports: ["read"]
  },

  [ROLE.EMPLOYEE]: {
    products: ["read"],
    categories: ["read"],
    customers: ["read", "create"],
    sales: ["read", "create"],
    stock: ["read"]
  }
};

// Pèmisyon pèsonalize yo ka sèlman RETIRE dwa. Yo pa janm depase wòl la.
function getPermissions(profile) {
  const base = DEFAULT_PERMISSIONS[profile.role] || {};
  const custom = parseJSON(profile.permissions_json, {}) || {};
  const result = {};

  for (const [section, allowed] of Object.entries(base)) {
    result[section] = Array.isArray(custom[section])
      ? allowed.filter(action => custom[section].includes(action))
      : [...allowed];
  }

  return result;
}

function hasPermission(profile, section, action) {
  const permissions = getPermissions(profile);
  return Boolean(
    permissions[section] &&
    permissions[section].includes(action)
  );
}

function requirePermission(profile, section, action) {
  if (!hasPermission(profile, section, action)) {
    throw new Error(
      `Ou pa gen pèmisyon pou ${action} nan seksyon ${section}.`
    );
  }
}

/* =========================
   11. KONTWÒL WÒL AK BIZNIS
========================= */

function isRoot(profile) {
  return profile?.role === ROLE.ROOT;
}

const RANK = { root: 5, pdg: 4, adminbiznis: 3, supervisor: 2, employee: 1 };

function canManageTarget(actor, target) {
  if (!actor || !target) return false;
  if (isRoot(actor)) return true;
  return Boolean(
    actor.business_id &&
    actor.business_id === target.business_id &&
    RANK[actor.role] > RANK[target.role]
  );
}

// Yon moun pa ka bay plis pèmisyon pase sa li genyen.
function canGrant(actor, permissions) {
  if (isRoot(actor)) return true;
  const own = getPermissions(actor);
  return Object.entries(permissions).every(([section, actions]) =>
    Array.isArray(actions) && actions.every(a => own[section]?.includes(a))
  );
}

function assertSameBusiness(profile, businessId) {
  if (isRoot(profile)) return;

  if (
    !profile.business_id ||
    profile.business_id !== businessId
  ) {
    throw new Error("Ou pa gen aksè ak done biznis sa a.");
  }
}

/* =========================
   FONKSYON ÈD
========================= */

const now = nowISO;

function audit(env, profile, action, targetType, targetId, details) {
  return writeAudit(env, profile, action, targetType, targetId, details);
}

// Root dwe bay business_id; lòt moun yo rete nan biznis yo.
function getBusinessId(profile, requested) {
  const id = isRoot(profile)
    ? cleanText(requested || profile.business_id, 128)
    : profile.business_id;
  if (!id) throw new Error("business_id obligatwa.");
  if (requested && requested !== id) {
    throw new Error("Ou pa gen aksè ak done biznis sa a.");
  }
  return id;
}

async function ensureBusiness(env, businessId) {
  const row = await env.DB.prepare("SELECT id FROM kp_businesses WHERE id = ?")
    .bind(businessId).first();
  if (!row) throw new Error("Biznis sa a pa egziste.");
}

// Bay erè si kondisyon an fo, pou D1 anile tout batch la.
function guard(env, condition, ...params) {
  return env.DB.prepare(
    `SELECT json(CASE WHEN EXISTS (${condition}) THEN '1' ELSE 'KP_CONFLICT' END)`
  ).bind(...params);
}

async function runGuarded(env, statements) {
  try {
    await env.DB.batch(statements);
    return true;
  } catch (err) {
    if (String(err?.message).includes("malformed JSON")) return false;
    throw err;
  }
}

/* =========================
   12. JWENN ITILIZATÈ OTANTIFYE
========================= */

async function authenticate(request, env) {
  const token = await verifyFirebaseToken(request, env);
  const profile = await getProfile(env, token.sub);

  if (!profile) {
    throw new Error(
      "Pwofil ou poko anrejistre nan KontaPlus. Kontakte administratè a."
    );
  }

  const access = checkAccessWindow(profile);

  if (!access.allowed) {
    throw new Error(access.message);
  }

  return {
    token,
    profile,
    permissions: getPermissions(profile)
  };
}

/* =========================
   13. JOUNAL AKTIVITE
========================= */

function auditStatement(
  env,
  profile,
  action,
  targetType = null,
  targetId = null,
  details = {}
) {
  return env.DB.prepare(`
    INSERT INTO kp_audit_logs (
      id,
      business_id,
      actor_uid,
      actor_email,
      actor_role,
      action,
      target_type,
      target_id,
      details_json,
      created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).bind(
    makeId("audit"),
    profile.business_id || null,
    profile.firebase_uid,
    profile.email || null,
    profile.role,
    action,
    targetType,
    targetId,
    JSON.stringify(details),
    nowISO()
  );
}

async function writeAudit(env, ...args) {
  await auditStatement(env, ...args).run();
}

/* =========================
   14. LI KÒ AK PARAMÈT
========================= */

async function readBody(request) {
  const contentType = request.headers.get("Content-Type") || "";

  if (!contentType.includes("application/json")) {
    throw new Error("Voye done yo nan fòma JSON.");
  }

  const body = await request.json();

  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new Error("Done JSON yo pa valab.");
  }

  return body;
}

function getPathId(path, prefix) {
  if (!path.startsWith(prefix)) return null;

  const id = decodeURIComponent(
    path.slice(prefix.length).split("/")[0]
  );

  return id || null;
}


function isAuthorizedRootEmail(email, env) {
  const authorized = getEnvList(env.ROOT_EMAILS)
    .map(x => x.toLowerCase());

  return authorized.includes(
    String(email || "").toLowerCase()
  );
}

/* =========================
   2. BOOTSTRAP PREMIYE ROOT
========================= */

async function bootstrapRoot(request, env, token) {
  const email = String(token.email || "").toLowerCase();

  if (!email || !token.email_verified) {
    return error(
      "Ou dwe itilize yon imèl Firebase ki verifye.",
      403
    );
  }

  if (!isAuthorizedRootEmail(email, env)) {
    return error(
      "Imèl sa a pa otorize pou kreye Root.",
      403
    );
  }

  const existingRoot = await env.DB.prepare(`
    SELECT id
    FROM kp_users
    WHERE role = ?
    LIMIT 1
  `).bind(ROLE.ROOT).first();

  if (existingRoot) {
    return error(
      "Premye Root la deja egziste. Bootstrap fèmen.",
      409
    );
  }

  const existingUser = await env.DB.prepare(`
    SELECT id
    FROM kp_users
    WHERE firebase_uid = ?
    LIMIT 1
  `).bind(token.sub).first();

  if (existingUser) {
    return error(
      "Itilizatè sa a deja gen yon pwofil.",
      409
    );
  }

  const body = await readBody(request);
  const name = cleanText(body.name, 120);

  if (!name) {
    return error("Non Root la obligatwa.");
  }

  const id = makeId("user");
  const timestamp = nowISO();

  const saved = await runGuarded(env, [
    guard(env, "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM kp_users WHERE role = 'root')"),
    env.DB.prepare(`
    INSERT INTO kp_users (
      id,
      firebase_uid,
      email,
      name,
      title,
      role,
      business_id,
      status,
      timezone,
      permissions_json,
      created_by_uid,
      created_at,
      updated_at
    )
    SELECT ?, ?, ?, ?, ?, ?, NULL, 'active', ?, '{}', ?, ?, ?
    WHERE NOT EXISTS (SELECT 1 FROM kp_users WHERE role = 'root')
  `).bind(
    id,
    token.sub,
    email,
    name,
    "Super Administratè",
    ROLE.ROOT,
    "America/Port-au-Prince",
    token.sub,
    timestamp,
    timestamp
  ),
    auditStatement(env, { firebase_uid: token.sub, email, role: ROLE.ROOT },
      "ROOT_BOOTSTRAPPED", "user", id)
  ]);

  if (!saved) {
    return error("Premye Root la deja egziste. Bootstrap fèmen.", 409);
  }

  return json({
    ok: true,
    message: "Premye Root KontaPlus la kreye avèk siksè.",
    user: {
      id,
      email,
      name,
      role: ROLE.ROOT
    }
  }, 201);
}

/* =========================
   3. PWOFIL ITILIZATÈ KONEKTE
========================= */

async function meRoute(auth) {
  const p = auth.profile;

  return json({
    ok: true,
    user: {
      id: p.id,
      firebase_uid: p.firebase_uid,
      email: p.email,
      name: p.name,
      title: p.title,
      role: p.role,
      business_id: p.business_id,
      status: p.status,
      access_start_date: p.access_start_date,
      access_end_date: p.access_end_date,
      daily_start_time: p.daily_start_time,
      daily_end_time: p.daily_end_time,
      timezone: p.timezone,
      permissions: auth.permissions
    }
  });
}

/* =========================
   4. VERIFYE WÒL NOUVO ITILIZATÈ
========================= */

function validateNewRole(actor, requestedRole) {
  if (!ALLOWED_ROLES.includes(requestedRole)) {
    throw new Error("Wòl itilizatè a pa valab.");
  }

  if (actor.role === ROLE.ROOT) {
    if (requestedRole === ROLE.ROOT) {
      throw new Error(
        "Ou pa kapab kreye yon lòt Root atravè jesyon nòmal."
      );
    }

    return;
  }

  if (actor.role === ROLE.PDG) {
    if (
      ![
        ROLE.ADMIN,
        ROLE.SUPERVISOR,
        ROLE.EMPLOYEE
      ].includes(requestedRole)
    ) {
      throw new Error(
        "PDG kapab kreye Adminbiznis, Sipèvizè ak Anplwaye sèlman."
      );
    }

    return;
  }

  if (actor.role === ROLE.ADMIN) {
    if (
      ![
        ROLE.SUPERVISOR,
        ROLE.EMPLOYEE
      ].includes(requestedRole)
    ) {
      throw new Error(
        "Adminbiznis kapab kreye Sipèvizè ak Anplwaye sèlman."
      );
    }

    return;
  }

  throw new Error(
    "Ou pa gen otorizasyon pou kreye itilizatè."
  );
}

/* =========================
   5. LISTE ITILIZATÈ
========================= */

async function listUsers(env, profile, url) {
  requirePermission(profile, "users", "read");

  const requestedBusiness =
    url.searchParams.get("business_id");

  let businessId = profile.business_id;

  if (isRoot(profile)) {
    businessId = requestedBusiness || null;
  }

  let sql = `
    SELECT
      id,
      firebase_uid,
      email,
      name,
      title,
      role,
      business_id,
      status,
      access_start_date,
      access_end_date,
      daily_start_time,
      daily_end_time,
      timezone,
      permissions_json,
      created_by_uid,
      created_at,
      updated_at
    FROM kp_users
  `;

  const params = [];

  if (businessId) {
    sql += " WHERE business_id = ?";
    params.push(businessId);
  } else if (!isRoot(profile)) {
    throw new Error("Aksè biznis pa disponib.");
  }

  sql += " ORDER BY created_at DESC LIMIT 500";

  const result = await env.DB.prepare(sql)
    .bind(...params)
    .all();

  const users = (result.results || []).map(user => ({
    ...user,
    permissions: parseJSON(user.permissions_json, {})
  }));

  return json({
    ok: true,
    total: users.length,
    users
  });
}

/* =========================
   KONT FIREBASE (SERVICE ACCOUNT)
========================= */

function base64Url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function getFirebaseServiceAccount(env) {
  // Sipòte Secret JSON FIREBASE_SERVICE_ACCOUNT ak ansyen Secrets separe yo.
  let account = null;
  if (env.FIREBASE_SERVICE_ACCOUNT) {
    try {
      account = typeof env.FIREBASE_SERVICE_ACCOUNT === "string"
        ? JSON.parse(env.FIREBASE_SERVICE_ACCOUNT)
        : env.FIREBASE_SERVICE_ACCOUNT;
    } catch {
      throw new Error("FIREBASE_SERVICE_ACCOUNT pa yon JSON service account valab.");
    }
  }
  const clientEmail = cleanText(account?.client_email || env.FIREBASE_CLIENT_EMAIL, 255);
  const privateKey = account?.private_key || env.FIREBASE_PRIVATE_KEY;
  if (!clientEmail || typeof privateKey !== "string" || !privateKey.includes("PRIVATE KEY")) {
    throw new Error("Secret FIREBASE_SERVICE_ACCOUNT la dwe genyen client_email ak private_key.");
  }
  if (account?.project_id && env.FIREBASE_PROJECT_ID && account.project_id !== env.FIREBASE_PROJECT_ID) {
    throw new Error("Service Account la pa soti nan FIREBASE_PROJECT_ID ki konfigire a.");
  }
  return { clientEmail, privateKey };
}

async function getGoogleAccessToken(env) {
  const serviceAccount = getFirebaseServiceAccount(env);
  const encode = obj => base64Url(new TextEncoder().encode(JSON.stringify(obj)));
  const iat = Math.floor(Date.now() / 1000);
  const unsigned = `${encode({ alg: "RS256", typ: "JWT" })}.${encode({
    iss: serviceAccount.clientEmail,
    scope: "https://www.googleapis.com/auth/identitytoolkit",
    aud: "https://oauth2.googleapis.com/token",
    iat,
    exp: iat + 3600
  })}`;
  const pem = serviceAccount.privateKey
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");
  const key = await crypto.subtle.importKey(
    "pkcs8", decodeBase64(pem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned)
  );
  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: `${unsigned}.${base64Url(signature)}`
    })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.access_token) {
    throw new Error("Koneksyon Service Account Firebase la echwe.");
  }
  return data.access_token;
}

async function firebaseAccounts(env, suffix, body) {
  if (!env.FIREBASE_PROJECT_ID) throw new Error("FIREBASE_PROJECT_ID pa konfigire.");
  const accessToken = await getGoogleAccessToken(env);
  const response = await fetch(
    `https://identitytoolkit.googleapis.com/v1/projects/${encodeURIComponent(env.FIREBASE_PROJECT_ID)}/accounts${suffix}`,
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(body)
    }
  );
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(`Operasyon Firebase la echwe: ${data.error?.message || response.status}`);
  }
  return data;
}

async function verifyFirebaseAccountMatches(env, firebaseUid, email) {
  const data = await firebaseAccounts(env, ":lookup", { localId: [firebaseUid] });
  const account = Array.isArray(data.users) ? data.users[0] : null;
  if (!account || account.localId !== firebaseUid) {
    throw new Error("UID Firebase sa a pa koresponn ak yon kont ki egziste.");
  }
  if (String(account.email || "").trim().toLowerCase() !== email) {
    throw new Error("Imèl la pa koresponn ak UID Firebase ou bay la.");
  }
  if (account.disabled) throw new Error("Kont Firebase sa a dezaktive.");
  return account;
}

/* =========================
   6. KREYE PWOFIL ITILIZATÈ
   REMAK:
   Firebase Auth account la dwe deja egziste.
   Worker sa a pa kreye kont Firebase nan pati sa a.
========================= */

async function createUser(request, env, actor) {
  requirePermission(actor, "users", "create");

  const body = await readBody(request);

  let firebaseUid = cleanText(body.firebase_uid, 128);
  const email = cleanText(body.email, 254).toLowerCase();
  const name = cleanText(body.name, 120);
  const title = cleanText(body.title, 120);
  const role = cleanText(body.role, 40);

  const password = String(body.password || "");

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !name || !role) {
    return error("Bay yon imèl valab, non ak wòl.");
  }

  if (!firebaseUid && password.length < 8) {
    return error("Bay yon modpas ki gen omwen 8 karaktè.");
  }

  validateNewRole(actor, role);

  const existing = await env.DB.prepare(`
    SELECT id
    FROM kp_users
    WHERE firebase_uid = ? OR lower(email) = ?
    LIMIT 1
  `).bind(firebaseUid, email).first();

  if (existing) {
    return error(
      "Kont sa a deja anrejistre nan KontaPlus.",
      409
    );
  }

  let businessId = null;

  if (role !== ROLE.ROOT) {
    businessId = isRoot(actor)
      ? cleanText(body.business_id, 128)
      : actor.business_id;

    if (!businessId) {
      return error(
        "Ou dwe bay yon business_id pou itilizatè sa a."
      );
    }

    const business = await env.DB.prepare(`
      SELECT id
      FROM kp_businesses
      WHERE id = ?
      LIMIT 1
    `).bind(businessId).first();

    if (!business) {
      return error("Biznis sa a pa egziste.", 404);
    }

    if (!isRoot(actor) && businessId !== actor.business_id) {
      return error(
        "Ou pa kapab kreye itilizatè nan yon lòt biznis.",
        403
      );
    }
  }

  const permissions = body.permissions || {};

  if (
    !permissions ||
    typeof permissions !== "object" ||
    Array.isArray(permissions)
  ) {
    return error("Pèmisyon yo dwe yon objè JSON.");
  }

  if (!canGrant(actor, permissions)) {
    return error("Ou pa ka bay yon pèmisyon ou pa genyen.", 403);
  }

  const timestamp = nowISO();
  const id = makeId("user");

  const status = body.status === "inactive"
    ? "inactive"
    : "active";

  const timezone = cleanText(
    body.timezone || "America/Port-au-Prince",
    100
  );
  try { new Intl.DateTimeFormat("en-US", { timeZone: timezone }); }
  catch { return error("Timezone la pa valab."); }
  const datePattern = /^\d{4}-\d{2}-\d{2}$/;
  for (const field of ["access_start_date", "access_end_date"]) {
    if (body[field] && (!datePattern.test(body[field]) || !isRealDay(body[field]))) return error(`Dat ${field} la pa valab.`);
  }
  if (body.access_start_date && body.access_end_date && body.access_end_date < body.access_start_date) return error("Dat fen aksè a pa kapab vini anvan dat kòmansman an.");
  const timePattern = /^(?:[01]\d|2[0-3]):[0-5]\d$/;
  for (const field of ["daily_start_time", "daily_end_time"]) {
    if (body[field] && !timePattern.test(body[field])) return error(`Lè ${field} la pa valab.`);
  }

  // Kreye kont Firebase la sèlman apre tout verifikasyon yo pase.
  let createdAccount = false;

  if (!firebaseUid) {
    const account = await firebaseAccounts(env, "", {
      email, password, displayName: name
    });
    firebaseUid = account.localId;
    createdAccount = true;
  } else {
    // Verifye UID ak imèl la sou Firebase anvan kreye pwofil D1 la.
    await verifyFirebaseAccountMatches(env, firebaseUid, email);
  }

  try {
  await env.DB.batch([
    env.DB.prepare(`
      INSERT INTO kp_users (
        id,
        firebase_uid,
        email,
        name,
        title,
        role,
        business_id,
        status,
        access_start_date,
        access_end_date,
        daily_start_time,
        daily_end_time,
        timezone,
        permissions_json,
        created_by_uid,
        created_at,
        updated_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      id,
      firebaseUid,
      email,
      name,
      title || null,
      role,
      businessId,
      status,
      body.access_start_date || null,
      body.access_end_date || null,
      body.daily_start_time || null,
      body.daily_end_time || null,
      timezone,
      JSON.stringify(permissions),
      actor.firebase_uid,
      timestamp,
      timestamp
    ),
    auditStatement(
    env,
    actor,
    "USER_CREATED",
    "user",
    id,
    {
      email,
      role,
      business_id: businessId
    }
  )
  ]);
  } catch (err) {
    // Pa kite yon kont Firebase san pwofil.
    if (createdAccount) {
      await firebaseAccounts(env, ":delete", { localId: firebaseUid });
    }
    throw err;
  }

  return json({
    ok: true,
    message: "Pwofil itilizatè a kreye avèk siksè.",
    user: {
      id,
      firebase_uid: firebaseUid,
      email,
      name,
      title,
      role,
      business_id: businessId,
      status
    }
  }, 201);
}

/* =========================
   7. MODIFYE ITILIZATÈ
========================= */

async function updateUser(request, env, actor, userId) {
  requirePermission(actor, "users", "update");

  const target = await env.DB.prepare(`
    SELECT *
    FROM kp_users
    WHERE id = ?
    LIMIT 1
  `).bind(userId).first();

  if (!target) {
    return error("Itilizatè sa a pa egziste.", 404);
  }

  if (!canManageTarget(actor, target)) {
    return error(
      "Ou pa gen aksè pou modifye itilizatè sa a.",
      403
    );
  }

  if (target.role === ROLE.ROOT && !isRoot(actor)) {
    return error(
      "Se Root sèlman ki kapab modifye Root.",
      403
    );
  }

  const body = await readBody(request);

  const newRole = body.role
    ? cleanText(body.role, 40)
    : target.role;

  if (newRole !== target.role) {
    validateNewRole(actor, newRole);
  }

  let newBusinessId = target.business_id;

  if (isRoot(actor) && body.business_id !== undefined) {
    newBusinessId = body.business_id
      ? cleanText(body.business_id, 128)
      : null;
  }

  if (!isRoot(actor) && newBusinessId !== actor.business_id) {
    return error(
      "Ou pa kapab deplase itilizatè sa a nan yon lòt biznis.",
      403
    );
  }

  if (newRole !== ROLE.ROOT && !newBusinessId) {
    return error("Yon itilizatè ki pa Root dwe gen yon business_id.");
  }

  if (
    newBusinessId &&
    newRole !== ROLE.ROOT
  ) {
    const business = await env.DB.prepare(`
      SELECT id
      FROM kp_businesses
      WHERE id = ?
      LIMIT 1
    `).bind(newBusinessId).first();

    if (!business) {
      return error("Biznis sa a pa egziste.", 404);
    }
  }

  const allowedFields = [
    "name",
    "title",
    "status",
    "access_start_date",
    "access_end_date",
    "daily_start_time",
    "daily_end_time",
    "timezone"
  ];

  const values = {};
  for (const field of allowedFields) if (body[field] !== undefined) values[field] = body[field];
  if (values.status !== undefined && !["active", "inactive"].includes(values.status)) return error("Estati itilizatè a dwe active oswa inactive.");
  const startDate = values.access_start_date ?? target.access_start_date;
  const endDate = values.access_end_date ?? target.access_end_date;
  const datePattern = /^\d{4}-\d{2}-\d{2}$/;
  for (const [field, value] of [["access_start_date", startDate], ["access_end_date", endDate]]) {
    if (value && (!datePattern.test(value) || !isRealDay(value))) return error(`Dat ${field} la pa valab.`);
  }
  if (startDate && endDate && endDate < startDate) return error("Dat fen aksè a pa kapab vini anvan dat kòmansman an.");
  const timePattern = /^(?:[01]\d|2[0-3]):[0-5]\d$/;
  for (const field of ["daily_start_time", "daily_end_time"]) if (values[field] && !timePattern.test(values[field])) return error(`Lè ${field} la pa valab.`);
  if (values.timezone !== undefined) {
    try { new Intl.DateTimeFormat("en-US", { timeZone: values.timezone }); }
    catch { return error("Timezone la pa valab."); }
  }

  if (body.permissions !== undefined) {
    if (
      !body.permissions ||
      typeof body.permissions !== "object" ||
      Array.isArray(body.permissions)
    ) {
      return error("Pèmisyon yo pa valab.");
    }

    if (!canGrant(actor, body.permissions)) {
      return error("Ou pa ka bay yon pèmisyon ou pa genyen.", 403);
    }

    values.permissions_json = JSON.stringify(
      body.permissions
    );
  }

  const assignments = [];
  const params = [];

  for (const [field, value] of Object.entries(values)) {
    assignments.push(`${field} = ?`);
    params.push(
      field === "name" || field === "title" ||
      field === "status" || field === "timezone"
        ? cleanText(value, 200)
        : value
    );
  }

  assignments.push("role = ?");
  params.push(newRole);

  assignments.push("business_id = ?");
  params.push(newBusinessId);

  assignments.push("updated_at = ?");
  params.push(nowISO());

  params.push(userId);

  await env.DB.batch([
    env.DB.prepare(`
    UPDATE kp_users
    SET ${assignments.join(", ")}
    WHERE id = ?
  `).bind(...params),
    auditStatement(
    env,
    actor,
    "USER_UPDATED",
    "user",
    userId,
    {
      changed_fields: [
        ...Object.keys(values),
        "role",
        "business_id"
      ]
    }
  )
  ]);

  return json({
    ok: true,
    message: "Pwofil itilizatè a modifye avèk siksè."
  });
}

/* =========================
   8. DEZAKTIVE / REAKTIVE
========================= */

async function changeUserStatus(env, actor, userId, status) {
  requirePermission(actor, "users", "update");

  if (!["active", "inactive"].includes(status)) {
    return error("Estati a pa valab.");
  }

  const target = await env.DB.prepare(`
    SELECT *
    FROM kp_users
    WHERE id = ?
    LIMIT 1
  `).bind(userId).first();

  if (!target) {
    return error("Itilizatè a pa egziste.", 404);
  }

  if (!canManageTarget(actor, target)) {
    return error("Ou pa kapab modifye kont sa a.", 403);
  }

  if (target.role === ROLE.ROOT) {
    return error(
      "Ou pa kapab dezaktive Root atravè fonksyon sa a.",
      403
    );
  }

  await env.DB.batch([
    env.DB.prepare(`
    UPDATE kp_users
    SET status = ?, updated_at = ?
    WHERE id = ?
  `).bind(status, nowISO(), userId),
    auditStatement(
    env,
    actor,
    status === "active" ? "USER_ACTIVATED" : "USER_DEACTIVATED",
    "user",
    userId
  )
  ]);

  return json({
    ok: true,
    message: status === "active"
      ? "Kont itilizatè a aktive."
      : "Kont itilizatè a dezaktive."
  });
}
// ======================================================
// PART 3/4 — CATEGORIES, PRODUCTS, STOCK, CUSTOMERS
// ======================================================

// ------------------------------
// CATEGORIES
// ------------------------------

async function listCategories(env, user) {
  requirePermission(user, "categories", "read");

  const result = await env.DB.prepare(`
    SELECT *
    FROM kp_categories
    WHERE business_id = ?
    ORDER BY name ASC
  `).bind(user.business_id).all();

  return json({
    ok: true,
    categories: result.results || []
  });
}

async function createCategory(request, env, user) {
  requirePermission(user, "categories", "create");

  const body = await request.json();

  const id = crypto.randomUUID();
  const name = String(body.name || "").trim();
  const color = String(body.color || "#2563eb");

  if (!name) {
    return error("Non kategori a obligatwa", 400);
  }

  await env.DB.batch([
    env.DB.prepare(`
    INSERT INTO kp_categories (
      id, business_id, name, color, updated_at
    ) VALUES (?, ?, ?, ?, ?)
  `).bind(
    id,
    user.business_id,
    name,
    color,
    now()
  ),
    auditStatement(env, user, "category.create", "category", id, {
    name
  })
  ]);

  return json({
    ok: true,
    id,
    message: "Kategori kreye avèk siksè"
  }, 201);
}

async function updateCategory(request, env, user, id) {
  requirePermission(user, "categories", "update");

  const body = await request.json();

  const fields = [];
  const values = [];

  if (body.name !== undefined) {
    const name = String(body.name).trim();

    if (!name) {
      return error("Non kategori a pa valab", 400);
    }

    fields.push("name = ?");
    values.push(name);
  }

  if (body.color !== undefined) {
    fields.push("color = ?");
    values.push(String(body.color));
  }

  if (!fields.length) {
    return error("Pa gen okenn chanjman", 400);
  }

  fields.push("updated_at = ?");
  values.push(now());

  values.push(id, user.business_id);

  const saved = await runGuarded(env, [
    guard(env, "SELECT 1 FROM kp_categories WHERE id = ? AND business_id = ?", id, user.business_id),
    env.DB.prepare(`
    UPDATE kp_categories
    SET ${fields.join(", ")}
    WHERE id = ? AND business_id = ?
  `).bind(...values),
    auditStatement(env, user, "category.update", "category", id, body)
  ]);

  if (!saved) {
    return error("Kategori pa jwenn", 404);
  }

  return json({
    ok: true,
    message: "Kategori modifye"
  });
}

async function deleteCategory(env, user, id) {
  requirePermission(user, "categories", "delete");

  const used = await env.DB.prepare(`
    SELECT COUNT(*) AS total
    FROM kp_products
    WHERE category_id = ? AND business_id = ?
  `).bind(id, user.business_id).first();

  if (Number(used?.total || 0) > 0) {
    return error(
      "Ou pa ka efase kategori sa a paske gen pwodwi ki ladan",
      409
    );
  }

  const found = await env.DB.prepare(
    "SELECT id FROM kp_categories WHERE id = ? AND business_id = ?"
  ).bind(id, user.business_id).first();

  if (!found) return error("Kategori pa jwenn.", 404);

  if (!(await deleteRecord(env, user, user.business_id, "categories", id, makeId("del")))) {
    return error("Kategori sa a deja itilize; ou pa ka efase li.", 409);
  }

  return json({ ok: true, message: "Kategori efase" });
}

// ------------------------------
// PRODUCTS
// ------------------------------

async function listProducts(request, env, user) {
  requirePermission(user, "products", "read");

  const url = new URL(request.url);

  const search = String(url.searchParams.get("search") || "").trim();
  const active = url.searchParams.get("active");

  let sql = `
    SELECT
      p.*,
      c.name AS category_name
    FROM kp_products p
    LEFT JOIN kp_categories c
      ON c.id = p.category_id
      AND c.business_id = p.business_id
    WHERE p.business_id = ?
  `;

  const values = [user.business_id];

  if (search) {
    sql += `
      AND (
        p.name LIKE ?
        OR p.code LIKE ?
        OR p.barcode LIKE ?
      )
    `;

    const term = `%${search}%`;
    values.push(term, term, term);
  }

  if (active === "true") {
    sql += " AND p.active = 1";
  } else if (active === "false") {
    sql += " AND p.active = 0";
  }

  sql += " ORDER BY p.name ASC LIMIT 500";

  const result = await env.DB.prepare(sql)
    .bind(...values)
    .all();

  return json({
    ok: true,
    products: result.results || []
  });
}

async function createProduct(request, env, user) {
  requirePermission(user, "products", "create");

  const body = await request.json();

  const id = crypto.randomUUID();
  const name = String(body.name || "").trim();
  const code = String(body.code || "").trim();
  const barcode = String(body.barcode || "").trim();

  const price = Number(body.price || 0);
  const cost = Number(body.cost || 0);
  const stock = Number(body.stock || 0);
  const minStock = Number(body.min_stock || 0);

  if (!name) {
    return error("Non pwodwi a obligatwa", 400);
  }

  if (
    !Number.isFinite(price) ||
    !Number.isFinite(cost) ||
    !Number.isFinite(stock) ||
    !Number.isFinite(minStock) ||
    price < 0 ||
    cost < 0 ||
    stock < 0 ||
    minStock < 0
  ) {
    return error("Valè pri oswa stock pa valab", 400);
  }

  const categoryId = body.category_id || null;

  if (categoryId) {
    const category = await env.DB.prepare(`
      SELECT id
      FROM kp_categories
      WHERE id = ? AND business_id = ?
    `).bind(categoryId, user.business_id).first();

    if (!category) {
      return error("Kategori sa a pa egziste", 400);
    }
  }

  const timestamp = now();

  const statements = [env.DB.prepare(`
    INSERT INTO kp_products (
      id,
      business_id,
      uid,
      code,
      barcode,
      name,
      description,
      category_id,
      price,
      cost,
      stock,
      min_stock,
      unit,
      active,
      updated_at
    ) VALUES (
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?
    )
  `).bind(
    id,
    user.business_id,
    user.firebase_uid,
    code || null,
    barcode || null,
    name,
    String(body.description || ""),
    categoryId,
    price,
    cost,
    stock,
    minStock,
    String(body.unit || "unité"),
    timestamp
  )];

  if (stock > 0) {
    statements.push(env.DB.prepare(`
      INSERT INTO kp_stock_moves (
        id,
        business_id,
        product_id,
        actor_uid,
        move_type,
        quantity,
        reference_id,
        note,
        created_at
      ) VALUES (?, ?, ?, ?, 'initial', ?, ?, ?, ?)
    `).bind(
      crypto.randomUUID(),
      user.business_id,
      id,
      user.firebase_uid,
      stock,
      id,
      "Stock inisyal",
      timestamp
    ));
  }

  statements.push(auditStatement(env, user, "product.create", "product", id, {
    name,
    stock
  }));

  await env.DB.batch(statements);


  return json({
    ok: true,
    id,
    message: "Pwodwi kreye avèk siksè"
  }, 201);
}

async function updateProduct(request, env, user, id) {
  requirePermission(user, "products", "update");

  const body = await request.json();

  const allowed = [
    "name",
    "code",
    "barcode",
    "description",
    "category_id",
    "price",
    "cost",
    "min_stock",
    "unit",
    "active"
  ];

  const fields = [];
  const values = [];

  for (const key of allowed) {
    if (body[key] === undefined) continue;

    let value = body[key];

    if (["price", "cost", "min_stock"].includes(key)) {
      value = Number(value);

      if (!Number.isFinite(value) || value < 0) {
        return error(`Valè ${key} pa valab`, 400);
      }
    }

    if (key === "name") {
      value = String(value).trim();

      if (!value) {
        return error("Non pwodwi a pa ka vid", 400);
      }
    }

    if (key === "active") {
      value = value ? 1 : 0;
    }

    if (key === "category_id" && value) {
      const category = await env.DB.prepare(`
        SELECT id
        FROM kp_categories
        WHERE id = ? AND business_id = ?
      `).bind(value, user.business_id).first();

      if (!category) {
        return error("Kategori sa a pa egziste", 400);
      }
    }

    fields.push(`${key} = ?`);
    values.push(value);
  }

  if (!fields.length) {
    return error("Pa gen okenn chanjman", 400);
  }

  fields.push("updated_at = ?");
  values.push(now(), id, user.business_id);

  const saved = await runGuarded(env, [
    guard(env, "SELECT 1 FROM kp_products WHERE id = ? AND business_id = ?", id, user.business_id),
    env.DB.prepare(`
    UPDATE kp_products
    SET ${fields.join(", ")}
    WHERE id = ? AND business_id = ?
  `).bind(...values),
    auditStatement(env, user, "product.update", "product", id, body)
  ]);

  if (!saved) {
    return error("Pwodwi pa jwenn", 404);
  }

  return json({
    ok: true,
    message: "Pwodwi modifye"
  });
}

async function deleteProduct(env, user, id) {
  requirePermission(user, "products", "delete");

  const used = await env.DB.prepare(`
    SELECT COUNT(*) AS total
    FROM kp_sale_items
    WHERE product_id = ? AND business_id = ?
  `).bind(id, user.business_id).first();

  if (Number(used?.total || 0) > 0) {
    return error(
      "Pwodwi sa a deja parèt nan lavant; dezaktive li pito",
      409
    );
  }

  const found = await env.DB.prepare(
    "SELECT id FROM kp_products WHERE id = ? AND business_id = ?"
  ).bind(id, user.business_id).first();

  if (!found) return error("Pwodwi pa jwenn.", 404);

  if (!(await deleteRecord(env, user, user.business_id, "products", id, makeId("del")))) {
    return error("Pwodwi sa a deja itilize; ou pa ka efase li.", 409);
  }

  return json({ ok: true, message: "Pwodwi efase" });
}

// ------------------------------
// STOCK
// ------------------------------

async function adjustStock(request, env, user, id) {
  requirePermission(user, "stock", "adjust");

  const body = await request.json();

  const type = String(body.type || "");
  const quantity = Number(body.quantity);

  const allowedTypes = [
    "in",
    "out",
    "correction"
  ];

  if (!allowedTypes.includes(type)) {
    return error("Kalite mouvman stock pa valab", 400);
  }

  if (!Number.isFinite(quantity) || quantity <= 0) {
    return error("Kantite a dwe pi gran pase zewo", 400);
  }

  const product = await env.DB.prepare(`
    SELECT id, stock
    FROM kp_products
    WHERE id = ? AND business_id = ?
  `).bind(id, user.business_id).first();

  if (!product) {
    return error("Pwodwi pa jwenn", 404);
  }

  let newStock;

  if (type === "in") {
    newStock = Number(product.stock) + quantity;
  } else if (type === "out") {
    newStock = Number(product.stock) - quantity;

    if (newStock < 0) {
      return error("Stock la pa sifi", 409);
    }
  } else {
    // correction: quantity reprezante nouvo stock final la
    newStock = quantity;
  }

  const delta = newStock - Number(product.stock);
  const timestamp = now();

  const saved = await runGuarded(env, [
    guard(env,
      "SELECT 1 FROM kp_products WHERE id = ? AND business_id = ? AND stock = ?",
      id, user.business_id, product.stock),
    env.DB.prepare(`
      UPDATE kp_products SET stock = ?, updated_at = ?
      WHERE id = ? AND business_id = ?
    `).bind(newStock, timestamp, id, user.business_id),
    env.DB.prepare(`
    INSERT INTO kp_stock_moves (
      id,
      business_id,
      product_id,
      actor_uid,
      move_type,
      quantity,
      reference_id,
      note,
      created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).bind(
    crypto.randomUUID(),
    user.business_id,
    id,
    user.firebase_uid,
    type,
    delta,
    body.reference_id || null,
    String(body.note || ""),
    timestamp
  ),
      auditStatement(env, user, "stock.adjust", "product", id, {
    type,
    quantity,
    delta,
    new_stock: newStock
  })
  ]);

  if (!saved) {
    return error("Stock la chanje pandan operasyon an. Rekòmanse.", 409);
  }


  return json({
    ok: true,
    old_stock: Number(product.stock),
    new_stock: newStock,
    delta,
    message: "Stock ajiste avèk siksè"
  });
}

async function stockHistory(env, user, id) {
  requirePermission(user, "stock", "read");

  const result = await env.DB.prepare(`
    SELECT *
    FROM kp_stock_moves
    WHERE product_id = ? AND business_id = ?
    ORDER BY created_at DESC
    LIMIT 200
  `).bind(id, user.business_id).all();

  return json({
    ok: true,
    movements: result.results || []
  });
}


// ------------------------------
// CUSTOMERS
// ------------------------------

async function listCustomers(request, env, user) {
  requirePermission(user, "customers", "read");

  const url = new URL(request.url);
  const search = String(url.searchParams.get("search") || "").trim();

  let sql = `
    SELECT *
    FROM kp_customers
    WHERE business_id = ?
  `;

  const values = [user.business_id];

  if (search) {
    sql += `
      AND (
        name LIKE ?
        OR phone LIKE ?
        OR email LIKE ?
      )
    `;

    const term = `%${search}%`;
    values.push(term, term, term);
  }

  sql += " ORDER BY name ASC LIMIT 500";

  const result = await env.DB.prepare(sql)
    .bind(...values)
    .all();

  return json({
    ok: true,
    customers: result.results || []
  });
}

async function createCustomer(request, env, user) {
  requirePermission(user, "customers", "create");

  const body = await request.json();

  const id = crypto.randomUUID();
  const name = String(body.name || "").trim();

  if (!name) {
    return error("Non kliyan an obligatwa", 400);
  }

  const credit = Number(body.credit || 0);

  if (!Number.isFinite(credit) || credit < 0) {
    return error("Kredi kliyan an pa valab", 400);
  }

  if (credit !== 0) requirePermission(user, "customers", "update");

  await env.DB.batch([
    env.DB.prepare(`
    INSERT INTO kp_customers (
      id,
      business_id,
      name,
      phone,
      email,
      address,
      credit,
      updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).bind(
    id,
    user.business_id,
    name,
    String(body.phone || ""),
    String(body.email || ""),
    String(body.address || ""),
    credit,
    now()
  ),
    auditStatement(env, user, "customer.create", "customer", id, {
    name
  })
  ]);

  return json({
    ok: true,
    id,
    message: "Kliyan kreye avèk siksè"
  }, 201);
}

async function updateCustomer(request, env, user, id) {
  requirePermission(user, "customers", "update");

  const body = await request.json();

  const allowed = [
    "name",
    "phone",
    "email",
    "address",
    "credit"
  ];

  const fields = [];
  const values = [];

  for (const key of allowed) {
    if (body[key] === undefined) continue;

    let value = body[key];

    if (key === "name") {
      value = String(value).trim();

      if (!value) {
        return error("Non kliyan an pa valab", 400);
      }
    }

    if (key === "credit") {
      value = Number(value);

      if (!Number.isFinite(value) || value < 0) {
        return error("Kredi kliyan an pa valab", 400);
      }
    }

    fields.push(`${key} = ?`);
    values.push(value);
  }

  if (!fields.length) {
    return error("Pa gen okenn chanjman", 400);
  }

  fields.push("updated_at = ?");
  values.push(now(), id, user.business_id);

  const saved = await runGuarded(env, [
    guard(env, "SELECT 1 FROM kp_customers WHERE id = ? AND business_id = ?", id, user.business_id),
    env.DB.prepare(`
    UPDATE kp_customers
    SET ${fields.join(", ")}
    WHERE id = ? AND business_id = ?
  `).bind(...values),
    auditStatement(env, user, "customer.update", "customer", id, body)
  ]);

  if (!saved) {
    return error("Kliyan pa jwenn", 404);
  }

  return json({
    ok: true,
    message: "Kliyan modifye"
  });
}

async function deleteCustomer(env, user, id) {
  requirePermission(user, "customers", "delete");

  const used = await env.DB.prepare(`
    SELECT COUNT(*) AS total
    FROM kp_sales
    WHERE customer_id = ? AND business_id = ?
  `).bind(id, user.business_id).first();

  if (Number(used?.total || 0) > 0) {
    return error(
      "Kliyan sa a deja gen tranzaksyon; ou pa ka efase li",
      409
    );
  }

  const found = await env.DB.prepare(
    "SELECT id FROM kp_customers WHERE id = ? AND business_id = ?"
  ).bind(id, user.business_id).first();

  if (!found) return error("Kliyan pa jwenn.", 404);

  if (!(await deleteRecord(env, user, user.business_id, "customers", id, makeId("del")))) {
    return error("Kliyan sa a deja itilize; ou pa ka efase li.", 409);
  }

  return json({ ok: true, message: "Kliyan efase" });
}

/* =========================================================
   KONTAPLUS WORKER — PARTI 4/4
   Lavant • Tranzaksyon • Rapò • Offline Sync • Routes
========================================================= */

/* =========================
   1. KREYE LAVANT
========================= */

async function createSale(request, env, profile) {
  requirePermission(profile, "sales", "create");

  const body = await readBody(request);

  const businessId = getBusinessId(
    profile,
    body.business_id || null
  );

  await ensureBusiness(env, businessId);

  // Frontend lan voye menm X-Mutation-ID a lè li re-eseye.
  const header = cleanText(request.headers.get("X-Mutation-ID"), 128);
  const mutationKey = header ? `sale:${businessId}:${header}` : null;

  if (mutationKey) {
    const done = await env.DB.prepare(
      "SELECT record_key FROM kp_sync_events WHERE mutation_id = ?"
    ).bind(mutationKey).first();

    if (done) {
      return json({ ok: true, duplicate: true, sale: { id: done.record_key } });
    }
  }

  const items = body.items;

  if (!Array.isArray(items) || items.length === 0) {
    return error("Yon lavant dwe genyen omwen yon pwodwi.");
  }

  if (items.length > 100) {
    return error("Twòp pwodwi nan menm lavant lan.");
  }

  const customerId = body.customer_id || null;

  if (customerId) {
    const customer = await env.DB.prepare(`
      SELECT id
      FROM kp_customers
      WHERE id = ?
        AND business_id = ?
    `).bind(customerId, businessId).first();

    if (!customer) {
      return error("Kliyan sa a pa egziste.", 404);
    }
  }

  const aggregated = new Map();

  for (const item of items) {
    const productId = cleanText(item.product_id, 128);
    const qty = toNumber(item.qty, NaN);

    if (!productId || !Number.isFinite(qty) || qty <= 0) {
      return error("Pwodwi oswa kantite a pa valab.");
    }

    aggregated.set(
      productId,
      (aggregated.get(productId) || 0) + qty
    );
  }

  const products = [];
  let subtotal = 0;

  for (const [productId, qty] of aggregated.entries()) {
    const product = await env.DB.prepare(`
      SELECT *
      FROM kp_products
      WHERE id = ?
        AND business_id = ?
        AND active = 1
      LIMIT 1
    `).bind(productId, businessId).first();

    if (!product) {
      return error(
        `Pwodwi ${productId} pa egziste oswa li dezaktive.`,
        404
      );
    }

    if (Number(product.stock) < qty) {
      return error(
        `Stock ensifizan pou ${product.name}. Stock disponib: ${product.stock}.`,
        409
      );
    }

    const lineTotal = Number(product.price) * qty;

    subtotal += lineTotal;

    products.push({
      product,
      qty,
      lineTotal
    });
  }

  const discount = toNumber(body.discount, 0);
  const tax = toNumber(body.tax, 0);

  if (
    !Number.isFinite(discount) ||
    !Number.isFinite(tax) ||
    discount < 0 ||
    tax < 0 ||
    discount > subtotal
  ) {
    return error("Rabè oswa taks la pa valab.");
  }

  const total = subtotal - discount + tax;
  const paidAmount = toNumber(body.paid_amount, total);

  if (
    !Number.isFinite(paidAmount) ||
    paidAmount < 0
  ) {
    return error("Montan peye a pa valab.");
  }

  const paymentType = cleanText(
    body.payment_type || "cash",
    30
  );

  const saleId = makeId("sale");
  const receiptNo = cleanText(
    body.receipt_no || `KP-${Date.now()}`,
    80
  );

  const timestamp = nowISO();
  const saleDate = parseSaleDate(body.date);

  const statements = [];

  statements.push(
    env.DB.prepare(`
      INSERT INTO kp_sales (
        id,
        business_id,
        receipt_no,
        seller_uid,
        seller_name,
        customer_id,
        subtotal,
        discount,
        tax,
        total,
        paid_amount,
        payment_type,
        cancelled,
        date,
        created_at,
        updated_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
    `).bind(
      saleId,
      businessId,
      receiptNo,
      profile.firebase_uid,
      profile.name,
      customerId,
      subtotal,
      discount,
      tax,
      total,
      paidAmount,
      paymentType,
      saleDate,
      timestamp,
      timestamp
    )
  );

  for (const entry of products) {
    const p = entry.product;
    const qty = entry.qty;

    statements.push(
      guard(env,
        "SELECT 1 FROM kp_products WHERE id = ? AND business_id = ? AND active = 1 AND stock >= ?",
        p.id, businessId, qty)
    );

    statements.push(
      env.DB.prepare(`
        UPDATE kp_products
        SET stock = stock - ?, updated_at = ?
        WHERE id = ?
          AND business_id = ?
          AND active = 1
          AND stock >= ?
      `).bind(
        qty,
        timestamp,
        p.id,
        businessId,
        qty
      )
    );

    statements.push(
      env.DB.prepare(`
        INSERT INTO kp_sale_items (
          id,
          business_id,
          sale_id,
          product_id,
          product_name,
          code,
          qty,
          price,
          cost,
          line_total,
          updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        makeId("item"),
        businessId,
        saleId,
        p.id,
        p.name,
        p.code || null,
        qty,
        Number(p.price),
        Number(p.cost),
        entry.lineTotal,
        timestamp
      )
    );

    statements.push(
      env.DB.prepare(`
        INSERT INTO kp_stock_moves (
          id,
          business_id,
          product_id,
          actor_uid,
          move_type,
          quantity,
          reference_id,
          note,
          created_at
        )
        VALUES (?, ?, ?, ?, 'sale', ?, ?, ?, ?)
      `).bind(
        makeId("stock"),
        businessId,
        p.id,
        profile.firebase_uid,
        qty,
        saleId,
        `Lavant ${receiptNo}`,
        timestamp
      )
    );
  }

  statements.push(
    env.DB.prepare(`
      INSERT INTO kp_transactions (
        id,
        business_id,
        type,
        amount,
        description,
        reference,
        created_by_uid,
        created_at,
        updated_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      makeId("trans"),
      businessId,
      "sale",
      paidAmount,
      `Peman lavant ${receiptNo}`,
      saleId,
      profile.firebase_uid,
      timestamp,
      timestamp
    )
  );

  // Vant a kredi: ajoute rès la sou kont kliyan an.
  if (customerId && total > paidAmount) {
    statements.push(env.DB.prepare(
      "UPDATE kp_customers SET credit = COALESCE(credit, 0) + ?, updated_at = ? WHERE id = ? AND business_id = ?"
    ).bind(total - paidAmount, timestamp, customerId, businessId));
  }

  if (mutationKey) {
    statements.push(
      guard(env,
        "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM kp_sync_events WHERE mutation_id = ?)",
        mutationKey),
      env.DB.prepare(`
        INSERT INTO kp_sync_events (
          id, mutation_id, business_id, actor_uid,
          store_name, record_key, action, created_at
        ) VALUES (?, ?, ?, ?, 'sales', ?, 'create', ?)
      `).bind(makeId("sync"), mutationKey, businessId,
        profile.firebase_uid, saleId, timestamp)
    );
  }

  statements.push(auditStatement(
    env,
    profile,
    "SALE_CREATED",
    "sale",
    saleId,
    {
      receipt_no: receiptNo,
      total,
      paid_amount: paidAmount
    }
  ));

  if (!(await runGuarded(env, statements))) {
    return error("Stock la chanje. Rekòmanse lavant lan.", 409);
  }


  return json({
    ok: true,
    message: "Lavant lan anrejistre.",
    sale: {
      id: saleId,
      receipt_no: receiptNo,
      subtotal,
      discount,
      tax,
      total,
      paid_amount: paidAmount,
      balance: Math.max(0, total - paidAmount),
      date: saleDate
    }
  }, 201);
}

/* =========================
   2. LISTE LAVANT
========================= */

async function listSales(env, profile, url) {
  requirePermission(profile, "sales", "read");

  const businessId = getBusinessId(
    profile,
    url.searchParams.get("business_id")
  );

  const from = url.searchParams.get("from");
  const to = url.searchParams.get("to");

  let sql = `
    SELECT *
    FROM kp_sales
    WHERE business_id = ?
  `;

  const params = [businessId];

  if (from) {
    sql += " AND date >= ?";
    params.push(rangeBound(from, false, profile.timezone || undefined));
  }

  if (to) {
    sql += " AND date <= ?";
    params.push(rangeBound(to, true, profile.timezone || undefined));
  }

  if (profile.role === ROLE.EMPLOYEE) {
    sql += " AND seller_uid = ?";
    params.push(profile.firebase_uid);
  }

  sql += " ORDER BY date DESC LIMIT 1000";

  const result = await env.DB.prepare(sql)
    .bind(...params)
    .all();

  return json({
    ok: true,
    sales: result.results || []
  });
}

/* =========================
   3. DETAY LAVANT
========================= */

async function saleDetails(env, profile, saleId) {
  requirePermission(profile, "sales", "read");

  const sale = await env.DB.prepare(`
    SELECT *
    FROM kp_sales
    WHERE id = ?
    LIMIT 1
  `).bind(saleId).first();

  if (!sale) {
    return error("Lavant sa a pa egziste.", 404);
  }

  assertSameBusiness(profile, sale.business_id);

  if (
    profile.role === ROLE.EMPLOYEE &&
    sale.seller_uid !== profile.firebase_uid
  ) {
    return error("Ou pa kapab wè lavant sa a.", 403);
  }

  const items = await env.DB.prepare(`
    SELECT *
    FROM kp_sale_items
    WHERE sale_id = ?
      AND business_id = ?
  `).bind(saleId, sale.business_id).all();

  return json({
    ok: true,
    sale,
    items: items.results || []
  });
}

/* =========================
   4. ANILE LAVANT
========================= */

async function cancelSale(request, env, profile, saleId) {
  requirePermission(profile, "sales", "cancel");

  const sale = await env.DB.prepare(`
    SELECT *
    FROM kp_sales
    WHERE id = ?
    LIMIT 1
  `).bind(saleId).first();

  if (!sale) {
    return error("Lavant lan pa egziste.", 404);
  }

  assertSameBusiness(profile, sale.business_id);

  if (Number(sale.cancelled) === 1) {
    return error("Lavant sa a deja anile.", 409);
  }

  const itemsResult = await env.DB.prepare(`
    SELECT *
    FROM kp_sale_items
    WHERE sale_id = ?
      AND business_id = ?
  `).bind(saleId, sale.business_id).all();

  const items = itemsResult.results || [];

  if (!items.length) {
    return error("Pa gen atik pou retounen.", 409);
  }

  const timestamp = nowISO();
  const statements = [];

  statements.push(
    guard(env,
      "SELECT 1 FROM kp_sales WHERE id = ? AND business_id = ? AND cancelled = 0",
      saleId, sale.business_id)
  );

  statements.push(
    env.DB.prepare(`
      UPDATE kp_sales
      SET cancelled = 1, updated_at = ?
      WHERE id = ?
        AND business_id = ?
        AND cancelled = 0
    `).bind(timestamp, saleId, sale.business_id)
  );

  for (const item of items) {
    statements.push(
      env.DB.prepare(`
        UPDATE kp_products
        SET stock = stock + ?, updated_at = ?
        WHERE id = ?
          AND business_id = ?
      `).bind(
        Number(item.qty),
        timestamp,
        item.product_id,
        sale.business_id
      )
    );

    statements.push(
      env.DB.prepare(`
        INSERT INTO kp_stock_moves (
          id,
          business_id,
          product_id,
          actor_uid,
          move_type,
          quantity,
          reference_id,
          note,
          created_at
        )
        VALUES (?, ?, ?, ?, 'sale_cancel', ?, ?, ?, ?)
      `).bind(
        makeId("stock"),
        sale.business_id,
        item.product_id,
        profile.firebase_uid,
        Number(item.qty),
        saleId,
        `Retou stock pou lavant ${sale.receipt_no}`,
        timestamp
      )
    );
  }

  if (sale.customer_id && Number(sale.total) > Number(sale.paid_amount)) {
    statements.push(env.DB.prepare(
      "UPDATE kp_customers SET credit = MAX(0, COALESCE(credit, 0) - ?), updated_at = ? WHERE id = ? AND business_id = ?"
    ).bind(Number(sale.total) - Number(sale.paid_amount), timestamp, sale.customer_id, sale.business_id));
  }

  // Retire lajan lavant lan nan jounal tranzaksyon an.
  statements.push(
    env.DB.prepare(`
      INSERT INTO kp_transactions (
        id, business_id, type, amount, description,
        reference, created_by_uid, created_at, updated_at
      )
      VALUES (?, ?, 'sale_cancel', ?, ?, ?, ?, ?, ?)
    `).bind(
      makeId("trans"), sale.business_id, -Number(sale.paid_amount),
      `Anilasyon lavant ${sale.receipt_no}`, saleId,
      profile.firebase_uid, timestamp, timestamp
    )
  );

  statements.push(auditStatement(
    env,
    profile,
    "SALE_CANCELLED",
    "sale",
    saleId,
    { receipt_no: sale.receipt_no }
  ));

  if (!(await runGuarded(env, statements))) {
    return error("Lavant lan deja chanje. Rekòmanse.", 409);
  }


  return json({
    ok: true,
    message: "Lavant lan anile. Stock pwodwi yo retounen."
  });
}

/* =========================
   5. TRANZAKSYON — KREYE
========================= */

async function createTransaction(request, env, profile) {
  requirePermission(profile, "transactions", "create");

  const body = await readBody(request);

  const businessId = getBusinessId(
    profile,
    body.business_id || null
  );

  const amount = toNumber(body.amount, NaN);
  const type = cleanText(body.type, 40);

  if (
    !Number.isFinite(amount) ||
    amount <= 0 ||
    !["income", "expense"].includes(type)
  ) {
    return error(
      "Tranzaksyon an dwe gen yon kalite ak yon montan valab."
    );
  }

  const header = cleanText(request.headers.get("X-Mutation-ID"), 128);
  const mutationKey = header ? `trans:${businessId}:${header}` : null;

  if (mutationKey) {
    const done = await env.DB.prepare(
      "SELECT record_key FROM kp_sync_events WHERE mutation_id = ?"
    ).bind(mutationKey).first();
    if (done) return json({ ok: true, duplicate: true, transaction: { id: done.record_key } });
  }

  const id = makeId("trans");
  const timestamp = nowISO();

  // Tranzaksyon offline kenbe dat li te fèt la.
  const createdAt = body.date ? parseSaleDate(body.date) : timestamp;

  const statements = [env.DB.prepare(`
    INSERT INTO kp_transactions (
      id,
      business_id,
      type,
      amount,
      description,
      reference,
      created_by_uid,
      created_at,
      updated_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).bind(
    id,
    businessId,
    type,
    amount,
    cleanText(body.description, 500),
    cleanText(body.reference, 120) || null,
    profile.firebase_uid,
    createdAt,
    timestamp
  ),
  auditStatement(
    env,
    profile,
    "TRANSACTION_CREATED",
    "transaction",
    id,
    { type, amount }
  )];

  if (mutationKey) statements.push(syncMark(env, mutationKey, businessId, profile, "transactions", id));

  await env.DB.batch(statements);

  return json({
    ok: true,
    message: "Tranzaksyon an anrejistre.",
    transaction: {
      id,
      type,
      amount
    }
  }, 201);
}

/* =========================
   6. LISTE TRANZAKSYON
========================= */

async function listTransactions(env, profile, url) {
  requirePermission(profile, "transactions", "read");

  const businessId = getBusinessId(
    profile,
    url.searchParams.get("business_id")
  );

  const from = url.searchParams.get("from");
  const to = url.searchParams.get("to");

  let sql = `
    SELECT *
    FROM kp_transactions
    WHERE business_id = ?
  `;

  const params = [businessId];

  if (from) {
    sql += " AND created_at >= ?";
    params.push(rangeBound(from, false, profile.timezone || undefined));
  }

  if (to) {
    sql += " AND created_at <= ?";
    params.push(rangeBound(to, true, profile.timezone || undefined));
  }

  sql += " ORDER BY created_at DESC LIMIT 1000";

  const result = await env.DB.prepare(sql)
    .bind(...params)
    .all();

  return json({
    ok: true,
    transactions: result.results || []
  });
}

/* =========================
   7. RAPÒ FINANSYE
========================= */

async function reportsSummary(env, profile, url) {
  requirePermission(profile, "reports", "read");

  const businessId = getBusinessId(
    profile,
    url.searchParams.get("business_id")
  );

  const zone = profile.timezone || undefined;
  const fromDay = url.searchParams.get("from");
  const toDay = url.searchParams.get("to");
  const from = fromDay ? rangeBound(fromDay, false, zone) : "0000-01-01";
  const to = toDay ? rangeBound(toDay, true, zone) : "9999-12-31T23:59:59.999Z";

  const sales = await env.DB.prepare(`
    SELECT
      COUNT(*) AS total_sales,
      COALESCE(SUM(total), 0) AS gross_total,
      COALESCE(SUM(paid_amount), 0) AS paid_total,
      COALESCE(SUM(discount), 0) AS discount_total
    FROM kp_sales
    WHERE business_id = ?
      AND cancelled = 0
      AND date >= ?
      AND date <= ?
  `).bind(businessId, from, to).first();

  const finance = await env.DB.prepare(`
    SELECT
      COALESCE(SUM(
        CASE WHEN type = 'income' THEN amount ELSE 0 END
      ), 0) AS other_income,
      COALESCE(SUM(
        CASE WHEN type = 'expense' THEN amount ELSE 0 END
      ), 0) AS expenses
    FROM kp_transactions
    WHERE business_id = ?
      AND created_at >= ?
      AND created_at <= ?
  `).bind(businessId, from, to).first();

  const stock = await env.DB.prepare(`
    SELECT
      COUNT(*) AS product_count,
      COALESCE(SUM(stock), 0) AS total_units,
      COALESCE(SUM(stock * cost), 0) AS stock_cost_value,
      COALESCE(SUM(stock * price), 0) AS stock_sale_value,
      SUM(
        CASE WHEN stock <= min_stock THEN 1 ELSE 0 END
      ) AS low_stock_count
    FROM kp_products
    WHERE business_id = ?
      AND active = 1
  `).bind(businessId).first();

  const profit = await env.DB.prepare(`
    SELECT
      COALESCE(SUM(
        (si.price - si.cost) * si.qty
      ), 0) AS gross_profit
    FROM kp_sale_items si
    INNER JOIN kp_sales s
      ON s.id = si.sale_id
    WHERE si.business_id = ?
      AND s.cancelled = 0
      AND s.date >= ?
      AND s.date <= ?
  `).bind(businessId, from, to).first();

  return json({
    ok: true,
    period: { from, to },
    sales: sales || {},
    finance: finance || {},
    inventory: stock || {},
    profit: {
      gross_profit:
        Number(profit?.gross_profit || 0) - Number(sales?.discount_total || 0)
    }
  });
}

/* =========================
   8. RAPÒ PWODWI KI BA
========================= */

async function lowStockReport(env, profile, url) {
  requirePermission(profile, "reports", "read");

  const businessId = getBusinessId(
    profile,
    url.searchParams.get("business_id")
  );

  const result = await env.DB.prepare(`
    SELECT
      id,
      name,
      code,
      stock,
      min_stock,
      unit
    FROM kp_products
    WHERE business_id = ?
      AND active = 1
      AND stock <= min_stock
    ORDER BY stock ASC
  `).bind(businessId).all();

  return json({
    ok: true,
    products: result.results || []
  });
}

/* =========================
   9. OFFLINE SYNC — PUSH
   Pa gen SQL lib pou frontend lan.
========================= */

const SYNC_TABLES = {
  categories: {
    table: "kp_categories",
    fields: ["id", "business_id", "name", "color", "updated_at"]
  },
  products: {
    table: "kp_products",
    fields: [
      "id", "business_id", "uid", "code", "barcode",
      "name", "description", "category_id", "price",
      "cost", "min_stock", "unit", "active",
      "updated_at"
    ]
  },
  customers: {
    table: "kp_customers",
    fields: [
      "id", "business_id", "name", "phone",
      "email", "address", "credit", "updated_at"
    ]
  },
  transactions: {
    table: "kp_transactions",
    fields: [
      "id", "business_id", "type", "amount",
      "description", "reference", "created_by_uid",
      "created_at", "updated_at"
    ]
  }
};

/* =========================
   EFASMAN
========================= */

const DELETE_RULES = {
  categories: ["kp_categories", "SELECT 1 FROM kp_products WHERE category_id = ?1 AND business_id = ?2"],
  products: ["kp_products", "SELECT 1 FROM kp_sale_items WHERE product_id = ?1 AND business_id = ?2"],
  customers: ["kp_customers", "SELECT 1 FROM kp_sales WHERE customer_id = ?1 AND business_id = ?2"]
};

// Tras efasman, efasman ak audit: tout pase oswa anyen pa pase.
function deleteRecord(env, user, businessId, store, id, mutationId) {
  const [table, used] = DELETE_RULES[store];

  return runGuarded(env, [
    guard(env,
      `SELECT 1 WHERE NOT EXISTS (${used})
       AND NOT EXISTS (SELECT 1 FROM kp_sync_events WHERE business_id = ?2 AND mutation_id = ?3)
       AND NOT EXISTS (SELECT 1 FROM ${table} WHERE id = ?1 AND business_id != ?2)`,
      id, businessId, mutationId),
    env.DB.prepare(`
      INSERT INTO kp_sync_events (
        id, mutation_id, business_id, actor_uid,
        store_name, record_key, action, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'delete', ?)
    `).bind(makeId("sync"), mutationId, businessId, user.firebase_uid, store, id, nowISO()),
    env.DB.prepare(`DELETE FROM ${table} WHERE id = ? AND business_id = ?`)
      .bind(id, businessId),
    auditStatement(env, { ...user, business_id: businessId }, "RECORD_DELETED", store, id)
  ]);
}

async function pushSync(request, env, profile) {
  const body = await readBody(request);
  const mutations = body.mutations;

  if (!Array.isArray(mutations) || mutations.length > 100) {
    return error("Lis operasyon offline yo pa valab.");
  }

  const businessId = getBusinessId(
    profile,
    body.business_id || null
  );

  const results = [];

  for (const mutation of mutations) {
    const mutationId = cleanText(mutation?.mutation_id, 128);
    const storeName = cleanText(mutation?.store_name, 40);
    const recordKey = cleanText(mutation?.record_key, 128);
    const action = cleanText(mutation?.action, 20);

    if (!mutationId || !recordKey) {
      results.push({
        mutation_id: mutationId,
        ok: false,
        message: "mutation_id oswa record_key manke."
      });
      continue;
    }

    const store = SYNC_TABLES[storeName];

    if (!store || !["upsert", "delete", "adjust_stock"].includes(action)) {
      results.push({
        mutation_id: mutationId,
        ok: false,
        message: "Operasyon sa a pa otorize."
      });
      continue;
    }

    const alreadyDone = await env.DB.prepare(`
      SELECT record_key, action
      FROM kp_sync_events
      WHERE mutation_id = ? AND business_id = ?
      LIMIT 1
    `).bind(mutationId, businessId).first();

    if (alreadyDone && (
      alreadyDone.record_key !== recordKey || alreadyDone.action !== action
    )) {
      results.push({ mutation_id: mutationId, ok: false, message: "mutation_id sa a deja sèvi pou yon lòt operasyon." });
      continue;
    }

    if (alreadyDone) {
      results.push({
        mutation_id: mutationId,
        ok: true,
        duplicate: true
      });
      continue;
    }

    if (action === "delete") {
      if (!DELETE_RULES[storeName] || !hasPermission(profile, storeName, "delete")) {
        results.push({ mutation_id: mutationId, ok: false, message: "Ou pa gen pèmisyon." });
        continue;
      }

      const deletedNow = await deleteRecord(
        env, profile, businessId, storeName, recordKey, mutationId
      );

      results.push(deletedNow
        ? { mutation_id: mutationId, ok: true }
        : { mutation_id: mutationId, ok: false, message: "Efasman refize: dosye a deja itilize oswa gen konfli." });
      continue;
    }

    if (action === "adjust_stock") {
      const type = mutation.record?.type;
      const quantity = Number(mutation.record?.quantity);

      if (storeName !== "products" || !hasPermission(profile, "stock", "adjust")) {
        results.push({ mutation_id: mutationId, ok: false, message: "Ou pa gen pèmisyon." });
        continue;
      }

      // Sèlman antre/soti: yon "correction" offline ta ka efase lavant ki fèt apre.
      if (!["in", "out"].includes(type) || !(quantity > 0) || !Number.isFinite(quantity)) {
        results.push({ mutation_id: mutationId, ok: false, message: "Mouvman stock la pa valab." });
        continue;
      }

      const delta = type === "in" ? quantity : -quantity;
      const timestamp = nowISO();

      const applied = await runGuarded(env, [
        guard(env,
          `SELECT 1 FROM kp_products WHERE id = ?1 AND business_id = ?2 AND stock + ?3 >= 0
           AND NOT EXISTS (SELECT 1 FROM kp_sync_events WHERE business_id = ?2 AND mutation_id = ?4)`,
          recordKey, businessId, delta, mutationId),
        env.DB.prepare("UPDATE kp_products SET stock = stock + ?, updated_at = ? WHERE id = ? AND business_id = ?")
          .bind(delta, timestamp, recordKey, businessId),
        env.DB.prepare(`
          INSERT INTO kp_stock_moves (
            id, business_id, product_id, actor_uid, move_type,
            quantity, reference_id, note, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(makeId("stock"), businessId, recordKey, profile.firebase_uid, type,
          delta, mutationId, cleanText(mutation.record?.note, 500), timestamp),
        env.DB.prepare(`
          INSERT INTO kp_sync_events (
            id, mutation_id, business_id, actor_uid,
            store_name, record_key, action, created_at
          ) VALUES (?, ?, ?, ?, 'products', ?, 'adjust_stock', ?)
        `).bind(makeId("sync"), mutationId, businessId, profile.firebase_uid, recordKey, timestamp),
        auditStatement(env, { ...profile, business_id: businessId }, "stock.adjust",
          "product", recordKey, { type, quantity, offline: true })
      ]);

      results.push(applied
        ? { mutation_id: mutationId, ok: true }
        : { mutation_id: mutationId, ok: false, message: "Stock pa sifi oswa pwodwi a pa jwenn." });
      continue;
    }

    const record = mutation.record;

    if (
      !record ||
      typeof record !== "object" ||
      Array.isArray(record)
    ) {
      results.push({
        mutation_id: mutationId,
        ok: false,
        message: "Done record yo pa valab."
      });
      continue;
    }

    if (
      record.id &&
      String(record.id) !== recordKey
    ) {
      results.push({
        mutation_id: mutationId,
        ok: false,
        message: "ID record la pa matche ak record_key."
      });
      continue;
    }

    const recordBusiness = record.business_id || businessId;

    if (recordBusiness !== businessId) {
      results.push({
        mutation_id: mutationId,
        ok: false,
        message: "Biznis record la pa matche."
      });
      continue;
    }

    const existing = await env.DB.prepare(
      `SELECT business_id FROM ${store.table} WHERE id = ?`
    ).bind(recordKey).first();

    if (existing && existing.business_id !== businessId) {
      results.push({ mutation_id: mutationId, ok: false, message: "ID sa a pa disponib." });
      continue;
    }

    if (!hasPermission(profile, storeName, existing ? "update" : "create")) {
      results.push({ mutation_id: mutationId, ok: false, message: "Ou pa gen pèmisyon." });
      continue;
    }

    if (["price", "cost", "min_stock", "credit"].some(
      f => record[f] !== undefined && !(Number(record[f]) >= 0)
    )) {
      results.push({ mutation_id: mutationId, ok: false, message: "Valè a pa valab." });
      continue;
    }

    const deleted = await env.DB.prepare(`
      SELECT 1 AS x FROM kp_sync_events
      WHERE business_id = ? AND store_name = ? AND record_key = ? AND action = 'delete'
    `).bind(businessId, storeName, recordKey).first();

    if (deleted) {
      results.push({ mutation_id: mutationId, ok: false, deleted: true, message: "Dosye sa a te efase." });
      continue;
    }

    if (storeName === "products" && record.category_id) {
      const category = await env.DB.prepare(
        "SELECT id FROM kp_categories WHERE id = ? AND business_id = ?"
      ).bind(record.category_id, businessId).first();

      if (!category) {
        results.push({ mutation_id: mutationId, ok: false, message: "Kategori a pa valab." });
        continue;
      }
    }

    // Kredi se yon dwa "update", menm sou yon nouvo kliyan.
    if (storeName === "customers" && Number(record.credit || 0) !== 0 &&
        !hasPermission(profile, "customers", "update")) {
      results.push({ mutation_id: mutationId, ok: false, message: "Ou pa gen pèmisyon pou mete kredi." });
      continue;
    }

    record.updated_at = nowISO();

    const fields = store.fields.filter(
      field =>
        field !== "id" &&
        field !== "business_id" &&
        field !== "uid" &&
        record[field] !== undefined
    );

    if (storeName === "products") {
      if (
        !isRoot(profile) &&
        !["pdg", "adminbiznis"].includes(profile.role)
      ) {
        results.push({
          mutation_id: mutationId,
          ok: false,
          message: "Ou pa kapab modifye pwodwi nan sync."
        });
        continue;
      }

      // Stock dwe pase nan fonksyon stock espesyal la.
      if (record.stock !== undefined) {
        results.push({
          mutation_id: mutationId,
          ok: false,
          message: "Pa modifye stock dirèkteman nan sync. Itilize ajisteman stock."
        });
        continue;
      }
    }

    if (storeName === "transactions") {
      results.push({
        mutation_id: mutationId,
        ok: false,
        message: "Tranzaksyon yo dwe pase nan API tranzaksyon an."
      });
      continue;
    }

    const columns = [
      "id",
      "business_id",
      ...fields
    ];

    const values = [
      recordKey,
      businessId,
      ...fields.map(field => record[field])
    ];

    // Yon nouvo pwodwi kòmanse ak stock 0.
    if (storeName === "products" && !existing) {
      columns.push("stock", "uid");
      values.push(0, profile.firebase_uid);
    }

    const placeholders = columns.map(() => "?").join(", ");

    const updateFields = fields
      .filter(field => field !== "id" && field !== "business_id")
      .map(field => `${field} = excluded.${field}`);

    const sql = `
      INSERT INTO ${store.table} (${columns.join(", ")})
      VALUES (${placeholders})
      ON CONFLICT(id) DO UPDATE SET
      ${updateFields.join(", ")}
      WHERE ${store.table}.business_id = excluded.business_id
    `;

    try {
      const saved = await runGuarded(env, [
        guard(env,
          "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM kp_sync_events WHERE business_id = ?1 AND (mutation_id = ?2 OR (store_name = ?3 AND record_key = ?4 AND action = 'delete')))",
          businessId, mutationId, storeName, recordKey),
        guard(env,
          `SELECT 1 WHERE ${existing ? "" : "NOT "}EXISTS (SELECT 1 FROM ${store.table} WHERE id = ?)`,
          recordKey),
        env.DB.prepare(sql).bind(...values),
        env.DB.prepare(`
          INSERT INTO kp_sync_events (
            id,
            mutation_id,
            business_id,
            actor_uid,
            store_name,
            record_key,
            action,
            created_at
          )
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          makeId("sync"),
          mutationId,
          businessId,
          profile.firebase_uid,
          storeName,
          recordKey,
          action,
          nowISO()
        )
      ]);

      results.push(saved
        ? { mutation_id: mutationId, ok: true }
        : { mutation_id: mutationId, ok: false, retry: true, message: "Konfli. Re-eseye." });
    } catch {
      results.push({
        mutation_id: mutationId,
        ok: false,
        message: "Erè pandan senkronizasyon an."
      });
    }
  }

  return json({
    ok: true,
    results
  });
}

/* =========================
   10. OFFLINE SYNC — PULL
========================= */

async function pullSync(env, profile, url) {
  const businessId = getBusinessId(profile, url.searchParams.get("business_id"));
  const since = url.searchParams.get("since") || "0000-01-01T00:00:00.000Z";
  const previous = parseJSON(url.searchParams.get("cursor"), {}) || {};
  const data = {};
  const cursor = {};
  let hasMore = false;

  // Kisè a se [dat, id]: pa gen dosye ki sote lè gen plis pase yon paj.
  async function page(name, sql, params, date = "updated_at", id = "id", limit = 2000) {
    const [time, last] = Array.isArray(previous[name])
      ? previous[name]
      : [since, ""];

    const result = await env.DB.prepare(`
      ${sql}
      AND (${date} > ? OR (${date} = ? AND ${id} > ?))
      ORDER BY ${date} ASC, ${id} ASC
      LIMIT ${limit}
    `).bind(...params, time, time, last).all();

    const rows = result.results || [];
    const end = rows[rows.length - 1];
    cursor[name] = end
      ? [end[date.split(".").pop()], end.id]
      : [time, last];
    if (rows.length === limit) hasMore = true;
    data[name] = rows;
  }

  for (const [name, config] of Object.entries(SYNC_TABLES)) {
    if (name === "transactions" || !hasPermission(profile, name, "read")) continue;

    await page(name,
      `SELECT * FROM ${config.table} WHERE business_id = ?`, [businessId]);

    await page(`deleted_${name}`,
      `SELECT id, record_key, created_at FROM kp_sync_events
       WHERE business_id = ? AND store_name = ? AND action = 'delete'`,
      [businessId, name], "created_at");
  }

  if (hasPermission(profile, "sales", "read")) {
    // Yon anplwaye wè pwòp lavant li sèlman.
    const own = profile.role === ROLE.EMPLOYEE;
    const extra = own ? [profile.firebase_uid] : [];

    await page("sales", `
      SELECT * FROM kp_sales
      WHERE business_id = ? ${own ? "AND seller_uid = ?" : ""}
    `, [businessId, ...extra]);

    await page("sale_items", `
      SELECT si.* FROM kp_sale_items si
      INNER JOIN kp_sales s ON s.id = si.sale_id
      WHERE si.business_id = ? ${own ? "AND s.seller_uid = ?" : ""}
    `, [businessId, ...extra], "si.updated_at", "si.id", 5000);
  }

  return json({
    ok: true,
    business_id: businessId,
    server_time: nowISO(),
    has_more: hasMore,
    cursor,
    data
  });
}

/* =========================
   BIZNIS AK MOUVMAN STOCK
========================= */

async function listBusinesses(env, profile) {
  requirePermission(profile, "businesses", "read");
  const query = isRoot(profile)
    ? env.DB.prepare("SELECT * FROM kp_businesses LIMIT 500")
    : env.DB.prepare("SELECT * FROM kp_businesses WHERE id = ?").bind(profile.business_id);
  const result = await query.all();
  return json({ ok: true, businesses: result.results || [] });
}

async function createBusiness(request, env, profile) {
  requirePermission(profile, "businesses", "create");
  if (!isRoot(profile)) return error("Se Root sèlman ki ka kreye biznis.", 403);
  const body = await readBody(request);
  const name = cleanText(body.name, 120);
  if (!name) return error("Non biznis la obligatwa.");
  const id = makeId("biz");
  const timestamp = nowISO();
  await env.DB.batch([
    env.DB.prepare(
    "INSERT INTO kp_businesses (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)"
  ).bind(id, name, timestamp, timestamp),
    auditStatement(env, profile, "BUSINESS_CREATED", "business", id, { name })
  ]);
  return json({ ok: true, id, name }, 201);
}

async function listStockMoves(env, profile, url) {
  requirePermission(profile, "stock", "read");
  const businessId = getBusinessId(profile, url.searchParams.get("business_id"));
  const result = await env.DB.prepare(`
    SELECT * FROM kp_stock_moves
    WHERE business_id = ?
    ORDER BY created_at DESC LIMIT 500
  `).bind(businessId).all();
  return json({ ok: true, movements: result.results || [] });
}

/* =========================
   PEMAN KREDI, BRANDING, AUDIT
========================= */

function syncMark(env, mutationKey, businessId, profile, store, recordKey) {
  return env.DB.prepare(`
    INSERT INTO kp_sync_events (
      id, mutation_id, business_id, actor_uid,
      store_name, record_key, action, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'create', ?)
  `).bind(makeId("sync"), mutationKey, businessId, profile.firebase_uid, store, recordKey, nowISO());
}

async function paySale(request, env, profile, saleId) {
  requirePermission(profile, "sales", "create");
  const body = await readBody(request);
  const sale = await env.DB.prepare("SELECT * FROM kp_sales WHERE id = ?").bind(saleId).first();
  if (!sale) return error("Lavant lan pa jwenn.", 404);
  assertSameBusiness(profile, sale.business_id);

  const header = cleanText(request.headers.get("X-Mutation-ID"), 128);
  if (!header) return error("X-Mutation-ID obligatwa.");
  const mutationKey = `pay:${sale.business_id}:${header}`;
  const done = await env.DB.prepare(
    "SELECT record_key FROM kp_sync_events WHERE mutation_id = ?"
  ).bind(mutationKey).first();
  if (done) return json({ ok: true, duplicate: true });

  const amount = toNumber(body.amount, NaN);
  if (!Number.isFinite(amount) || amount <= 0) return error("Montan an pa valab.");

  const id = makeId("trans");
  const timestamp = nowISO();
  const statements = [
    guard(env,
      `SELECT 1 FROM kp_sales WHERE id = ?1 AND cancelled = 0 AND total - paid_amount >= ?2 - 0.001
       AND NOT EXISTS (SELECT 1 FROM kp_sync_events WHERE mutation_id = ?3)`,
      saleId, amount, mutationKey),
    env.DB.prepare("UPDATE kp_sales SET paid_amount = paid_amount + ?, updated_at = ? WHERE id = ?")
      .bind(amount, timestamp, saleId),
    env.DB.prepare(`
      INSERT INTO kp_transactions (
        id, business_id, type, amount, description,
        reference, created_by_uid, created_at, updated_at
      ) VALUES (?, ?, 'sale', ?, ?, ?, ?, ?, ?)
    `).bind(id, sale.business_id, amount,
      cleanText(body.note, 500) || `Peman kredi ${sale.receipt_no}`,
      saleId, profile.firebase_uid, timestamp, timestamp),
    syncMark(env, mutationKey, sale.business_id, profile, "payments", id),
    auditStatement(env, { ...profile, business_id: sale.business_id },
      "CREDIT_PAYMENT", "sale", saleId, { amount })
  ];

  if (sale.customer_id) {
    statements.push(env.DB.prepare(
      "UPDATE kp_customers SET credit = MAX(0, COALESCE(credit, 0) - ?), updated_at = ? WHERE id = ? AND business_id = ?"
    ).bind(amount, timestamp, sale.customer_id, sale.business_id));
  }

  if (!(await runGuarded(env, statements))) {
    return error("Peman an depase rès la oswa lavant lan anile.", 409);
  }
  return json({ ok: true });
}

// Dènye branding lan sere nan kp_audit_logs: pa bezwen nouvo tab.
async function getBranding(env) {
  const row = await env.DB.prepare(
    "SELECT details_json FROM kp_audit_logs WHERE action = 'BRANDING_UPDATED' ORDER BY created_at DESC LIMIT 1"
  ).first();
  return json({ ok: true, branding: row ? parseJSON(row.details_json, null) : null });
}

async function saveBrandingRoute(request, env, profile) {
  if (!isRoot(profile)) return error("Se Root sèlman ki ka chanje branding.", 403);
  const body = await readBody(request);
  const branding = {};
  for (const field of ["appName", "tagline", "logoUrl", "primaryColor",
    "secondaryColor", "loginAdYouTubeId", "registerWhatsApp"]) {
    branding[field] = cleanText(body[field], 500);
  }
  if (branding.logoUrl && !branding.logoUrl.startsWith("https://")) {
    return error("Logo a dwe yon adrès https.");
  }
  await writeAudit(env, profile, "BRANDING_UPDATED", "settings", "branding", branding);
  return json({ ok: true, branding });
}

async function listAuditLogs(env, profile) {
  if (!isRoot(profile) && profile.role !== ROLE.PDG) return error("Ou pa gen pèmisyon.", 403);
  const query = isRoot(profile)
    ? env.DB.prepare("SELECT * FROM kp_audit_logs ORDER BY created_at DESC LIMIT 200")
    : env.DB.prepare("SELECT * FROM kp_audit_logs WHERE business_id = ? ORDER BY created_at DESC LIMIT 200")
        .bind(profile.business_id);
  const result = await query.all();
  return json({ ok: true, logs: result.results || [] });
}

/* =========================
   11. ROUTER PRINCIPAL
========================= */

async function route(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: corsHeaders(request, env)
    });
  }

  if (method === "GET" && path === "/api/branding") {
    return getBranding(env);
  }

  if (method === "GET" && path === "/api/health") {
    const result = await env.DB.prepare(`
      SELECT 1 AS ok
    `).first();

    return json({
      ok: true,
      service: "kontaplus-worker",
      database: result?.ok === 1 ? "D1" : "ERROR",
      auth: "Firebase Authentication",
      firestore: false,
      time: nowISO()
    });
  }

  // Tout route prive pase nan verifikasyon Firebase.
  const token = await verifyFirebaseToken(request, env);

  // Bootstrap disponib sèlman si pa gen Root.
  if (
    method === "POST" &&
    path === "/api/auth/bootstrap-root"
  ) {
    return bootstrapRoot(request, env, token);
  }

  const auth = await authenticate(request, env);
  const profile = auth.profile;

  if (method === "GET" && path === "/api/me") {
    const me = await (await meRoute(auth)).json();
    if (profile.business_id) {
      const biz = await env.DB.prepare("SELECT name FROM kp_businesses WHERE id = ?")
        .bind(profile.business_id).first();
      me.user.business_name = biz?.name || null;
    }
    return json(me);
  }

  /* UTILIZATÈ */

  if (path === "/api/users" && method === "GET") {
    return listUsers(env, profile, url);
  }

  if (path === "/api/users" && method === "POST") {
    return createUser(request, env, profile);
  }

  const userId = getPathId(path, "/api/users/");

  if (userId && method === "PATCH") {
    return updateUser(request, env, profile, userId);
  }

  if (
    userId &&
    method === "POST" &&
    path.endsWith("/activate")
  ) {
    return changeUserStatus(env, profile, userId, "active");
  }

  if (
    userId &&
    method === "POST" &&
    path.endsWith("/deactivate")
  ) {
    return changeUserStatus(env, profile, userId, "inactive");
  }

  // Pou Root, biznis la soti nan ?business_id=
  const scoped = () => ({
    ...profile,
    business_id: getBusinessId(profile, url.searchParams.get("business_id"))
  });

  if (path === "/api/branding" && method === "PUT") {
    return saveBrandingRoute(request, env, profile);
  }

  if (path === "/api/audit-logs" && method === "GET") {
    return listAuditLogs(env, profile);
  }

  const payMatch = path.match(/^\/api\/sales\/([^/]+)\/payment$/);
  if (payMatch && method === "POST") {
    return paySale(request, env, profile, decodeURIComponent(payMatch[1]));
  }

  if (path === "/api/businesses" && method === "GET") {
    return listBusinesses(env, profile);
  }

  if (path === "/api/businesses" && method === "POST") {
    return createBusiness(request, env, profile);
  }

  /* KATEGORI */

  if (path === "/api/categories" && method === "GET") {
    return listCategories(env, scoped());
  }

  if (path === "/api/categories" && method === "POST") {
    return createCategory(request, env, scoped());
  }

  const categoryId = getPathId(path, "/api/categories/");

  if (categoryId && method === "PATCH") {
    return updateCategory(request, env, scoped(), categoryId);
  }

  if (categoryId && method === "DELETE") {
    return deleteCategory(env, scoped(), categoryId);
  }

  /* PWODWI */

  if (path === "/api/products" && method === "GET") {
    return listProducts(request, env, scoped());
  }

  if (path === "/api/products" && method === "POST") {
    return createProduct(request, env, scoped());
  }

  const productId = getPathId(path, "/api/products/");

  if (productId && method === "PATCH") {
    return updateProduct(request, env, scoped(), productId);
  }

  if (
    productId &&
    method === "POST" &&
    path.endsWith("/stock")
  ) {
    return adjustStock(request, env, scoped(), productId);
  }

  if (productId && method === "DELETE") {
    return deleteProduct(env, scoped(), productId);
  }

  if (productId && method === "GET" && path.endsWith("/stock")) {
    return stockHistory(env, scoped(), productId);
  }

  if (path === "/api/stock/movements" && method === "GET") {
    return listStockMoves(env, profile, url);
  }

  /* KLIYAN */

  if (path === "/api/customers" && method === "GET") {
    return listCustomers(request, env, scoped());
  }

  if (path === "/api/customers" && method === "POST") {
    return createCustomer(request, env, scoped());
  }

  const customerId = getPathId(path, "/api/customers/");

  if (customerId && method === "PATCH") {
    return updateCustomer(request, env, scoped(), customerId);
  }

  if (customerId && method === "DELETE") {
    return deleteCustomer(env, scoped(), customerId);
  }

  /* LAVANT */

  if (path === "/api/sales" && method === "GET") {
    return listSales(env, profile, url);
  }

  if (path === "/api/sales" && method === "POST") {
    return createSale(request, env, profile);
  }

  const saleId = getPathId(path, "/api/sales/");

  if (
    saleId &&
    method === "GET" &&
    !path.endsWith("/cancel")
  ) {
    return saleDetails(env, profile, saleId);
  }

  if (
    saleId &&
    method === "POST" &&
    path.endsWith("/cancel")
  ) {
    return cancelSale(request, env, profile, saleId);
  }

  /* TRANZAKSYON */

  if (path === "/api/transactions" && method === "GET") {
    return listTransactions(env, profile, url);
  }

  if (path === "/api/transactions" && method === "POST") {
    return createTransaction(request, env, profile);
  }

  /* RAPÒ */

  if (path === "/api/reports/summary" && method === "GET") {
    return reportsSummary(env, profile, url);
  }

  if (path === "/api/reports/low-stock" && method === "GET") {
    return lowStockReport(env, profile, url);
  }

  /* OFFLINE SYNC */

  if (path === "/api/sync/push" && method === "POST") {
    return pushSync(request, env, profile);
  }

  if (path === "/api/sync/pull" && method === "GET") {
    return pullSync(env, profile, url);
  }

  return error("Route API sa a pa egziste.", 404, "NOT_FOUND");
}

/* =========================
   12. WORKER ENTRY POINT
========================= */

export default {
  async fetch(request, env, ctx) {
    try {
      if (!env.DB) {
        return error(
          "Binding D1 DB pa konfigire.",
          500,
          "DATABASE_NOT_CONFIGURED"
        );
      }

      const response = await route(request, env);

      return withCors(response, request, env);

    } catch (err) {
      const message = String(err?.message || "Erè entèn.");

      const status =
        message.includes("Token") ||
        message.includes("otantifye")
          ? 401
          : message.includes("pèmisyon") ||
            message.includes("aksè") ||
            message.includes("otorize")
            ? 403
            : 400;

      return withCors(
        error(message, status),
        request,
        env
      );
    }
  }
};

/* =========================================================
   FIN WORKER KONTAPLUS — PARTI 4/4
========================================================= */

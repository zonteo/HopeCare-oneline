// Fonction Hope Road Hospital (Netlify Blobs) : contenu du site, mot de passe administrateur et espace personnel.
// Routes (toutes sous /api/sync) :
//   GET  /latest        -> contenu du site (public)                      { record: { data, updatedAt } } ou { record: null }
//   PUT  /latest        -> enregistrer le contenu (Authorization: Bearer <mot de passe administrateur>)
//   POST /login         -> body { password } : vérifie le mot de passe administrateur
//   POST /password      -> body { current, next } : change le mot de passe administrateur (12 caractères minimum)
//   POST /staff-code    -> (administrateur) body { matricule, code } : définit le code d'accès personnel (6 caractères min., lettres et chiffres)
//   POST /staff-login   -> body { matricule, code } : connexion personnelle, renvoie la fiche (lecture seule)
//   POST /staff-report  -> body { matricule, code, message } : le membre signale une erreur de sa fiche
//   GET  /staff-reports -> (administrateur) liste des signalements
//   POST /staff-report-delete -> (administrateur) body { id } : supprime un signalement traité
import { getStore } from "@netlify/blobs";
import { scryptSync, randomBytes, timingSafeEqual } from "node:crypto";

const STORE_NAME = "hope-road-hospital";
const KEY = "site-data";
const AUTH_KEY = "admin-auth";
const STAFF_KEY = "staff-auth";
const MAX_BYTES = 4 * 1024 * 1024;   // 4 Mo (photos comprises)
const MIN_PASSWORD_LENGTH = 12;
const MAX_ATTEMPTS = 5;
const LOCK_MS = 15 * 60 * 1000;
const STAFF_REPORTS_KEY = "staff-reports";
const PATIENTS_KEY = "patients";
const APPTS_KEY = "appointments";
const STATUS_CANCELLED = "Annulé";
const MAX_REPORTS = 300;
// Champs renvoyés à l'interface du membre (fiche en lecture seule)
const STAFF_VISIBLE = ["name", "role", "matricule", "sexe", "statut", "embauche", "tel", "email", "diplome", "ordre", "naissance", "lieu", "desc", "photo"];

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}
function hashSecret(secret, salt) {
  return scryptSync(String(secret), salt, 64).toString("hex");
}
function makeHash(secret) {
  const salt = randomBytes(16).toString("hex");
  return { salt, hash: hashSecret(secret, salt) };
}
function checkHash(secret, record) {
  return !!(record && record.salt && record.hash && safeEqual(hashSecret(secret, record.salt), record.hash));
}

async function isValidPassword(store, password) {
  if (!password || typeof password !== "string") return false;
  const saved = await store.get(AUTH_KEY, { type: "json" });
  if (saved && checkHash(password, saved)) return true;
  const fallback = process.env.SYNC_TOKEN;
  return !!fallback && safeEqual(password, fallback);
}
async function isConfigured(store) {
  if (process.env.SYNC_TOKEN) return true;
  return !!(await store.get(AUTH_KEY, { type: "json" }));
}
function bearer(req) {
  const header = req.headers.get("authorization") || "";
  return header.startsWith("Bearer ") ? header.slice(7).trim() : "";
}
async function readBody(req) {
  const text = await req.text();
  if (text.length > MAX_BYTES) return { tooBig: true };
  try { return { body: JSON.parse(text) || {} }; } catch { return { invalid: true }; }
}
const normMat = (m) => String(m || "").trim().toUpperCase();
// Code d'accès personnel : 6 caractères minimum, lettres ET chiffres, sans espace ni symbole
const validCode = (c) => typeof c === "string" && c.length >= 6 && c.length <= 32 && /^[A-Za-z0-9]+$/.test(c) && /[A-Za-z]/.test(c) && /\d/.test(c);
// Code saisi à la connexion : on ne vérifie que la présence (le format a été contrôlé à la création)
const plausibleCode = (c) => typeof c === "string" && c.length >= 1 && c.length <= 64;

/* Vérifie le matricule et le code personnel. Renvoie { ok, member } ou { ok:false, status, error }. */
async function verifyStaff(store, matricule, code) {
  const mat = normMat(matricule);
  const all = (await store.get(STAFF_KEY, { type: "json" })) || {};
  const site = await store.get(KEY, { type: "json" });
  if (!site || !findMember(site.data, mat)) return { ok: false, status: 404, error: "unknown_member" };
  const rec = all[mat];
  const now = Date.now();
  if (!rec) return { ok: false, status: 404, error: "no_access_code" };
  if (rec.lockUntil && rec.lockUntil > now) return { ok: false, status: 423, error: "locked" };
  if (!plausibleCode(code) || !checkHash(String(code), rec)) {
    rec.attempts = (rec.attempts || 0) + 1;
    let remaining = MAX_ATTEMPTS - rec.attempts;
    if (rec.attempts >= MAX_ATTEMPTS) { rec.attempts = 0; rec.lockUntil = now + LOCK_MS; remaining = 0; }
    all[mat] = rec;
    await store.setJSON(STAFF_KEY, all);
    return { ok: false, status: 401, error: "bad_code", remaining };
  }
  rec.attempts = 0; rec.lockUntil = 0; all[mat] = rec;
  await store.setJSON(STAFF_KEY, all);
  return { ok: true, member: findMember(site.data, mat) };
}


// ── Patientes et rendez-vous en ligne ──
const isDoctorRole = (p) => /docteur|médecin|medecin|gynéc|gynec|sage/i.test(p.role || "") || /^dr\.?\s/i.test(p.name || "");
const isPrincipalRole = (p) => /principal/i.test(p.role || "");
const isSecretaryRole = (p) => /secrétaire|secretaire|secrétariat|secretariat/i.test(p.role || "");
function allMembers(site) {
  const out = [];
  for (const svc of (site && site.data && site.data.personnel && site.data.personnel.services) || []) {
    for (const p of svc.staff || []) if (p.matricule) out.push(p);
  }
  return out;
}
function principalMember(site) {
  const docs = allMembers(site).filter(isDoctorRole);
  return docs.find(isPrincipalRole) || docs[0] || null;
}
function timeOk(t) { return typeof t === "string" && /^\d{2}:\d{2}$/.test(t); }
function dateOk(d) { return typeof d === "string" && /^\d{4}-\d{2}-\d{2}$/.test(d); }
function todayIso() { return new Date().toISOString().slice(0, 10); }
function publicAppt(a) { return { ...a }; }
function slotTaken(appts, date, time, selfId) {
  return appts.some((a) => a.id !== selfId && a.date === date && a.time === time && a.status !== STATUS_CANCELLED);
}
// Vérifie le code d'accès de la patiente (5 essais, puis verrouillage 15 min)
async function verifyPatient(store, code, pin) {
  const all = (await store.get(PATIENTS_KEY, { type: "json" })) || {};
  const rec = all[String(code || "").toUpperCase()];
  const now = Date.now();
  if (!rec) return { ok: false, status: 404, error: "unknown_patient" };
  if (rec.pinLockUntil && rec.pinLockUntil > now) return { ok: false, status: 423, error: "locked" };
  if (!/^\d{6}$/.test(String(pin || "")) || !checkHash(String(pin), { salt: rec.salt, hash: rec.hash })) {
    rec.pinAttempts = (rec.pinAttempts || 0) + 1;
    let remaining = MAX_ATTEMPTS - rec.pinAttempts;
    if (rec.pinAttempts >= MAX_ATTEMPTS) { rec.pinAttempts = 0; rec.pinLockUntil = now + LOCK_MS; remaining = 0; }
    all[rec.code] = rec; await store.setJSON(PATIENTS_KEY, all);
    return { ok: false, status: 401, error: "bad_pin", remaining };
  }
  rec.pinAttempts = 0; rec.pinLockUntil = 0; all[rec.code] = rec;
  await store.setJSON(PATIENTS_KEY, all);
  return { ok: true, patient: rec };
}
// Rôle d'un membre du personnel (ou administrateur) pour la page des rendez-vous
async function staffAccess(store, req, body) {
  if (await isBearerAdmin(store, req)) return { ok: true, role: "admin", me: null };
  const auth = await verifyStaff(store, body.matricule, body.code);
  if (!auth.ok) return auth;
  const site = await store.get(KEY, { type: "json" });
  const m = auth.member;
  const role = isPrincipalRole(m) && isDoctorRole(m) ? "principal" : isDoctorRole(m) ? "doctor" : isSecretaryRole(m) ? "secretary" : "other";
  return { ok: role !== "other", role, me: m, site, status: role === "other" ? 403 : 200, error: role === "other" ? "forbidden" : undefined };
}
async function isBearerAdmin(store, req) { return isValidPassword(store, bearer(req)); }

function findMember(data, matricule) {
  const m = normMat(matricule);
  if (!m) return null;
  for (const svc of (data.personnel && data.personnel.services) || []) {
    for (const p of svc.staff || []) {
      if (normMat(p.matricule) === m) return p;
    }
  }
  return null;
}
function visibleFields(p) {
  const out = {};
  STAFF_VISIBLE.forEach((k) => { out[k] = p[k] ?? ""; });
  return out;
}

export default async (req) => {
  // consistency "strong" : un autre appareil voit la dernière version immédiatement.
  const store = getStore({ name: STORE_NAME, consistency: "strong" });
  const path = new URL(req.url).pathname.replace(/\/+$/, "");

  try {
    // ── Connexion administrateur ──
    if (path.endsWith("/login")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      if (!(await isConfigured(store))) return json({ error: "sync_not_configured" }, 503);
      const r = await readBody(req);
      if (r.tooBig) return json({ error: "payload_too_large" }, 413);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      return (await isValidPassword(store, r.body.password)) ? json({ ok: true }) : json({ error: "unauthorized" }, 401);
    }

    // ── Changement du mot de passe administrateur ──
    if (path.endsWith("/password")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      if (!(await isConfigured(store))) return json({ error: "sync_not_configured" }, 503);
      const r = await readBody(req);
      if (r.tooBig) return json({ error: "payload_too_large" }, 413);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      const { current, next } = r.body;
      if (typeof next !== "string" || next.length < MIN_PASSWORD_LENGTH) return json({ error: "weak_password" }, 400);
      if (!(await isValidPassword(store, current))) return json({ error: "unauthorized" }, 401);
      await store.setJSON(AUTH_KEY, { ...makeHash(next), updatedAt: new Date().toISOString() });
      return json({ ok: true });
    }

    // ── Définir le code d'accès personnel (administrateur) ──
    if (path.endsWith("/staff-code")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      if (!(await isValidPassword(store, bearer(req)))) return json({ error: "unauthorized" }, 401);
      const r = await readBody(req);
      if (r.tooBig) return json({ error: "payload_too_large" }, 413);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      const mat = normMat(r.body.matricule), code = String(r.body.code || "");
      if (!mat) return json({ error: "invalid_matricule" }, 400);
      if (!validCode(code)) return json({ error: "invalid_code", message: "Le code doit contenir au moins 6 caractères, avec des lettres et des chiffres." }, 400);
      const site = await store.get(KEY, { type: "json" });
      if (!site || !findMember(site.data, mat)) return json({ error: "unknown_member" }, 404);
      const all = (await store.get(STAFF_KEY, { type: "json" })) || {};
      all[mat] = { ...makeHash(code), attempts: 0, lockUntil: 0, updatedAt: new Date().toISOString() };
      await store.setJSON(STAFF_KEY, all);
      return json({ ok: true });
    }

    // ── Connexion personnelle (fiche en lecture seule) ──
    if (path.endsWith("/staff-login")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      const r = await readBody(req);
      if (r.tooBig) return json({ error: "payload_too_large" }, 413);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      const auth = await verifyStaff(store, r.body.matricule, r.body.code);
      if (!auth.ok) return json({ error: auth.error, remaining: auth.remaining }, auth.status);
      return json({ ok: true, member: visibleFields(auth.member) });
    }

    // ── Signalement d'une erreur par le membre ──
    if (path.endsWith("/staff-report")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      const r = await readBody(req);
      if (r.tooBig) return json({ error: "payload_too_large" }, 413);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      const auth = await verifyStaff(store, r.body.matricule, r.body.code);
      if (!auth.ok) return json({ error: auth.error, remaining: auth.remaining }, auth.status);
      const message = String(r.body.message || "").trim();
      if (message.length < 3 || message.length > 1000) return json({ error: "invalid_message" }, 400);
      const list = (await store.get(STAFF_REPORTS_KEY, { type: "json" })) || [];
      list.unshift({
        id: randomBytes(6).toString("hex"),
        matricule: normMat(r.body.matricule),
        name: auth.member.name || "",
        message,
        createdAt: new Date().toISOString(),
      });
      await store.setJSON(STAFF_REPORTS_KEY, list.slice(0, MAX_REPORTS));
      return json({ ok: true });
    }

    // ── Liste des membres et de l'existence de leur code (administrateur) ──
    if (path.endsWith("/staff-codes")) {
      if (req.method !== "GET") return json({ error: "method_not_allowed" }, 405);
      if (!(await isValidPassword(store, bearer(req)))) return json({ error: "unauthorized" }, 401);
      const site = await store.get(KEY, { type: "json" });
      const all = (await store.get(STAFF_KEY, { type: "json" })) || {};
      const members = [];
      for (const svc of (site && site.data.personnel && site.data.personnel.services) || []) {
        for (const p of svc.staff || []) {
          if (!p.matricule) continue;
          const mat = normMat(p.matricule);
          members.push({ matricule: mat, name: p.name || "", hasCode: !!all[mat] });
        }
      }
      return json({ members });
    }

    // ── Lecture et suppression des signalements (administrateur) ──
    if (path.endsWith("/staff-reports")) {
      if (req.method !== "GET") return json({ error: "method_not_allowed" }, 405);
      if (!(await isValidPassword(store, bearer(req)))) return json({ error: "unauthorized" }, 401);
      return json({ reports: (await store.get(STAFF_REPORTS_KEY, { type: "json" })) || [] });
    }
    if (path.endsWith("/staff-report-delete")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      if (!(await isValidPassword(store, bearer(req)))) return json({ error: "unauthorized" }, 401);
      const r = await readBody(req);
      if (r.invalid || r.tooBig) return json({ error: "invalid_json" }, 400);
      const list = ((await store.get(STAFF_REPORTS_KEY, { type: "json" })) || []).filter(x => x.id !== r.body.id);
      await store.setJSON(STAFF_REPORTS_KEY, list);
      return json({ ok: true });
    }

    // ── Patientes en ligne ──
    if (path.endsWith("/patient-register")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      const r = await readBody(req);
      if (r.tooBig) return json({ error: "payload_too_large" }, 413);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      const b = r.body;
      const code = String(b.code || "").toUpperCase();
      if (!/^HC-\d{6,15}$/.test(code)) return json({ error: "invalid_code" }, 400);
      if (typeof b.name !== "string" || b.name.trim().length < 3 || b.name.length > 80) return json({ error: "invalid_name" }, 400);
      if (!/^\d{6}$/.test(String(b.pin || ""))) return json({ error: "invalid_pin" }, 400);
      if (typeof b.photo === "string" && b.photo.length > 400000) return json({ error: "photo_too_large" }, 413);
      const all = (await store.get(PATIENTS_KEY, { type: "json" })) || {};
      if (all[code]) return json({ error: "exists" }, 409);
      all[code] = {
        code, name: b.name.trim(), tel: String(b.tel || "").replace(/\D/g, ""), city: String(b.city || "").slice(0, 80),
        birth: String(b.birth || "").slice(0, 10), photo: typeof b.photo === "string" ? b.photo : "",
        createdAt: new Date().toISOString(), ...makeHash(String(b.pin)), pinAttempts: 0, pinLockUntil: 0,
      };
      await store.setJSON(PATIENTS_KEY, all);
      return json({ ok: true, code });
    }
    if (path.endsWith("/patient-lookup")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      const r = await readBody(req);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      const all = (await store.get(PATIENTS_KEY, { type: "json" })) || {};
      const rec = all[String(r.body.code || "").toUpperCase()];
      if (!rec) return json({ error: "unknown_patient" }, 404);
      return json({ ok: true, name: rec.name, tel: rec.tel });
    }
    if (path.endsWith("/patient-login")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      const r = await readBody(req);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      const v = await verifyPatient(store, r.body.code, r.body.pin);
      if (!v.ok) return json({ error: v.error, remaining: v.remaining }, v.status);
      const appts = ((await store.get(APPTS_KEY, { type: "json" })) || []).filter((a) => a.code === v.patient.code);
      return json({ ok: true, patient: { code: v.patient.code, name: v.patient.name, tel: v.patient.tel }, appointments: appts.map(publicAppt) });
    }
    if (path.endsWith("/rdv-book") || path.endsWith("/rdv-update") || path.endsWith("/rdv-cancel")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      const r = await readBody(req);
      if (r.tooBig) return json({ error: "payload_too_large" }, 413);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      const b = r.body;
      const v = await verifyPatient(store, b.code, b.pin);
      if (!v.ok) return json({ error: v.error, remaining: v.remaining }, v.status);
      const site = await store.get(KEY, { type: "json" });
      const appts = (await store.get(APPTS_KEY, { type: "json" })) || [];
      const now = new Date().toISOString();

      if (path.endsWith("/rdv-book")) {
        if (!dateOk(b.date) || b.date < todayIso()) return json({ error: "invalid_date" }, 400);
        if (!timeOk(b.time)) return json({ error: "invalid_time" }, 400);
        if (typeof b.service !== "string" || b.service.length > 80 || typeof b.mode !== "string" || b.mode.length > 80) return json({ error: "invalid_data" }, 400);
        if (slotTaken(appts, b.date, b.time, null)) return json({ error: "slot_taken" }, 409);
        const doc = principalMember(site);
        if (!doc) return json({ error: "no_principal" }, 409);
        const appt = {
          id: randomBytes(6).toString("hex"), ref: "RDV-" + randomBytes(3).toString("hex").toUpperCase(),
          code: v.patient.code, name: v.patient.name, tel: v.patient.tel, service: b.service, mode: b.mode,
          date: b.date, time: b.time, note: String(b.note || "").slice(0, 500), status: "En attente",
          doctor: normMat(doc.matricule), doctorName: doc.name, created: now,
        };
        appts.push(appt);
        await store.setJSON(APPTS_KEY, appts);
        return json({ ok: true, appointment: publicAppt(appt) });
      }

      const a = appts.find((x) => x.id === b.id && x.code === v.patient.code);
      if (!a) return json({ error: "unknown_appointment" }, 404);
      if (a.status === STATUS_CANCELLED) return json({ error: "cancelled" }, 409);
      if (path.endsWith("/rdv-cancel")) {
        a.status = STATUS_CANCELLED; a.modified = now; a.modifiedBy = "patiente";
      } else {
        const date = b.date || a.date, time = b.time || a.time;
        if (!dateOk(date) || date < todayIso()) return json({ error: "invalid_date" }, 400);
        if (!timeOk(time)) return json({ error: "invalid_time" }, 400);
        if ((date !== a.date || time !== a.time) && slotTaken(appts, date, time, a.id)) return json({ error: "slot_taken" }, 409);
        Object.assign(a, { date, time, service: b.service || a.service, mode: b.mode || a.mode, note: b.note !== undefined ? String(b.note).slice(0, 500) : a.note, status: "En attente", modified: now, modifiedBy: "patiente" });
      }
      await store.setJSON(APPTS_KEY, appts);
      return json({ ok: true, appointment: publicAppt(a) });
    }
    if (path.endsWith("/slots")) {
      if (req.method !== "GET") return json({ error: "method_not_allowed" }, 405);
      const appts = (await store.get(APPTS_KEY, { type: "json" })) || [];
      return json({ slots: appts.filter((a) => a.status !== STATUS_CANCELLED).map((a) => ({ date: a.date, time: a.time })) });
    }

    // ── Page des rendez-vous (personnel médical, administrateur) ──
    if (path.endsWith("/rdv-list")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      const r = await readBody(req);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      const acc = await staffAccess(store, req, r.body);
      if (!acc.ok) return json({ error: acc.error || "unauthorized" }, acc.status || 401);
      const appts = (await store.get(APPTS_KEY, { type: "json" })) || [];
      const site = acc.site || (await store.get(KEY, { type: "json" }));
      const doctors = allMembers(site).filter(isDoctorRole).map((p) => ({ matricule: normMat(p.matricule), name: p.name, role: p.role || "" }));
      let visible = appts;
      if (acc.role === "doctor") visible = appts.filter((a) => a.doctor === normMat(acc.me.matricule));
      const out = { role: acc.role, appointments: visible.map(publicAppt), doctors };
      if (acc.role === "principal" || acc.role === "admin") {
        const pats = (await store.get(PATIENTS_KEY, { type: "json" })) || {};
        out.patients = Object.values(pats).map((p) => ({ code: p.code, name: p.name, tel: p.tel, city: p.city, birth: p.birth, createdAt: p.createdAt }));
      }
      return json(out);
    }
    if (path.endsWith("/rdv-action")) {
      if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
      const r = await readBody(req);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      const b = r.body;
      const acc = await staffAccess(store, req, b);
      if (!acc.ok) return json({ error: acc.error || "unauthorized" }, acc.status || 401);
      const appts = (await store.get(APPTS_KEY, { type: "json" })) || [];
      const a = appts.find((x) => x.id === b.id);
      if (!a) return json({ error: "unknown_appointment" }, 404);
      const now = new Date().toISOString();
      const who = acc.role === "admin" ? "administration" : (acc.me ? acc.me.name : "");
      if (String(b.action || "") === "delete") {
        if (!(acc.role === "principal" || acc.role === "admin")) return json({ error: "forbidden" }, 403);
        appts.splice(appts.indexOf(a), 1);
        await store.setJSON(APPTS_KEY, appts);
        return json({ ok: true, deleted: true });
      }
      const mine = acc.role === "doctor" && a.doctor === normMat(acc.me.matricule);
      const isPrincipalOrAdmin = acc.role === "principal" || acc.role === "admin";
      const action = String(b.action || "");

      if (action === "orient") {
        if (!isPrincipalOrAdmin) return json({ error: "forbidden" }, 403);
        const site = acc.site || (await store.get(KEY, { type: "json" }));
        const target = allMembers(site).find((p) => normMat(p.matricule) === normMat(b.doctor) && isDoctorRole(p));
        if (!target) return json({ error: "unknown_doctor" }, 400);
        Object.assign(a, { doctor: normMat(target.matricule), doctorName: target.name, oriented: now, orientedBy: who });
      } else if (action === "validate") {
        if (!(isPrincipalOrAdmin || mine)) return json({ error: "forbidden" }, 403);
        Object.assign(a, { status: "Validé", validatedBy: who, validatedAt: now });
      } else if (action === "updateDate") {
        if (!(isPrincipalOrAdmin || mine || acc.role === "secretary")) return json({ error: "forbidden" }, 403);
        const date = b.date, time = b.time;
        if (!dateOk(date) || !timeOk(time)) return json({ error: "invalid_date" }, 400);
        if (slotTaken(appts, date, time, a.id)) return json({ error: "slot_taken" }, 409);
        Object.assign(a, { date, time, modified: now, modifiedBy: acc.role === "secretary" ? "secrétariat" : who });
        if (mine || isPrincipalOrAdmin) Object.assign(a, { status: "Validé", validatedBy: who, validatedAt: now });
      } else if (action === "cancel") {
        if (!isPrincipalOrAdmin) return json({ error: "forbidden" }, 403);
        Object.assign(a, { status: STATUS_CANCELLED, modified: now, modifiedBy: who });
      } else {
        return json({ error: "unknown_action" }, 400);
      }
      await store.setJSON(APPTS_KEY, appts);
      return json({ ok: true, appointment: publicAppt(a) });
    }

    // ── Contenu du site ──
    if (req.method === "GET") {
      // Une erreur de lecture renvoie 500 (et non « vide ») : le client ne réécrit jamais le cloud par-dessus.
      const saved = await store.get(KEY, { type: "json" });
      return json({ record: saved ? { data: saved.data, updatedAt: saved.updatedAt } : null });
    }

    if (req.method === "PUT" || req.method === "POST") {
      if (!(await isConfigured(store))) return json({ error: "sync_not_configured" }, 503);
      if (!(await isValidPassword(store, bearer(req)))) return json({ error: "unauthorized" }, 401);
      const r = await readBody(req);
      if (r.tooBig) return json({ error: "payload_too_large" }, 413);
      if (r.invalid) return json({ error: "invalid_json" }, 400);
      const data = r.body.data;
      const valid = data && typeof data === "object" && !Array.isArray(data) && data.topbar && data.hero && data.personnel;
      if (!valid) return json({ error: "invalid_data" }, 400);
      const record = { data, updatedAt: new Date().toISOString() };
      await store.setJSON(KEY, record);
      return json({ ok: true, updatedAt: record.updatedAt });
    }

    return json({ error: "method_not_allowed" }, 405);
  } catch (err) {
    console.error("sync error:", err);
    return json({ error: "storage_error" }, 500);
  }
};

export const config = { path: "/api/sync/*" };

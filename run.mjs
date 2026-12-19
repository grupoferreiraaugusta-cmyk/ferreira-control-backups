// Ferreira Control: cópias de segurança automáticas, executadas pelo GitHub Actions (sem plano Blaze).
// - Cópia diária a partir das 05:00 de Lisboa (uma por dia; se falhar, volta a tentar na hora seguinte).
// - Pedidos feitos na app (coleção sysRequests): "Fazer cópia agora" e "Repor".
// - Ficheiros cifrados (AES-256-GCM) guardados como "releases" deste repositório privado.
// - Retenção das automáticas: 30 diárias, 12 semanais, 12 mensais.
// Acesso ao Firebase pela Workload Identity Federation (sem chave). Segredo do repositório: BACKUP_PASSPHRASE.
import { initializeApp, cert } from 'firebase-admin/app';
import { getFirestore, Timestamp, GeoPoint, DocumentReference, FieldValue } from 'firebase-admin/firestore';
import { getAuth } from 'firebase-admin/auth';
import { gzipSync, gunzipSync } from 'node:zlib';
import { createHash, randomBytes, scryptSync, createCipheriv, createDecipheriv } from 'node:crypto';
import { mkdirSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';

const sa = process.env.FIREBASE_SA ? JSON.parse(process.env.FIREBASE_SA) : null;
initializeApp(sa ? { credential: cert(sa), projectId: sa.project_id } : { projectId: process.env.GCLOUD_PROJECT || 'demo-fc' });
const db = getFirestore();
const PASS = process.env.BACKUP_PASSPHRASE;
if (!PASS || PASS.length < 16) { console.error('BACKUP_PASSPHRASE em falta ou curta.'); process.exit(1); }
const OWNER_EMAILS = (process.env.OWNER_EMAILS || 'grupoferreiraaugusta@gmail.com').split(',').map(s => s.trim().toLowerCase());
const SYS = new Set(['sysBackups', 'sysStatus', 'sysRequests']);
const KEEP = { daily: 30, weekly: 12, monthly: 12, manual: 30, 'pre-restore': 30, failed: 30 };
const TZ = 'Europe/Lisbon';
const STATUS = db.doc('sysStatus/backup'), META = db.collection('sysBackups'), REQ = db.collection('sysRequests');

/* ---------- armazenamento: releases do GitHub (ou pasta local nos testes) ---------- */
const REPO = process.env.GITHUB_REPOSITORY, GH = process.env.GITHUB_TOKEN, LOCAL_DIR = process.env.STORE_DIR;
async function gh(path, opt = {}) {
  const r = await fetch(path.startsWith('http') ? path : `https://api.github.com/repos/${REPO}${path}`, { ...opt, headers: { Authorization: `Bearer ${GH}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', ...(opt.headers || {}) } });
  if (!r.ok && r.status !== 404) throw new Error(`GitHub ${r.status}: ${(await r.text()).slice(0, 200)}`);
  return r;
}
const store = LOCAL_DIR ? {
  async put(id, buf) { mkdirSync(LOCAL_DIR, { recursive: true }); writeFileSync(`${LOCAL_DIR}/${id}.fcb`, buf); return `local:${id}`; },
  async get(loc) { return readFileSync(`${LOCAL_DIR}/${loc.slice(6)}.fcb`); },
  async del(loc) { if (loc && loc.startsWith('local:')) rmSync(`${LOCAL_DIR}/${loc.slice(6)}.fcb`, { force: true }); },
} : {
  async put(id, buf) {
    const rel = await (await gh('/releases', { method: 'POST', body: JSON.stringify({ tag_name: `backup-${id}`, name: `Cópia ${id}`, body: 'Cópia de segurança cifrada do Ferreira Control.', prerelease: true }) })).json();
    const up = await gh(`https://uploads.github.com/repos/${REPO}/releases/${rel.id}/assets?name=${encodeURIComponent(id + '.fcb')}`, { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: buf });
    const a = await up.json(); if (a.size !== buf.length) throw new Error('Tamanho do ficheiro guardado não confere.');
    return `gh:${rel.id}:${a.id}`;
  },
  async get(loc) { const [, , asset] = loc.split(':'); const r = await gh(`/releases/assets/${asset}`, { headers: { Accept: 'application/octet-stream' } }); if (!r.ok) throw new Error('Ficheiro da cópia não encontrado.'); return Buffer.from(await r.arrayBuffer()); },
  async del(loc) { if (!loc || !loc.startsWith('gh:')) return; const [, rel] = loc.split(':'); const r = await gh(`/releases/${rel}`); if (r.ok) { const j = await r.json(); await gh(`/releases/${rel}`, { method: 'DELETE' }); await gh(`/git/refs/tags/${j.tag_name}`, { method: 'DELETE' }); } },
};

/* ---------- cifra ---------- */
function seal(plain) { const salt = randomBytes(16), iv = randomBytes(12), key = scryptSync(PASS, salt, 32); const c = createCipheriv('aes-256-gcm', key, iv); const ct = Buffer.concat([c.update(plain), c.final()]); return Buffer.concat([Buffer.from('FCB1'), salt, iv, c.getAuthTag(), ct]); }
function open(buf) { if (buf.subarray(0, 4).toString() !== 'FCB1') throw new Error('Formato desconhecido.'); const salt = buf.subarray(4, 20), iv = buf.subarray(20, 32), tag = buf.subarray(32, 48); const d = createDecipheriv('aes-256-gcm', scryptSync(PASS, salt, 32), iv); d.setAuthTag(tag); return Buffer.concat([d.update(buf.subarray(48)), d.final()]); }

/* ---------- datas ---------- */
const lisParts = d => Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).formatToParts(d).map(p => [p.type, p.value]));
const lisDate = d => { const p = lisParts(d); return `${p.year}-${p.month}-${p.day}`; };
const lisStamp = d => { const p = lisParts(d); return `${p.year}-${p.month}-${p.day}_${p.hour}${p.minute}${p.second}`; };
function isoWeek(s) { const d = new Date(s + 'T12:00:00Z'); d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7) + 3); const y = d.getUTCFullYear(), f = new Date(Date.UTC(y, 0, 4)); return `${y}-W${String(1 + Math.round(((d - f) / 864e5 - 3 + ((f.getUTCDay() + 6) % 7)) / 7)).padStart(2, '0')}`; }
function nextRun(from = new Date()) { for (let i = 0; i < 3; i++) { const p0 = lisParts(new Date(from.getTime() + i * 864e5)); let g = Date.UTC(+p0.year, +p0.month - 1, +p0.day, 5); const p = lisParts(new Date(g)); g -= Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute) - g; if (g > from.getTime() + 60e3) return new Date(g); } return null; }

/* ---------- (de)serialização com tipos do Firestore ---------- */
function enc(v) { if (v === null || typeof v !== 'object') return v; if (v instanceof Timestamp) return { __t: 'ts', s: v.seconds, n: v.nanoseconds }; if (v instanceof GeoPoint) return { __t: 'geo', la: v.latitude, lo: v.longitude }; if (v instanceof DocumentReference) return { __t: 'ref', p: v.path }; if (Buffer.isBuffer(v) || v instanceof Uint8Array) return { __t: 'bytes', b: Buffer.from(v).toString('base64') }; if (Array.isArray(v)) return v.map(enc); const o = {}; for (const [k, x] of Object.entries(v)) o[k] = enc(x); return o; }
function dec(v) { if (v === null || typeof v !== 'object') return v; if (Array.isArray(v)) return v.map(dec); if (v.__t === 'ts') return new Timestamp(v.s, v.n); if (v.__t === 'geo') return new GeoPoint(v.la, v.lo); if (v.__t === 'ref') return db.doc(v.p); if (v.__t === 'bytes') return Buffer.from(v.b, 'base64'); const o = {}; for (const [k, x] of Object.entries(v)) o[k] = dec(x); return o; }

/* ---------- cópia ---------- */
async function runBackup(kind, by = 'servidor') {
  const started = new Date(), id = `${lisStamp(started)}_${kind}`, ref = META.doc(id);
  await STATUS.set({ runner: 'github', lastAttemptAt: started.toISOString(), nextAt: nextRun()?.toISOString() || null }, { merge: true });
  try {
    const collections = {}, counts = {};
    for (const c of (await db.listCollections()).map(c => c.id).filter(id => !SYS.has(id)).sort()) { const s = await db.collection(c).get(); collections[c] = {}; s.docs.forEach(d => { collections[c][d.id] = enc(d.data()); }); counts[c] = s.size; }
    const gz = gzipSync(Buffer.from(JSON.stringify({ app: 'Ferreira Control', format: 1, id, kind, createdAt: started.toISOString(), by, counts, collections })), { level: 9 });
    const sealed = seal(gz), sha256 = createHash('sha256').update(sealed).digest('hex');
    const path = await store.put(id, sealed);
    const total = Object.values(counts).reduce((a, b) => a + b, 0), doneAt = new Date().toISOString(), day = lisDate(started);
    const rec = { id, kind, status: 'ok', at: started.toISOString(), doneAt, day, week: isoWeek(day), month: day.slice(0, 7), by, path, size: sealed.length, sha256, counts, total, tags: [], encrypted: true };
    await ref.set(rec);
    await STATUS.set({ lastOkAt: doneAt, lastOkId: id, lastOkTotal: total, failing: false, lastError: FieldValue.delete() }, { merge: true });
    await prune().catch(e => console.error('prune', e));
    console.log(`Cópia ${id}: ${total} registos, ${sealed.length} bytes.`);
    return rec;
  } catch (e) {
    const msg = String(e && e.message || e).slice(0, 500);
    await ref.set({ id, kind, status: 'failed', at: started.toISOString(), doneAt: new Date().toISOString(), by, error: msg });
    await STATUS.set({ failing: true, lastError: msg, lastErrorAt: new Date().toISOString(), lastErrorKind: kind }, { merge: true });
    throw e;
  }
}

async function prune() {
  const all = (await META.get()).docs.map(d => d.data()), keep = new Map();
  const tag = (r, t) => { keep.set(r.id, r); r._tags = [...new Set([...(r._tags || []), t])]; };
  const autos = all.filter(r => r.kind === 'auto' && r.status === 'ok').sort((a, b) => b.at.localeCompare(a.at));
  for (const [f, t, n] of [['day', 'diária', KEEP.daily], ['week', 'semanal', KEEP.weekly], ['month', 'mensal', KEEP.monthly]]) { const seen = new Set(); for (const r of autos) { if (seen.has(r[f])) continue; seen.add(r[f]); if (seen.size > n) break; tag(r, t); } }
  for (const k of ['manual', 'pre-restore']) all.filter(r => r.kind === k && r.status === 'ok').sort((a, b) => b.at.localeCompare(a.at)).slice(0, KEEP[k]).forEach(r => tag(r, k === 'manual' ? 'manual' : 'antes de repor'));
  all.filter(r => r.status === 'failed').sort((a, b) => b.at.localeCompare(a.at)).slice(0, KEEP.failed).forEach(r => keep.set(r.id, r));
  for (const r of all) {
    if (keep.has(r.id)) { const t = r._tags || []; if (r.status === 'ok' && JSON.stringify(t) !== JSON.stringify(r.tags || [])) await META.doc(r.id).update({ tags: t }); continue; }
    await store.del(r.path); await META.doc(r.id).delete();
  }
}

async function restore(id, mode, who) {
  if (!['merge', 'replace'].includes(mode)) throw new Error('Modo inválido.');
  const m = await META.doc(id).get(); if (!m.exists || m.data().status !== 'ok') throw new Error('Cópia não encontrada.');
  const buf = await store.get(m.data().path);
  if (m.data().sha256 && createHash('sha256').update(buf).digest('hex') !== m.data().sha256) throw new Error('O ficheiro da cópia está danificado. Nada foi alterado.');
  const body = JSON.parse(gunzipSync(open(buf)).toString('utf8'));
  if (body.app !== 'Ferreira Control' || !body.collections) throw new Error('Ficheiro de cópia inválido. Nada foi alterado.');
  let pre; try { pre = await runBackup('pre-restore', who); } catch (e) { throw new Error('Não foi possível fazer a cópia prévia; a reposição foi cancelada e nada foi alterado.'); }
  const w = db.bulkWriter(); let written = 0, deleted = 0;
  for (const [col, docs] of Object.entries(body.collections)) { if (SYS.has(col)) continue; for (const [docId, data] of Object.entries(docs)) { w.set(db.collection(col).doc(docId), dec(data)); written++; } }
  if (mode === 'replace') for (const col of (await db.listCollections()).map(c => c.id).filter(c => !SYS.has(c))) { const k = body.collections[col] || {}; for (const r of await db.collection(col).listDocuments()) if (!(r.id in k)) { w.delete(r); deleted++; } }
  await w.close();
  const res = { restoredFrom: id, preRestoreId: pre.id, mode, written, deleted, at: new Date().toISOString(), by: who };
  await STATUS.set({ lastRestore: res }, { merge: true }); await META.doc(id).update({ restoredAt: res.at, restoredBy: who });
  console.log('Reposição concluída', res); return res;
}

/* ---------- pedidos feitos na app ---------- */
async function requester(uid) {
  const u = await getAuth().getUser(uid).catch(() => null); if (!u) return {};
  const owner = !!u.emailVerified && OWNER_EMAILS.includes(String(u.email || '').toLowerCase());
  const d = await db.doc(`users/${uid}`).get(); return { email: u.email || uid, owner, admin: owner || (d.exists && d.data().role === 'admin') };
}
async function handleRequests() {
  const pend = (await REQ.where('status', '==', 'pending').get()).docs.sort((a, b) => String(a.data().at).localeCompare(String(b.data().at)));
  for (const d of pend) {
    const r = d.data(), who = await requester(r.by);
    await d.ref.update({ status: 'running', startedAt: new Date().toISOString() });
    try {
      if (r.type === 'backup') { if (!who.admin) throw new Error('Sem permissão.'); const x = await runBackup('manual', who.email); await d.ref.update({ status: 'done', doneAt: new Date().toISOString(), result: `Cópia feita: ${x.total} registos.` }); }
      else if (r.type === 'restore') { if (!who.owner) throw new Error('Só a Administradora Geral pode repor cópias.'); const x = await restore(r.backupId, r.mode, who.email); await d.ref.update({ status: 'done', doneAt: new Date().toISOString(), result: `Cópia reposta: ${x.written} registos repostos${x.mode === 'replace' ? `, ${x.deleted} apagados` : ''}.` }); }
      else throw new Error('Pedido desconhecido.');
    } catch (e) { await d.ref.update({ status: 'failed', doneAt: new Date().toISOString(), result: String(e.message || e).slice(0, 300) }); console.error('Pedido falhou', d.id, e); }
  }
  // limpar pedidos antigos (mais de 60 dias)
  const old = new Date(Date.now() - 60 * 864e5).toISOString();
  for (const d of (await REQ.where('at', '<', old).get()).docs) await d.ref.delete();
}

async function dailyDue() {
  const now = new Date(), p = lisParts(now); if (+p.hour < 5) return false;
  const today = lisDate(now);
  return (await META.where('day', '==', today).get()).docs.every(d => !(d.data().kind === 'auto' && d.data().status === 'ok'));
}

const MODE = process.env.MODE || 'run';
let failed = false;
try {
  await STATUS.set({ runner: 'github', lastCheckAt: new Date().toISOString(), nextAt: nextRun()?.toISOString() || null }, { merge: true });
  if (MODE === 'restore') await restore(process.env.RESTORE_ID, process.env.RESTORE_MODE || 'merge', 'GitHub (manual)');
  else {
    await handleRequests();
    if (MODE === 'backup' || await dailyDue()) await runBackup(MODE === 'backup' ? 'manual' : 'auto');
  }
} catch (e) { console.error(e); failed = true; }
process.exit(failed ? 1 : 0);

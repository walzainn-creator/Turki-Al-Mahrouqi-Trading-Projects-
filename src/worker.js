/* الخادم السحابي لتطبيق مشاريع تركي المحروقي – حساب واحد لصاحب التطبيق
   DB: قاعدة D1 · SETUP_CODE: رمز تفعيل سري (تغييره يسمح بتعيين كلمة مرور جديدة مرة واحدة) */
const DAY = 86400000, SESSION_DAYS = 180, HIST_DAYS = 90, MAX_BODY = 1500000;
const KEY = /^(settings|log|(projects|buildings|registries|trash|office|estimates):[\w-]{1,60})$/;
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const same = (a, b) => { if (typeof a !== 'string' || a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
const json = (o, status = 200, h = {}) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...h } });
const cookie = (t, age) => `__Host-tm=${t}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;
const token = r => (/(?:^|;\s*)__Host-tm=([0-9a-f]{64})/.exec(r.headers.get('cookie') || '') || [])[1];
class Err extends Error { constructor(s, c) { super(c); this.s = s; } }

async function newSession(db, now) {
  const t = rnd(32);
  await db.prepare('INSERT INTO session VALUES(?,?,?)').bind(await sha(t), now, now).run();
  return cookie(t, SESSION_DAYS * 86400);
}
async function auth(db, req, now) {
  const t = token(req); if (!t) throw new Err(401, 'login');
  const h = await sha(t); const s = await db.prepare('SELECT seen FROM session WHERE h=?').bind(h).first();
  if (!s || now - s.seen > SESSION_DAYS * DAY) throw new Err(401, 'login');
  const o = { h, set: null };
  if (now - s.seen > DAY) { await db.prepare('UPDATE session SET seen=? WHERE h=?').bind(now, h).run(); o.set = cookie(t, SESSION_DAYS * 86400); }
  return o;
}
async function throttle(db, req, now) {
  const ip = req.headers.get('cf-connecting-ip') || '-';
  await db.prepare('DELETE FROM attempt WHERE at<?').bind(now - 3600000).run();
  const r = await db.prepare('SELECT COALESCE(SUM(ip=?1 AND at>?2),0) mine, COUNT(*) alln FROM attempt').bind(ip, now - 900000).first();
  if (r.mine >= 8 || r.alln >= 200) throw new Err(429, 'wait');
  await db.prepare('INSERT INTO attempt VALUES(?,?)').bind(ip, now).run();
  return () => db.prepare('DELETE FROM attempt WHERE ip=?').bind(ip).run();
}
const okKey = k => typeof k === 'string' && /^[0-9a-f]{64}$/.test(k);

async function sync(db, b, now) {
  const ch = Array.isArray(b.changes) ? b.changes : [];
  if (ch.length > 200 || !ch.every(c => c && KEY.test(c.k) && (c.data === null || typeof c.data === 'string') && Number.isInteger(c.base))) throw new Err(400, 'bad');
  if (new Set(ch.map(c => c.k)).size !== ch.length) throw new Err(400, 'bad');
  for (const c of ch) if (c.data !== null) { try { JSON.parse(c.data); } catch { throw new Err(400, 'bad'); } }
  const since = Number.isInteger(b.since) ? b.since : 0;
  let applied = [], lost = [], rev = 0;
  for (let n = 0; ; n++) {
    rev = (await db.prepare('SELECT rev FROM meta').first()).rev; applied = []; lost = [];
    if (!ch.length) break;
    const cur = new Map((await db.prepare('SELECT k,data,rev FROM rec WHERE k IN (SELECT value FROM json_each(?))').bind(JSON.stringify(ch.map(c => c.k))).all()).results.map(r => [r.k, r]));
    const put = []; let nr = rev;
    for (const c of ch) {
      const o = cur.get(c.k);
      if (o && o.data === c.data) { applied.push({ k: c.k, rev: o.rev }); continue; }
      if (o && o.rev > c.base && o.data !== null) {           /* تعديل متزامن من جهاز آخر */
        if (c.data === null) { lost.push(c.k); continue; }     /* لا نحذف سجلاً عدّله جهاز آخر */
        const a = JSON.parse(o.data).updated, d = JSON.parse(c.data).updated;
        if (typeof a === 'number' && typeof d === 'number' && a > d) { lost.push(c.k); continue; }
      }
      put.push({ k: c.k, data: c.data, rev: ++nr }); applied.push({ k: c.k, rev: nr });
    }
    if (!put.length) break;
    const p = JSON.stringify(put);
    try {
      await db.batch([
        db.prepare('INSERT INTO guard SELECT 1 FROM meta WHERE rev<>?').bind(rev),
        db.prepare("INSERT INTO hist SELECT k,data,rev,?2 FROM rec WHERE data IS NOT NULL AND k<>'log' AND k IN (SELECT json_extract(value,'$.k') FROM json_each(?1))").bind(p, now),
        db.prepare("INSERT INTO rec(k,data,rev) SELECT json_extract(value,'$.k'),json_extract(value,'$.data'),json_extract(value,'$.rev') FROM json_each(?) WHERE true ON CONFLICT(k) DO UPDATE SET data=excluded.data,rev=excluded.rev").bind(p),
        db.prepare('UPDATE meta SET rev=?').bind(nr),
        db.prepare('DELETE FROM hist WHERE at<?').bind(now - HIST_DAYS * DAY),
      ]);
      rev = nr; break;
    } catch (e) { if (n >= 4 || !/CHECK/i.test(String(e && e.message))) throw e; }   /* جهاز آخر حفظ في نفس اللحظة: نعيد المحاولة */
  }
  const mine = JSON.stringify(applied.map(a => a.k));
  const rows = (await db.prepare('SELECT k,data,rev FROM rec WHERE rev>? ORDER BY rev LIMIT 101').bind(since).all()).results;
  const more = rows.length > 100; if (more) rows.pop();
  const next = more ? rows[rows.length - 1].rev : rev;
  const skip = new Map(applied.map(a => [a.k, a.rev])); const pull = rows.filter(r => skip.get(r.k) !== r.rev);
  const miss = lost.filter(k => !pull.some(r => r.k === k));
  if (miss.length) pull.push(...(await db.prepare('SELECT k,data,rev FROM rec WHERE k IN (SELECT value FROM json_each(?))').bind(JSON.stringify(miss)).all()).results);
  return { applied, lost, pull, rev: next, more };
}

async function api(req, env, path) {
  const db = env.DB, now = Date.now();
  if (path === '/api/status' && req.method === 'GET') {
    const a = await db.prepare('SELECT salt FROM account').first(); let ok = false;
    try { await auth(db, req, now); ok = true; } catch (e) { if (!(e instanceof Err)) throw e; }
    return json({ ready: !!a, salt: a ? a.salt : '', signedIn: ok });
  }
  if (req.method !== 'POST') throw new Err(405, 'method');
  const org = req.headers.get('origin');
  if (req.headers.get('x-tm') !== '1' || (org && org !== new URL(req.url).origin)) throw new Err(403, 'origin');
  const raw = await req.text(); if (raw.length > MAX_BODY) throw new Err(413, 'big');
  let b; try { b = JSON.parse(raw); } catch { throw new Err(400, 'bad'); }
  if (!b || typeof b !== 'object') throw new Err(400, 'bad');

  if (path === '/api/setup') {
    const clear = await throttle(db, req, now);
    const code = String(b.code || '').trim().toUpperCase();
    if (!env.SETUP_CODE || !same(await sha(code), await sha(env.SETUP_CODE))) throw new Err(403, 'code');
    if (!okKey(b.key) || !/^[0-9a-f]{32}$/.test(b.salt || '')) throw new Err(400, 'bad');
    const used = await sha('used:' + code); const a = await db.prepare('SELECT setup_used FROM account').first();
    if (a && a.setup_used === used) throw new Err(409, 'used');
    await db.batch([
      db.prepare('INSERT INTO account VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET salt=excluded.salt,pass=excluded.pass,setup_used=excluded.setup_used').bind(b.salt, await sha(b.salt + b.key), used, now),
      db.prepare('DELETE FROM session'),
    ]);
    await clear(); return json({ ok: 1 }, 200, { 'set-cookie': await newSession(db, now) });
  }
  if (path === '/api/login' || path === '/api/password') {
    const s = path === '/api/password' ? await auth(db, req, now) : null;
    const clear = await throttle(db, req, now); const a = await db.prepare('SELECT salt,pass FROM account').first();
    if (!a || !okKey(b.key) || !same(await sha(a.salt + b.key), a.pass)) throw new Err(403, 'password');
    await clear();
    if (s) {
      if (b.check) return json({ ok: 1 });
      if (!okKey(b.newKey) || !/^[0-9a-f]{32}$/.test(b.newSalt || '')) throw new Err(400, 'bad');
      await db.batch([db.prepare('UPDATE account SET salt=?,pass=?').bind(b.newSalt, await sha(b.newSalt + b.newKey)), db.prepare('DELETE FROM session WHERE h<>?').bind(s.h)]);
      return json({ ok: 1 });
    }
    return json({ ok: 1 }, 200, { 'set-cookie': await newSession(db, now) });
  }
  const s = await auth(db, req, now); const h = s.set ? { 'set-cookie': s.set } : {};
  if (path === '/api/sync') return json(await sync(db, b, now), 200, h);
  if (path === '/api/logout') { await db.prepare('DELETE FROM session WHERE h=?').bind(s.h).run(); return json({ ok: 1 }, 200, { 'set-cookie': cookie('x', 0) }); }
  throw new Err(404, 'none');
}
export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname;
    if (!path.startsWith('/api/')) return env.ASSETS.fetch(req);
    try { return await api(req, env, path); }
    catch (e) { if (e instanceof Err) return json({ error: e.message }, e.s); console.error('api', path, e && e.message); return json({ error: 'server' }, 500); }
  },
};

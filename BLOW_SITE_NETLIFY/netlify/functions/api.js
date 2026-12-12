// BLOW ANTICHEAT - backend Netlify (licente semnate RSA + panou + raportari).
// Cheia privata se citeste DOAR din variabila de mediu BLOW_PRIVATE_KEY (niciodata din fisier).
// Datele se tin in Netlify Blobs. /api/db e protejat cu BLOW_ADMIN_TOKEN.
const crypto = require('crypto');

const SIG_PREFIX = 'kapyac1';
const KEY_RE = /^BLOW-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/;

function privateKey() {
  const pem = process.env.BLOW_PRIVATE_KEY;
  if (!pem || pem.indexOf('PRIVATE KEY') === -1) return null;
  return pem.replace(/\\n/g, '\n');
}
function signCanonical(canonical) {
  const pem = privateKey();
  if (!pem) return '';
  try {
    return crypto.sign('sha256', Buffer.from(canonical, 'utf8'), pem).toString('base64');
  } catch (e) {
    return '';
  }
}
function fmtDate(ms) {
  return new Date(ms).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
}

// Verifica o cheie in baza de date a panoului. Poate modifica db (activare la prima pornire).
function checkLicense(db, key, hostName, nowMs) {
  const result = { valid: false, reason: 'Cheie inexistenta.' };
  if (!key || !KEY_RE.test(key)) { result.reason = 'Format cheie invalid.'; result.changed = false; return result; }
  if (!db || !db.users) { result.changed = false; return result; }
  let changed = false;
  // 1) licente atribuite unui cont
  const users = db.users || {};
  for (const name of Object.keys(users)) {
    const acc = users[name] || {};
    for (const lic of (acc.licenses || [])) {
      if (lic && lic.key === key) {
        result.owner = name; result.plan = lic.plan; result.server = lic.server; result.expires = lic.expires;
        if (acc.banned) { result.reason = 'Contul proprietarului este banat.'; result.changed = changed; return result; }
        if (!lic.active) { result.reason = 'Licenta este dezactivata.'; result.changed = changed; return result; }
        if (lic.expTs && Number(lic.expTs) < nowMs) { result.reason = 'Licenta a expirat.'; result.changed = changed; return result; }
        result.valid = true; result.reason = 'OK'; result.changed = changed; return result;
      }
    }
  }
  // 2) chei din Key generator (merg direct in config.lua, fara Redeem)
  for (const k of (db.keys || [])) {
    if (k && k.key === key) {
      result.plan = k.plan; result.owner = 'generator';
      if (!k.active) { result.reason = 'Cheia este dezactivata.'; result.changed = changed; return result; }
      if (!k.activatedTs) {
        if (!hostName) { result.reason = 'Cheia nu a fost inca pornita pe un server.'; result.changed = changed; return result; }
        k.activatedTs = nowMs;
        k.claimedBy = 'FiveM: ' + hostName;
        changed = true;
      }
      const days = k.days ? Number(k.days) : 30;
      const expires = Number(k.activatedTs) + days * 86400000;
      result.expires = fmtDate(expires);
      result.server = k.claimedBy;
      if (expires < nowMs) { result.reason = 'Licenta a expirat.'; result.changed = changed; return result; }
      result.valid = true; result.reason = 'OK'; result.changed = changed; return result;
    }
  }
  result.changed = changed;
  return result;
}

// Construieste raspunsul semnat pentru /api/license (identic cu ce asteapta resursa).
function buildLicenseResponse(db, key, hostName, nonce, nowMs) {
  const check = checkLicense(db, key, hostName, nowMs);
  const validFlag = check.valid ? '1' : '0';
  const exp = check.expires ? String(check.expires) : '';
  const canonical = [SIG_PREFIX, key, validFlag, exp, nonce].join('|');
  const out = {
    valid: check.valid, reason: check.reason, plan: check.plan || null,
    expires: check.expires || null, owner: check.owner || null, server: check.server || null,
    nonce: nonce, sig: signCanonical(canonical),
  };
  return { out, changed: check.changed };
}

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, x-blow-token',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Cache-Control': 'no-store',
  'Content-Type': 'application/json; charset=utf-8',
};
function json(code, obj) { return { statusCode: code, headers: CORS, body: JSON.stringify(obj) }; }

function store() { const { getStore } = require('@netlify/blobs'); return getStore('blow'); }
async function getDb(s) { return (await s.get('db', { type: 'json' })) || null; }
async function getServers(s) { return (await s.get('servers', { type: 'json' })) || {}; }
function freshServers(servers, nowSec) {
  const limit = nowSec - 180;
  return Object.keys(servers).map((k) => servers[k]).filter((x) => x && Number(x.ts) >= limit);
}

exports.handler = async (event) => {
  const method = event.httpMethod;
  if (method === 'OPTIONS') return { statusCode: 204, headers: CORS, body: '' };
  let path = (event.path || '').replace(/^\/\.netlify\/functions\/api/, '');
  if (path.indexOf('/api') === 0) path = path.slice(4);
  if (!path.startsWith('/')) path = '/' + path;
  const q = event.queryStringParameters || {};
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const ADMIN = process.env.BLOW_ADMIN_TOKEN || '';
  const s = store();

  try {
    // ---- LICENTA (apelata de resursa FiveM) ----
    if (path === '/license') {
      const key = (q.key || '').trim().toUpperCase();
      const hostName = (q.host || 'server FiveM').toString();
      const nonce = (q.nonce || '').toString();
      const db = await getDb(s);
      const { out, changed } = buildLicenseResponse(db || { users: {}, keys: [] }, key, hostName, nonce, nowMs);
      if (changed && db) { try { await s.setJSON('db', db); } catch (e) {} }
      return json(200, out);
    }

    // ---- BAZA DE DATE A PANOULUI (protejata cu token) ----
    if (path === '/db') {
      if (!ADMIN) return json(503, { error: 'Seteaza BLOW_ADMIN_TOKEN in Netlify.' });
      const token = event.headers['x-blow-token'] || event.headers['X-Blow-Token'] || '';
      if (token !== ADMIN) return json(403, { error: 'Token invalid.' });
      if (method === 'GET') {
        const db = await getDb(s);
        return json(200, db);
      }
      if (method === 'POST') {
        let parsed;
        try { parsed = JSON.parse(event.body || ''); } catch (e) { return json(400, { error: 'json invalid' }); }
        if (!parsed || !parsed.users) return json(400, { error: 'format invalid' });
        await s.setJSON('db', parsed);
        return json(200, { ok: true });
      }
    }

    // ---- RAPORTARI de la serverele FiveM ----
    if (path === '/report' && method === 'POST') {
      let report;
      try { report = JSON.parse(event.body || ''); } catch (e) { return json(400, { error: 'json invalid' }); }
      const key = (report.key || '').toString().toUpperCase();
      const db = await getDb(s);
      const check = checkLicense(db || { users: {}, keys: [] }, key, '', nowMs);
      if (!check.valid) return json(403, { ok: false, reason: check.reason });
      report.ts = nowSec; report.owner = check.owner; delete report.key;
      const servers = await getServers(s);
      servers[key] = report;
      await s.setJSON('servers', servers);
      return json(200, { ok: true });
    }

    // ---- STATISTICI publice (pentru pagina principala) ----
    if (path === '/stats') {
      const fresh = freshServers(await getServers(s), nowSec);
      const sum = { online: 0, maxPlayers: 0, monitored: 0, bans: 0, detections24h: 0, detectionsTotal: 0, modulesActive: 0, modulesTotal: 0, uptime: 0, servers: fresh.length };
      for (const sv of fresh) {
        for (const f of ['online', 'maxPlayers', 'monitored', 'bans', 'detections24h', 'detectionsTotal', 'modulesActive', 'modulesTotal']) {
          if (sv[f]) sum[f] += Number(sv[f]);
        }
        if (sv.uptime && Number(sv.uptime) > sum.uptime) sum.uptime = Number(sv.uptime);
      }
      return json(200, sum);
    }
    if (path === '/bans' || path === '/detections') {
      const field = path === '/bans' ? 'recentBans' : 'recentDetections';
      const sortBy = path === '/bans' ? 'created' : 'ts';
      const all = [];
      for (const sv of freshServers(await getServers(s), nowSec)) {
        for (const x of (sv[field] || [])) { if (x && x.name) all.push(x); }
      }
      all.sort((a, b) => Number(b[sortBy]) - Number(a[sortBy]));
      return json(200, all.slice(0, 50));
    }
    if (path === '/servers') {
      return json(200, freshServers(await getServers(s), nowSec));
    }

    return json(404, { error: 'Nu exista' });
  } catch (e) {
    return json(500, { error: 'eroare server', detail: String(e && e.message || e) });
  }
};

// expus pentru teste locale
module.exports._test = { checkLicense, buildLicenseResponse, signCanonical, fmtDate };

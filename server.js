'use strict';
/*
 * PUN Tools Server v1.1.0 — backend khusus PUN Tools (APK Admin
 * terpisah + APK user). Terpisah dari PUN Toko: tidak ada endpoint,
 * data, atau branding toko/e-wallet/pesanan di server ini, dan tidak
 * ada fitur AI Agent. Endpoint lama toko (/api/toko/*) dan AI
 * (/api/ai, /api/auth/*, /api/me, /api/admin/*) membalas 404.
 * Node.js zero-dependency: cukup `node server.js`.
 *
 * Admin menambah tools (kode HTML satu file, link URL, atau teks)
 * yang langsung muncul di katalog user terdaftar; admin juga bisa
 * memberi role Khusus ('special') ke user, mengunci tool per akses
 * (public / special / pin / special_pin), ban/hapus user, mengatur
 * pengumuman, dan maintenance Tools. PIN tool di-hash scrypt + salt
 * dan tidak pernah dikirim ke klien. Tool pertama yang terpasang
 * otomatis saat database pertama dibuat: Get Coder HTML via Link.
 *
 * Konfigurasi lewat environment variable:
 *   PORT, HOST, ADMIN_USERNAME, ADMIN_PASSWORD, TOKEN_SECRET,
 *   DATA_DIR, CORS_ORIGIN
 * Password admin TIDAK ada di kode: hanya dari ADMIN_PASSWORD saat
 * deploy, di-hash dengan scrypt di memori saat server berjalan.
 * Password user di-hash scrypt + salt per user, tidak pernah polos.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '0.0.0.0';
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || 'punnkocak').trim();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const CORS_ORIGIN = process.env.CORS_ORIGIN || '*';
const TOKEN_TTL_SECONDS = parseInt(process.env.TOKEN_TTL_SECONDS || String(7 * 24 * 3600), 10);
// Cukup untuk kode HTML tool (maks 1 juta karakter) + overhead JSON.
const MAX_BODY_BYTES = 2560 * 1024;

let TOKEN_SECRET = process.env.TOKEN_SECRET || '';
if (!TOKEN_SECRET) {
  TOKEN_SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('[peringatan] TOKEN_SECRET kosong: memakai secret acak per proses. ' +
    'Token login akan hangus setiap server restart. Isi TOKEN_SECRET di environment untuk produksi.');
}
if (!ADMIN_PASSWORD) {
  console.warn('[peringatan] ADMIN_PASSWORD kosong: login admin DINONAKTIFKAN. ' +
    'Isi ADMIN_PASSWORD di environment server untuk mengaktifkan login admin PUN Tools.');
}

/* ---------------- Database file JSON (penulisan atomik) ----------------
 * Isi db.json hanya data Tools: { settings, users, tools, seeded }.
 * Bila file lama berasal dari server gabungan/toko (memuat kunci
 * `toko` dan/atau `toolsApp`, mis. saat server ini menimpa service
 * lama), bagian toolsApp diambil dan data toko dibuang dari file
 * ini; server tidak crash. Data AI lama (users/settings gaya lama
 * tanpa tools) juga dibuang. */
const DB_FILE = path.join(DATA_DIR, 'db.json');
let dbMigrated = false;   // db lama gabungan/toko/AI dibersihkan
let dbWasFresh = false;   // database Tools baru dibuat (+ seed)
let dbNormalized = false; // data v1.0 dinormalisasi ke v1.1 (role/access)

function loadDb() {
  try {
    const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    if (parsed && typeof parsed === 'object') {
      if (parsed.toolsApp && typeof parsed.toolsApp === 'object') {
        // Server gabungan lama: ambil Tools-nya, buang toko.
        dbMigrated = true;
        const t = parsed.toolsApp;
        return {
          settings: t.settings, users: t.users,
          tools: t.tools, seeded: t.seeded,
        };
      }
      const looksLikeTools = Array.isArray(parsed.tools) ||
        (parsed.settings && typeof parsed.settings === 'object' &&
         parsed.settings.appName !== undefined);
      if (looksLikeTools) {
        if (parsed.toko !== undefined) dbMigrated = true;
        return {
          settings: parsed.settings, users: parsed.users,
          tools: parsed.tools, seeded: parsed.seeded,
        };
      }
      if (parsed.toko !== undefined || parsed.users !== undefined ||
          parsed.settings !== undefined) {
        // Db toko/AI lama tanpa data Tools: mulai Tools dari awal.
        dbMigrated = true;
        return {};
      }
    }
  } catch (e) { /* file belum ada / rusak: mulai dari database kosong */ }
  return {};
}

const db = loadDb();

function saveDb() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DB_FILE + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}

/* ---------------- Util ---------------- */
function hashPassword(password, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(password), salt, 64);
  return { salt: salt.toString('hex'), hash: hash.toString('hex') };
}

function verifyPassword(password, saltHex, expectedHashHex) {
  try {
    const { hash } = hashPassword(password, saltHex);
    const a = Buffer.from(hash, 'hex');
    const b = Buffer.from(expectedHashHex, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch (e) {
    return false;
  }
}

// Hash password admin sekali saat startup (dari env, tidak pernah disimpan ke disk).
const adminCredential = ADMIN_PASSWORD ? hashPassword(ADMIN_PASSWORD) : null;

function base64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function signToken(payload, ttlSeconds) {
  const now = Math.floor(Date.now() / 1000);
  const ttl = Number.isFinite(ttlSeconds) && ttlSeconds > 0
    ? Math.floor(ttlSeconds) : TOKEN_TTL_SECONDS;
  const body = { ...payload, iat: now, exp: now + ttl };
  const encoded = base64url(JSON.stringify(body));
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest();
  return encoded + '.' + base64url(sig);
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expected = base64url(crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest());
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
  } catch (e) {
    return null;
  }
  if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}


/* Rate limit percobaan login: maks 10 gagal per 15 menit per IP+username. */
const loginAttempts = new Map();
function loginRateLimited(key) {
  const now = Date.now();
  const entry = loginAttempts.get(key);
  if (!entry) return false;
  if (now - entry.firstAt > 15 * 60 * 1000) {
    loginAttempts.delete(key);
    return false;
  }
  return entry.count >= 10;
}
function recordLoginFailure(key) {
  const now = Date.now();
  const entry = loginAttempts.get(key);
  if (!entry || now - entry.firstAt > 15 * 60 * 1000) {
    loginAttempts.set(key, { count: 1, firstAt: now });
  } else {
    entry.count += 1;
  }
}
function clearLoginFailures(key) {
  loginAttempts.delete(key);
}


/* ---------------- HTTP helpers ---------------- */
function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendError(res, status, message) {
  sendJson(res, status, { ok: false, error: message });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Body terlalu besar.'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (e) {
        reject(Object.assign(new Error('Body harus JSON yang valid.'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function authPayload(req) {
  const header = req.headers.authorization || '';
  const match = /^Bearer\s+(.+)$/i.exec(header);
  if (!match) return null;
  return verifyToken(match[1].trim());
}

function requireAdmin(req, res) {
  const payload = authPayload(req);
  if (!payload || payload.role !== 'admin') {
    sendError(res, 401, 'Token admin tidak valid atau sudah kedaluwarsa. Silakan login admin lagi.');
    return null;
  }
  return payload;
}


function cleanStr(v, max) {
  return String(v === undefined || v === null ? '' : v).trim().slice(0, max);
}
function cleanInt(v, min, max, fallback) {
  const n = Math.round(Number(v));
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}
/* ---------------- PUN Tools ----------------
 * Admin menambah tools (HTML satu file, link URL, atau teks) dengan
 * akses public/special/pin/special_pin; user yang daftar + login
 * bisa membuka tools aktif sesuai role/PIN-nya. Data disimpan
 * langsung di db ({ settings, users, tools, seeded }).
 * Admin memakai ADMIN_USERNAME / ADMIN_PASSWORD dari environment
 * server Tools ini. */
const TOOLS_VERSION = '1.1.0';
const TOOL_MAX_CONTENT = 1000000; // karakter kode HTML per tool
const TOOL_MAX_TEXT = 100000;     // karakter isi per tool teks
const TOOL_TYPES = ['html', 'link', 'text'];
const TOOL_ACCESSES = ['public', 'special', 'pin', 'special_pin'];
const UNLOCK_TTL_SECONDS = 600;   // token buka PIN berlaku 10 menit
const PIN_MAX_ATTEMPTS = 5;       // gagal unlock sebelum jeda
const PIN_LOCK_MS = 5 * 60 * 1000;

function normalizeUserRole(role) {
  return role === 'special' ? 'special' : 'user';
}
function normalizeToolType(type) {
  return TOOL_TYPES.includes(type) ? type : 'html';
}
function normalizeToolAccess(access) {
  return TOOL_ACCESSES.includes(access) ? access : 'public';
}
function toolNeedsSpecial(access) {
  return access === 'special' || access === 'special_pin';
}
function toolNeedsPin(access) {
  return access === 'pin' || access === 'special_pin';
}
function toolHasPin(t) {
  return !!(t && t.pinSalt && t.pinHash);
}
const TOOL_ICONS = [
  'screwdriver-wrench', 'wand-magic-sparkles', 'box', 'house', 'palette',
  'clapperboard', 'chart-pie', 'qrcode', 'magnifying-glass', 'comment-dots',
  'bullhorn', 'fire', 'flag-checkered', 'hourglass-half', 'wallet',
  'money-bill-wave', 'receipt', 'store', 'bag-shopping', 'basket-shopping',
  'cart-shopping', 'eye', 'pen', 'floppy-disk', 'cloud-arrow-up',
];
const SEED_TOOL_HTML = "<!doctype html>\n<html lang=\"id\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Get Coder HTML via Link</title>\n<style>\n*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif;background:linear-gradient(160deg,#0b1026,#101a3a 55%,#0a2e2a);color:#eef3ff;min-height:100vh;padding:18px}\n.card{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.16);border-radius:20px;padding:18px;backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);max-width:860px;margin:0 auto}\nh1{font-size:22px;margin:0 0 6px}p{color:#aebadd;font-size:14px;line-height:1.55;margin:0 0 14px}\nlabel{font-size:13px;font-weight:700;color:#cfe0ff;display:block;margin:12px 0 6px}\ninput,textarea{width:100%;border:1px solid rgba(255,255,255,.2);background:rgba(0,0,0,.28);color:#fff;border-radius:12px;padding:12px;font-size:15px;outline:none}\ninput:focus,textarea:focus{border-color:#2ee6c8}\ntextarea{height:46vh;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;line-height:1.5;white-space:pre}\n.row{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}\nbutton{flex:1;min-width:130px;border:0;border-radius:12px;padding:13px;font-size:15px;font-weight:800;cursor:pointer;background:linear-gradient(135deg,#2ee6c8,#38bdf8);color:#04202a}\nbutton.alt{background:rgba(255,255,255,.12);color:#eef3ff;border:1px solid rgba(255,255,255,.2)}\nbutton:disabled{opacity:.55}\n#status{font-size:13px;color:#9be8d8;margin-top:12px;min-height:18px;line-height:1.5}\n#status.err{color:#ff9aa6}\n.small{font-size:12px;color:#8fa0c4}\n</style>\n</head>\n<body>\n<div class=\"card\">\n<h1>Get Coder HTML via Link</h1>\n<p>Tempel link website, lalu ambil kode HTML-nya. Kamu bisa mencari teks di dalam kode, menyalinnya, atau mengunduhnya sebagai file .html.</p>\n<label for=\"url\">Link website</label>\n<input id=\"url\" type=\"url\" inputmode=\"url\" placeholder=\"contoh: example.com\" autocomplete=\"off\">\n<div class=\"row\"><button id=\"fetchBtn\" type=\"button\">Ambil Kode HTML</button></div>\n<div id=\"status\"></div>\n<label for=\"search\">Cari teks di kode</label>\n<input id=\"search\" type=\"search\" placeholder=\"misal: title, script, div\" autocomplete=\"off\">\n<div class=\"row\">\n<button id=\"findBtn\" class=\"alt\" type=\"button\">Cari Berikutnya</button>\n<button id=\"copyBtn\" class=\"alt\" type=\"button\">Salin Kode</button>\n<button id=\"dlBtn\" class=\"alt\" type=\"button\">Unduh .html</button>\n</div>\n<label for=\"code\">Kode HTML</label>\n<textarea id=\"code\" readonly placeholder=\"Kode HTML akan tampil di sini setelah diambil.\" spellcheck=\"false\"></textarea>\n<p class=\"small\">Catatan: pengambilan memakai proxy CORS publik bila situs memblokir akses langsung, jadi link yang kamu masukkan terkirim ke proxy tersebut. Situs yang butuh login atau memblokir bot mungkin tidak bisa diambil.</p>\n</div>\n<script>\n(function(){\n\"use strict\";\nvar $=function(id){return document.getElementById(id);};\nvar lastPos=0;\nfunction setStatus(msg,isErr){var s=$(\"status\");s.textContent=msg||\"\";s.className=isErr?\"err\":\"\";}\nfunction normalize(raw){\n  var s=String(raw||\"\").trim();\n  if(!s)throw new Error(\"Link-nya belum diisi.\");\n  if(!/^[a-zA-Z][a-zA-Z0-9+.-]*:\\/\\//.test(s))s=\"https://\"+s;\n  var u;\n  try{u=new URL(s);}catch(e){throw new Error(\"Link tidak valid. Contoh: example.com\");}\n  if(u.protocol!==\"http:\"&&u.protocol!==\"https:\")throw new Error(\"Hanya link http:// atau https:// yang bisa diambil.\");\n  var host=u.hostname.toLowerCase();\n  var priv=host===\"localhost\"||host.slice(-6)===\".local\"||host===\"::1\"||/^127\\./.test(host)||/^10\\./.test(host)||/^192\\.168\\./.test(host)||/^172\\.(1[6-9]|2\\d|3[01])\\./.test(host)||/^169\\.254\\./.test(host)||host===\"0.0.0.0\";\n  if(priv)throw new Error(\"Alamat lokal/privat diblokir demi keamanan.\");\n  if(host.indexOf(\".\")<0)throw new Error(\"Nama domain kurang lengkap, contoh: example.com\");\n  return u.href;\n}\nfunction fetchTimeout(url,ms){\n  var ctl=(\"AbortController\" in window)?new AbortController():null;\n  var timer=ctl?setTimeout(function(){ctl.abort();},ms||20000):null;\n  var opts={redirect:\"follow\"};\n  if(ctl)opts.signal=ctl.signal;\n  return fetch(url,opts).then(function(r){if(timer)clearTimeout(timer);return r;},function(e){if(timer)clearTimeout(timer);throw e;});\n}\nvar strategies=[\n  {name:\"langsung\",run:function(url){return fetchTimeout(url).then(function(r){return r.text().then(function(t){if(!t)throw new Error(\"respons kosong\");return t;});});}},\n  {name:\"proxy corsproxy.link\",run:function(url){return fetchTimeout(\"https://corsproxy.link/?url=\"+encodeURIComponent(url)).then(function(r){if(!r.ok)throw new Error(\"HTTP \"+r.status);return r.text();}).then(function(t){if(!t)throw new Error(\"respons kosong\");return t;});}},\n  {name:\"proxy allorigins\",run:function(url){return fetchTimeout(\"https://api.allorigins.win/get?url=\"+encodeURIComponent(url)).then(function(r){if(!r.ok)throw new Error(\"HTTP \"+r.status);return r.json();}).then(function(j){if(!j||typeof j.contents!==\"string\"||!j.contents)throw new Error(\"respons kosong\");return j.contents;});}},\n  {name:\"proxy codetabs\",run:function(url){return fetchTimeout(\"https://api.codetabs.com/v1/proxy?quest=\"+encodeURIComponent(url)).then(function(r){if(!r.ok)throw new Error(\"HTTP \"+r.status);return r.text();}).then(function(t){if(!t)throw new Error(\"respons kosong\");return t;});}}\n];\nfunction attempt(url,i){\n  if(i>=strategies.length)return Promise.reject(new Error(\"Semua cara gagal. Situsnya mungkin memblokir bot/proxy, butuh login, atau sedang tidak bisa diakses.\"));\n  setStatus(\"Mengambil lewat \"+strategies[i].name+\"...\");\n  return strategies[i].run(url).then(function(text){return {text:text,via:strategies[i].name};},function(){return attempt(url,i+1);});\n}\n$(\"fetchBtn\").addEventListener(\"click\",function(){\n  var url;\n  try{url=normalize($(\"url\").value);}catch(e){setStatus(e.message,true);return;}\n  $(\"url\").value=url;\n  var btn=$(\"fetchBtn\");btn.disabled=true;btn.textContent=\"Mengambil...\";\n  attempt(url,0).then(function(res){\n    $(\"code\").value=res.text;lastPos=0;\n    setStatus(\"Berhasil lewat \"+res.via+\". Kode \"+res.text.length.toLocaleString(\"id-ID\")+\" karakter. Gunakan kolom cari, salin, atau unduh.\");\n  }).catch(function(e){setStatus(e.message,true);}).then(function(){btn.disabled=false;btn.textContent=\"Ambil Kode HTML\";});\n});\n$(\"url\").addEventListener(\"keydown\",function(e){if(e.key===\"Enter\")$(\"fetchBtn\").click();});\nfunction findNext(){\n  var q=$(\"search\").value;var code=$(\"code\");\n  if(!q){setStatus(\"Isi dulu teks yang mau dicari.\",true);return;}\n  if(!code.value){setStatus(\"Ambil kode HTML dulu ya.\",true);return;}\n  var hay=code.value.toLowerCase();var needle=q.toLowerCase();\n  var total=hay.split(needle).length-1;\n  if(!total){setStatus(\"Teks \\\"\"+q+\"\\\" tidak ditemukan di kode.\",true);return;}\n  var idx=hay.indexOf(needle,lastPos);\n  if(idx<0)idx=hay.indexOf(needle,0);\n  lastPos=idx+needle.length;\n  code.focus();code.setSelectionRange(idx,idx+q.length);\n  var before=hay.slice(0,idx).split(needle).length-1;\n  setStatus(\"Ditemukan \"+total+\" kali. Ini temuan ke-\"+(before+1)+\".\");\n}\n$(\"findBtn\").addEventListener(\"click\",findNext);\n$(\"search\").addEventListener(\"keydown\",function(e){if(e.key===\"Enter\")findNext();});\n$(\"search\").addEventListener(\"input\",function(){lastPos=0;});\n$(\"copyBtn\").addEventListener(\"click\",function(){\n  var code=$(\"code\");\n  if(!code.value){setStatus(\"Belum ada kode untuk disalin.\",true);return;}\n  function done(){setStatus(\"Kode tersalin. Tempel di editor kamu.\");}\n  if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(code.value).then(done,function(){code.select();document.execCommand(\"copy\");done();});}\n  else{code.select();try{document.execCommand(\"copy\");done();}catch(e){setStatus(\"Gagal menyalin otomatis. Tekan lama di kode lalu pilih Salin.\",true);}}\n});\n$(\"dlBtn\").addEventListener(\"click\",function(){\n  var code=$(\"code\");\n  if(!code.value){setStatus(\"Belum ada kode untuk diunduh.\",true);return;}\n  var name=\"kode-html.html\";\n  try{var h=new URL($(\"url\").value).hostname.replace(/[^a-z0-9.-]/gi,\"\");if(h)name=h+\".html\";}catch(e){}\n  var blob=new Blob([code.value],{type:\"text/html;charset=utf-8\"});\n  var a=document.createElement(\"a\");\n  a.href=URL.createObjectURL(blob);a.download=name;\n  document.body.appendChild(a);a.click();\n  setTimeout(function(){URL.revokeObjectURL(a.href);a.remove();},800);\n  setStatus(\"Mengunduh \"+name+\" ...\");\n});\n})();\n</script>\n</body>\n</html>\n";

function defaultToolsApp() {
  const now = new Date().toISOString();
  return {
    settings: {
      appName: 'PUN Tools',
      tagline: 'Kumpulan tools pilihan, langsung jalan di aplikasi',
      announcement: '',
      maintenance: false,
      maintenanceTitle: 'PUN Tools sedang maintenance',
      maintenanceMessage: 'Kami sedang berbenah sebentar. Coba lagi nanti ya.',
    },
    users: [],
    tools: [{
      id: 'get-coder-html',
      name: 'Get Coder HTML via Link',
      description: 'Tempel link website untuk mengambil kode HTML-nya, lalu cari teks, salin, atau unduh sebagai file .html.',
      category: 'Developer',
      icon: 'screwdriver-wrench',
      type: 'html',
      access: 'public',
      pinSalt: null,
      pinHash: null,
      content: SEED_TOOL_HTML,
      url: '',
      featured: true,
      active: true,
      sort: 1,
      createdAt: now,
      updatedAt: now,
    }],
    seeded: true,
  };
}

function ensureToolsApp() {
  const isEmpty = !db.settings && !Array.isArray(db.users) &&
    !Array.isArray(db.tools);
  if (isEmpty) {
    // Database Tools pertama kali dibuat: isi bawaan + seed tool
    // pertama (Get Coder HTML via Link).
    Object.assign(db, defaultToolsApp());
    dbWasFresh = true;
    return db;
  }
  const d = defaultToolsApp();
  if (!db.settings || typeof db.settings !== 'object') {
    db.settings = d.settings;
  }
  for (const k of Object.keys(d.settings)) {
    if (db.settings[k] === undefined) db.settings[k] = d.settings[k];
  }
  if (!Array.isArray(db.users)) db.users = [];
  if (!Array.isArray(db.tools)) db.tools = [];
  // Normalisasi v1.0 -> v1.1: user lama role 'user', tool lama akses
  // 'public' tanpa PIN. Data lain (seed/user/tool/pengumuman/settings)
  // tidak diubah; perubahan disimpan sekali saat startup.
  for (const u of db.users) {
    if (!u || typeof u !== 'object') continue;
    const role = normalizeUserRole(u.role);
    if (u.role !== role) { u.role = role; dbNormalized = true; }
  }
  for (const t of db.tools) {
    if (!t || typeof t !== 'object') continue;
    const access = normalizeToolAccess(t.access);
    if (t.access !== access) { t.access = access; dbNormalized = true; }
    const type = normalizeToolType(t.type);
    if (t.type !== type) { t.type = type; dbNormalized = true; }
    if (!toolNeedsPin(access) && (t.pinSalt || t.pinHash)) {
      t.pinSalt = null; t.pinHash = null; dbNormalized = true;
    }
    if (t.pinSalt === undefined) { t.pinSalt = null; dbNormalized = true; }
    if (t.pinHash === undefined) { t.pinHash = null; dbNormalized = true; }
  }
  // Seed hanya sekali: bila katalog dikosongkan admin, tool contoh
  // tidak muncul lagi sendiri.
  if (!db.seeded && db.tools.length === 0) {
    db.tools = d.tools;
  }
  db.seeded = true;
  return db;
}

/* Meta katalog/overview: TIDAK PERNAH memuat url/content/PIN — isi
 * hanya diberikan endpoint item setelah lolos cek akses, jadi URL
 * tool link terkunci tidak bocor lewat katalog. `locked` dihitung
 * untuk peminta: admin tidak pernah terkunci; tool PIN selalu
 * terkunci di katalog (PIN belum dimasukkan); tool Khusus terkunci
 * bila user bukan role 'special'. */
function toolLockedFor(t, auth) {
  if (auth && auth.admin) return false;
  const access = normalizeToolAccess(t.access);
  if (access === 'public') return false;
  if (toolNeedsPin(access)) return true;
  const role = auth && auth.user ? normalizeUserRole(auth.user.role) : 'user';
  return role !== 'special';
}
function publicToolMeta(t, auth) {
  const type = normalizeToolType(t.type);
  return {
    id: t.id,
    name: t.name,
    description: t.description || '',
    category: t.category || 'Umum',
    icon: TOOL_ICONS.includes(t.icon) ? t.icon : 'screwdriver-wrench',
    type,
    access: normalizeToolAccess(t.access),
    hasPin: toolHasPin(t),
    locked: toolLockedFor(t, auth),
    featured: !!t.featured,
    active: t.active !== false,
    sort: cleanInt(t.sort, -100000, 100000, 0),
    contentSize: type === 'link' ? 0 : String(t.content || '').length,
    createdAt: t.createdAt || null,
    updatedAt: t.updatedAt || null,
  };
}
function sortedTools(list, auth) {
  return list.map((t) => publicToolMeta(t, auth)).sort((a, b) =>
    (Number(b.featured) - Number(a.featured)) || (a.sort - b.sort) ||
    String(a.name).localeCompare(String(b.name)));
}
function publicToolsUser(u) {
  return {
    id: u.id, username: u.username, role: normalizeUserRole(u.role),
    banned: !!u.banned,
    createdAt: u.createdAt || null, lastLoginAt: u.lastLoginAt || null,
  };
}
function toolsStats(app) {
  const toolsByAccess = { public: 0, special: 0, pin: 0, special_pin: 0 };
  for (const t of app.tools) toolsByAccess[normalizeToolAccess(t.access)] += 1;
  return {
    totalTools: app.tools.length,
    activeTools: app.tools.filter((t) => t.active !== false).length,
    totalUsers: app.users.length,
    normalUsers: app.users.filter((u) => normalizeUserRole(u.role) === 'user').length,
    specialUsers: app.users.filter((u) => normalizeUserRole(u.role) === 'special').length,
    bannedUsers: app.users.filter((u) => u.banned).length,
    toolsByAccess,
    maintenance: !!app.settings.maintenance,
  };
}

/* Auth tools: token admin (role admin) atau token user terdaftar.
 * User yang di-ban / dihapus ditolak walau token lamanya masih berlaku. */
function requireToolsAuth(req, res) {
  const payload = authPayload(req);
  if (!payload) {
    sendError(res, 401, 'Silakan login dulu untuk membuka PUN Tools.');
    return null;
  }
  if (payload.role === 'admin') {
    return { admin: true, username: ADMIN_USERNAME, role: 'admin' };
  }
  if (payload.role === 'user') {
    const app = ensureToolsApp();
    const user = app.users.find((u) => u.id === payload.sub);
    if (!user) {
      sendError(res, 401, 'Akun tidak ditemukan lagi. Silakan daftar/login ulang.');
      return null;
    }
    if (user.banned) {
      const body = { ok: false, code: 'banned', error: 'Akun kamu diblokir admin. Hubungi admin bila ini keliru.' };
      sendJson(res, 403, body);
      return null;
    }
    // Role selalu dibaca terkini dari db (bukan dari token), jadi
    // perubahan role/ban oleh admin langsung berlaku.
    return {
      admin: false, user,
      username: user.username, role: normalizeUserRole(user.role),
    };
  }
  sendError(res, 401, 'Sesi tidak valid. Silakan login lagi.');
  return null;
}

function validateUsernamePassword(username, password) {
  if (!/^[A-Za-z0-9_.-]{3,32}$/.test(username)) {
    return 'Username harus 3-32 karakter: huruf, angka, titik, strip, atau garis bawah.';
  }
  if (password.length < 6) return 'Password minimal 6 karakter.';
  if (password.length > 128) return 'Password maksimal 128 karakter.';
  return null;
}

async function handleToolsRegister(req, res) {
  const app = ensureToolsApp();
  const body = await readBody(req);
  const username = String(body.username || '').trim();
  const password = String(body.password || '');
  const invalid = validateUsernamePassword(username, password);
  if (invalid) return sendError(res, 400, invalid);
  if (username.toLowerCase() === ADMIN_USERNAME.toLowerCase()) {
    return sendError(res, 400, 'Username itu khusus admin. Pilih username lain.');
  }
  if (app.users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
    return sendError(res, 409, 'Username sudah dipakai. Coba username lain atau login.');
  }
  if (app.users.length >= 5000) {
    return sendError(res, 403, 'Pendaftaran sedang penuh. Hubungi admin.');
  }
  const cred = hashPassword(password);
  const now = new Date().toISOString();
  const user = {
    id: crypto.randomUUID(), username, role: 'user',
    salt: cred.salt, hash: cred.hash,
    banned: false, createdAt: now, lastLoginAt: now,
  };
  app.users.push(user);
  saveDb();
  const token = signToken({ sub: user.id, role: 'user', username: user.username });
  sendJson(res, 201, { ok: true, token, user: { username: user.username, role: 'user' } });
}

async function handleToolsLogin(req, res) {
  const app = ensureToolsApp();
  const body = await readBody(req);
  const username = String(body.username || '').trim();
  const password = String(body.password || '');
  if (!username || !password) {
    return sendError(res, 400, 'Username dan password belum diisi.');
  }
  const rateKey = 'tools:' + (req.socket.remoteAddress || '') + ':' + username.toLowerCase();
  if (loginRateLimited(rateKey)) {
    return sendError(res, 429, 'Terlalu banyak percobaan login gagal. Tunggu 15 menit lalu coba lagi.');
  }
  // Admin: username + password admin server Tools (dari environment).
  if (username.toLowerCase() === ADMIN_USERNAME.toLowerCase()) {
    if (!adminCredential) {
      return sendError(res, 503, 'Login admin belum diaktifkan di server ini (ADMIN_PASSWORD kosong).');
    }
    if (!verifyPassword(password, adminCredential.salt, adminCredential.hash)) {
      recordLoginFailure(rateKey);
      return sendError(res, 401, 'Username atau password salah.');
    }
    clearLoginFailures(rateKey);
    const token = signToken({ sub: 'admin', role: 'admin', username: ADMIN_USERNAME });
    return sendJson(res, 200, { ok: true, token, user: { username: ADMIN_USERNAME, role: 'admin' } });
  }
  const user = app.users.find((u) => u.username.toLowerCase() === username.toLowerCase());
  // Tetap verifikasi terhadap hash dummy bila user tidak ada (timing).
  const salt = user ? user.salt : '00000000000000000000000000000000';
  const hash = user ? user.hash : '00'.repeat(64);
  const passwordOk = verifyPassword(password, salt, hash);
  if (!user || !passwordOk) {
    recordLoginFailure(rateKey);
    return sendError(res, 401, 'Username atau password salah. Belum punya akun? Daftar dulu.');
  }
  if (user.banned) {
    return sendJson(res, 403, { ok: false, code: 'banned', error: 'Akun kamu diblokir admin. Hubungi admin bila ini keliru.' });
  }
  clearLoginFailures(rateKey);
  user.lastLoginAt = new Date().toISOString();
  saveDb();
  const token = signToken({ sub: user.id, role: 'user', username: user.username });
  sendJson(res, 200, {
    ok: true, token,
    user: { username: user.username, role: normalizeUserRole(user.role) },
  });
}

function handleToolsMe(req, res) {
  const auth = requireToolsAuth(req, res);
  if (!auth) return;
  sendJson(res, 200, {
    ok: true,
    user: { username: auth.username, role: auth.role },
    role: auth.role,
    username: auth.username,
  });
}

function handleToolsCatalog(req, res) {
  const auth = requireToolsAuth(req, res);
  if (!auth) return;
  const app = ensureToolsApp();
  if (!auth.admin && app.settings.maintenance) {
    return sendJson(res, 403, {
      ok: false, code: 'maintenance',
      error: app.settings.maintenanceMessage || 'PUN Tools sedang maintenance.',
      settings: {
        appName: app.settings.appName,
        maintenanceTitle: app.settings.maintenanceTitle,
        maintenanceMessage: app.settings.maintenanceMessage,
      },
    });
  }
  const list = auth.admin
    ? app.tools
    : app.tools.filter((t) => t.active !== false);
  sendJson(res, 200, {
    ok: true,
    settings: app.settings,
    tools: sortedTools(list, auth),
    role: auth.role,
    username: auth.username,
    serverTime: new Date().toISOString(),
  });
}

/* Cek bersama item/unlock: maintenance + keberadaan tool.
 * Mengembalikan { app, tool } atau null (respons sudah dikirim).
 * Admin selalu boleh, termasuk tool nonaktif (edit/pratinjau). */
function findToolForAuth(req, res, auth, id) {
  const app = ensureToolsApp();
  if (!auth.admin && app.settings.maintenance) {
    sendJson(res, 403, {
      ok: false, code: 'maintenance',
      error: app.settings.maintenanceMessage || 'PUN Tools sedang maintenance.',
    });
    return null;
  }
  const tool = app.tools.find((t) => t.id === id);
  if (!tool || (!auth.admin && tool.active === false)) {
    sendError(res, 404, 'Tool tidak ditemukan atau sedang nonaktif. Muat ulang katalog.');
    return null;
  }
  return { app, tool };
}

function sendSpecialRequired(res, tool, auth) {
  sendJson(res, 403, {
    ok: false, code: 'special_required',
    error: 'Tool ini khusus user dengan role Khusus. ' +
      'Minta role Khusus ke admin dulu ya.',
    tool: publicToolMeta(tool, auth),
  });
}

function handleToolsItem(req, res, id, searchParams) {
  const auth = requireToolsAuth(req, res);
  if (!auth) return;
  const found = findToolForAuth(req, res, auth, id);
  if (!found) return;
  const { tool } = found;
  if (!auth.admin) {
    const access = normalizeToolAccess(tool.access);
    if (toolNeedsSpecial(access) && auth.role !== 'special') {
      return sendSpecialRequired(res, tool, auth);
    }
    if (toolNeedsPin(access)) {
      const unlock = searchParams ? searchParams.get('unlock') : null;
      const payload = unlock ? verifyToken(unlock) : null;
      const valid = payload && payload.role === 'unlock' &&
        payload.sub === auth.user.id && payload.tool === tool.id;
      if (!valid) {
        return sendJson(res, 403, {
          ok: false, code: 'pin_required',
          error: 'Tool ini terkunci PIN. Masukkan PIN-nya dulu untuk membuka.',
          tool: publicToolMeta(tool, auth),
        });
      }
    }
  }
  const type = normalizeToolType(tool.type);
  sendJson(res, 200, {
    ok: true,
    tool: {
      ...publicToolMeta(tool, auth),
      content: type === 'link' ? '' : String(tool.content || ''),
      url: type === 'link' ? String(tool.url || '') : '',
    },
  });
}

/* Rate limit unlock PIN per user+tool: maks 5 gagal, lalu jeda
 * 5 menit. Di memori proses (reset saat server restart). */
const pinAttempts = new Map();
function pinAttemptKey(userId, toolId) { return userId + ':' + toolId; }

async function handleToolsUnlock(req, res, id) {
  const auth = requireToolsAuth(req, res);
  if (!auth) return;
  const found = findToolForAuth(req, res, auth, id);
  if (!found) return;
  const { tool } = found;
  const access = normalizeToolAccess(tool.access);
  // Cek role Khusus sebelum cek PIN (user biasa tidak bisa menebak PIN).
  if (!auth.admin && toolNeedsSpecial(access) && auth.role !== 'special') {
    req.resume();
    return sendSpecialRequired(res, tool, auth);
  }
  if (!toolNeedsPin(access)) {
    req.resume();
    return sendJson(res, 200, { ok: true, unlockToken: null });
  }
  const issueToken = () => sendJson(res, 200, {
    ok: true,
    unlockToken: signToken({
      sub: auth.admin ? 'admin' : auth.user.id,
      role: 'unlock', tool: tool.id, username: auth.username,
    }, UNLOCK_TTL_SECONDS),
    expiresInSeconds: UNLOCK_TTL_SECONDS,
  });
  if (auth.admin) {
    req.resume();
    return issueToken();
  }
  const key = pinAttemptKey(auth.user.id, tool.id);
  const now = Date.now();
  let entry = pinAttempts.get(key);
  if (entry && entry.lockedUntil && entry.lockedUntil > now) {
    req.resume();
    return sendJson(res, 429, {
      ok: false, code: 'pin_locked',
      error: 'Terlalu banyak PIN salah. Tunggu sebentar lalu coba lagi.',
      retryAfterSeconds: Math.ceil((entry.lockedUntil - now) / 1000),
    });
  }
  if (entry && entry.lockedUntil && entry.lockedUntil <= now) {
    pinAttempts.delete(key);
    entry = null;
  }
  const body = await readBody(req);
  const pin = typeof body.pin === 'number' ? String(body.pin)
    : (typeof body.pin === 'string' ? body.pin : '');
  const pinOk = /^\d{4,8}$/.test(pin) && toolHasPin(tool) &&
    verifyPassword(pin, tool.pinSalt, tool.pinHash);
  if (!pinOk) {
    const fails = (entry ? entry.fails : 0) + 1;
    const lockedUntil = fails >= PIN_MAX_ATTEMPTS ? now + PIN_LOCK_MS : 0;
    pinAttempts.set(key, { fails, lockedUntil });
    return sendJson(res, 401, {
      ok: false, code: 'pin_wrong',
      error: /^\d{4,8}$/.test(pin)
        ? 'PIN salah. Coba lagi ya.'
        : 'PIN harus 4-8 digit angka.',
      attemptsLeft: Math.max(0, PIN_MAX_ATTEMPTS - fails),
    });
  }
  pinAttempts.delete(key);
  return issueToken();
}

function handleToolsAdminOverview(req, res) {
  if (!requireAdmin(req, res)) return;
  const app = ensureToolsApp();
  sendJson(res, 200, {
    ok: true,
    settings: app.settings,
    tools: sortedTools(app.tools, { admin: true }),
    users: app.users.map(publicToolsUser)
      .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || ''))),
    stats: toolsStats(app),
    icons: TOOL_ICONS,
    maxContent: TOOL_MAX_CONTENT,
    maxTextContent: TOOL_MAX_TEXT,
  });
}

function sanitizeToolInput(body, existing) {
  const base = existing || {};
  const name = cleanStr(body.name !== undefined ? body.name : base.name, 80);
  if (!name) return { error: 'Nama tool belum diisi.' };
  const type = body.type !== undefined ? cleanStr(body.type, 10)
    : normalizeToolType(base.type);
  if (!TOOL_TYPES.includes(type)) {
    return { error: 'Tipe tool harus html, link, atau text.' };
  }
  const access = body.access !== undefined ? cleanStr(body.access, 20)
    : normalizeToolAccess(base.access);
  if (!TOOL_ACCESSES.includes(access)) {
    return { error: 'Akses tool harus public, special, pin, atau special_pin.' };
  }
  const icon = cleanStr(body.icon !== undefined ? body.icon : base.icon, 40);
  if (!TOOL_ICONS.includes(icon)) return { error: 'Ikon tool tidak dikenal. Pilih dari daftar ikon.' };
  let content = '';
  let url = '';
  if (type === 'link') {
    url = cleanStr(body.url !== undefined ? body.url : base.url, 600);
    if (!/^https?:\/\/[^\s]+$/i.test(url)) {
      return { error: 'Link tool harus diawali http:// atau https:// dan tanpa spasi.' };
    }
  } else {
    content = body.content !== undefined ? String(body.content || '') : String(base.content || '');
    if (type === 'text') {
      if (!content.trim()) return { error: 'Isi teks tool masih kosong. Tulis teksnya dulu.' };
      if (content.length > TOOL_MAX_TEXT) {
        return { error: 'Teks tool terlalu panjang (' + content.length.toLocaleString('id-ID') +
          ' karakter, maksimal ' + TOOL_MAX_TEXT.toLocaleString('id-ID') + ').' };
      }
    } else {
      if (!content.trim()) return { error: 'Kode HTML tool masih kosong. Tempel kode atau import file .html.' };
      if (content.length > TOOL_MAX_CONTENT) {
        return { error: 'Kode HTML terlalu besar (' + content.length.toLocaleString('id-ID') +
          ' karakter, maksimal ' + TOOL_MAX_CONTENT.toLocaleString('id-ID') +
          '). Perkecil file-nya (mis. kompres gambar) lalu coba lagi.' };
      }
    }
  }
  /* PIN: body.pin tidak dikirim (undefined/null) = pertahankan PIN
   * lama; string 4-8 digit = PIN baru; '' atau removePin = hapus.
   * Akses public/special selalu membersihkan PIN. PIN disimpan
   * sebagai hash scrypt + salt, tidak pernah polos. */
  let pinSalt = null;
  let pinHash = null;
  const pinProvided = body.pin !== undefined && body.pin !== null;
  const pinRaw = typeof body.pin === 'number' ? String(body.pin)
    : (typeof body.pin === 'string' ? body.pin : null);
  if (pinProvided && pinRaw === null) {
    return { error: 'PIN harus 4-8 digit angka.' };
  }
  if (pinProvided && pinRaw !== '' && !/^\d{4,8}$/.test(pinRaw)) {
    return { error: 'PIN harus 4-8 digit angka.' };
  }
  if (toolNeedsPin(access)) {
    if (pinProvided && pinRaw !== '') {
      const cred = hashPassword(pinRaw);
      pinSalt = cred.salt;
      pinHash = cred.hash;
    } else if (body.removePin === true || (pinProvided && pinRaw === '')) {
      pinSalt = null;
      pinHash = null;
    } else if (toolHasPin(base)) {
      pinSalt = base.pinSalt;
      pinHash = base.pinHash;
    }
    if (!pinSalt || !pinHash) {
      return { error: 'Tool PIN wajib punya PIN 4-8 digit. ' +
        'Isi PIN-nya dulu sebelum menyimpan tool ini.' };
    }
  }
  const now = new Date().toISOString();
  return {
    tool: {
      id: base.id || crypto.randomUUID(),
      name,
      description: cleanStr(body.description !== undefined ? body.description : base.description, 400),
      category: cleanStr(body.category !== undefined ? body.category : base.category, 40) || 'Umum',
      icon, type, access, pinSalt, pinHash, content, url,
      featured: body.featured !== undefined ? !!body.featured : !!base.featured,
      active: body.active !== undefined ? !!body.active : base.active !== false,
      sort: cleanInt(body.sort !== undefined ? body.sort : base.sort, -100000, 100000, 0),
      createdAt: base.createdAt || now,
      updatedAt: now,
    },
  };
}

async function handleToolsAdminCreate(req, res) {
  if (!requireAdmin(req, res)) return;
  const app = ensureToolsApp();
  if (app.tools.length >= 500) return sendError(res, 403, 'Jumlah tool sudah mencapai batas 500.');
  const body = await readBody(req);
  const { tool, error } = sanitizeToolInput(body, null);
  if (error) return sendError(res, 400, error);
  app.tools.push(tool);
  saveDb();
  sendJson(res, 201, { ok: true, tool: publicToolMeta(tool, { admin: true }), stats: toolsStats(app) });
}

async function handleToolsAdminPatch(req, res, id) {
  if (!requireAdmin(req, res)) return;
  const app = ensureToolsApp();
  const idx = app.tools.findIndex((t) => t.id === id);
  if (idx < 0) return sendError(res, 404, 'Tool tidak ditemukan.');
  const body = await readBody(req);
  const { tool, error } = sanitizeToolInput(body, app.tools[idx]);
  if (error) return sendError(res, 400, error);
  app.tools[idx] = tool;
  saveDb();
  sendJson(res, 200, { ok: true, tool: publicToolMeta(tool, { admin: true }), stats: toolsStats(app) });
}

function handleToolsAdminDelete(req, res, id) {
  if (!requireAdmin(req, res)) return;
  const app = ensureToolsApp();
  const before = app.tools.length;
  app.tools = app.tools.filter((t) => t.id !== id);
  if (app.tools.length === before) return sendError(res, 404, 'Tool tidak ditemukan.');
  saveDb();
  sendJson(res, 200, { ok: true, stats: toolsStats(app) });
}

async function handleToolsAdminSettings(req, res) {
  if (!requireAdmin(req, res)) return;
  const app = ensureToolsApp();
  const body = await readBody(req);
  const s = app.settings;
  const strFields = {
    appName: 40, tagline: 140, announcement: 300,
    maintenanceTitle: 80, maintenanceMessage: 300,
  };
  for (const [field, max] of Object.entries(strFields)) {
    if (body[field] !== undefined) s[field] = cleanStr(body[field], max);
  }
  if (!s.appName) s.appName = 'PUN Tools';
  if (body.maintenance !== undefined) s.maintenance = !!body.maintenance;
  saveDb();
  sendJson(res, 200, { ok: true, settings: s, stats: toolsStats(app) });
}

async function handleToolsAdminPatchUser(req, res, id) {
  if (!requireAdmin(req, res)) return;
  const app = ensureToolsApp();
  const user = app.users.find((u) => u.id === id);
  if (!user) return sendError(res, 404, 'User tidak ditemukan.');
  const body = await readBody(req);
  if (body.role !== undefined) {
    if (body.role !== 'user' && body.role !== 'special') {
      return sendError(res, 400, 'Role user harus user atau special.');
    }
    user.role = body.role;
  }
  if (body.banned !== undefined) user.banned = !!body.banned;
  saveDb();
  sendJson(res, 200, { ok: true, user: publicToolsUser(user), stats: toolsStats(app) });
}

function handleToolsAdminDeleteUser(req, res, id) {
  if (!requireAdmin(req, res)) return;
  const app = ensureToolsApp();
  const before = app.users.length;
  app.users = app.users.filter((u) => u.id !== id);
  if (app.users.length === before) return sendError(res, 404, 'User tidak ditemukan.');
  saveDb();
  sendJson(res, 200, { ok: true, stats: toolsStats(app) });
}


/* ---------------- Server ---------------- */
// Halaman depan tertanam di sini (tidak ada public/index.html):
// pengelolaan Tools dilakukan dari APK PUN Tools.
const ROOT_PAGE = '<!doctype html><html lang="id"><head><meta charset="utf-8">' +
  '<meta name="viewport" content="width=device-width, initial-scale=1">' +
  '<title>PUN Tools Server</title></head>' +
  '<body style="font-family:system-ui;background:linear-gradient(160deg,#0b1026,#101a3a 55%,#0a2e2a);' +
  'color:#eef3ff;display:grid;place-items:center;min-height:100vh;margin:0;text-align:center">' +
  '<div style="background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.16);' +
  'border-radius:24px;padding:36px 44px;backdrop-filter:blur(14px)">' +
  '<svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="#2ee6c8" stroke-width="1.6" ' +
  'stroke-linecap="round" stroke-linejoin="round"><path d="M14.7 6.3a4.5 4.5 0 0 0-6 6L3 18l3 3 5.7-5.7a4.5 4.5 0 0 0 6-6L14 13l-3-3 3.7-3.7z"/></svg>' +
  '<h1 style="margin:14px 0 8px">PUN Tools Server</h1>' +
  '<p style="color:#aebadd;margin:0;line-height:1.6">Server berjalan. Buka dan kelola tools<br>' +
  'dari aplikasi PUN Tools.</p></div></body></html>';

const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Access-Control-Allow-Origin', CORS_ORIGIN);
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-HTTP-Method-Override');
  res.setHeader('Access-Control-Max-Age', '86400');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  // APK Android mengirim PATCH/DELETE sebagai POST + header override
  // karena HttpURLConnection lama tidak mendukung PATCH.
  const override = String(req.headers['x-http-method-override'] || '').toUpperCase();
  if (req.method === 'POST' && (override === 'PATCH' || override === 'DELETE')) {
    req.method = override;
  }

  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch (e) {
    return sendError(res, 400, 'URL tidak valid.');
  }
  const pathname = url.pathname.replace(/\/+$/, '') || '/';

  try {
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': Buffer.byteLength(ROOT_PAGE),
        'Cache-Control': 'no-store',
        'Content-Security-Policy':
          "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
      });
      return res.end(ROOT_PAGE);
    }
    if (req.method === 'GET' && pathname === '/favicon.ico') {
      res.writeHead(204);
      return res.end();
    }
    if (req.method === 'GET' && pathname === '/health') {
      const app = ensureToolsApp();
      return sendJson(res, 200, {
        ok: true,
        service: 'pun-tools',
        tools: true,
        toolsVersion: TOOLS_VERSION,
        maintenance: !!app.settings.maintenance,
        toolsMaintenance: !!app.settings.maintenance,
        time: new Date().toISOString(),
        adminConfigured: !!adminCredential,
      });
    }
    if (req.method === 'POST' && pathname === '/api/tools/auth/register') return await handleToolsRegister(req, res);
    if (req.method === 'POST' && pathname === '/api/tools/auth/login') return await handleToolsLogin(req, res);
    if (req.method === 'GET' && pathname === '/api/tools/me') return handleToolsMe(req, res);
    if (req.method === 'GET' && pathname === '/api/tools/catalog') return handleToolsCatalog(req, res);
    const toolsUnlockMatch = /^\/api\/tools\/item\/([^/]+)\/unlock$/.exec(pathname);
    if (req.method === 'POST' && toolsUnlockMatch) {
      return await handleToolsUnlock(req, res, decodeURIComponent(toolsUnlockMatch[1]));
    }
    const toolsItemMatch = /^\/api\/tools\/item\/([^/]+)$/.exec(pathname);
    if (req.method === 'GET' && toolsItemMatch) {
      return handleToolsItem(req, res, decodeURIComponent(toolsItemMatch[1]), url.searchParams);
    }
    if (req.method === 'GET' && pathname === '/api/tools/admin/overview') return handleToolsAdminOverview(req, res);
    if (req.method === 'POST' && pathname === '/api/tools/admin/tools') return await handleToolsAdminCreate(req, res);
    const toolsAdminMatch = /^\/api\/tools\/admin\/tools\/([^/]+)$/.exec(pathname);
    if (req.method === 'PATCH' && toolsAdminMatch) {
      return await handleToolsAdminPatch(req, res, decodeURIComponent(toolsAdminMatch[1]));
    }
    if (req.method === 'DELETE' && toolsAdminMatch) {
      req.resume();
      return handleToolsAdminDelete(req, res, decodeURIComponent(toolsAdminMatch[1]));
    }
    if (req.method === 'PATCH' && pathname === '/api/tools/admin/settings') return await handleToolsAdminSettings(req, res);
    const toolsUserMatch = /^\/api\/tools\/admin\/users\/([^/]+)$/.exec(pathname);
    if (req.method === 'PATCH' && toolsUserMatch) {
      return await handleToolsAdminPatchUser(req, res, decodeURIComponent(toolsUserMatch[1]));
    }
    if (req.method === 'DELETE' && toolsUserMatch) {
      req.resume();
      return handleToolsAdminDeleteUser(req, res, decodeURIComponent(toolsUserMatch[1]));
    }
    return sendError(res, 404, 'Endpoint tidak ditemukan: ' + req.method + ' ' + pathname);
  } catch (e) {
    const status = e && e.status ? e.status : 500;
    if (status >= 500) console.error('[error]', e && e.message);
    if (!res.headersSent) {
      return sendError(res, status, status >= 500
        ? 'Terjadi kesalahan di server. Coba lagi sebentar lagi.'
        : e.message);
    }
    res.end();
  }
});

// Pertama jalan / migrasi: buat database Tools (+ seed) bila belum
// ada, atau bersihkan data toko/AI lama dari db.json.
ensureToolsApp();
if (dbWasFresh || dbMigrated || dbNormalized) {
  saveDb();
  if (dbNormalized && !dbWasFresh) {
    console.log('[migrasi] Data v1.0 dinormalisasi ke v1.1: user lama role user, tool lama akses public.');
  }
  if (dbMigrated) {
    console.log('[migrasi] Data lama (toko/AI) dibuang dari db.json; data Tools dipertahankan.');
  }
  if (dbWasFresh) {
    console.log('[migrasi] Database PUN Tools dibuat + tool pertama Get Coder HTML via Link.');
  }
}

server.listen(PORT, HOST, () => {
  console.log('PUN Tools Server v' + TOOLS_VERSION + ' jalan di http://' + HOST + ':' + PORT);
  console.log('Kelola tools dari APK PUN Tools (login admin).');
  console.log('Data dir: ' + DATA_DIR);
});

'use strict';
/*
 * security.js - all hardening for server.js / index.html lives here.
 * No dependencies beyond Node core (Node 18+).
 *
 * ATTACK                      WHERE IT IS HANDLED
 * ---------------------------------------------------------------------------------------------
 * SQL injection               guardHttp() tripwire on URL/headers, sql.* helpers (the app has no
 *                             DB today - use parameterised queries if one is ever added)
 * XSS                         per-response CSP nonce (no inline-script without nonce, no eval,
 *                             no javascript: URLs), sanitizeChat(), nosniff, escapeHtml()
 * CSRF / cross-site WS        verifyWsClient() Origin check, GET/HEAD-only HTTP, Sec-Fetch-*
 *                             checks, csrf.issue()/verify() + SameSite=Strict cookies for later
 * DDoS (application layer)    per-IP token buckets, global load shedding, connection caps, slow-
 *                             loris timeouts, strikes -> exponential bans. (Volumetric floods
 *                             must be stopped at the edge: Cloudflare / cloud firewall.)
 * Man-in-the-middle           TLS (TLS_KEY/TLS_CERT or a TLS-terminating proxy), TLS >= 1.2,
 *                             HSTS, HTTPS redirect, wss-only enforcement, upgrade-insecure-requests
 * Brute force                 strike/ban system, 404-scan detection, bruteForce() lockout helper,
 *                             scrypt hashPassword()/verifyPassword(), safeEqual()
 * Phishing                    sanitizeChat() strips links/domains/emails/homoglyph+invisible
 *                             tricks, Host-header allow-list, CSP form-action 'none' + base-uri
 *                             'none', connect-src pinned to our own host (blocks ?ws=evil)
 * Session hijacking           Origin + TLS on WS, session.* (random 256-bit ids, __Host- cookie,
 *                             HttpOnly/Secure/SameSite=Strict, UA binding, rotation)
 * Path traversal              guardHttp() raw-path tripwire, segment whitelist, realpath()
 *                             containment, O_NOFOLLOW + regular-file check (streamAsset)
 * Clickjacking                CSP frame-ancestors 'none' + X-Frame-Options: DENY +
 *                             Sec-Fetch-Dest=iframe rejection
 *
 * ENVIRONMENT VARIABLES (all optional)
 *   NODE_ENV=production      stricter defaults (Origin required on WS, HTTPS enforced if possible)
 *   TLS_KEY, TLS_CERT        PEM file paths -> serve HTTPS/WSS directly (TLS_CA, TLS_PASSPHRASE optional)
 *   TRUST_PROXY=N            number of reverse proxies in front (0 = none). Needed for the real client IP
 *                            and for X-Forwarded-Proto when TLS is terminated by nginx/Cloudflare/etc.
 *   REQUIRE_HTTPS=1|0        redirect HTTP->HTTPS and refuse plain ws://  (default: on in production when TLS/proxy)
 *   ALLOWED_HOSTS=a.com,b.com        accepted Host headers (recommended in production)
 *   ALLOWED_ORIGINS=https://a.com    accepted WebSocket Origins (default: same host as the page)
 *   WS_REQUIRE_ORIGIN=1|0    reject WS handshakes without Origin (default: production only)
 *   ALLOW_NULL_ORIGIN=1|0    accept "Origin: null" (file:// pages) (default: dev only)
 *   IP_ALLOWLIST=1.2.3.4,..  never rate-limited / banned        BAN_LOCAL=1  also police 127.0.0.1
 *   BAN_STRIKES(15) STRIKE_DECAY(0.2/s) BAN_BASE_SEC(300) BAN_MAX_SEC(86400)
 *   HTTP_BURST(1500) HTTP_RATE(250/s) PAGE_BURST(12) PAGE_RATE(0.5/s)
 *   WS_HANDSHAKE_BURST(8) WS_HANDSHAKE_RATE(0.5/s) GLOBAL_RPS(2500) MAX_STREAMS(256)
 *   HTTP_MAX_CONN(3000) HTTP_CONN_PER_IP(120)   HSTS_SECONDS(31536000) HSTS_SUBDOMAINS HSTS_PRELOAD
 *   SECURITY_SECRET          HMAC key for csrf/session helpers (random per process if unset)
 */

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const net = require('net');
const crypto = require('crypto');
const { pipeline } = require('stream');

// ============================================================================================
// CONFIG
// ============================================================================================
const env = process.env;
const PROD = env.NODE_ENV === 'production';
const num = (k, d) => { if (env[k] === undefined || env[k] === '') return d; const v = Number(env[k]); return Number.isFinite(v) ? v : d; };
const flag = (k, d) => (env[k] === undefined || env[k] === '' ? d : /^(1|true|yes|on)$/i.test(env[k]));
const csv = (k) => String(env[k] || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);

const TRUST_PROXY = /^true$/i.test(env.TRUST_PROXY || '') ? 1 : Math.max(0, parseInt(env.TRUST_PROXY || '0', 10) || 0);
const TLS = { key: env.TLS_KEY, cert: env.TLS_CERT, ca: env.TLS_CA, passphrase: env.TLS_PASSPHRASE };
const TLS_ON = !!(TLS.key && TLS.cert);

const CFG = {
  prod: PROD,
  trustProxy: TRUST_PROXY,
  requireHttps: flag('REQUIRE_HTTPS', PROD && (TLS_ON || TRUST_PROXY > 0)),
  hstsSeconds: num('HSTS_SECONDS', 31536000),
  hstsSubdomains: flag('HSTS_SUBDOMAINS', false),
  hstsPreload: flag('HSTS_PRELOAD', false),
  allowedHosts: csv('ALLOWED_HOSTS'),
  allowedOrigins: csv('ALLOWED_ORIGINS').map((o) => o.replace(/\/+$/, '')),
  wsRequireOrigin: flag('WS_REQUIRE_ORIGIN', PROD),
  allowNullOrigin: flag('ALLOW_NULL_ORIGIN', !PROD),
  banLocal: flag('BAN_LOCAL', false),
  banStrikes: num('BAN_STRIKES', 15),
  strikeDecay: num('STRIKE_DECAY', 0.2),
  banBaseSec: num('BAN_BASE_SEC', 300),
  banMaxSec: num('BAN_MAX_SEC', 86400),
  httpBurst: num('HTTP_BURST', 1500),  // a page load fetches hundreds of sprites, and several players may share one IP (CGNAT) - keep generous
  httpRate: num('HTTP_RATE', 250),
  pageBurst: num('PAGE_BURST', 12),    // HTML document only (refresh storms)
  pageRate: num('PAGE_RATE', 0.5),
  wsBurst: num('WS_HANDSHAKE_BURST', 8),
  wsRate: num('WS_HANDSHAKE_RATE', 0.5),
  globalRps: num('GLOBAL_RPS', 2500),  // load shedding so floods cannot starve the 30 Hz game loop
  maxStreams: num('MAX_STREAMS', 256),
  maxConn: num('HTTP_MAX_CONN', 3000),
  connPerIp: num('HTTP_CONN_PER_IP', 120),
  maxUrl: 2048,
  maxHeaderBytes: 8192
};
const ALLOW = new Set(csv('IP_ALLOWLIST').map(normIp));
const SECRET = env.SECURITY_SECRET || crypto.randomBytes(32).toString('hex');
const log = (m) => console.warn('[security] ' + m);

if (CFG.requireHttps && !TLS_ON && TRUST_PROXY === 0) {
  throw new Error('[security] REQUIRE_HTTPS is on but there is no TLS_KEY/TLS_CERT and TRUST_PROXY=0 - every request would be redirected forever. ' +
    'Provide a certificate, run behind a TLS proxy with TRUST_PROXY=1, or set REQUIRE_HTTPS=0.');
}

// ============================================================================================
// SMALL UTILITIES
// ============================================================================================
const sweepers = [];
setInterval(() => { const now = Date.now(); for (const f of sweepers) { try { f(now); } catch {} } }, 30000).unref();

const MAX_ENTRIES = 100000;
function capMap(m, max = MAX_ENTRIES) { if (m.size > max) m.delete(m.keys().next().value); }

const hmac = (s) => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');

/** Timing-safe string comparison (no early exit, no length leak). */
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

const HTML_ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
const escapeHtml = (v) => String(v).replace(/[&<>"'`]/g, (c) => HTML_ESC[c]);

function makeLimiter(cap, perSec) {
  const m = new Map();
  sweepers.push((now) => { for (const [k, b] of m) if (now - b.at > 60000) m.delete(k); });
  return {
    take(key, cost = 1) {
      const now = Date.now();
      let b = m.get(key);
      if (!b) { b = { tokens: cap, at: now }; m.set(key, b); capMap(m); }
      b.tokens = Math.min(cap, b.tokens + ((now - b.at) / 1000) * perSec); b.at = now;
      if (b.tokens < cost) return false;
      b.tokens -= cost;
      return true;
    }
  };
}

// ============================================================================================
// CLIENT IP  (spoof-resistant)  +  STRIKES / BANS  (DDoS, brute force, scanners)
// ============================================================================================
function v6prefix(ip) { // IPv6 -> its /64 so an attacker cannot dodge limits by rotating addresses inside their prefix
  ip = ip.split('%')[0].toLowerCase();
  const dbl = ip.includes('::');
  let [head, tail] = dbl ? ip.split('::') : [ip, ''];
  const groups = (s) => (s ? s.split(':') : []);
  const fix = (g) => {
    const last = g[g.length - 1];
    if (last && last.includes('.')) { const o = last.split('.').map(Number); g.splice(g.length - 1, 1, ((o[0] << 8) | o[1]).toString(16), ((o[2] << 8) | o[3]).toString(16)); }
    return g;
  };
  const g1 = fix(groups(head)), g2 = fix(groups(tail));
  const fill = dbl ? Math.max(0, 8 - g1.length - g2.length) : 0;
  const all = [...g1, ...Array(fill).fill('0'), ...g2];
  return all.slice(0, 4).map((h) => (h || '0').replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

function normIp(raw) {
  if (!raw) return 'unknown';
  let ip = String(raw).trim();
  if (ip.toLowerCase().startsWith('::ffff:') && net.isIPv4(ip.slice(7))) ip = ip.slice(7);
  if (ip === '::1') return '127.0.0.1';
  if (net.isIPv4(ip)) return ip;
  if (net.isIPv6(ip)) return v6prefix(ip);
  return 'unknown';
}

/**
 * The address we rate-limit / ban. Without TRUST_PROXY we only trust the TCP peer.
 * With TRUST_PROXY=N we take the Nth entry from the RIGHT of X-Forwarded-For (the part our own
 * proxies appended); anything the client put on the left is ignored, so it cannot be spoofed.
 */
function clientIp(req) {
  if (req.__ip) return req.__ip;
  let raw = req.socket && req.socket.remoteAddress;
  if (TRUST_PROXY > 0) {
    const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (xff.length >= TRUST_PROXY) raw = xff[xff.length - TRUST_PROXY];
  }
  return (req.__ip = normIp(raw));
}

const exempt = (ip) => ALLOW.has(ip) || (!CFG.banLocal && ip === '127.0.0.1');

const WEIGHTS = {
  'cmd-flood': 6, 'ws-protocol': 3, traversal: 6, sqli: 6, xss: 4, scanner: 12, 'header-injection': 4, cswsh: 3,
  'bad-host': 2, 'bad-http': 2, 'bad-url': 2, 'bad-encoding': 2, 'session-hijack': 6, 'brute-force': 2,
  'not-found': 0.2, 'bad-request': 1, 'bad-method': 1, forbidden: 0.5, 'rate-limit': 0.02, 'ws-handshake-flood': 1, 'conn-flood': 0.25
};
const strikes = new Map(); // ip -> { n, t }
const bans = new Map();    // ip -> { until, offences }

sweepers.push((now) => {
  for (const [ip, s] of strikes) if (now - s.t > 120000) strikes.delete(ip);
  for (const [ip, b] of bans) if (b.until + 86400000 < now) bans.delete(ip); // offence history kept 24h after expiry
});

function isBanned(ip) { const b = bans.get(ip); return !!b && b.until > Date.now(); }

function ban(ip, reason) {
  const b = bans.get(ip) || { until: 0, offences: 0 };
  b.offences++;
  const sec = Math.min(CFG.banBaseSec * 2 ** (b.offences - 1), CFG.banMaxSec); // 5 min, 10 min, 20 min ... 24 h
  b.until = Date.now() + sec * 1000;
  bans.set(ip, b); capMap(bans);
  strikes.delete(ip);
  log('banned ' + ip + ' for ' + sec + 's (' + reason + ', offence #' + b.offences + ')');
}

/** Record suspicious behaviour. Strikes decay over time; too many too fast => temporary ban (escalating). */
function strike(ip, reason, weight) {
  if (!ip || ip === 'unknown' || exempt(ip)) return;
  const w = weight !== undefined ? weight : (WEIGHTS[reason] !== undefined ? WEIGHTS[reason] : 1);
  const now = Date.now();
  let s = strikes.get(ip);
  if (!s) { s = { n: 0, t: now }; strikes.set(ip, s); capMap(strikes); }
  s.n = Math.max(0, s.n - ((now - s.t) / 1000) * CFG.strikeDecay) + w; s.t = now;
  if (s.n >= CFG.banStrikes) ban(ip, reason);
}
const unban = (ip) => { bans.delete(ip); strikes.delete(ip); };
const banList = () => [...bans].filter(([, b]) => b.until > Date.now()).map(([ip, b]) => ({ ip, secondsLeft: Math.ceil((b.until - Date.now()) / 1000), offences: b.offences }));

// ============================================================================================
// REQUEST INSPECTION (tripwires: path traversal, SQLi, XSS, scanners, host header)
// ============================================================================================
const RE_TRAVERSAL = /(?:\.\.|%2e|%2f|%5c|%25|%00|\\|[\x00-\x1f\x7f])/i; // applied to the PATH only (the ?ws= query legitimately has %2F)
const RE_SQLI = /(?:\bunion\b[\s\S]{0,40}\bselect\b|\bselect\b[\s\S]{1,60}\bfrom\b|\b(?:or|and)\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+|'\s*(?:or|and)\s+'|;\s*(?:drop|delete|insert|update|alter|truncate|exec)\b|\b(?:pg_sleep|benchmark|sleep)\s*\(|waitfor\s+delay|information_schema|\bxp_cmdshell\b|\bload_file\s*\(|\binto\s+(?:out|dump)file\b|\/\*[\s\S]*?\*\/|--\s)/i;
const RE_XSS = /(?:<\s*\/?\s*(?:script|iframe|img|svg|object|embed|style|link|meta|body|details|marquee)\b|javascript\s*:|vbscript\s*:|data\s*:\s*text\/html|\bon[a-z]{3,20}\s*=|%3c\s*\/?\s*script|expression\s*\()/i;
const RE_SCANNER = /\b(?:sqlmap|nikto|nmap|masscan|acunetix|nessus|havij|dirbuster|gobuster|wfuzz|zgrab|nuclei|burpsuite|w3af)\b/i; // trivially bypassable; just cuts noise
const HOST_RE = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*|\[[0-9a-f:.]+\])(?::\d{1,5})?$/i;

const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return null; } };

/** Validated Host header (also used to build the CSP, so it must never contain ; , or whitespace). */
function hostOf(req) {
  const h = String(req.headers.host || '').toLowerCase();
  return h.length > 0 && h.length <= 255 && HOST_RE.test(h) ? h : null;
}
function hostAllowed(h) {
  if (!CFG.allowedHosts.length) return true;
  return CFG.allowedHosts.includes(h) || CFG.allowedHosts.includes(h.replace(/:\d+$/, ''));
}
function isSecure(req) {
  if (req.socket && req.socket.encrypted) return true;
  if (TRUST_PROXY > 0) {
    const p = String(req.headers['x-forwarded-proto'] || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
    return p.length > 0 && p[p.length - 1] === 'https';
  }
  return false;
}

// ============================================================================================
// RESPONSE HEADERS / CSP
// ============================================================================================
const PERMISSIONS = 'accelerometer=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=(), browsing-topics=(), autoplay=(self), fullscreen=(self)';

function baseHeaders(req, res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');                       // clickjacking (legacy browsers; CSP frame-ancestors is the modern one)
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', PROD ? 'same-origin' : 'same-site');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('X-DNS-Prefetch-Control', 'off');
  res.setHeader('Origin-Agent-Cluster', '?1');
  res.setHeader('Permissions-Policy', PERMISSIONS);
  if (CFG.hstsSeconds > 0 && isSecure(req)) { // MITM / SSL-strip protection
    res.setHeader('Strict-Transport-Security', 'max-age=' + CFG.hstsSeconds + (CFG.hstsSubdomains ? '; includeSubDomains' : '') + (CFG.hstsPreload ? '; preload' : ''));
  }
}

function pageCsp(nonce, host, secure) {
  const ws = host ? ' ws://' + host + ' wss://' + host : ''; // some browsers do not map 'self' to ws:/wss: - pin our own host explicitly
  const d = [
    "default-src 'none'",
    "script-src 'nonce-" + nonce + "'",      // no unsafe-inline / unsafe-eval: injected markup cannot run
    "style-src 'nonce-" + nonce + "'",
    "style-src-attr 'unsafe-inline'",         // chat colours use style="" (values are server-controlled ids, text is escaped)
    "img-src 'self' data: blob:",
    "media-src 'self' blob: data:",
    "font-src 'self'",
    "connect-src 'self'" + ws,                // blocks ?ws=wss://attacker.example (phishing/exfiltration)
    "worker-src 'self' blob:",
    "manifest-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'"                  // clickjacking
  ];
  if (secure) d.push('upgrade-insecure-requests');
  return d.join('; ');
}
const ASSET_CSP = "default-src 'none'; frame-ancestors 'none'; sandbox";

// ---- nonce injection (template cached per distinct html string) ----
const RE_TAG = /<(script|style)\b([^>]*)>/gi;
let tplSrc = null, tplParts = null;
function inject(html, nonce) {
  if (html !== tplSrc) {
    const parts = [];
    let last = 0, m;
    RE_TAG.lastIndex = 0;
    while ((m = RE_TAG.exec(html))) {
      if (/\bnonce\s*=/i.test(m[2])) continue;
      const cut = m.index + 1 + m[1].length;
      parts.push(html.slice(last, cut) + ' nonce="');
      last = cut;
    }
    parts.push(html.slice(last));
    tplSrc = html; tplParts = parts;
  }
  let out = tplParts[0];
  for (let i = 1; i < tplParts.length; i++) out += nonce + '"' + tplParts[i];
  return out;
}

// ============================================================================================
// PUBLIC: response helpers used by server.js
// ============================================================================================
/** Minimal, non-leaking error response. 404/400/405/403 count as (small) strikes - this is what stops directory brute-forcing. */
function deny(req, res, status, msg, noStrike) {
  try {
    if (!noStrike) {
      const reason = { 404: 'not-found', 400: 'bad-request', 405: 'bad-method', 403: 'forbidden' }[status];
      if (reason) strike(clientIp(req), reason);
    }
    if (res.headersSent) { res.end(); return; }
    baseHeaders(req, res);
    const body = status + ' ' + (msg || 'Error') + '\n';
    const headers = {
      'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store',
      'Content-Security-Policy': ASSET_CSP, 'Content-Length': Buffer.byteLength(body)
    };
    if (status === 400 || status === 413 || status === 431) headers.Connection = 'close';
    res.writeHead(status, headers);
    res.end(req.method === 'HEAD' ? undefined : body);
  } catch { try { res.destroy(); } catch {} }
}

/** Serves index.html with a fresh CSP nonce injected into every <script>/<style>. Never cached (nonce must not be reused). */
function sendHtml(req, res, html) {
  const nonce = crypto.randomBytes(16).toString('base64');
  const body = Buffer.from(inject(html, nonce), 'utf8');
  baseHeaders(req, res);
  const headers = {
    'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', Vary: 'Accept-Encoding',
    'Content-Security-Policy': pageCsp(nonce, hostOf(req), isSecure(req))
  };
  const head = req.method === 'HEAD';
  const plain = () => { headers['Content-Length'] = body.length; res.writeHead(200, headers); res.end(head ? undefined : body); };
  if (body.length < 1024 || !/\bgzip\b/i.test(req.headers['accept-encoding'] || '')) return plain();
  zlib.gzip(body, { level: 4 }, (err, gz) => { // async: never blocks the game tick
    if (res.destroyed || res.writableEnded) return;
    if (err) return plain();
    headers['Content-Encoding'] = 'gzip'; headers['Content-Length'] = gz.length;
    res.writeHead(200, headers); res.end(head ? undefined : gz);
  });
}

/** Returns a function that yields the file's text; re-reads when the file changes (checked at most every 2 s). */
function cachedText(file) {
  let text = null, mtime = 0, checked = 0;
  return function read() {
    const now = Date.now();
    if (text !== null && now - checked < 2000) return text;
    checked = now;
    try {
      const st = fs.statSync(file);
      if (text === null || st.mtimeMs !== mtime) { text = fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''); mtime = st.mtimeMs; }
    } catch { /* keep serving the last good copy; null if never read */ }
    return text;
  };
}

// ---- static asset streaming (path traversal defence #2, caching, Range for <audio>) ----
const SAFE_SEG = /^[a-z0-9_-][a-z0-9_.-]*$/i;
let activeStreams = 0;
const realRoots = new Map();

function etagMatch(header, etag) {
  const strip = (s) => s.trim().replace(/^W\//, '');
  return String(header).split(',').some((t) => t.trim() === '*' || strip(t) === strip(etag));
}

async function streamAsset(req, res, root, parts, mime) {
  let fh = null;
  try {
    if (!Array.isArray(parts) || parts.length < 1 || parts.length > 6 || !parts.every((p) => typeof p === 'string' && p.length <= 100 && SAFE_SEG.test(p))) {
      return deny(req, res, 404, 'Not found');
    }
    if (activeStreams >= CFG.maxStreams) { res.setHeader('Retry-After', '2'); return deny(req, res, 503, 'Busy', true); }

    let base = realRoots.get(root);
    if (!base) { base = await fs.promises.realpath(root); realRoots.set(root, base); }
    const real = await fs.promises.realpath(path.join(base, ...parts));          // resolves symlinks
    const rel = path.relative(base, real);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) { strike(clientIp(req), 'traversal'); return deny(req, res, 404, 'Not found', true); }

    fh = await fs.promises.open(real, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    const st = await fh.stat();
    if (!st.isFile()) { await fh.close(); return deny(req, res, 404, 'Not found'); }

    const isJson = mime === 'application/json';
    const etag = 'W/"' + st.size.toString(16) + '-' + Math.floor(st.mtimeMs).toString(16) + '"';
    const lastMod = st.mtime.toUTCString();
    const headers = {
      'Content-Type': isJson ? mime + '; charset=utf-8' : mime,
      'Cache-Control': isJson ? 'no-cache' : 'public, max-age=3600',     // json is revalidated (ETag) so edits show up
      ETag: etag, 'Last-Modified': lastMod, 'Accept-Ranges': 'bytes', 'Content-Security-Policy': ASSET_CSP, Vary: 'Accept-Encoding'
    };
    baseHeaders(req, res);

    const inm = req.headers['if-none-match'], ims = req.headers['if-modified-since'];
    if ((inm && etagMatch(inm, etag)) || (!inm && ims && Date.parse(ims) >= Math.floor(st.mtimeMs / 1000) * 1000)) {
      await fh.close(); res.writeHead(304, headers); return res.end();
    }

    let start = 0, end = st.size - 1, status = 200;
    const range = req.headers.range, ifRange = req.headers['if-range'];
    if (range && !isJson && st.size > 0 && (!ifRange || ifRange === etag || ifRange === lastMod)) {
      const m = /^bytes=(\d*)-(\d*)$/.exec(String(range).trim()); // single range only (Safari needs this for audio)
      if (m && (m[1] !== '' || m[2] !== '')) {
        if (m[1] === '') start = Math.max(0, st.size - Number(m[2]));
        else { start = Number(m[1]); if (m[2] !== '') end = Math.min(Number(m[2]), end); }
        if (!(start <= end) || start >= st.size) {
          await fh.close(); headers['Content-Range'] = 'bytes */' + st.size; headers['Content-Length'] = 0;
          res.writeHead(416, headers); return res.end();
        }
        status = 206; headers['Content-Range'] = 'bytes ' + start + '-' + end + '/' + st.size;
      }
    }

    const gz = isJson && status === 200 && st.size > 1024 && /\bgzip\b/i.test(req.headers['accept-encoding'] || '');
    if (gz) headers['Content-Encoding'] = 'gzip'; else headers['Content-Length'] = st.size > 0 ? end - start + 1 : 0;

    if (req.method === 'HEAD' || st.size === 0) { await fh.close(); res.writeHead(status, headers); return res.end(); }

    activeStreams++;
    let released = false;
    const release = () => { if (!released) { released = true; activeStreams--; } };
    res.writeHead(status, headers);
    const rs = fh.createReadStream({ start, end, autoClose: true });
    res.on('close', release);
    if (gz) pipeline(rs, zlib.createGzip({ level: 5 }), res, release);
    else pipeline(rs, res, release);
    fh = null; // now owned by the stream
  } catch (e) {
    if (fh) { try { await fh.close(); } catch {} }
    if (e && (e.code === 'ENOENT' || e.code === 'ENOTDIR' || e.code === 'EACCES' || e.code === 'ELOOP' || e.code === 'EISDIR')) return deny(req, res, 404, 'Not found');
    log('asset error: ' + (e && e.message));
    deny(req, res, 500, 'Error', true);
  }
}

// ============================================================================================
// PUBLIC: server construction + per-request gate
// ============================================================================================
const CIPHERS = 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305';
function loadTls() {
  const o = { key: fs.readFileSync(TLS.key), cert: fs.readFileSync(TLS.cert), minVersion: 'TLSv1.2', ciphers: CIPHERS, honorCipherOrder: true };
  if (TLS.ca) o.ca = fs.readFileSync(TLS.ca);
  if (TLS.passphrase) o.passphrase = TLS.passphrase;
  return o;
}

function createServer(handler) {
  const wrap = (req, res) => {
    try { handler(req, res); } catch (e) { log('handler error: ' + (e && e.message)); deny(req, res, 500, 'Error', true); }
  };
  // connectionsCheckingInterval: Node only enforces the timeouts below every 30 s by default - that makes slowloris easy
  const opts = { maxHeaderSize: CFG.maxHeaderBytes, connectionsCheckingInterval: 2000, headersTimeout: 10000, requestTimeout: 20000 };
  let srv;
  if (TLS_ON) {
    let tlsOpts;
    try { tlsOpts = loadTls(); } catch (e) { throw new Error('[security] cannot read TLS_KEY/TLS_CERT: ' + e.message); } // fail closed, never fall back to HTTP
    srv = https.createServer({ ...tlsOpts, ...opts }, wrap);
    for (const f of [TLS.key, TLS.cert]) { // pick up renewed certificates (e.g. Let's Encrypt) without a restart
      fs.watchFile(f, { interval: 3600000 }, () => {
        try { srv.setSecureContext(loadTls()); log('TLS certificate reloaded'); } catch (e) { log('TLS reload failed: ' + e.message); }
      }).unref();
    }
  } else {
    srv = http.createServer(opts, wrap);
    if (PROD && TRUST_PROXY === 0) {
      log('WARNING: production without TLS_KEY/TLS_CERT and without TRUST_PROXY - traffic is plaintext (man-in-the-middle risk). ' +
        'Set TLS_KEY/TLS_CERT, or terminate TLS in a reverse proxy and set TRUST_PROXY=1.');
    }
  }
  console.log('[security] ' + (TLS_ON ? 'TLS on (TLS>=1.2)' : 'TLS off') + ' | proxy hops: ' + TRUST_PROXY + ' | HTTPS enforced: ' + CFG.requireHttps +
    ' | WS origin: ' + (CFG.allowedOrigins.length ? CFG.allowedOrigins.join(',') : 'same-host') + (CFG.wsRequireOrigin ? ' (required)' : '') +
    ' | allowed hosts: ' + (CFG.allowedHosts.length ? CFG.allowedHosts.join(',') : 'any valid'));
  return srv;
}

/** Slowloris / connection-flood protection. Call once after createServer(). */
function hardenServer(server) {
  server.headersTimeout = 10000;     // time allowed to send the request headers
  server.requestTimeout = 20000;     // time allowed to send the whole request
  server.keepAliveTimeout = 5000;
  server.timeout = 120000;           // idle socket (WebSockets reset this themselves on upgrade)
  server.maxHeadersCount = 60;
  server.maxRequestsPerSocket = 1000;
  server.maxConnections = CFG.maxConn;

  server.on('clientError', (err, socket) => {
    if (TRUST_PROXY === 0 && err && err.code !== 'ECONNRESET') strike(normIp(socket.remoteAddress), 'bad-http');
    if (socket.writable && !socket.destroyed) {
      const line = err && err.code === 'ERR_HTTP_REQUEST_TIMEOUT' ? '408 Request Timeout' : err && err.code === 'HPE_HEADER_OVERFLOW' ? '431 Request Header Fields Too Large' : '400 Bad Request';
      socket.end('HTTP/1.1 ' + line + '\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    } else socket.destroy();
  });

  if (TRUST_PROXY === 0) { // behind a proxy every socket is the proxy, so these checks only make sense on direct connections
    const perIp = new Map();
    server.on('connection', (socket) => {
      const ip = normIp(socket.remoteAddress);
      if (isBanned(ip)) return socket.destroy(); // dropped before any HTTP/TLS work is done
      if (exempt(ip)) return;
      const n = (perIp.get(ip) || 0) + 1;
      if (n > CFG.connPerIp) { strike(ip, 'conn-flood'); return socket.destroy(); }
      perIp.set(ip, n);
      socket.once('close', () => { const k = (perIp.get(ip) || 1) - 1; if (k <= 0) perIp.delete(ip); else perIp.set(ip, k); });
    });
  }
}

let gSec = 0, gCount = 0;
const globalOk = () => { const s = Math.floor(Date.now() / 1000); if (s !== gSec) { gSec = s; gCount = 0; } return ++gCount <= CFG.globalRps; };
const httpLimiter = makeLimiter(CFG.httpBurst, CFG.httpRate);
const pageLimiter = makeLimiter(CFG.pageBurst, CFG.pageRate);
const wsLimiter = makeLimiter(CFG.wsBurst, CFG.wsRate);

/**
 * First thing every HTTP request goes through. Returns true to continue, false if it already answered.
 * Order: ban -> load shedding -> method -> URL shape -> path traversal -> SQLi/XSS tripwires -> scanner UA
 *        -> Host -> Sec-Fetch (CSRF/clickjacking) -> HTTPS redirect -> rate limits.
 */
function guardHttp(req, res) {
  const ip = clientIp(req);
  const free = exempt(ip);
  if (!free && isBanned(ip)) { req.socket.destroy(); return false; }

  if (!globalOk()) { res.setHeader('Retry-After', '1'); deny(req, res, 503, 'Busy', true); return false; }

  if (req.method !== 'GET' && req.method !== 'HEAD') { // the app has no state-changing HTTP endpoints => classic CSRF has nothing to hit
    res.setHeader('Allow', 'GET, HEAD'); deny(req, res, 405, 'Method not allowed'); return false;
  }

  const url = req.url || '';
  if (url.length > CFG.maxUrl || !/^\/(?!\/)[\x21-\x7e]*$/.test(url)) { // origin-form only: blocks absolute-URI, //evil.com, spaces, control chars
    strike(ip, 'bad-url'); deny(req, res, 400, 'Bad request', true); return false;
  }
  const qi = url.indexOf('?');
  const rawPath = qi < 0 ? url : url.slice(0, qi);
  if (RE_TRAVERSAL.test(rawPath)) { strike(ip, 'traversal'); deny(req, res, 400, 'Bad request', true); return false; }

  const d1 = safeDecode(url);
  const d2 = d1 === null ? null : safeDecode(d1);
  if (d1 === null) { strike(ip, 'bad-encoding'); deny(req, res, 400, 'Bad request', true); return false; }
  for (const s of d2 === null ? [d1] : [d1, d2]) {
    if (RE_SQLI.test(s)) { strike(ip, 'sqli'); deny(req, res, 400, 'Bad request', true); return false; }
    if (RE_XSS.test(s)) { strike(ip, 'xss'); deny(req, res, 400, 'Bad request', true); return false; }
  }
  if (qi >= 0) { // ?ws= may only point at ourselves (stops "play on my server" phishing links)
    const ws = new URLSearchParams(url.slice(qi + 1)).get('ws');
    if (ws) {
      let h = null; try { h = new URL(ws).host.toLowerCase(); } catch {}
      if (h !== hostOf(req)) { strike(ip, 'xss', 1); deny(req, res, 400, 'Bad request', true); return false; }
    }
  }

  const ua = String(req.headers['user-agent'] || '');
  if (RE_SCANNER.test(ua)) { strike(ip, 'scanner'); deny(req, res, 403, 'Forbidden', true); return false; }
  const hdr = ua + '\n' + String(req.headers.referer || '') + '\n' + String(req.headers.cookie || '');
  if (RE_SQLI.test(hdr) || RE_XSS.test(hdr)) { strike(ip, 'header-injection'); deny(req, res, 400, 'Bad request', true); return false; }

  const host = hostOf(req);
  if (!host || !hostAllowed(host)) { strike(ip, 'bad-host'); deny(req, res, 400, 'Bad host', true); return false; } // host-header poisoning / phishing mirrors

  const site = req.headers['sec-fetch-site'], dest = req.headers['sec-fetch-dest'], mode = req.headers['sec-fetch-mode'];
  if (site && site !== 'same-origin' && site !== 'none' && /^(?:i?frame|embed|object)$/.test(dest || '')) { deny(req, res, 403, 'Framing not allowed', true); return false; } // clickjacking
  if (site === 'cross-site' && mode && mode !== 'navigate') { deny(req, res, 403, 'Cross-site request blocked', true); return false; }          // CSRF / hotlinking

  if (CFG.requireHttps && !isSecure(req)) { // MITM: never serve the game over plain HTTP
    baseHeaders(req, res);
    res.writeHead(308, { Location: 'https://' + host + url, 'Cache-Control': 'no-store' }); res.end(); return false;
  }

  if (!free) {
    const isPage = rawPath === '/' || rawPath === '/index.html';
    if (!httpLimiter.take(ip) || (isPage && !pageLimiter.take(ip))) {
      strike(ip, 'rate-limit'); res.setHeader('Retry-After', '5'); deny(req, res, 429, 'Too many requests', true); return false;
    }
  }
  return true;
}

// ============================================================================================
// PUBLIC: WebSocket handshake gate (cross-site WebSocket hijacking == CSRF for WS)
// ============================================================================================
function originAllowed(req, host) {
  const origin = req.headers.origin;
  if (origin === undefined) return !CFG.wsRequireOrigin; // browsers always send Origin; only non-browser tools omit it
  if (origin === 'null') return CFG.allowNullOrigin;
  let u; try { u = new URL(origin); } catch { return false; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
  if (CFG.allowedOrigins.length) return CFG.allowedOrigins.includes(u.origin.toLowerCase());
  const oh = u.host.toLowerCase();
  if (oh === host) return true; // same site that served the page
  return !CFG.prod && /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/.test(oh); // dev: page from another local port
}

/** Use as ws `verifyClient`. Declared with 2 params so ws calls it asynchronously and we can send a proper status code. */
function verifyWsClient(info, cb) {
  const reject = (code, msg) => { if (typeof cb === 'function') cb(false, code, msg); return false; };
  try {
    const req = info.req, ip = clientIp(req);
    if (!exempt(ip) && isBanned(ip)) return reject(403, 'Forbidden');
    if (!exempt(ip) && !wsLimiter.take(ip)) { strike(ip, 'ws-handshake-flood'); return reject(429, 'Too many connections'); }
    const host = hostOf(req);
    if (!host || !hostAllowed(host)) { strike(ip, 'bad-host'); return reject(400, 'Bad host'); }
    if (CFG.requireHttps && !isSecure(req)) return reject(426, 'wss:// required');           // no plaintext ws:// when HTTPS is enforced
    if (!originAllowed(req, host)) { strike(ip, 'cswsh'); return reject(403, 'Origin not allowed'); }
    if (typeof cb === 'function') cb(true);
    return true;
  } catch { return reject(500, 'Error'); }
}

// ============================================================================================
// PUBLIC: chat sanitising (XSS + phishing)
// ============================================================================================
const TLDS = 'com|net|org|edu|gov|io|gg|me|co|xyz|top|club|info|biz|ru|cn|tk|ml|ga|cf|gq|ly|to|cc|tv|app|dev|link|click|site|online|shop|live|store|fun|vip|ws|in|us|uk|de|fr|br|jp|kr|pw|su|ink|icu|cyou|rest|buzz|monster|work|bid|win|loan|download|stream|zip|mov|page|cloud|tech|pro|name|mobi|asia|eu|ca|au|nl|it|es|pl|ua|tr|ir|id|vn|ng|za';
const RE_INVISIBLE = /[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B\u200E\u200F\u2028-\u202E\u2060-\u206F\u3164\uFE00-\uFE0E\uFEFF\uFFA0\uFFF0-\uFFFF]|[\u{E0000}-\u{E0FFF}]/gu; // controls, bidi overrides, zero-width, tag chars
const RE_ZWJ_STRAY = /(?<![\u0900-\u0DFF\u0600-\u06FF])[\u200C\u200D]|[\u200C\u200D](?![\u0900-\u0DFF\u0600-\u06FF])/g; // ZWJ/ZWNJ only survive inside Indic/Arabic text where they are real letters
const RE_LONE_SURR = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
const RE_LINK = new RegExp(
  '(?:\\b(?:https?|hxxps?|ftps?|wss?)\\s*:\\s*\\/\\s*\\/\\S*)' +                               // scheme://...
  '|(?:\\b(?:javascript|vbscript|data|file|blob|mailto|tel|sms|intent)\\s*:\\S+)' +            // dangerous / lure schemes
  '|(?:\\bwww\\d{0,3}\\.\\S+)' +                                                              // www.x
  '|(?:[\\w.+-]{1,64}@[\\w-]{1,63}(?:\\.[\\w-]{1,63})+)' +                                    // e-mail addresses
  '|(?:\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:' + TLDS + ')\\b(?:[/:?#]\\S*)?)',    // bare domains: discord.gg/xyz, bit.ly/a
  'gi');

/**
 * Cleans one chat message. Returns '' if nothing is left (server then drops the message).
 *  - NFKC folds full-width / ligature look-alikes (ｈｔｔｐ -> http) so they cannot hide links
 *  - removes control, bidi-override, zero-width and tag characters (spoofing, hidden links)
 *  - removes links, domains, e-mails and "example[.]com" / "example dot com" obfuscation (phishing)
 *  - removes < and > (XSS; the client also escapes, this is defence in depth)
 */
function sanitizeChat(text, max) {
  if (typeof text !== 'string') return '';
  const limit = Math.min(Math.max(1, max | 0 || 120), 500);
  let s = text.slice(0, limit * 4);                       // bound work before any regex runs
  try { s = s.normalize('NFKC'); } catch { /* ignore */ }
  s = s.replace(/[\t\n\r\f\v\u2028\u2029]+/g, ' ')       // line breaks become spaces; everything invisible is removed BEFORE general whitespace folding
    .replace(RE_LONE_SURR, '')
    .replace(RE_ZWJ_STRAY, '')
    .replace(RE_INVISIBLE, '')
    .replace(/\s+/g, ' ')
    .replace(/\s*[[({]\s*(?:\.|dot)\s*[\])}]\s*/gi, '.')  // example[.]com  example(dot)com
    .replace(new RegExp('\\b([a-z0-9-]+)\\s+dot\\s+(' + TLDS + ')\\b', 'gi'), '$1.$2') // example dot com
    .replace(RE_LINK, '[link removed]')
    .replace(/[<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
  return Array.from(s).slice(0, limit).join('');
}

// ============================================================================================
// EXTRAS: SQL injection helpers (the game has no SQL today - these keep it safe if that changes)
// ============================================================================================
const sql = {
  /** Heuristic tripwire only. The real defence is ALWAYS parameterised queries (? / $1) - never string concatenation. */
  looksLikeInjection: (v) => RE_SQLI.test(String(v)),
  /** Escape LIKE wildcards in user text that goes INTO a parameter of a LIKE query. */
  escapeLike: (v) => String(v).replace(/[\\%_]/g, '\\$&'),
  /** Table/column names cannot be parameterised: accept only values from a fixed whitelist. */
  identifier(name, allowed) { if (!allowed.includes(name)) throw new Error('Invalid identifier'); return name; },
  /** Clamp to an integer in range (throws on junk). */
  int(v, min, max) { const n = Number(v); if (!Number.isInteger(n) || n < min || n > max) throw new Error('Invalid integer'); return n; },
  /** Walk a parsed JSON command (e.g. a WebSocket message); returns false and strikes the IP if any string looks like SQLi. */
  inspect(ip, obj, depth = 0) {
    if (depth > 6) return false;
    if (typeof obj === 'string') { if (RE_SQLI.test(obj)) { strike(ip, 'sqli'); return false; } return true; }
    if (obj && typeof obj === 'object') { for (const k of Object.keys(obj)) { if (!sql.inspect(ip, k, depth + 1) || !sql.inspect(ip, obj[k], depth + 1)) return false; } }
    return true;
  }
};

// ============================================================================================
// EXTRAS: CSRF tokens, sessions (session hijacking), brute-force lockout, password hashing
// (unused by the current game - there are no cookies/logins - ready for when you add them)
// ============================================================================================
const csrf = {
  issue(sessionId) { const ts = Date.now().toString(36); return ts + '.' + hmac('csrf|' + sessionId + '|' + ts); },
  verify(sessionId, token, maxAgeMs = 2 * 3600 * 1000) {
    const [ts, mac] = String(token || '').split('.');
    if (!ts || !mac) return false;
    const age = Date.now() - parseInt(ts, 36);
    if (!(age >= 0 && age <= maxAgeMs)) return false;
    return safeEqual(mac, hmac('csrf|' + sessionId + '|' + ts));
  }
};

const sessions = new Map();
sweepers.push((now) => { for (const [id, s] of sessions) if (s.exp < now) sessions.delete(id); });
const cookieName = (req) => (isSecure(req) ? '__Host-sid' : 'sid'); // __Host- prefix: Secure, Path=/, no Domain => cannot be overwritten by a sibling subdomain
function parseCookies(h) {
  const o = Object.create(null);
  for (const p of String(h || '').split(';')) { const i = p.indexOf('='); if (i > 0) { const k = p.slice(0, i).trim(); if (!(k in o)) o[k] = p.slice(i + 1).trim(); } }
  return o;
}
const fingerprint = (req, strictIp) => hmac('fp|' + String(req.headers['user-agent'] || '') + (strictIp ? '|' + clientIp(req) : ''));
function setSessionCookie(req, res, value, maxAge) {
  const c = cookieName(req) + '=' + value + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=' + maxAge + (isSecure(req) ? '; Secure' : '');
  const prev = res.getHeader('Set-Cookie');
  res.setHeader('Set-Cookie', prev ? [].concat(prev, c) : c);
}
const session = {
  create(req, res, { ttlSec = 3600, strictIp = false, data = {} } = {}) {
    const id = crypto.randomBytes(32).toString('base64url'); // 256-bit, unguessable
    sessions.set(id, { fp: fingerprint(req, strictIp), strictIp, exp: Date.now() + ttlSec * 1000, data });
    capMap(sessions);
    setSessionCookie(req, res, id, ttlSec);
    return id;
  },
  get(req) {
    const id = parseCookies(req.headers.cookie)[cookieName(req)];
    const s = id && sessions.get(id);
    if (!s) return null;
    if (s.exp < Date.now()) { sessions.delete(id); return null; }
    if (!safeEqual(s.fp, fingerprint(req, s.strictIp))) { sessions.delete(id); strike(clientIp(req), 'session-hijack'); return null; } // stolen cookie used from a different client
    return { id, data: s.data };
  },
  /** Call after login / privilege change: new id, old one dies (session fixation defence). */
  rotate(req, res, ttlSec = 3600) {
    const cur = session.get(req);
    if (cur) sessions.delete(cur.id);
    return session.create(req, res, { ttlSec, data: cur ? cur.data : {} });
  },
  destroy(req, res) {
    const id = parseCookies(req.headers.cookie)[cookieName(req)];
    if (id) sessions.delete(id);
    setSessionCookie(req, res, '', 0);
  }
};

/** Lockout with exponential back-off: const bf = bruteForce({max:5}); if (!bf.check(k).ok) -> 429; on bad password bf.fail(k, ip); on success bf.success(k). */
function bruteForce({ max = 5, windowSec = 300, lockSec = 60, lockMaxSec = 3600 } = {}) {
  const m = new Map();
  sweepers.push((now) => { for (const [k, r] of m) if (r.lockUntil < now && now - r.first > windowSec * 1000 * 4) m.delete(k); });
  return {
    check(key) { const r = m.get(key), now = Date.now(); return r && r.lockUntil > now ? { ok: false, retryAfter: Math.ceil((r.lockUntil - now) / 1000) } : { ok: true, retryAfter: 0 }; },
    fail(key, ip) {
      const now = Date.now();
      let r = m.get(key);
      if (!r || now - r.first > windowSec * 1000) { r = { fails: 0, first: now, lockUntil: r ? r.lockUntil : 0, locks: r ? r.locks : 0 }; m.set(key, r); capMap(m); }
      if (++r.fails >= max) { r.locks++; r.lockUntil = now + Math.min(lockSec * 1000 * 2 ** (r.locks - 1), lockMaxSec * 1000); r.fails = 0; if (ip) strike(ip, 'brute-force'); }
    },
    success(key) { m.delete(key); }
  };
}

/** scrypt password hashing (slow on purpose -> offline brute force is expensive). */
function hashPassword(password) {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16);
    crypto.scrypt(String(password), salt, 64, { N: 16384, r: 8, p: 1 }, (e, key) => (e ? reject(e) : resolve('scrypt$16384$' + salt.toString('base64') + '$' + key.toString('base64'))));
  });
}
function verifyPassword(password, stored) {
  return new Promise((resolve) => {
    const [alg, N, salt, hash] = String(stored || '').split('$');
    if (alg !== 'scrypt' || !salt || !hash) return resolve(false);
    crypto.scrypt(String(password), Buffer.from(salt, 'base64'), 64, { N: Number(N) || 16384, r: 8, p: 1 }, (e, key) => {
      const want = Buffer.from(hash, 'base64');
      resolve(!e && key.length === want.length && crypto.timingSafeEqual(key, want));
    });
  });
}

// ============================================================================================
module.exports = {
  // ---- called by server.js ----
  createServer, hardenServer, guardHttp, deny, streamAsset, sendHtml, cachedText,
  verifyWsClient, sanitizeChat, clientIp, strike,
  // ---- extras ----
  isBanned, unban, banList, escapeHtml, safeEqual, sql, csrf, session, bruteForce, hashPassword, verifyPassword,
  config: CFG
};

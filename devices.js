"use strict";
// Device pairing ("koppelen per toestel").
//
// The reverse proxy's auth gateway (e.g. Authelia) protects only /koppel. Everything else on
// the public hostname is let through by the gateway, and this module requires a device cookie
// instead. The token lives only on the device; the database stores its SHA-256.
//
// The check applies ONLY to requests whose TCP source is one of the configured trusted
// proxies. Direct calls on the internal address (machine clients such as an ingest pipeline)
// are not gated and behave as before. Remote-User and X-Real-IP / X-Forwarded-For are only
// believed when the request comes from a trusted proxy.

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const Database = require("better-sqlite3");
const rateLimit = require("express-rate-limit");

const COOKIE = "ss_device";
const COOKIE_MAX_AGE = 400 * 24 * 3600;   // seconds; browsers cap at 400 days
const REFRESH_AFTER = 24 * 3600;          // sliding: re-issue the cookie after a day of use
const MAX_IDLE = 180 * 24 * 3600;         // token expires after 180 days without use

const PUBLIC_PATHS = new Set(["/health", "/koppel", "/niet-gekoppeld"]);

function now() { return Math.floor(Date.now() / 1000); }

function tokenHash(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function normalizeIp(addr) {
  if (!addr) return "";
  return addr.startsWith("::ffff:") ? addr.slice(7) : addr;
}

function parseList(value) {
  return (value || "").split(/[,\s]+/).map((s) => normalizeIp(s.trim())).filter(Boolean);
}

function guessName(ua) {
  for (const [needle, name] of [["iPhone", "iPhone"], ["iPad", "iPad"], ["Android", "Android"],
    ["Macintosh", "Mac"], ["Windows", "Windows-pc"], ["Linux", "Linux"]]) {
    if ((ua || "").includes(needle)) return name;
  }
  return "Toestel";
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function parseCookies(header) {
  const out = {};
  for (const part of (header || "").split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    if (!k || k in out) continue;
    try { out[k] = decodeURIComponent(part.slice(i + 1).trim()); } catch { /* malformed: ignore */ }
  }
  return out;
}

// ---------- store ----------

class DeviceStore {
  constructor(file) {
    if (file !== ":memory:") fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
    this.db = new Database(file);
    this.db.pragma("journal_mode = WAL");
    this.db.exec(`CREATE TABLE IF NOT EXISTS devices (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token_hash TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      user_agent TEXT,
      remote_user TEXT,
      created INTEGER NOT NULL,
      last_seen INTEGER NOT NULL
    )`);
    try { fs.chmodSync(file, 0o600); } catch {}
  }
  add(hash, name, ua, remoteUser, ts = now()) {
    return this.db.prepare("INSERT INTO devices (token_hash, name, user_agent, remote_user, created, last_seen) VALUES (?, ?, ?, ?, ?, ?)")
      .run(hash, name, ua, remoteUser, ts, ts).lastInsertRowid;
  }
  byHash(hash) { return this.db.prepare("SELECT * FROM devices WHERE token_hash = ?").get(hash) || null; }
  touch(id, ts = now()) { this.db.prepare("UPDATE devices SET last_seen = ? WHERE id = ?").run(ts, id); }
  list() { return this.db.prepare("SELECT id, name, user_agent, remote_user, created, last_seen FROM devices ORDER BY id").all(); }
  revoke(id) { return this.db.prepare("DELETE FROM devices WHERE id = ?").run(id).changes > 0; }
  expire(maxIdle = MAX_IDLE, ts = now()) { return this.db.prepare("DELETE FROM devices WHERE last_seen < ?").run(ts - maxIdle).changes; }
  close() { this.db.close(); }
}

// ---------- pages ----------

function page(title, body) {
  return `<!doctype html><html lang="nl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark"><title>${escapeHtml(title)}</title>
<style>
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#0f1117;color:#e5e7eb}
main{max-width:28rem;margin:12vh auto;padding:0 16px}
h1{font-size:1.4rem}p{line-height:1.5;color:#9ca3af}
label{display:block;margin:1rem 0 .3rem}
input{width:100%;box-sizing:border-box;padding:.6rem;border-radius:8px;border:1px solid #374151;background:#1f2937;color:inherit;font-size:1rem}
.btn{display:inline-block;margin-top:1rem;padding:.6rem 1.1rem;border-radius:8px;border:0;background:#2563eb;color:#fff;font-size:1rem;text-decoration:none;cursor:pointer}
@media (prefers-color-scheme: light){body{background:#f9fafb;color:#111827}p{color:#4b5563}input{background:#fff;border-color:#d1d5db}}
</style></head><body><main>${body}</main></body></html>`;
}

// ---------- install ----------

function install(app, opts = {}) {
  const trusted = new Set(parseList(opts.trustedProxies));
  const allowedOrigins = new Set((opts.allowedOrigins || "").split(/[,\s]+/).map((o) => o.trim().replace(/\/+$/, "")).filter(Boolean));
  const cookieSecure = opts.cookieSecure !== false;
  const store = opts.store || new DeviceStore(opts.dbFile);
  const log = opts.log || (() => {});

  // Housekeeping: drop devices unused for MAX_IDLE (also checked on every request).
  const sweep = () => { const n = store.expire(MAX_IDLE); if (n) log("devices_expired", { count: n }); };
  sweep();
  setInterval(sweep, 6 * 3600 * 1000).unref();

  const viaProxy = (req) => trusted.has(normalizeIp(req.socket.remoteAddress));

  function setCookie(res, token) {
    const parts = [`${COOKIE}=${token}`, `Max-Age=${COOKIE_MAX_AGE}`, "Path=/", "HttpOnly", "SameSite=Lax"];
    if (cookieSecure) parts.push("Secure");
    const prev = res.getHeader("Set-Cookie");
    res.setHeader("Set-Cookie", [].concat(prev || [], parts.join("; ")));
  }

  function currentDevice(req) {
    const token = parseCookies(req.headers.cookie)[COOKIE]; // gitleaks:allow (code, not a secret)
    if (!token) return null;
    const device = store.byHash(tokenHash(token));
    if (!device) return null;
    if (now() - device.last_seen > MAX_IDLE) {
      store.revoke(device.id);
      log("device_expired", { id: device.id });
      return null;
    }
    return { device, token };
  }

  // Writes only from our own page. Browsers send Origin with every fetch/form POST;
  // machine clients send none and are not affected.
  function sameOrigin(req, res, next) {
    if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
    const origin = req.headers.origin;
    if (!origin) return next();
    if (origin === "null" && req.headers["sec-fetch-site"] === "same-origin") return next();
    if (allowedOrigins.has(origin)) return next();
    let host = null;
    try { host = new URL(origin).host; } catch {}
    if (host && host === req.headers.host) return next();
    return res.status(403).json({ error: "Cross-origin request refused" });
  }

  function requireDevice(req, res, next) {
    if (!viaProxy(req)) return next();               // direct/internal call: unchanged behaviour
    if (PUBLIC_PATHS.has(req.path)) return next();
    const found = currentDevice(req);
    if (!found) {
      if (req.path.startsWith("/api/")) return res.status(401).json({ error: "Device not paired" });
      return res.redirect(303, "/niet-gekoppeld");
    }
    req.device = found.device;
    if (now() - found.device.last_seen > REFRESH_AFTER) {
      store.touch(found.device.id);
      setCookie(res, found.token);
    }
    next();
  }

  function remoteUser(req) {
    const user = String(req.headers["remote-user"] || "").trim();
    if (!viaProxy(req) || !user) return null;
    return user.slice(0, 120);
  }

  const pairLimiter = rateLimit({
    windowMs: 10 * 60 * 1000, max: opts.pairLimit || 10,
    standardHeaders: true, legacyHeaders: false,
    message: { error: "Too many pairing attempts" }
  });

  app.use(sameOrigin);
  app.use(requireDevice);

  app.get("/niet-gekoppeld", (req, res) => {
    res.type("html").send(page("Niet gekoppeld", `<h1>Dit toestel is niet gekoppeld</h1>
<p>Koppel dit toestel één keer met je account; daarna blijft het gekoppeld zolang je het
af en toe gebruikt.</p>
<p><a class="btn" href="/koppel">Koppel dit toestel</a></p>`));
  });

  app.get("/koppel", (req, res) => {
    const user = remoteUser(req); // gitleaks:allow
    if (!user) {
      log("pair_refused", { reason: "no_remote_user" });
      return res.status(403).type("html").send(page("Koppelen niet mogelijk",
        "<h1>Koppelen niet mogelijk</h1><p>Koppelen kan alleen na inloggen via de reverse proxy.</p>"));
    }
    const name = guessName(req.headers["user-agent"]);
    res.type("html").send(page("Toestel koppelen", `<h1>Toestel koppelen</h1>
<p>Ingelogd als ${escapeHtml(user)}.</p>
<form method="post" action="/koppel">
<label for="name">Naam van dit toestel</label>
<input id="name" name="name" value="${escapeHtml(name)}" maxlength="60" required>
<button class="btn" type="submit">Koppel dit toestel</button>
</form>`));
  });

  app.post("/koppel", pairLimiter, require("express").urlencoded({ extended: false, limit: "4kb" }), (req, res) => {
    const user = remoteUser(req); // gitleaks:allow
    if (!user) {
      log("pair_refused", { reason: "no_remote_user" });
      return res.status(403).json({ error: "Pairing requires login via the reverse proxy" });
    }
    const name = (String((req.body && req.body.name) || "").trim() || "Toestel").slice(0, 60);
    const token = crypto.randomBytes(32).toString("base64url"); // gitleaks:allow (code, not a secret)
    const id = store.add(tokenHash(token), name, String(req.headers["user-agent"] || "").slice(0, 300), user);
    log("device_paired", { id });
    setCookie(res, token);
    res.redirect(303, "/");
  });

  return { store, viaProxy, trusted };
}

module.exports = { install, DeviceStore, tokenHash, parseList, normalizeIp, COOKIE, MAX_IDLE, REFRESH_AFTER, COOKIE_MAX_AGE };

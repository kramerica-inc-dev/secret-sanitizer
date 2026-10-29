"use strict";
// Device pairing tests. Run: npm test
//
// The server listens dual-stack on "::". Requests over IPv4 loopback (127.0.0.1) play the
// trusted reverse proxy; requests over IPv6 loopback (::1) play a direct internal client such
// as an ingest pipeline. Optional: set AI_MEMORY_INGEST to the path of an ingest client
// script (`sanitize_ingest.py`-style: reads stdin, POSTs to $SANITIZER_URL/api/sanitize) to
// also run that real client against the direct address.

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { spawn, execFileSync } = require("node:child_process");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const Database = require("better-sqlite3");
const { tokenHash, COOKIE } = require("../devices");

const ROOT = path.join(__dirname, "..");
const PROXY = "127.0.0.1";
const DIRECT = "::1";
const HOST = "secret.example.test";

let proc, port, tmp, dbFile;

function request(addr, method, urlPath, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: addr, family: addr.includes(":") ? 6 : 4, port, method, path: urlPath, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString();
        let json = null; try { json = JSON.parse(text); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

const proxyHeaders = (extra = {}) => ({ Host: HOST, "X-Real-IP": "203.0.113.7", "X-Forwarded-For": "203.0.113.7", ...extra });

async function pair(user = "alice", name = "Testtoestel") {
  const body = `name=${encodeURIComponent(name)}`;
  const res = await request(PROXY, "POST", "/koppel", {
    headers: proxyHeaders({ "Remote-User": user, Origin: `https://${HOST}`, "Content-Type": "application/x-www-form-urlencoded", "Content-Length": Buffer.byteLength(body) }),
    body
  });
  assert.equal(res.status, 303);
  const cookie = [].concat(res.headers["set-cookie"] || []).find((c) => c.startsWith(`${COOKIE}=`));
  assert.ok(cookie, "pairing sets the device cookie");
  return { res, cookie, token: cookie.split(";")[0].split("=")[1] };
}

const db = () => new Database(dbFile);

before(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ss-devices-"));
  dbFile = path.join(tmp, "devices.sqlite");
  proc = spawn(process.execPath, ["server.js"], {
    cwd: ROOT,
    env: { ...process.env, PORT: "0", HOST: "::", SANITIZER_TRUSTED_PROXIES: PROXY, SANITIZER_DEVICES_DB: dbFile, SANITIZER_ALLOWED_ORIGINS: "https://alt.example.test" },
    stdio: ["ignore", "pipe", "pipe"]
  });
  port = await new Promise((resolve, reject) => {
    let out = "";
    const t = setTimeout(() => reject(new Error(`server did not start: ${out}`)), 10000);
    proc.stdout.on("data", (d) => {
      out += d;
      const m = out.match(/running on \S+ port (\d+)/);
      if (m) { clearTimeout(t); resolve(Number(m[1])); }
    });
    proc.stderr.on("data", (d) => { out += d; });
    proc.on("exit", (code) => reject(new Error(`server exited ${code}: ${out}`)));
  });
});

after(() => {
  proc.kill();
  fs.rmSync(tmp, { recursive: true, force: true });
});

// ---------- via the proxy, no cookie ----------

test("proxy without cookie: API 401, page 303 to /niet-gekoppeld", async () => {
  const api = await request(PROXY, "POST", "/api/sanitize", { headers: proxyHeaders({ "Content-Type": "application/json" }), body: '{"text":"x"}' });
  assert.equal(api.status, 401);
  const versions = await request(PROXY, "GET", "/api/versions", { headers: proxyHeaders() });
  assert.equal(versions.status, 401);
  for (const p of ["/", "/index.html"]) {
    const res = await request(PROXY, "GET", p, { headers: proxyHeaders() });
    assert.equal(res.status, 303, p);
    assert.equal(res.headers.location, "/niet-gekoppeld");
  }
});

test("public paths stay reachable via the proxy", async () => {
  assert.equal((await request(PROXY, "GET", "/health", { headers: proxyHeaders() })).status, 200);
  const np = await request(PROXY, "GET", "/niet-gekoppeld", { headers: proxyHeaders() });
  assert.equal(np.status, 200);
  assert.match(np.text, /niet gekoppeld/);
});

test("unknown or forged cookie is refused", async () => {
  const res = await request(PROXY, "GET", "/api/versions", { headers: proxyHeaders({ Cookie: `${COOKIE}=forged` }) });
  assert.equal(res.status, 401);
});

// ---------- pairing ----------

test("/koppel trusts Remote-User only from the proxy", async () => {
  const noUser = await request(PROXY, "GET", "/koppel", { headers: proxyHeaders() }); // gitleaks:allow
  assert.equal(noUser.status, 403);
  const direct = await request(DIRECT, "GET", "/koppel", { headers: { "Remote-User": "mallory" } });
  assert.equal(direct.status, 403);
  const body = "name=x";
  const directPost = await request(DIRECT, "POST", "/koppel", {
    headers: { "Remote-User": "mallory", "Content-Type": "application/x-www-form-urlencoded", "Content-Length": body.length }, body
  });
  assert.equal(directPost.status, 403);
  const ok = await request(PROXY, "GET", "/koppel", { headers: proxyHeaders({ "Remote-User": "alice" }) });
  assert.equal(ok.status, 200);
  assert.match(ok.text, /Ingelogd als alice/);
});

test("pairing: cookie attributes, only the hash stored, cookie grants access", async () => {
  const { res, cookie, token } = await pair("alice", "Laptop");
  assert.equal(res.headers.location, "/");
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
  assert.match(cookie, /SameSite=Lax/);
  assert.match(cookie, /Max-Age=34560000/);   // 400 days
  assert.match(cookie, /Path=\//);

  const d = db();
  const row = d.prepare("SELECT * FROM devices WHERE token_hash = ?").get(tokenHash(token));
  const raw = d.prepare("SELECT COUNT(*) n FROM devices WHERE token_hash = ? OR name = ? OR user_agent = ?").get(token, token, token);
  d.close();
  assert.ok(row);
  assert.equal(row.name, "Laptop");
  assert.equal(row.remote_user, "alice");
  assert.equal(raw.n, 0, "plain token never stored");
  assert.equal(fs.readFileSync(dbFile).includes(Buffer.from(token)), false);

  const page = await request(PROXY, "GET", "/", { headers: proxyHeaders({ Cookie: `${COOKIE}=${token}` }) });
  assert.equal(page.status, 200);
  assert.match(page.text, /<html/i);
  const api = await request(PROXY, "POST", "/api/sanitize", {
    headers: proxyHeaders({ Cookie: `${COOKIE}=${token}`, Origin: `https://${HOST}`, "Content-Type": "application/json" }),
    body: '{"text":"hello","depth":"quick"}'
  });
  assert.equal(api.status, 200);
  assert.equal(api.json.sanitized, "hello");
});

// ---------- Origin ----------

test("foreign Origin on a write is 403, own Origin passes", async () => {
  const { token } = await pair();
  const send = (origin) => request(PROXY, "POST", "/api/sanitize", {
    headers: proxyHeaders({ Cookie: `${COOKIE}=${token}`, Origin: origin, "Content-Type": "application/json" }),
    body: '{"text":"hi"}'
  });
  assert.equal((await send("https://evil.example")).status, 403);
  assert.equal((await send(`https://${HOST}`)).status, 200);
  // proxy that rewrites Host to the backend address: explicitly allowed origin still passes
  const rewritten = await request(PROXY, "POST", "/api/sanitize", {
    headers: proxyHeaders({ Host: "backend:3100", Cookie: `${COOKIE}=${token}`, Origin: "https://alt.example.test", "Content-Type": "application/json" }),
    body: '{"text":"hi"}'
  });
  assert.equal(rewritten.status, 200);
  // also on the direct address: a browser elsewhere cannot post cross-origin
  const direct = await request(DIRECT, "POST", "/api/sanitize", {
    headers: { Origin: "https://evil.example", "Content-Type": "application/json" }, body: '{"text":"hi"}'
  });
  assert.equal(direct.status, 403);
  const formBody = "name=x";
  const pairForeign = await request(PROXY, "POST", "/koppel", {
    headers: proxyHeaders({ "Remote-User": "alice", Origin: "https://evil.example", "Content-Type": "application/x-www-form-urlencoded", "Content-Length": formBody.length }), body: formBody
  });
  assert.equal(pairForeign.status, 403);
});

// ---------- sliding refresh, idle expiry, revoke ----------

test("sliding: after a day the cookie is re-issued and last_seen updated", async () => {
  const { token } = await pair();
  const h = tokenHash(token);
  const old = Math.floor(Date.now() / 1000) - 2 * 86400;
  let d = db(); d.prepare("UPDATE devices SET last_seen = ? WHERE token_hash = ?").run(old, h); d.close();
  const res = await request(PROXY, "GET", "/api/versions", { headers: proxyHeaders({ Cookie: `${COOKIE}=${token}` }) });
  assert.notEqual(res.status, 401);
  const re = [].concat(res.headers["set-cookie"] || []).find((c) => c.startsWith(`${COOKIE}=${token}`));
  assert.ok(re, "cookie re-issued");
  d = db(); const row = d.prepare("SELECT last_seen FROM devices WHERE token_hash = ?").get(h); d.close();
  assert.ok(row.last_seen > old);
  // within a day: no re-issue
  const again = await request(PROXY, "GET", "/niet-gekoppeld", { headers: proxyHeaders({ Cookie: `${COOKIE}=${token}` }) });
  assert.equal(again.headers["set-cookie"], undefined);
});

test("device unused for more than 180 days expires", async () => {
  const { token } = await pair();
  const h = tokenHash(token);
  let d = db(); d.prepare("UPDATE devices SET last_seen = ? WHERE token_hash = ?").run(Math.floor(Date.now() / 1000) - 181 * 86400, h); d.close();
  const res = await request(PROXY, "GET", "/api/versions", { headers: proxyHeaders({ Cookie: `${COOKIE}=${token}` }) });
  assert.equal(res.status, 401);
  d = db(); const row = d.prepare("SELECT id FROM devices WHERE token_hash = ?").get(h); d.close();
  assert.equal(row, undefined);
});

test("CLI list and revoke", async () => {
  const { token } = await pair("bob", "Telefoon");
  const env = { ...process.env, SANITIZER_DEVICES_DB: dbFile };
  const list = execFileSync(process.execPath, ["devices-cli.js", "list"], { cwd: ROOT, env }).toString();
  assert.match(list, /Telefoon/);
  const d = db(); const { id } = d.prepare("SELECT id FROM devices WHERE token_hash = ?").get(tokenHash(token)); d.close();
  const out = execFileSync(process.execPath, ["devices-cli.js", "revoke", String(id)], { cwd: ROOT, env }).toString();
  assert.match(out, /revoked/);
  const res = await request(PROXY, "GET", "/api/versions", { headers: proxyHeaders({ Cookie: `${COOKIE}=${token}` }) });
  assert.equal(res.status, 401);
});

// ---------- direct internal calls (ingest) behave as before ----------

test("direct call on the internal address: ingest request passes without cookie", async () => {
  // Exactly what the ingest client sends: JSON POST, no Origin, no Cookie.
  const body = JSON.stringify({ text: "plain episode text", depth: "quick" });
  const res = await request(DIRECT, "POST", "/api/sanitize", {
    headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body), "User-Agent": "Python-urllib/3.12" }, body
  });
  assert.equal(res.status, 200);
  assert.equal(typeof res.json.sanitized, "string");
});

test("direct call relayed by a non-trusted forwarder (Caddy-style headers) is not gated", async () => {
  const body = JSON.stringify({ text: "via forwarder", depth: "quick" });
  const res = await request(DIRECT, "POST", "/api/sanitize", {
    headers: { Host: "forwarder:8080", "X-Forwarded-For": "100.64.0.9", "X-Forwarded-Proto": "http", "X-Forwarded-Host": "forwarder:8080",
      "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) }, body
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.sanitized, "via forwarder");
  const page = await request(DIRECT, "GET", "/", {});
  assert.equal(page.status, 200);
  assert.equal((await request(DIRECT, "GET", "/api/versions", {})).status, 200);
});

test("real ingest client against the direct address", { skip: !process.env.AI_MEMORY_INGEST && "AI_MEMORY_INGEST not set" }, () => {
  const out = execFileSync("python3", ["-I", process.env.AI_MEMORY_INGEST, "--depth", "quick"], {
    input: "ingest smoke text",
    env: { ...process.env, SANITIZER_URL: `http://[::1]:${port}` }
  }).toString();
  assert.equal(out.trim(), "ingest smoke text");
});

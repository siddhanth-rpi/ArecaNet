// ============================================================
// ArecaNet / GasGuard Worker — Gemini glass UI + real endpoints
// ============================================================

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization",
        },
      });
    }

    if (path === "/api/ping" && method === "GET") {
      return json({ ok: true, ts: Date.now() });
    }

    // ---------- ADMIN BOOTSTRAP ----------
    if (path === "/api/admin/setup" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { username, password } = await request.json();
        if (!username || !password) return json({ ok: false, error: "missing fields" }, 400);
        const existing = await env.DB.prepare(
          `SELECT id FROM users WHERE username = ?`
        ).bind(username).first();
        if (existing) return json({ ok: false, error: "user already exists" }, 409);
        const hash = await hashPassword(password);
        await env.DB.prepare(
          `INSERT INTO users (username, password_hash, is_admin, created_at)
           VALUES (?, ?, 1, ?)`
        ).bind(username, hash, Date.now()).run();
        return json({ ok: true, username, is_admin: 1 });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- SIGNUP ----------
    if (path === "/api/auth/signup" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { username, password } = await request.json();
        if (!username || !password) return json({ ok: false, error: "missing fields" }, 400);
        if (username.length < 3) return json({ ok: false, error: "username too short" }, 400);
        if (password.length < 6) return json({ ok: false, error: "password too short" }, 400);
        const existing = await env.DB.prepare(`SELECT id FROM users WHERE username = ?`).bind(username).first();
        if (existing) return json({ ok: false, error: "username taken" }, 409);
        const hash = await hashPassword(password);
        await env.DB.prepare(
          `INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?, ?, 0, ?)`
        ).bind(username, hash, Date.now()).run();
        const user = await env.DB.prepare(
          `SELECT id, username, is_admin FROM users WHERE username = ?`
        ).bind(username).first();
        const token = randomHex(32);
        const now = Date.now();
        await env.DB.prepare(
          `INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`
        ).bind(token, user.id, now, now + 1000 * 60 * 60 * 24 * 30).run();
        return json({ ok: true, token, user: { id: user.id, username: user.username, is_admin: !!user.is_admin } });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- LOGIN ----------
    if (path === "/api/auth/login" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { username, password } = await request.json();
        if (!username || !password) return json({ ok: false, error: "missing" }, 400);
        const user = await env.DB.prepare(
          `SELECT id, username, password_hash, is_admin FROM users WHERE username = ?`
        ).bind(username).first();
        if (!user) return json({ ok: false, error: "invalid credentials" }, 401);
        const okPw = await verifyPassword(password, user.password_hash);
        if (!okPw) return json({ ok: false, error: "invalid credentials" }, 401);
        const token = randomHex(32);
        const now = Date.now();
        await env.DB.prepare(
          `INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`
        ).bind(token, user.id, now, now + 1000 * 60 * 60 * 24 * 30).run();
        return json({ ok: true, token, user: { id: user.id, username: user.username, is_admin: !!user.is_admin } });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- LOGOUT ----------
    if (path === "/api/auth/logout" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const token = bearer(request);
        if (token) await env.DB.prepare(`DELETE FROM sessions WHERE token = ?`).bind(token).run();
        return json({ ok: true });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- ME ----------
    if (path === "/api/auth/me" && method === "GET") {
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      return json({
        ok: true,
        user: { id: u.id, username: u.username, is_admin: !!u.is_admin },
        demo_lpg: !!u.demo_lpg,
      });
    }

    // ---------- DEVICE REGISTER ----------
    if (path === "/api/device/register" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { device_id, project, ip } = await request.json();
        if (!device_id || !project) return json({ ok: false, error: "missing fields" }, 400);
        const now = Date.now();
        let row = await env.DB.prepare(`SELECT * FROM devices WHERE device_id = ?`).bind(device_id).first();
        if (!row) {
          const code = generatePairCode();
          const token = randomHex(24);
          await env.DB.prepare(
            `INSERT INTO devices (device_id, project, pair_code, claimed, device_token, ip_address, last_seen, created_at)
             VALUES (?, ?, ?, 0, ?, ?, ?, ?)`
          ).bind(device_id, project, code, token, ip || "", now, now).run();
          return json({ ok: true, pair_code: code, claimed: false, device_token: token });
        }
        await env.DB.prepare(
          `UPDATE devices SET ip_address = ?, last_seen = ? WHERE id = ?`
        ).bind(ip || row.ip_address, now, row.id).run();
        return json({ ok: true, pair_code: row.pair_code, claimed: !!row.claimed, device_token: row.device_token });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- DEVICE CLAIM ----------
    if (path === "/api/device/claim" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const { pair_code } = await request.json();
        if (!pair_code) return json({ ok: false, error: "missing pair_code" }, 400);
        const row = await env.DB.prepare(
          `SELECT id, claimed FROM devices WHERE pair_code = ?`
        ).bind(pair_code.toUpperCase()).first();
        if (!row) return json({ ok: false, error: "invalid pair code" }, 404);
        if (row.claimed) return json({ ok: false, error: "already claimed" }, 409);
        await env.DB.prepare(
          `UPDATE devices SET claimed = 1, owner_id = ?, last_seen = ? WHERE id = ?`
        ).bind(u.id, Date.now(), row.id).run();
        return json({ ok: true });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- DEVICES LIST ----------
    if (path === "/api/devices" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        let rows;
        if (u.is_admin) {
          const r = await env.DB.prepare(
            `SELECT d.id, d.device_id, d.project, d.claimed, d.ip_address, d.last_seen,
                    d.created_at, d.lat, d.lon, u.username AS owner
             FROM devices d LEFT JOIN users u ON d.owner_id = u.id ORDER BY d.id DESC`
          ).all();
          rows = r.results || [];
        } else {
          const r = await env.DB.prepare(
            `SELECT id, device_id, project, claimed, ip_address, last_seen, created_at, lat, lon
             FROM devices WHERE owner_id = ? ORDER BY id DESC`
          ).bind(u.id).all();
          rows = r.results || [];
        }
        return json({ ok: true, devices: rows });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- REVERSE GEOCODE ----------
    if (path === "/api/reverse-geocode" && method === "GET") {
      const lat = url.searchParams.get("lat");
      const lon = url.searchParams.get("lon");
      if (!lat || !lon) return json({ ok: false, error: "missing lat/lon" }, 400);
      try {
        const r = await fetch(
          "https://api.bigdatacloud.net/data/reverse-geocode-client?latitude=" +
          encodeURIComponent(lat) + "&longitude=" + encodeURIComponent(lon) +
          "&localityLanguage=en"
        );
        if (!r.ok) return json({ ok: false, error: "geocode failed" }, 502);
        const g = await r.json();
        return json({
          ok: true,
          country: g.countryName || "",
          country_code: g.countryCode || "",
          state: g.principalSubdivision || "",
          city: g.city || g.locality || "",
          lat: Number(lat),
          lon: Number(lon),
        });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- DEMO ----------
    if (path === "/api/demo" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const { on } = await request.json();
        const v = on ? 1 : 0;
        if (!u.is_admin) {
          const owned = await env.DB.prepare(
            `SELECT COUNT(*) AS c FROM devices WHERE owner_id = ? AND project = 'lpg'`
          ).bind(u.id).first();
          if (!owned || owned.c === 0) return json({ ok: false, error: "no lpg device owned" }, 403);
        }
        await env.DB.prepare(`UPDATE users SET demo_lpg = ? WHERE id = ?`).bind(v, u.id).run();
        const ts = Date.now();
        await env.DB.prepare(
          `INSERT INTO commands (project, gas_cut, updated_at) VALUES ('lpg', ?, ?)
           ON CONFLICT(project) DO UPDATE SET gas_cut = ?, updated_at = ?`
        ).bind(v, ts, v, ts).run();
        return json({ ok: true, demo_lpg: v, gas_cut: v });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- REPORT ----------
    if (path === "/api/report" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const d = await request.json();
        const project = (d.project || "areca").toLowerCase();
        const ts = Date.now();

        if (project === "lpg") {
          const alarm = Number(d.alarm) || 0;
          await env.DB.prepare(
            `INSERT INTO lpg_readings
             (mq5, mq7, red_led, green_led, buzzer, fan, alarm, temp, hum, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(
            Number(d.mq5) || 0, Number(d.mq7) || 0, Number(d.red_led) || 0,
            Number(d.green_led) || 0, Number(d.buzzer) || 0, Number(d.fan) || 0,
            alarm, Number(d.temp) || 0, Number(d.hum) || 0, ts
          ).run();

          if (d.device_id) {
            await env.DB.prepare(
              `UPDATE devices SET last_seen = ?, ip_address = ? WHERE device_id = ?`
            ).bind(ts, d.ip || "", d.device_id).run();
            if (d.lat && d.lon) {
              await env.DB.prepare(
                `UPDATE devices SET lat = ?, lon = ? WHERE device_id = ?`
              ).bind(Number(d.lat), Number(d.lon), d.device_id).run();
            }
          }
          const cmd = await env.DB.prepare(`SELECT gas_cut FROM commands WHERE project = 'lpg'`).first();
          return json({ ok: true, project: "lpg", ts, gas_cut: cmd ? Number(cmd.gas_cut) : 0 });
        }

        await env.DB.prepare(
          `INSERT INTO readings (s1, s2, s3, ldr, rain, temp, hum, ts, project)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          Number(d.s1) || 0, Number(d.s2) || 0, Number(d.s3) || 0,
          Number(d.ldr) || 0, Number(d.rain) || 0, Number(d.temp) || 0,
          Number(d.hum) || 0, ts, "areca"
        ).run();

        if (d.device_id) {
          await env.DB.prepare(
            `UPDATE devices SET last_seen = ?, ip_address = ? WHERE device_id = ?`
          ).bind(ts, d.ip || "", d.device_id).run();
          if (d.lat && d.lon) {
            await env.DB.prepare(
              `UPDATE devices SET lat = ?, lon = ? WHERE device_id = ?`
            ).bind(Number(d.lat), Number(d.lon), d.device_id).run();
          }
        }
        const cmd = await env.DB.prepare(`SELECT pump FROM commands WHERE project = 'areca'`).first();
        return json({ ok: true, project: "areca", ts, pump: cmd ? cmd.pump : 0 });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- LATEST ----------
    if (path === "/api/latest" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();
      try {
        if (project === "lpg") {
          const cmd = await env.DB.prepare(`SELECT gas_cut FROM commands WHERE project = 'lpg'`).first();
          const gas_cut = cmd ? Number(cmd.gas_cut) : 0;

          const u = await currentUser(request, env);
          if (u && u.demo_lpg) {
            return json({
              mq5: 920, mq7: 880, red_led: 1, green_led: 0, buzzer: 1, fan: 1, alarm: 1,
              temp: 41.5, hum: 22.0, ts: Date.now(), gas_cut, demo: 1,
            });
          }
          const row = await env.DB.prepare(
            `SELECT mq5, mq7, red_led, green_led, buzzer, fan, alarm, temp, hum, ts
             FROM lpg_readings ORDER BY id DESC LIMIT 1`
          ).first();
          return json({
            ...(row || { mq5: 0, mq7: 0, red_led: 0, green_led: 0, buzzer: 0, fan: 0, alarm: 0, temp: 0, hum: 0, ts: 0 }),
            gas_cut, demo: 0,
          });
        }

        const row = await env.DB.prepare(
          `SELECT s1, s2, s3, ldr, rain, temp, hum, ts
           FROM readings WHERE project = 'areca' OR project IS NULL
           ORDER BY id DESC LIMIT 1`
        ).first();
        const cmd = await env.DB.prepare(`SELECT pump FROM commands WHERE project = 'areca'`).first();
        return json({
          ...(row || { s1: 0, s2: 0, s3: 0, ldr: 0, rain: 0, temp: 0, hum: 0, ts: 0 }),
          pump: cmd ? Number(cmd.pump) : 0,
        });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- HISTORY ----------
    if (path === "/api/history" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();
      try {
        if (project === "lpg") {
          const { results } = await env.DB.prepare(
            `SELECT mq5, mq7, alarm, temp, hum, ts FROM lpg_readings ORDER BY id DESC LIMIT 30`
          ).all();
          return json((results || []).reverse());
        }
        const { results } = await env.DB.prepare(
          `SELECT s1, s2, s3, ldr, rain, temp, hum, ts
           FROM readings WHERE project = 'areca' OR project IS NULL
           ORDER BY id DESC LIMIT 30`
        ).all();
        return json((results || []).reverse());
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- GAS CUT ----------
    if (path === "/api/gas-cut" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const { cut } = await request.json();
        const v = Number(cut) ? 1 : 0;
        const ts = Date.now();
        await env.DB.prepare(
          `INSERT INTO commands (project, gas_cut, updated_at) VALUES ('lpg', ?, ?)
           ON CONFLICT(project) DO UPDATE SET gas_cut = ?, updated_at = ?`
        ).bind(v, ts, v, ts).run();
        return json({ ok: true, gas_cut: v });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- PUMP ----------
    if (path === "/api/pump" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const { pump } = await request.json();
        const v = Number(pump) ? 1 : 0;
        const ts = Date.now();
        await env.DB.prepare(
          `INSERT INTO commands (project, pump, updated_at) VALUES ('areca', ?, ?)
           ON CONFLICT(project) DO UPDATE SET pump = ?, updated_at = ?`
        ).bind(v, ts, v, ts).run();
        return json({ ok: true, pump: v });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    if (path === "/" || path === "/dashboard") {
      return new Response(DASHBOARD_HTML, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }

    return new Response("Not found", { status: 404 });
  },
};

// ============================================================
// Helpers
// ============================================================
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*" },
  });
}
function randomHex(bytes) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return [...arr].map(b => b.toString(16).padStart(2, "0")).join("");
}
function generatePairCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let out = "";
  const arr = new Uint8Array(6);
  crypto.getRandomValues(arr);
  for (let i = 0; i < 6; i++) out += alphabet[arr[i] % alphabet.length];
  return out;
}
async function pbkdf2(password, saltHex, iterations, keyLen) {
  const enc = new TextEncoder();
  const pwKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const salt = hexToBytes(saltHex);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, pwKey, keyLen * 8);
  return bytesToHex(new Uint8Array(bits));
}
async function hashPassword(password) {
  const salt = randomHex(16);
  const iterations = 100000;
  const hash = await pbkdf2(password, salt, iterations, 32);
  return "pbkdf2$" + iterations + "$" + salt + "$" + hash;
}
async function verifyPassword(password, stored) {
  try {
    const parts = stored.split("$");
    if (parts.length !== 4) return false;
    const iterations = Number(parts[1]);
    const hash = await pbkdf2(password, parts[2], iterations, 32);
    return timingSafeEqual(hash, parts[3]);
  } catch { return false; }
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function bytesToHex(bytes) { return [...bytes].map(b => b.toString(16).padStart(2, "0")).join(""); }
function bearer(request) {
  const h = request.headers.get("Authorization") || "";
  return h.startsWith("Bearer ") ? h.slice(7) : null;
}
async function currentUser(request, env) {
  const token = bearer(request);
  if (!token || !env.DB) return null;
  const row = await env.DB.prepare(
    `SELECT s.user_id, s.expires_at, u.username, u.is_admin, u.demo_lpg
     FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.token = ?`
  ).bind(token).first();
  if (!row || row.expires_at < Date.now()) return null;
  return { id: row.user_id, username: row.username, is_admin: !!row.is_admin, demo_lpg: !!row.demo_lpg };
}

// ============================================================
// DASHBOARD_HTML — Gemini CSS/HTML + rewritten script (real API)
// ============================================================
const DASHBOARD_HTML = [
  '<!DOCTYPE html>',
  '<html lang="en">',
  '<head>',
  '<meta charset="utf-8">',
  '<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">',
  '<title>IoT Command Center</title>',
  '<link rel="preconnect" href="https://fonts.googleapis.com">',
  '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>',
  '<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">',
  '<style>',
  ':root { --bg:#0b1120; --card:rgba(30,41,59,0.62); --card-solid:#1e293b; --border:rgba(148,163,184,0.14); --border-bright:rgba(148,163,184,0.28); --text:#f1f5f9; --muted:#94a3b8; --accent:#22d3ee; --accent-glow:rgba(34,211,238,0.18); --good:#34d399; --good-glow:rgba(52,211,153,0.16); --warn:#fbbf24; --warn-glow:rgba(251,191,36,0.16); --bad:#f87171; --bad-glow:rgba(248,113,113,0.18); --orange:#fb923c; --orange-glow:rgba(251,146,60,0.16); --radius:18px; --radius-sm:12px; }',
  '* { box-sizing:border-box; margin:0; padding:0; }',
  'body { font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); background-image:radial-gradient(ellipse 80% 50% at 10% -10%,rgba(34,211,238,0.12),transparent 60%),radial-gradient(ellipse 60% 45% at 92% 10%,rgba(52,211,153,0.09),transparent 55%),radial-gradient(ellipse 50% 40% at 50% 105%,rgba(251,146,60,0.06),transparent 60%); background-attachment:fixed; color:var(--text); min-height:100vh; line-height:1.5; -webkit-font-smoothing:antialiased; }',
  '.hidden { display:none !important; }',
  '.mono { font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,monospace; }',
  '.glass { background:var(--card); backdrop-filter:blur(18px); -webkit-backdrop-filter:blur(18px); border:1px solid var(--border); box-shadow:0 12px 36px -12px rgba(2,6,23,0.65),inset 0 1px 0 rgba(255,255,255,0.05); border-radius:var(--radius); transition:border-color 0.25s ease,transform 0.25s ease,background 0.25s ease,box-shadow 0.25s ease; }',
  '.glass:hover { border-color:var(--border-bright); }',
  'button { font-family:inherit; font-size:0.875rem; font-weight:600; color:var(--text); background:rgba(51,65,85,0.55); border:1px solid var(--border); border-radius:var(--radius-sm); padding:0.62rem 1.05rem; cursor:pointer; transition:all 0.2s cubic-bezier(0.22,1,0.36,1); display:inline-flex; align-items:center; justify-content:center; gap:0.45rem; white-space:nowrap; }',
  'button:hover { background:rgba(71,85,105,0.72); border-color:var(--border-bright); transform:translateY(-1px); }',
  'button:active { transform:translateY(0) scale(0.98); }',
  '.btn-primary { background:linear-gradient(135deg,#22d3ee 0%,#06b6d4 100%); color:#0b1120; border-color:rgba(34,211,238,0.5); box-shadow:0 4px 18px rgba(34,211,238,0.28); }',
  '.btn-primary:hover { background:linear-gradient(135deg,#67e8f9 0%,#22d3ee 100%); box-shadow:0 6px 24px rgba(34,211,238,0.4); }',
  '.btn-good { background:rgba(52,211,153,0.16); color:var(--good); border-color:rgba(52,211,153,0.38); }',
  '.btn-good:hover { background:rgba(52,211,153,0.26); box-shadow:0 4px 18px var(--good-glow); }',
  '.btn-bad { background:rgba(248,113,113,0.16); color:var(--bad); border-color:rgba(248,113,113,0.38); }',
  '.btn-bad:hover { background:rgba(248,113,113,0.26); box-shadow:0 4px 18px var(--bad-glow); }',
  '.btn-warn { background:rgba(251,191,36,0.16); color:var(--warn); border-color:rgba(251,191,36,0.38); }',
  '.btn-warn:hover { background:rgba(251,191,36,0.26); }',
  '.btn-ghost { background:transparent; border-color:transparent; color:var(--muted); }',
  '.btn-ghost:hover { background:rgba(148,163,184,0.1); color:var(--text); border-color:var(--border); }',
  'input { width:100%; font-family:inherit; font-size:0.92rem; color:var(--text); background:rgba(15,23,42,0.72); border:1px solid var(--border); border-radius:var(--radius-sm); padding:0.75rem 0.95rem; outline:none; transition:border-color 0.2s ease,box-shadow 0.2s ease; }',
  'input:focus { border-color:var(--accent); box-shadow:0 0 0 3px var(--accent-glow); }',
  'input::placeholder { color:#64748b; }',
  '#authPanel { min-height:100vh; display:flex; align-items:center; justify-content:center; padding:1.5rem; }',
  '.auth-card { width:100%; max-width:420px; padding:2rem; }',
  '.auth-brand { text-align:center; margin-bottom:1.6rem; }',
  '.auth-logo { width:48px; height:48px; margin:0 auto 0.85rem; border-radius:14px; background:linear-gradient(135deg,rgba(34,211,238,0.25),rgba(52,211,153,0.2)); border:1px solid rgba(34,211,238,0.35); display:flex; align-items:center; justify-content:center; font-size:1.35rem; }',
  '.auth-brand h1 { font-size:1.35rem; font-weight:700; letter-spacing:-0.02em; }',
  '.auth-brand p { color:var(--muted); font-size:0.875rem; margin-top:0.25rem; }',
  '.auth-tabs { display:grid; grid-template-columns:1fr 1fr; gap:0.35rem; background:rgba(15,23,42,0.7); padding:0.3rem; border-radius:12px; border:1px solid var(--border); margin-bottom:1.25rem; }',
  '.auth-tabs button { background:transparent; border:none; color:var(--muted); padding:0.5rem; font-size:0.85rem; }',
  '.auth-tabs button.active { background:rgba(34,211,238,0.16); color:var(--accent); box-shadow:inset 0 0 0 1px rgba(34,211,238,0.3); }',
  '.auth-fields { display:flex; flex-direction:column; gap:0.85rem; margin-bottom:1.2rem; }',
  '.field-label { display:block; font-size:0.78rem; font-weight:600; color:var(--muted); margin-bottom:0.35rem; text-transform:uppercase; letter-spacing:0.05em; }',
  '#appShell { max-width:1240px; margin:0 auto; padding:1.25rem 1.25rem 3rem; }',
  '.topbar { display:flex; align-items:center; justify-content:space-between; gap:1rem; padding:0.85rem 1.15rem; margin-bottom:1.35rem; flex-wrap:wrap; }',
  '.topbar-left { display:flex; align-items:center; gap:0.85rem; min-width:0; }',
  '.title-wrap h1 { font-size:1.15rem; font-weight:700; letter-spacing:-0.02em; line-height:1.2; }',
  '.status-line { display:flex; align-items:center; gap:0.45rem; font-size:0.78rem; color:var(--muted); margin-top:0.15rem; }',
  '#dot { width:9px; height:9px; border-radius:50%; background:var(--muted); box-shadow:0 0 0 3px rgba(148,163,184,0.18); transition:background 0.3s ease,box-shadow 0.3s ease; flex-shrink:0; }',
  '#dot.online { background:var(--good); box-shadow:0 0 10px var(--good),0 0 0 3px rgba(52,211,153,0.2); }',
  '#dot.offline { background:var(--bad); box-shadow:0 0 10px var(--bad),0 0 0 3px rgba(248,113,113,0.2); }',
  '.topbar-actions { display:flex; align-items:center; gap:0.5rem; flex-wrap:wrap; }',
  '.banner { padding:1.25rem 1.4rem; margin-bottom:1.25rem; display:flex; align-items:center; justify-content:space-between; gap:1rem; flex-wrap:wrap; border-left:4px solid var(--accent); background:linear-gradient(100deg,rgba(34,211,238,0.1),var(--card) 55%); }',
  '.banner.good { border-left-color:var(--good); background:linear-gradient(100deg,rgba(52,211,153,0.12),var(--card) 55%); }',
  '.banner.warn { border-left-color:var(--warn); background:linear-gradient(100deg,rgba(251,191,36,0.12),var(--card) 55%); }',
  '.banner.bad { border-left-color:var(--bad); background:linear-gradient(100deg,rgba(248,113,113,0.16),var(--card) 55%); }',
  '.banner.orange { border-left-color:var(--orange); background:linear-gradient(100deg,rgba(251,146,60,0.14),var(--card) 55%); }',
  '.banner-title { font-size:1.12rem; font-weight:700; letter-spacing:-0.015em; }',
  '.banner-sub { font-size:0.85rem; color:var(--muted); margin-top:0.2rem; }',
  '.pills { display:flex; flex-wrap:wrap; gap:0.45rem; }',
  '.pill { font-size:0.74rem; font-weight:600; padding:0.34rem 0.72rem; border-radius:999px; background:rgba(15,23,42,0.65); border:1px solid var(--border); color:var(--muted); letter-spacing:0.02em; transition:all 0.25s ease; }',
  '.pill.on,.pill.good { color:var(--good); border-color:rgba(52,211,153,0.4); background:rgba(52,211,153,0.12); }',
  '.pill.warn { color:var(--warn); border-color:rgba(251,191,36,0.4); background:rgba(251,191,36,0.12); }',
  '.pill.bad { color:var(--bad); border-color:rgba(248,113,113,0.45); background:rgba(248,113,113,0.14); }',
  '.pill.orange { color:var(--orange); border-color:rgba(251,146,60,0.45); background:rgba(251,146,60,0.14); }',
  '.pill.accent { color:var(--accent); border-color:rgba(34,211,238,0.4); background:rgba(34,211,238,0.12); }',
  '.grid { display:grid; gap:1rem; margin-bottom:1rem; }',
  '.grid-3 { grid-template-columns:repeat(3,minmax(0,1fr)); }',
  '.grid-2 { grid-template-columns:repeat(2,minmax(0,1fr)); }',
  '.grid-4 { grid-template-columns:repeat(4,minmax(0,1fr)); }',
  '.card { padding:1.2rem; }',
  '.card-head { display:flex; align-items:center; justify-content:space-between; margin-bottom:0.7rem; gap:0.5rem; }',
  '.card-label { font-size:0.78rem; font-weight:600; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; }',
  '.card-val { font-size:1.9rem; font-weight:700; letter-spacing:-0.03em; line-height:1.15; }',
  '.card-sub { font-size:0.8rem; color:var(--muted); margin-top:0.35rem; }',
  '.bar-track { width:100%; height:9px; border-radius:999px; background:rgba(15,23,42,0.85); border:1px solid rgba(148,163,184,0.1); overflow:hidden; margin-top:0.7rem; }',
  '.bar-fill { height:100%; width:0%; border-radius:999px; background:linear-gradient(90deg,var(--accent),var(--good)); transition:width 0.55s cubic-bezier(0.22,1,0.36,1),background 0.35s ease; }',
  '.bar-fill.risk { background:linear-gradient(90deg,var(--good),var(--warn),var(--orange),var(--bad)); }',
  '.bar-fill.warn { background:linear-gradient(90deg,var(--warn),var(--orange)); }',
  '.bar-fill.bad { background:linear-gradient(90deg,var(--orange),var(--bad)); }',
  '.risk-row { display:flex; align-items:baseline; justify-content:space-between; gap:1rem; flex-wrap:wrap; }',
  '.risk-pct { font-size:2.3rem; font-weight:700; letter-spacing:-0.03em; }',
  '.env-warn { font-size:0.82rem; color:var(--warn); margin-top:0.65rem; min-height:1.2em; }',
  '.ctrl-row { display:flex; align-items:center; gap:0.65rem; flex-wrap:wrap; margin-top:0.85rem; }',
  '.chart-card { padding:1.25rem; }',
  '.chart-wrap { position:relative; width:100%; height:250px; margin-top:0.6rem; }',
  'canvas { width:100%; height:100%; display:block; border-radius:10px; }',
  '#devicesPanel { margin-top:1.25rem; padding:1.25rem; }',
  '.table-wrap { width:100%; overflow-x:auto; margin-top:0.75rem; }',
  'table { width:100%; border-collapse:collapse; font-size:0.86rem; min-width:520px; }',
  'th { text-align:left; font-size:0.72rem; font-weight:600; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; padding:0.65rem 0.75rem; border-bottom:1px solid var(--border); }',
  'td { padding:0.78rem 0.75rem; border-bottom:1px solid rgba(148,163,184,0.08); }',
  'tr:last-child td { border-bottom:none; }',
  'tr:hover td { background:rgba(148,163,184,0.04); }',
  '.modal-backdrop { position:fixed; inset:0; background:rgba(2,6,23,0.78); backdrop-filter:blur(10px); -webkit-backdrop-filter:blur(10px); display:flex; align-items:center; justify-content:center; padding:1.25rem; z-index:100; }',
  '.modal-card { width:100%; max-width:540px; padding:1.8rem; }',
  '.modal-card h2 { font-size:1.25rem; font-weight:700; letter-spacing:-0.02em; }',
  '.modal-card p { font-size:0.875rem; color:var(--muted); margin-top:0.3rem; }',
  '.project-grid { display:grid; grid-template-columns:1fr 1fr; gap:0.9rem; margin-top:1.35rem; }',
  '.project-opt { text-align:left; flex-direction:column; align-items:flex-start; padding:1.2rem; border-radius:14px; background:rgba(15,23,42,0.65); border:1px solid var(--border); white-space:normal; }',
  '.project-opt:hover { border-color:var(--accent); background:rgba(34,211,238,0.08); transform:translateY(-2px); }',
  '.project-opt strong { font-size:0.98rem; color:var(--text); }',
  '.project-opt span { font-size:0.78rem; color:var(--muted); font-weight:400; margin-top:0.25rem; }',
  '@media (max-width:900px) { .grid-4 { grid-template-columns:repeat(2,minmax(0,1fr)); } .grid-3 { grid-template-columns:repeat(2,minmax(0,1fr)); } }',
  '@media (max-width:640px) { #appShell { padding:0.85rem 0.85rem 2.5rem; } .topbar { padding:0.8rem 0.9rem; } .topbar-actions { width:100%; justify-content:flex-start; } .topbar-actions button { flex:1 1 auto; font-size:0.8rem; padding:0.52rem 0.7rem; } .grid-4,.grid-3,.grid-2,.project-grid { grid-template-columns:1fr; } .banner { padding:1rem 1.05rem; } .card { padding:1rem; } .card-val { font-size:1.65rem; } .risk-pct { font-size:1.9rem; } .chart-wrap { height:210px; } }',
  '</style>',
  '</head>',
  '<body>',

  '<div id="selectorModal" class="modal-backdrop hidden">',
  '  <div class="modal-card glass">',
  '    <h2>Select Project</h2>',
  '    <p>Choose which IoT workspace you want to monitor and control.</p>',
  '    <div class="project-grid">',
  '      <button type="button" class="project-opt" data-project="areca">',
  '        <strong>Areca Smart Irrigation</strong>',
  '        <span>Multi-depth soil moisture, rain, daylight &amp; pump control</span>',
  '      </button>',
  '      <button type="button" class="project-opt" data-project="lpg">',
  '        <strong>LPG Safety Monitor</strong>',
  '        <span>MQ5/MQ7 gas sensors, risk scoring, exhaust &amp; shutoff valve</span>',
  '      </button>',
  '    </div>',
  '  </div>',
  '</div>',

  '<div id="pairModal" class="modal-backdrop hidden">',
  '  <div class="modal-card glass">',
  '    <h2>Pair New Device</h2>',
  '    <p>Enter the 6-character pairing code displayed on your hardware node.</p>',
  '    <div style="margin-top:1.2rem;">',
  '      <label class="field-label" for="pairCode">Pairing Code</label>',
  '      <input id="pairCode" class="mono" type="text" placeholder="e.g. A1B2C3" autocomplete="off">',
  '    </div>',
  '    <div class="ctrl-row" style="justify-content:flex-end;margin-top:1.25rem;">',
  '      <button type="button" id="pairCancel" class="btn-ghost">Cancel</button>',
  '      <button type="button" id="pairBtn" class="btn-primary">Pair Device</button>',
  '    </div>',
  '  </div>',
  '</div>',

  '<div id="authPanel">',
  '  <div class="auth-card glass">',
  '    <div class="auth-brand">',
  '      <div class="auth-logo">&#9673;</div>',
  '      <h1>ArecaNet / GasGuard</h1>',
  '      <p>Sign in to monitor your connected field &amp; safety nodes</p>',
  '    </div>',
  '    <div class="auth-tabs">',
  '      <button type="button" id="tabLogin" class="active">Sign In</button>',
  '      <button type="button" id="tabSignup">Create Account</button>',
  '    </div>',
  '    <div class="auth-fields">',
  '      <div>',
  '        <label class="field-label" for="u">Username</label>',
  '        <input id="u" type="text" placeholder="Enter username" autocomplete="username">',
  '      </div>',
  '      <div>',
  '        <label class="field-label" for="p">Password</label>',
  '        <input id="p" type="password" placeholder="Enter password" autocomplete="current-password">',
  '      </div>',
  '    </div>',
  '    <button type="button" id="authSubmit" class="btn-primary" style="width:100%;">Continue</button>',
  '  </div>',
  '</div>',

  '<div id="appShell" class="hidden">',
  '  <header class="topbar glass">',
  '    <div class="topbar-left">',
  '      <div id="dot"></div>',
  '      <div class="title-wrap">',
  '        <h1 id="title">Dashboard</h1>',
  '        <div class="status-line"><span id="statusText">Connecting...</span></div>',
  '      </div>',
  '    </div>',
  '    <div class="topbar-actions">',
  '      <button type="button" id="demoBtn" class="btn-warn">Demo: Off</button>',
  '      <button type="button" id="addDeviceBtn">+ Add Device</button>',
  '      <button type="button" id="devicesBtn">Devices</button>',
  '      <button type="button" id="switchBtn">Switch</button>',
  '      <button type="button" id="logoutBtn" class="btn-ghost">Logout</button>',
  '    </div>',
  '  </header>',

  '  <section id="arecaView" class="hidden">',
  '    <div id="arecaBanner" class="banner glass">',
  '      <div>',
  '        <div id="arecaTitle" class="banner-title">Areca Irrigation Status</div>',
  '        <div id="arecaSub" class="banner-sub">Waiting for sensor telemetry...</div>',
  '      </div>',
  '      <div class="pills">',
  '        <span id="pillDaylight" class="pill">Daylight</span>',
  '        <span id="pillRain" class="pill">Rain</span>',
  '        <span id="pillDry" class="pill">Soil</span>',
  '        <span id="pillPump" class="pill">Pump</span>',
  '      </div>',
  '    </div>',
  '    <div class="grid grid-3">',
  '      <div class="card glass">',
  '        <div class="card-head"><span class="card-label">Soil Depth 15 cm</span><span class="pill accent">Top</span></div>',
  '        <div id="d15v" class="card-val mono">--%</div>',
  '        <div class="bar-track"><div id="d15" class="bar-fill"></div></div>',
  '      </div>',
  '      <div class="card glass">',
  '        <div class="card-head"><span class="card-label">Soil Depth 30 cm</span><span class="pill accent">Mid</span></div>',
  '        <div id="d30v" class="card-val mono">--%</div>',
  '        <div class="bar-track"><div id="d30" class="bar-fill"></div></div>',
  '      </div>',
  '      <div class="card glass">',
  '        <div class="card-head"><span class="card-label">Soil Depth 45 cm</span><span class="pill accent">Root</span></div>',
  '        <div id="d45v" class="card-val mono">--%</div>',
  '        <div class="bar-track"><div id="d45" class="bar-fill"></div></div>',
  '      </div>',
  '    </div>',
  '    <div class="grid grid-4">',
  '      <div class="card glass"><div class="card-label">Temperature</div><div id="temp" class="card-val mono" style="margin-top:0.4rem;">-- °C</div></div>',
  '      <div class="card glass"><div class="card-label">Humidity</div><div id="hum" class="card-val mono" style="margin-top:0.4rem;">-- %</div></div>',
  '      <div class="card glass"><div class="card-label">Ambient Light (LDR)</div><div id="ldr" class="card-val mono" style="margin-top:0.4rem;">--</div><div class="bar-track"><div id="ldrbar" class="bar-fill"></div></div></div>',
  '      <div class="card glass"><div class="card-label">Rain Intensity</div><div id="rain" class="card-val mono" style="margin-top:0.4rem;">--</div><div class="bar-track"><div id="rainbar" class="bar-fill"></div></div></div>',
  '    </div>',
  '    <div class="grid grid-2">',
  '      <div class="card glass">',
  '        <div class="card-label">Irrigation Pump Control</div>',
  '        <div class="card-sub">Manual override commands are sent immediately to the field controller.</div>',
  '        <div class="ctrl-row">',
  '          <button type="button" id="pumpOnBtn" class="btn-good">Turn Pump ON</button>',
  '          <button type="button" id="pumpOffBtn" class="btn-bad">Turn Pump OFF</button>',
  '        </div>',
  '      </div>',
  '      <div class="chart-card glass">',
  '        <div class="card-label">Moisture Trend</div>',
  '        <div class="chart-wrap"><canvas id="arecaChart"></canvas></div>',
  '      </div>',
  '    </div>',
  '  </section>',

  '  <section id="lpgView" class="hidden">',
  '    <div id="safetyBanner" class="banner glass">',
  '      <div>',
  '        <div id="safetyTitle" class="banner-title">LPG Safety Status</div>',
  '        <div id="safetySub" class="banner-sub">Waiting for gas sensor telemetry...</div>',
  '      </div>',
  '      <div class="pills">',
  '        <span id="pillBuzzer" class="pill">Buzzer</span>',
  '        <span id="pillFan" class="pill">Fan</span>',
  '        <span id="pillRed" class="pill">Red LED</span>',
  '        <span id="pillGreen" class="pill">Green LED</span>',
  '      </div>',
  '    </div>',
  '    <div class="card glass" style="margin-bottom:1rem;">',
  '      <div class="risk-row">',
  '        <div>',
  '          <div class="card-label">Overall Hazard Risk</div>',
  '          <div id="riskPct" class="risk-pct mono">0%</div>',
  '        </div>',
  '        <div style="text-align:right;">',
  '          <div class="card-label">Session Peak</div>',
  '          <div id="riskPeak" class="card-val mono" style="font-size:1.3rem;">0%</div>',
  '        </div>',
  '      </div>',
  '      <div class="bar-track" style="height:12px;"><div id="riskFill" class="bar-fill risk"></div></div>',
  '      <div id="envWarn" class="env-warn"></div>',
  '    </div>',
  '    <div class="grid grid-4">',
  '      <div class="card glass"><div class="card-label">MQ-5 (LPG / Gas)</div><div id="mq5" class="card-val mono" style="margin-top:0.4rem;">--</div><div class="bar-track"><div id="mq5bar" class="bar-fill warn"></div></div></div>',
  '      <div class="card glass"><div class="card-label">MQ-7 (CO)</div><div id="mq7" class="card-val mono" style="margin-top:0.4rem;">--</div><div class="bar-track"><div id="mq7bar" class="bar-fill bad"></div></div></div>',
  '      <div class="card glass"><div class="card-label">Temperature</div><div id="lpgTemp" class="card-val mono" style="margin-top:0.4rem;">-- °C</div></div>',
  '      <div class="card glass"><div class="card-label">Humidity</div><div id="lpgHum" class="card-val mono" style="margin-top:0.4rem;">-- %</div></div>',
  '    </div>',
  '    <div class="grid grid-2">',
  '      <div id="valveCard" class="card glass">',
  '        <div class="card-head">',
  '          <div>',
  '            <div class="card-label">Main Gas Valve</div>',
  '            <div id="valveSub" class="card-sub">Monitor and actuate the solenoid shutoff valve.</div>',
  '          </div>',
  '          <span id="valveState" class="pill">--</span>',
  '        </div>',
  '        <div class="ctrl-row">',
  '          <button type="button" id="cutValveBtn" class="btn-bad">Cut Off Valve</button>',
  '          <button type="button" id="openValveBtn" class="btn-good">Open Valve</button>',
  '        </div>',
  '      </div>',
  '      <div class="chart-card glass">',
  '        <div class="card-label">Gas Concentration Trend</div>',
  '        <div class="chart-wrap"><canvas id="lpgChart"></canvas></div>',
  '      </div>',
  '    </div>',
  '  </section>',

  '  <section id="devicesPanel" class="glass hidden">',
  '    <div class="card-head">',
  '      <div>',
  '        <div class="card-label">Paired Hardware</div>',
  '        <div class="card-sub">Active nodes linked to your account</div>',
  '      </div>',
  '    </div>',
  '    <div class="table-wrap">',
  '      <table>',
  '        <thead><tr><th>Device ID</th><th>Project</th><th>IP / Location</th><th>Last Seen</th></tr></thead>',
  '        <tbody id="devicesRows"></tbody>',
  '      </table>',
  '    </div>',
  '  </section>',
  '</div>',

  '<script>',
  '(function () {',
  '  var token = localStorage.getItem("arecanet_token") || "";',
  '  var mode = "login";',
  '  var currentProject = localStorage.getItem("arecanet_project") || "";',
  '  var demoMode = false;',
  '  var riskPeakVal = 0;',
  '  var arecaHist = { s1: [], s2: [], s3: [] };',
  '  var lpgHist = { mq5: [], mq7: [] };',
  '  var $ = function (id) { return document.getElementById(id); };',

  '  function api(path, opts) {',
  '    opts = opts || {};',
  '    opts.headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});',
  '    if (token) opts.headers["Authorization"] = "Bearer " + token;',
  '    return fetch(path, opts).then(function (r) { return r.json(); });',
  '  }',

  '  function timeAgo(ts) {',
  '    if (!ts) return "never";',
  '    var s = Math.max(0, Math.floor((Date.now() - Number(ts)) / 1000));',
  '    if (s < 5) return "just now";',
  '    if (s < 60) return s + "s ago";',
  '    if (s < 3600) return Math.floor(s / 60) + "m ago";',
  '    if (s < 86400) return Math.floor(s / 3600) + "h ago";',
  '    return Math.floor(s / 86400) + "d ago";',
  '  }',

  '  function setPill(el, text, cls) {',
  '    if (!el) return;',
  '    el.textContent = text;',
  '    el.className = "pill" + (cls ? " " + cls : "");',
  '  }',

  '  function syncDemoBtn() {',
  '    var b = $("demoBtn");',
  '    if (!b) return;',
  '    b.textContent = demoMode ? "Demo: ON" : "Demo: Off";',
  '    b.className = demoMode ? "btn-primary" : "btn-warn";',
  '  }',

  '  function applyProject(p) {',
  '    currentProject = p;',
  '    localStorage.setItem("arecanet_project", p);',
  '    $("selectorModal").classList.add("hidden");',
  '    $("arecaView").classList.toggle("hidden", p !== "areca");',
  '    $("lpgView").classList.toggle("hidden", p !== "lpg");',
  '    $("title").textContent = p === "lpg" ? "LPG Safety Monitor" : "Areca Smart Irrigation";',
  '    lastTs = 0;',
  '    poll();',
  '  }',

  '  function drawLineChart(canvasId, seriesList, yMax) {',
  '    var c = $(canvasId);',
  '    if (!c) return;',
  '    var rect = c.getBoundingClientRect();',
  '    var dpr = window.devicePixelRatio || 1;',
  '    c.width = Math.max(100, Math.floor(rect.width * dpr));',
  '    c.height = Math.max(80, Math.floor(rect.height * dpr));',
  '    var ctx = c.getContext("2d");',
  '    ctx.scale(dpr, dpr);',
  '    var w = rect.width || 300;',
  '    var h = rect.height || 200;',
  '    ctx.clearRect(0, 0, w, h);',
  '    var pad = { t: 16, r: 12, b: 22, l: 34 };',
  '    var pw = w - pad.l - pad.r;',
  '    var ph = h - pad.t - pad.b;',
  '    ctx.strokeStyle = "rgba(148,163,184,0.14)";',
  '    ctx.lineWidth = 1;',
  '    ctx.fillStyle = "#94a3b8";',
  '    ctx.font = "11px Inter, sans-serif";',
  '    for (var i = 0; i <= 4; i++) {',
  '      var y = pad.t + (ph * i) / 4;',
  '      ctx.beginPath();',
  '      ctx.moveTo(pad.l, y);',
  '      ctx.lineTo(w - pad.r, y);',
  '      ctx.stroke();',
  '      var val = Math.round(yMax * (1 - i / 4));',
  '      ctx.fillText(String(val), 4, y + 4);',
  '    }',
  '    seriesList.forEach(function (s) {',
  '      var pts = s.data || [];',
  '      if (pts.length < 2) return;',
  '      ctx.beginPath();',
  '      ctx.strokeStyle = s.color;',
  '      ctx.lineWidth = 2.2;',
  '      ctx.lineJoin = "round";',
  '      ctx.lineCap = "round";',
  '      for (var j = 0; j < pts.length; j++) {',
  '        var x = pad.l + (pw * j) / Math.max(1, pts.length - 1);',
  '        var v = Math.min(yMax, Math.max(0, Number(pts[j]) || 0));',
  '        var yy = pad.t + ph * (1 - v / yMax);',
  '        if (j === 0) ctx.moveTo(x, yy);',
  '        else ctx.lineTo(x, yy);',
  '      }',
  '      ctx.stroke();',
  '    });',
  '  }',

  '  function renderAreca(d) {',
  '    var s1p = Math.round((Number(d.s1) || 0) / 1023 * 100);',
  '    var s2p = Math.round((Number(d.s2) || 0) / 1023 * 100);',
  '    var s3p = Math.round((Number(d.s3) || 0) / 1023 * 100);',
  '    $("d15v").textContent = s1p + "%";',
  '    $("d30v").textContent = s2p + "%";',
  '    $("d45v").textContent = s3p + "%";',
  '    $("d15").style.width = s1p + "%";',
  '    $("d30").style.width = s2p + "%";',
  '    $("d45").style.width = s3p + "%";',
  '    $("temp").textContent = (d.temp != null ? Number(d.temp).toFixed(1) : "--") + " °C";',
  '    $("hum").textContent = (d.hum != null ? Math.round(Number(d.hum)) : "--") + " %";',
  '    var ldrp = Math.round((Number(d.ldr) || 0) / 1023 * 100);',
  '    var rainp = Math.round((Number(d.rain) || 0) / 1023 * 100);',
  '    $("ldr").textContent = ldrp + "%";',
  '    $("rain").textContent = rainp + "%";',
  '    $("ldrbar").style.width = ldrp + "%";',
  '    $("rainbar").style.width = rainp + "%";',
  '    var isDay = ldrp > 35;',
  '    var isRain = rainp > 60;',
  '    var deepDry = s3p > 55;',
  '    var pumpOn = Number(d.pump) === 1;',
  '    setPill($("pillDaylight"), isDay ? "Daylight" : "Night", isDay ? "warn" : "");',
  '    setPill($("pillRain"), isRain ? "Raining" : "No Rain", isRain ? "accent" : "");',
  '    setPill($("pillDry"), deepDry ? "Deep Dry" : "Deep Wet", deepDry ? "orange" : "good");',
  '    setPill($("pillPump"), pumpOn ? "Pump ON" : "Pump OFF", pumpOn ? "good" : "");',
  '    var b = $("arecaBanner");',
  '    b.className = "banner glass " + (pumpOn ? "good" : deepDry ? "warn" : "good");',
  '    $("arecaTitle").textContent = pumpOn ? "Irrigation Active" : deepDry ? "Root Zone Drying" : "Optimal Moisture";',
  '    $("arecaSub").textContent = "Updated " + timeAgo(d.ts || Date.now());',
  '    arecaHist.s1.push(s1p); arecaHist.s2.push(s2p); arecaHist.s3.push(s3p);',
  '    if (arecaHist.s1.length > 30) { arecaHist.s1.shift(); arecaHist.s2.shift(); arecaHist.s3.shift(); }',
  '    drawLineChart("arecaChart", [',
  '      { color: "#22d3ee", data: arecaHist.s1 },',
  '      { color: "#34d399", data: arecaHist.s2 },',
  '      { color: "#fb923c", data: arecaHist.s3 }',
  '    ], 100);',
  '  }',

  '  function renderLpgSafety(d) {',
  '    var mq5 = Math.round(Number(d.mq5) || 0);',
  '    var mq7 = Math.round(Number(d.mq7) || 0);',
  '    var peak = Math.max(mq5, mq7);',
  '    var risk = Math.min(100, Math.round(peak / 1023 * 100));',
  '    if (risk > riskPeakVal) riskPeakVal = risk;',
  '    $("mq5").textContent = String(mq5);',
  '    $("mq7").textContent = String(mq7);',
  '    $("mq5bar").style.width = Math.min(100, mq5 / 1023 * 100) + "%";',
  '    $("mq7bar").style.width = Math.min(100, mq7 / 1023 * 100) + "%";',
  '    $("lpgTemp").textContent = (d.temp != null ? Number(d.temp).toFixed(1) : "--") + " °C";',
  '    $("lpgHum").textContent = (d.hum != null ? Math.round(Number(d.hum)) : "--") + " %";',
  '    $("riskPct").textContent = risk + "%";',
  '    $("riskPeak").textContent = riskPeakVal + "%";',
  '    $("riskFill").style.width = risk + "%";',
  '    var lvl = risk >= 70 ? "bad" : risk >= 40 ? "orange" : risk >= 20 ? "warn" : "good";',
  '    $("safetyBanner").className = "banner glass " + lvl;',
  '    $("safetyTitle").textContent = risk >= 70 ? "CRITICAL GAS LEAK" : risk >= 40 ? "Elevated Gas Risk" : "Environment Safe";',
  '    $("safetySub").textContent = "Last telemetry " + timeAgo(d.ts || Date.now());',
  '    $("envWarn").textContent = risk >= 70 ? "Evacuate area and ensure valve is closed." : risk >= 40 ? "Check ventilation and inspect cylinder fittings." : "";',
  '    setPill($("pillBuzzer"), d.buzzer ? "Buzzer ON" : "Buzzer", d.buzzer ? "bad" : "");',
  '    setPill($("pillFan"), d.fan ? "Fan ON" : "Fan", d.fan ? "accent" : "");',
  '    setPill($("pillRed"), d.red_led ? "Red LED" : "Red", d.red_led ? "bad" : "");',
  '    setPill($("pillGreen"), d.green_led ? "Green LED" : "Green", d.green_led ? "good" : "");',
  '    var cut = Number(d.gas_cut) === 1;',
  '    setPill($("valveState"), cut ? "CLOSED" : "OPEN", cut ? "bad" : "good");',
  '    $("valveSub").textContent = cut ? "Supply is isolated." : "Gas supply is active.";',
  '    lpgHist.mq5.push(mq5); lpgHist.mq7.push(mq7);',
  '    if (lpgHist.mq5.length > 30) { lpgHist.mq5.shift(); lpgHist.mq7.shift(); }',
  '    drawLineChart("lpgChart", [',
  '      { color: "#fbbf24", data: lpgHist.mq5 },',
  '      { color: "#f87171", data: lpgHist.mq7 }',
  '    ], 1023);',
  '  }',

  '  function loadDevices() {',
  '    if (!token) return;',
  '    api("/api/devices").then(function (r) {',
  '      if (!r.ok) return;',
  '      var rows = $("devicesRows");',
  '      rows.innerHTML = "";',
  '      var list = r.devices || [];',
  '      if (!list.length) { rows.innerHTML = "<tr><td colspan=\\"4\\" class=\\"mono\\">No devices yet</td></tr>"; return; }',
  '      list.forEach(function (dev) {',
  '        var tr = document.createElement("tr");',
  '        var loc = dev.ip_address || "no IP";',
  '        if (dev.lat && dev.lon) loc += " · " + dev.lat.toFixed(4) + "," + dev.lon.toFixed(4);',
  '        tr.innerHTML = "<td class=\\"mono\\">" + (dev.device_id || "-") + "</td><td>" + (dev.project || "-") + (dev.owner ? " · " + dev.owner : "") + "</td><td class=\\"mono\\">" + loc + "</td><td>" + timeAgo(dev.last_seen) + "</td>";',
  '        rows.appendChild(tr);',
  '      });',
  '    });',
  '  }',

  '  var lastTs = 0;',
  '  var polling = false;',
  '  function poll() {',
  '    if (!token || polling) return;',
  '    if (!currentProject) return;',
  '    polling = true;',
  '    api("/api/latest?project=" + currentProject).then(function (d) {',
  '      if (d.ts && d.ts !== lastTs) {',
  '        lastTs = d.ts;',
  '        $("dot").className = "online";',
  '        $("statusText").textContent = "Live · " + timeAgo(d.ts);',
  '        if (currentProject === "lpg") renderLpgSafety(d);',
  '        else renderAreca(d);',
  '      } else if (!d.ts) {',
  '        $("dot").className = "offline";',
  '        $("statusText").textContent = "Waiting for device signal";',
  '      }',
  '    }).catch(function () {',
  '      $("dot").className = "offline";',
  '      $("statusText").textContent = "Connection error";',
  '    }).finally(function () { polling = false; });',
  '  }',

  '  function refreshMe() {',
  '    if (!token) { $("authPanel").classList.remove("hidden"); $("appShell").classList.add("hidden"); return; }',
  '    api("/api/auth/me").then(function (r) {',
  '      if (!r.ok) { token = ""; localStorage.removeItem("arecanet_token"); $("authPanel").classList.remove("hidden"); $("appShell").classList.add("hidden"); return; }',
  '      demoMode = !!r.demo_lpg;',
  '      syncDemoBtn();',
  '      $("authPanel").classList.add("hidden");',
  '      $("appShell").classList.remove("hidden");',
  '      if (!currentProject) $("selectorModal").classList.remove("hidden");',
  '      else applyProject(currentProject);',
  '      loadDevices();',
  '    });',
  '  }',

  '  $("tabLogin").onclick = function () { mode = "login"; $("tabLogin").classList.add("active"); $("tabSignup").classList.remove("active"); $("authSubmit").textContent = "Continue"; };',
  '  $("tabSignup").onclick = function () { mode = "signup"; $("tabSignup").classList.add("active"); $("tabLogin").classList.remove("active"); $("authSubmit").textContent = "Create Account"; };',
  '  $("authSubmit").onclick = function () {',
  '    var ep = mode === "signup" ? "/api/auth/signup" : "/api/auth/login";',
  '    api(ep, { method: "POST", body: JSON.stringify({ username: $("u").value.trim(), password: $("p").value }) }).then(function (d) {',
  '      if (d.token) { token = d.token; localStorage.setItem("arecanet_token", token); refreshMe(); }',
  '      else alert(d.error || "auth failed");',
  '    });',
  '  };',
  '  $("logoutBtn").onclick = function () { api("/api/auth/logout", { method: "POST" }); token = ""; localStorage.removeItem("arecanet_token"); localStorage.removeItem("arecanet_project"); location.reload(); };',
  '  $("switchBtn").onclick = function () { $("selectorModal").classList.remove("hidden"); };',
  '  $("devicesBtn").onclick = function () { $("devicesPanel").classList.toggle("hidden"); loadDevices(); };',
  '  $("addDeviceBtn").onclick = function () { $("pairModal").classList.remove("hidden"); };',
  '  $("pairCancel").onclick = function () { $("pairModal").classList.add("hidden"); };',
  '  $("pairBtn").onclick = function () {',
  '    api("/api/device/claim", { method: "POST", body: JSON.stringify({ pair_code: $("pairCode").value.trim().toUpperCase() }) }).then(function (r) {',
  '      if (r.ok) { $("pairModal").classList.add("hidden"); $("pairCode").value = ""; loadDevices(); }',
  '      else alert(r.error || "pair failed");',
  '    });',
  '  };',
  '  $("demoBtn").onclick = function () {',
  '    var next = !demoMode;',
  '    api("/api/demo", { method: "POST", body: JSON.stringify({ on: next ? 1 : 0 }) }).then(function (r) {',
  '      if (r.ok) { demoMode = next; syncDemoBtn(); lastTs = 0; poll(); }',
  '      else alert(r.error || "demo failed");',
  '    });',
  '  };',
  '  $("pumpOnBtn").onclick = function () { api("/api/pump", { method: "POST", body: JSON.stringify({ pump: 1 }) }).then(function () { lastTs = 0; poll(); }); };',
  '  $("pumpOffBtn").onclick = function () { api("/api/pump", { method: "POST", body: JSON.stringify({ pump: 0 }) }).then(function () { lastTs = 0; poll(); }); };',
  '  $("cutValveBtn").onclick = function () { api("/api/gas-cut", { method: "POST", body: JSON.stringify({ cut: 1 }) }).then(function () { lastTs = 0; poll(); }); };',
  '  $("openValveBtn").onclick = function () { api("/api/gas-cut", { method: "POST", body: JSON.stringify({ cut: 0 }) }).then(function () { lastTs = 0; poll(); }); };',
  '  document.querySelectorAll("[data-project]").forEach(function (btn) {',
  '    btn.onclick = function () { applyProject(btn.getAttribute("data-project")); };',
  '  });',
  '  refreshMe();',
  '  setInterval(poll, 2000);',
  '})();',
  '</script>',
  '</body>',
  '</html>'
].join('\n');

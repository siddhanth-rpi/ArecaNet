// ============================================================
// ArecaNet / GasGuard Worker — unified + STUN + ping gauge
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

    if (path === "/api/ping" && method === "GET") return json({ ok: true, ts: Date.now() });

    // ---------- ADMIN BOOTSTRAP ----------
    if (path === "/api/admin/setup" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { username, password } = await request.json();
        if (!username || !password) return json({ ok: false, error: "missing fields" }, 400);
        const existing = await env.DB.prepare(`SELECT id FROM users WHERE username = ?`).bind(username).first();
        if (existing) return json({ ok: false, error: "user already exists" }, 409);
        const hash = await hashPassword(password);
        await env.DB.prepare(
          `INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?, ?, 1, ?)`
        ).bind(username, hash, Date.now()).run();
        return json({ ok: true, username, is_admin: 1 });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- AUTH ----------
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
        const user = await env.DB.prepare(`SELECT id, username, is_admin FROM users WHERE username = ?`).bind(username).first();
        const token = randomHex(32);
        const now = Date.now();
        await env.DB.prepare(
          `INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`
        ).bind(token, user.id, now, now + 1000 * 60 * 60 * 24 * 30).run();
        return json({ ok: true, token, user: { id: user.id, username: user.username, is_admin: !!user.is_admin } });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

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

    if (path === "/api/auth/logout" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const token = bearer(request);
        if (token) await env.DB.prepare(`DELETE FROM sessions WHERE token = ?`).bind(token).run();
        return json({ ok: true });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    if (path === "/api/auth/me" && method === "GET") {
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      return json({ ok: true, user: { id: u.id, username: u.username, is_admin: !!u.is_admin }, demo_lpg: !!u.demo_lpg });
    }

    // ---------- DEVICE REGISTER ----------
    if (path === "/api/device/register" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { device_id, project, ip, public_ip, wifi_ssid } = await request.json();
        if (!device_id || !project) return json({ ok: false, error: "missing fields" }, 400);
        const now = Date.now();
        let row = await env.DB.prepare(`SELECT * FROM devices WHERE device_id = ?`).bind(device_id).first();
        if (!row) {
          const code = generatePairCode();
          const token = randomHex(24);
          await env.DB.prepare(
            `INSERT INTO devices (device_id, project, pair_code, claimed, device_token, ip_address, public_ip, wifi_ssid, last_seen, created_at, role, parent_id)
             VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 'parent', '')`
          ).bind(device_id, project, code, token, ip || "", public_ip || "", wifi_ssid || "", now, now).run();
          row = { pair_code: code, claimed: 0, device_token: token, role: 'parent', parent_id: '' };
        } else {
          await env.DB.prepare(
            `UPDATE devices SET ip_address = ?, public_ip = COALESCE(NULLIF(?, ''), public_ip), wifi_ssid = COALESCE(NULLIF(?, ''), wifi_ssid), last_seen = ? WHERE id = ?`
          ).bind(ip || row.ip_address, public_ip || "", wifi_ssid || "", now, row.id).run();
        }
        return json({ ok: true, pair_code: row.pair_code, claimed: !!row.claimed, device_token: row.device_token, role: row.role || "parent", parent_id: row.parent_id || "" });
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
        const row = await env.DB.prepare(`SELECT id, claimed FROM devices WHERE pair_code = ?`).bind(pair_code.toUpperCase()).first();
        if (!row) return json({ ok: false, error: "invalid pair code" }, 404);
        if (row.claimed) return json({ ok: false, error: "already claimed" }, 409);
        await env.DB.prepare(`UPDATE devices SET claimed = 1, owner_id = ?, last_seen = ? WHERE id = ?`).bind(u.id, Date.now(), row.id).run();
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
            `SELECT d.id, d.device_id, d.project, d.claimed, d.ip_address, d.public_ip, d.ping_ms,
                    d.last_seen, d.created_at, d.lat, d.lon, d.role, d.parent_id, d.wifi_ssid, u.username AS owner
             FROM devices d LEFT JOIN users u ON d.owner_id = u.id ORDER BY d.id DESC`
          ).all();
          rows = r.results || [];
        } else {
          const r = await env.DB.prepare(
            `SELECT id, device_id, project, claimed, ip_address, public_ip, ping_ms,
                    last_seen, created_at, lat, lon, role, parent_id, wifi_ssid
             FROM devices WHERE owner_id = ? ORDER BY id DESC`
          ).bind(u.id).all();
          rows = r.results || [];
        }
        return json({ ok: true, devices: rows });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- DEVICE ROLE ----------
    if (path === "/api/device/role" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const { device_id, role, parent_id } = await request.json();
        if (!device_id || !role) return json({ ok: false, error: "missing fields" }, 400);
        if (role !== "parent" && role !== "child") return json({ ok: false, error: "bad role" }, 400);
        const row = await env.DB.prepare(`SELECT id, owner_id FROM devices WHERE device_id = ?`).bind(device_id).first();
        if (!row) return json({ ok: false, error: "device not found" }, 404);
        if (!u.is_admin && row.owner_id !== u.id) return json({ ok: false, error: "forbidden" }, 403);
        await env.DB.prepare(
          `UPDATE devices SET role = ?, parent_id = ?, config_version = config_version + 1 WHERE device_id = ?`
        ).bind(role, role === "child" ? (parent_id || "") : "", device_id).run();
        return json({ ok: true, device_id, role, parent_id: parent_id || "" });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- DEVICE CONFIG ----------
    if (path === "/api/device/config" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const deviceId = url.searchParams.get("device_id") || "";
      if (!deviceId) return json({ ok: false, error: "missing device_id" }, 400);
      try {
        const row = await env.DB.prepare(
          `SELECT device_id, project, role, parent_id, claimed, config_version FROM devices WHERE device_id = ?`
        ).bind(deviceId).first();
        if (!row) return json({ ok: false, error: "not registered" }, 404);
        return json({ ok: true, ...row });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- DEVICE COMMANDS ----------
    if (path === "/api/device/command" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const { device_id, command, args } = await request.json();
        if (!device_id || !command) return json({ ok: false, error: "missing fields" }, 400);
        await env.DB.prepare(
          `INSERT INTO device_commands (device_id, command, args, status, created_at) VALUES (?, ?, ?, 'pending', ?)`
        ).bind(device_id, command, args || "", Date.now()).run();
        return json({ ok: true });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    if (path === "/api/device/commands" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const deviceId = url.searchParams.get("device_id") || "";
      if (!deviceId) return json({ ok: false, error: "missing device_id" }, 400);
      try {
        const { results } = await env.DB.prepare(
          `SELECT id, command, args, created_at FROM device_commands WHERE device_id = ? AND status = 'pending' ORDER BY id ASC LIMIT 5`
        ).bind(deviceId).all();
        return json({ ok: true, commands: results || [] });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    if (path === "/api/device/command-result" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { id, result, status } = await request.json();
        if (!id) return json({ ok: false, error: "missing id" }, 400);
        await env.DB.prepare(
          `UPDATE device_commands SET status = ?, result = ?, executed_at = ? WHERE id = ?`
        ).bind(status || "done", result || "", Date.now(), id).run();
        return json({ ok: true });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    if (path === "/api/device/command-history" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      const deviceId = url.searchParams.get("device_id") || "";
      try {
        const { results } = await env.DB.prepare(
          `SELECT id, command, args, status, result, created_at, executed_at FROM device_commands WHERE device_id = ? ORDER BY id DESC LIMIT 40`
        ).bind(deviceId).all();
        return json({ ok: true, history: results || [] });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- DEVICE LOGS ----------
    if (path === "/api/device/log" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { device_id, line } = await request.json();
        if (!device_id || !line) return json({ ok: false, error: "missing fields" }, 400);
        await env.DB.prepare(
          `INSERT INTO device_logs (device_id, line, ts) VALUES (?, ?, ?)`
        ).bind(device_id, String(line).slice(0, 500), Date.now()).run();
        return json({ ok: true });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    if (path === "/api/device/logs" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      const deviceId = url.searchParams.get("device_id") || "";
      try {
        const { results } = await env.DB.prepare(
          `SELECT id, line, ts FROM device_logs WHERE device_id = ? ORDER BY id DESC LIMIT 100`
        ).bind(deviceId).all();
        return json({ ok: true, logs: (results || []).reverse() });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- CHILDREN ----------
    if (path === "/api/children" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      const parentId = url.searchParams.get("parent_id") || "";
      try {
        const { results } = await env.DB.prepare(
          `SELECT device_id, parent_id, last_seen, ip_address, public_ip, wifi_ssid FROM devices WHERE role = 'child' AND parent_id = ? ORDER BY id DESC`
        ).bind(parentId).all();
        return json({ ok: true, children: results || [] });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    if (path === "/api/child-readings" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      const parentId = url.searchParams.get("parent_id") || "";
      try {
        const { results } = await env.DB.prepare(
          `SELECT c.device_id, c.parent_id, c.s1, c.s2, c.s3, c.ldr, c.rain, c.temp, c.hum, c.ts
           FROM child_readings c WHERE c.parent_id = ?
           AND c.id IN (SELECT MAX(id) FROM child_readings WHERE parent_id = ? GROUP BY device_id)
           ORDER BY c.device_id`
        ).bind(parentId, parentId).all();
        return json({ ok: true, readings: results || [] });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- REVERSE GEOCODE ----------
    if (path === "/api/reverse-geocode" && method === "GET") {
      const lat = url.searchParams.get("lat");
      const lon = url.searchParams.get("lon");
      if (!lat || !lon) return json({ ok: false, error: "missing lat/lon" }, 400);
      try {
        const r = await fetch("https://api.bigdatacloud.net/data/reverse-geocode-client?latitude=" + encodeURIComponent(lat) + "&longitude=" + encodeURIComponent(lon) + "&localityLanguage=en");
        if (!r.ok) return json({ ok: false, error: "geocode failed" }, 502);
        const g = await r.json();
        return json({ ok: true, country: g.countryName || "", country_code: g.countryCode || "", state: g.principalSubdivision || "", city: g.city || g.locality || "", lat: Number(lat), lon: Number(lon) });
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
          const owned = await env.DB.prepare(`SELECT COUNT(*) AS c FROM devices WHERE owner_id = ? AND project = 'lpg'`).bind(u.id).first();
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
        const ping_ms = Number(d.ping_ms) || 0;
        const public_ip = d.public_ip || "";

        if (project === "lpg") {
          const alarm = Number(d.alarm) || 0;
          await env.DB.prepare(
            `INSERT INTO lpg_readings (mq5, mq7, red_led, green_led, buzzer, fan, alarm, temp, hum, ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(
            Number(d.mq5) || 0, Number(d.mq7) || 0, Number(d.red_led) || 0,
            Number(d.green_led) || 0, Number(d.buzzer) || 0, Number(d.fan) || 0,
            alarm, Number(d.temp) || 0, Number(d.hum) || 0, ts
          ).run();
          if (d.device_id) {
            await env.DB.prepare(
              `UPDATE devices SET last_seen = ?, ip_address = ?, public_ip = COALESCE(NULLIF(?, ''), public_ip), ping_ms = ?, wifi_ssid = COALESCE(NULLIF(?, ''), wifi_ssid) WHERE device_id = ?`
            ).bind(ts, d.ip || "", public_ip, ping_ms, d.wifi_ssid || "", d.device_id).run();
            if (d.lat && d.lon) await env.DB.prepare(`UPDATE devices SET lat = ?, lon = ? WHERE device_id = ?`).bind(Number(d.lat), Number(d.lon), d.device_id).run();
          }
          const cmd = await env.DB.prepare(`SELECT gas_cut FROM commands WHERE project = 'lpg'`).first();
          return json({ ok: true, project: "lpg", ts, gas_cut: cmd ? Number(cmd.gas_cut) : 0 });
        }

        let role = "parent";
        let parentId = d.parent_id || "";
        if (d.device_id) {
          const dev = await env.DB.prepare(`SELECT role, parent_id FROM devices WHERE device_id = ?`).bind(d.device_id).first();
          if (dev) { role = dev.role || "parent"; if (role === "child") parentId = parentId || dev.parent_id || ""; }
        }

        if (role === "child") {
          await env.DB.prepare(
            `INSERT INTO child_readings (device_id, parent_id, s1, s2, s3, ldr, rain, temp, hum, ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(
            d.device_id || "", parentId,
            Number(d.s1) || 0, Number(d.s2) || 0, Number(d.s3) || 0,
            Number(d.ldr) || 0, Number(d.rain) || 0,
            Number(d.temp) || 0, Number(d.hum) || 0, ts
          ).run();
          if (d.device_id) {
            await env.DB.prepare(
              `UPDATE devices SET last_seen = ?, ip_address = ?, public_ip = COALESCE(NULLIF(?, ''), public_ip), ping_ms = ?, wifi_ssid = COALESCE(NULLIF(?, ''), wifi_ssid) WHERE device_id = ?`
            ).bind(ts, d.ip || "", public_ip, ping_ms, d.wifi_ssid || "", d.device_id).run();
            if (d.lat && d.lon) await env.DB.prepare(`UPDATE devices SET lat = ?, lon = ? WHERE device_id = ?`).bind(Number(d.lat), Number(d.lon), d.device_id).run();
          }
          return json({ ok: true, project: "areca", role: "child", ts });
        }

        await env.DB.prepare(
          `INSERT INTO readings (s1, s2, s3, ldr, rain, temp, hum, ts, project) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          Number(d.s1) || 0, Number(d.s2) || 0, Number(d.s3) || 0,
          Number(d.ldr) || 0, Number(d.rain) || 0, Number(d.temp) || 0,
          Number(d.hum) || 0, ts, "areca"
        ).run();
        if (d.device_id) {
          await env.DB.prepare(
            `UPDATE devices SET last_seen = ?, ip_address = ?, public_ip = COALESCE(NULLIF(?, ''), public_ip), ping_ms = ?, wifi_ssid = COALESCE(NULLIF(?, ''), wifi_ssid) WHERE device_id = ?`
          ).bind(ts, d.ip || "", public_ip, ping_ms, d.wifi_ssid || "", d.device_id).run();
          if (d.lat && d.lon) await env.DB.prepare(`UPDATE devices SET lat = ?, lon = ? WHERE device_id = ?`).bind(Number(d.lat), Number(d.lon), d.device_id).run();
        }
        const cmd = await env.DB.prepare(`SELECT pump FROM commands WHERE project = 'areca'`).first();
        return json({ ok: true, project: "areca", role: "parent", ts, pump: cmd ? cmd.pump : 0 });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- LATEST / HISTORY ----------
    if (path === "/api/latest" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();
      try {
        if (project === "lpg") {
          const cmd = await env.DB.prepare(`SELECT gas_cut FROM commands WHERE project = 'lpg'`).first();
          const gas_cut = cmd ? Number(cmd.gas_cut) : 0;
          const u = await currentUser(request, env);
          if (u && u.demo_lpg) {
            return json({ mq5: 920, mq7: 880, red_led: 1, green_led: 0, buzzer: 1, fan: 1, alarm: 1, temp: 41.5, hum: 22.0, ts: Date.now(), gas_cut, demo: 1 });
          }
          const row = await env.DB.prepare(`SELECT mq5, mq7, red_led, green_led, buzzer, fan, alarm, temp, hum, ts FROM lpg_readings ORDER BY id DESC LIMIT 1`).first();
          return json({ ...(row || { mq5: 0, mq7: 0, red_led: 0, green_led: 0, buzzer: 0, fan: 0, alarm: 0, temp: 0, hum: 0, ts: 0 }), gas_cut, demo: 0 });
        }
        const row = await env.DB.prepare(`SELECT s1, s2, s3, ldr, rain, temp, hum, ts FROM readings WHERE project = 'areca' OR project IS NULL ORDER BY id DESC LIMIT 1`).first();
        const cmd = await env.DB.prepare(`SELECT pump FROM commands WHERE project = 'areca'`).first();
        return json({ ...(row || { s1: 0, s2: 0, s3: 0, ldr: 0, rain: 0, temp: 0, hum: 0, ts: 0 }), pump: cmd ? Number(cmd.pump) : 0 });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    if (path === "/api/history" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();
      try {
        if (project === "lpg") {
          const { results } = await env.DB.prepare(`SELECT mq5, mq7, alarm, temp, hum, ts FROM lpg_readings ORDER BY id DESC LIMIT 30`).all();
          return json((results || []).reverse());
        }
        const { results } = await env.DB.prepare(`SELECT s1, s2, s3, ldr, rain, temp, hum, ts FROM readings WHERE project = 'areca' OR project IS NULL ORDER BY id DESC LIMIT 30`).all();
        return json((results || []).reverse());
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- GAS CUT / PUMP ----------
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

// Helpers (unchanged from earlier)
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*" } });
}
function randomHex(bytes) { const a = new Uint8Array(bytes); crypto.getRandomValues(a); return [...a].map(b => b.toString(16).padStart(2, "0")).join(""); }
function generatePairCode() { const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; let out = ""; const a = new Uint8Array(6); crypto.getRandomValues(a); for (let i = 0; i < 6; i++) out += alphabet[a[i] % alphabet.length]; return out; }
async function pbkdf2(password, saltHex, iterations, keyLen) {
  const enc = new TextEncoder();
  const pwKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const salt = hexToBytes(saltHex);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, pwKey, keyLen * 8);
  return bytesToHex(new Uint8Array(bits));
}
async function hashPassword(password) { const salt = randomHex(16); const iterations = 100000; const hash = await pbkdf2(password, salt, iterations, 32); return "pbkdf2$" + iterations + "$" + salt + "$" + hash; }
async function verifyPassword(password, stored) { try { const p = stored.split("$"); if (p.length !== 4) return false; const hash = await pbkdf2(password, p[2], Number(p[1]), 32); return timingSafeEqual(hash, p[3]); } catch { return false; } }
function timingSafeEqual(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
function hexToBytes(hex) { const out = new Uint8Array(hex.length / 2); for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16); return out; }
function bytesToHex(bytes) { return [...bytes].map(b => b.toString(16).padStart(2, "0")).join(""); }
function bearer(request) { const h = request.headers.get("Authorization") || ""; return h.startsWith("Bearer ") ? h.slice(7) : null; }
async function currentUser(request, env) {
  const token = bearer(request);
  if (!token || !env.DB) return null;
  const row = await env.DB.prepare(
    `SELECT s.user_id, s.expires_at, u.username, u.is_admin, u.demo_lpg FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.token = ?`
  ).bind(token).first();
  if (!row || row.expires_at < Date.now()) return null;
  return { id: row.user_id, username: row.username, is_admin: !!row.is_admin, demo_lpg: !!row.demo_lpg };
}

// DASHBOARD_HTML — full old UI + Devices tab + serial GUI + ping gauge + STUN public IP
// (same as previous response, kept intact)
const DASHBOARD_HTML = [ /* ... paste the DASHBOARD_HTML from the previous message, unchanged ... */ ].join('\n');

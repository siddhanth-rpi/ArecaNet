// ============================================================
// ArecaNet / GasGuard Worker — fixed ping gauge + no-flicker devices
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

    if (path === "/api/admin/setup" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { username, password } = await request.json();
        if (!username || !password) return json({ ok: false, error: "missing fields" }, 400);
        const existing = await env.DB.prepare(`SELECT id FROM users WHERE username = ?`).bind(username).first();
        if (existing) return json({ ok: false, error: "user already exists" }, 409);
        const hash = await hashPassword(password);
        await env.DB.prepare(`INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?, ?, 1, ?)`).bind(username, hash, Date.now()).run();
        return json({ ok: true, username, is_admin: 1 });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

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
        await env.DB.prepare(`INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?, ?, 0, ?)`).bind(username, hash, Date.now()).run();
        const user = await env.DB.prepare(`SELECT id, username, is_admin FROM users WHERE username = ?`).bind(username).first();
        const token = randomHex(32);
        const now = Date.now();
        await env.DB.prepare(`INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`).bind(token, user.id, now, now + 1000 * 60 * 60 * 24 * 30).run();
        return json({ ok: true, token, user: { id: user.id, username: user.username, is_admin: !!user.is_admin } });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    if (path === "/api/auth/login" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { username, password } = await request.json();
        if (!username || !password) return json({ ok: false, error: "missing" }, 400);
        const user = await env.DB.prepare(`SELECT id, username, password_hash, is_admin FROM users WHERE username = ?`).bind(username).first();
        if (!user) return json({ ok: false, error: "invalid credentials" }, 401);
        const okPw = await verifyPassword(password, user.password_hash);
        if (!okPw) return json({ ok: false, error: "invalid credentials" }, 401);
        const token = randomHex(32);
        const now = Date.now();
        await env.DB.prepare(`INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`).bind(token, user.id, now, now + 1000 * 60 * 60 * 24 * 30).run();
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
        await env.DB.prepare(`UPDATE devices SET role = ?, parent_id = ? WHERE device_id = ?`).bind(role, role === "child" ? (parent_id || "") : "", device_id).run();
        return json({ ok: true, device_id, role, parent_id: parent_id || "" });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    if (path === "/api/device/config" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const deviceId = url.searchParams.get("device_id") || "";
      if (!deviceId) return json({ ok: false, error: "missing device_id" }, 400);
      try {
        const row = await env.DB.prepare(`SELECT device_id, project, role, parent_id, claimed FROM devices WHERE device_id = ?`).bind(deviceId).first();
        if (!row) return json({ ok: false, error: "not registered" }, 404);
        return json({ ok: true, ...row });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    if (path === "/api/device/command" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const { device_id, command, args } = await request.json();
        if (!device_id || !command) return json({ ok: false, error: "missing fields" }, 400);
        await env.DB.prepare(`INSERT INTO device_commands (device_id, command, args, status, created_at) VALUES (?, ?, ?, 'pending', ?)`).bind(device_id, command, args || "", Date.now()).run();
        return json({ ok: true });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    if (path === "/api/device/commands" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const deviceId = url.searchParams.get("device_id") || "";
      if (!deviceId) return json({ ok: false, error: "missing device_id" }, 400);
      try {
        const { results } = await env.DB.prepare(`SELECT id, command, args, created_at FROM device_commands WHERE device_id = ? AND status = 'pending' ORDER BY id ASC LIMIT 5`).bind(deviceId).all();
        return json({ ok: true, commands: results || [] });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    if (path === "/api/device/command-result" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { id, result, status } = await request.json();
        if (!id) return json({ ok: false, error: "missing id" }, 400);
        await env.DB.prepare(`UPDATE device_commands SET status = ?, result = ?, executed_at = ? WHERE id = ?`).bind(status || "done", result || "", Date.now(), id).run();
        return json({ ok: true });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    if (path === "/api/device/command-history" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      const deviceId = url.searchParams.get("device_id") || "";
      try {
        const { results } = await env.DB.prepare(`SELECT id, command, args, status, result, created_at, executed_at FROM device_commands WHERE device_id = ? ORDER BY id DESC LIMIT 40`).bind(deviceId).all();
        return json({ ok: true, history: results || [] });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    if (path === "/api/device/log" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { device_id, line } = await request.json();
        if (!device_id || !line) return json({ ok: false, error: "missing fields" }, 400);
        await env.DB.prepare(`INSERT INTO device_logs (device_id, line, ts) VALUES (?, ?, ?)`).bind(device_id, String(line).slice(0, 500), Date.now()).run();
        return json({ ok: true });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    if (path === "/api/device/logs" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      const deviceId = url.searchParams.get("device_id") || "";
      try {
        const { results } = await env.DB.prepare(`SELECT id, line, ts FROM device_logs WHERE device_id = ? ORDER BY id DESC LIMIT 100`).bind(deviceId).all();
        return json({ ok: true, logs: (results || []).reverse() });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    if (path === "/api/children" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      const parentId = url.searchParams.get("parent_id") || "";
      try {
        const { results } = await env.DB.prepare(`SELECT device_id, parent_id, last_seen, ip_address, public_ip, wifi_ssid FROM devices WHERE role = 'child' AND parent_id = ? ORDER BY id DESC`).bind(parentId).all();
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

        let role = "parent", parentId = d.parent_id || "";
        if (d.device_id) {
          const dev = await env.DB.prepare(`SELECT role, parent_id FROM devices WHERE device_id = ?`).bind(d.device_id).first();
          if (dev) { role = dev.role || "parent"; if (role === "child") parentId = parentId || dev.parent_id || ""; }
        }

        if (role === "child") {
          await env.DB.prepare(
            `INSERT INTO child_readings (device_id, parent_id, s1, s2, s3, ldr, rain, temp, hum, ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(d.device_id || "", parentId, Number(d.s1) || 0, Number(d.s2) || 0, Number(d.s3) || 0, Number(d.ldr) || 0, Number(d.rain) || 0, Number(d.temp) || 0, Number(d.hum) || 0, ts).run();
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
        ).bind(Number(d.s1) || 0, Number(d.s2) || 0, Number(d.s3) || 0, Number(d.ldr) || 0, Number(d.rain) || 0, Number(d.temp) || 0, Number(d.hum) || 0, ts, "areca").run();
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

    if (path === "/api/latest" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();
      try {
        if (project === "lpg") {
          const cmd = await env.DB.prepare(`SELECT gas_cut FROM commands WHERE project = 'lpg'`).first();
          const gas_cut = cmd ? Number(cmd.gas_cut) : 0;
          const u = await currentUser(request, env);
          if (u && u.demo_lpg) return json({ mq5: 920, mq7: 880, red_led: 1, green_led: 0, buzzer: 1, fan: 1, alarm: 1, temp: 41.5, hum: 22.0, ts: Date.now(), gas_cut, demo: 1 });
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

// ============================================================
// Helpers
// ============================================================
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

// ============================================================
// DASHBOARD_HTML — fixed ping gauge + no-flicker + responsive grid
// ============================================================
const DASHBOARD_HTML = [
  '<!DOCTYPE html>',
  '<html lang="en">',
  '<head>',
  '<meta charset="utf-8">',
  '<meta name="viewport" content="width=device-width, initial-scale=1">',
  '<title>ArecaNet / GasGuard</title>',
  '<style>',
  '  :root { --bg:#0b1120; --card:#1e293b; --card-2:#273449; --text:#e2e8f0; --muted:#94a3b8; --accent:#22d3ee; --good:#34d399; --warn:#fbbf24; --bad:#f87171; --orange:#fb923c; }',
  '  * { box-sizing:border-box; }',
  '  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); padding:24px; max-width:1400px; margin:0 auto; }',
  '  header { display:flex; justify-content:space-between; align-items:center; margin-bottom:24px; flex-wrap:wrap; gap:12px; }',
  '  h1 { font-size:24px; margin:0; font-weight:700; }',
  '  h1 span { color:var(--accent); }',
  '  .status-pill { display:flex; align-items:center; gap:8px; font-size:13px; color:var(--muted); background:var(--card); padding:6px 14px; border-radius:999px; border:1px solid var(--card-2); }',
  '  .dot { width:8px; height:8px; border-radius:50%; background:var(--muted); }',
  '  .dot.live { background:var(--good); box-shadow:0 0 8px var(--good); }',
  '  .dot.stale { background:var(--warn); }',
  '  .dot.dead { background:var(--bad); }',
  '  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:16px; margin-bottom:24px; }',
  '  .card { background:var(--card); border-radius:12px; padding:18px; border:1px solid var(--card-2); }',
  '  .card .label { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; margin-bottom:6px; }',
  '  .card .value { font-size:28px; font-weight:700; font-variant-numeric:tabular-nums; }',
  '  .card .unit { font-size:13px; color:var(--muted); margin-left:4px; }',
  '  .bar { height:5px; background:var(--card-2); border-radius:3px; margin-top:12px; overflow:hidden; }',
  '  .bar > div { height:100%; background:var(--accent); width:0%; transition:width 0.3s ease; }',
  '  .safety-banner { border-radius:14px; padding:24px; margin-bottom:24px; border:1px solid var(--card-2); background:linear-gradient(135deg,#132a1f,#0b1120); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:20px; transition:all 0.4s ease; }',
  '  .safety-banner.warn { background:linear-gradient(135deg,#3a2c0a,#0b1120); border-color:rgba(251,191,36,0.4); }',
  '  .safety-banner.orange { background:linear-gradient(135deg,#3a1e0a,#0b1120); border-color:rgba(251,146,60,0.4); }',
  '  .safety-banner.critical { background:linear-gradient(135deg,#450a0a,#0b1120); border-color:rgba(248,113,113,0.6); animation:pulseBorder 1.2s infinite; }',
  '  @keyframes pulseBorder { 0%,100%{ box-shadow:0 0 0 0 rgba(248,113,113,0.4); } 50%{ box-shadow:0 0 24px 4px rgba(248,113,113,0.35); } }',
  '  .safety-state { font-size:13px; text-transform:uppercase; letter-spacing:0.12em; color:var(--muted); margin-bottom:6px; }',
  '  .safety-title { font-size:32px; font-weight:800; line-height:1.1; }',
  '  .safety-banner.safe .safety-title { color:var(--good); }',
  '  .safety-banner.warn .safety-title { color:var(--warn); }',
  '  .safety-banner.orange .safety-title { color:var(--orange); }',
  '  .safety-banner.critical .safety-title { color:var(--bad); }',
  '  .safety-sub { color:var(--muted); font-size:13px; margin-top:6px; max-width:560px; }',
  '  .hw-strip { display:flex; gap:10px; flex-wrap:wrap; margin-top:14px; }',
  '  .hw-pill { display:flex; align-items:center; gap:6px; font-size:12px; font-weight:600; padding:6px 12px; border-radius:999px; background:var(--card-2); color:var(--muted); border:1px solid transparent; }',
  '  .hw-pill .led { width:8px; height:8px; border-radius:50%; background:#475569; }',
  '  .hw-pill.on { color:var(--text); border-color:rgba(52,211,153,0.35); background:rgba(52,211,153,0.1); }',
  '  .hw-pill.on .led { background:var(--good); box-shadow:0 0 8px var(--good); }',
  '  .hw-pill.alarm.on { border-color:rgba(248,113,113,0.45); background:rgba(248,113,113,0.12); }',
  '  .hw-pill.alarm.on .led { background:var(--bad); box-shadow:0 0 8px var(--bad); }',
  '  .hw-pill.warn.on { border-color:rgba(251,191,36,0.45); background:rgba(251,191,36,0.12); }',
  '  .hw-pill.warn.on .led { background:var(--warn); box-shadow:0 0 8px var(--warn); }',
  '  .meter-box { min-width:260px; flex:1; }',
  '  .meter-header { display:flex; justify-content:space-between; font-size:12px; color:var(--muted); margin-bottom:8px; text-transform:uppercase; }',
  '  .meter-track { height:12px; background:var(--card-2); border-radius:999px; overflow:hidden; }',
  '  .meter-fill { height:100%; width:0%; border-radius:999px; background:linear-gradient(90deg,#34d399,#fbbf24,#f87171); transition:width 0.5s ease; }',
  '  .meter-label { margin-top:8px; font-size:13px; color:var(--muted); }',
  '  .meter-label b { color:var(--text); }',
  '  .depth-stack { display:flex; flex-direction:column; gap:10px; min-width:280px; flex:1; }',
  '  .depth-row { display:flex; align-items:center; gap:12px; }',
  '  .depth-label { font-size:12px; color:var(--muted); width:50px; text-align:right; }',
  '  .depth-track { flex:1; height:10px; background:var(--card-2); border-radius:999px; overflow:hidden; }',
  '  .depth-fill { height:100%; width:0%; border-radius:999px; transition:width 0.4s ease; }',
  '  .depth-val { font-size:13px; width:44px; text-align:right; color:var(--text); }',
  '  .depth-row.deep .depth-label { color:var(--orange); font-weight:700; }',
  '  .panel { background:var(--card); border-radius:12px; padding:18px; border:1px solid var(--card-2); margin-bottom:24px; }',
  '  .panel-header { display:flex; justify-content:space-between; align-items:center; margin-bottom:12px; }',
  '  .panel-title { font-size:13px; font-weight:600; text-transform:uppercase; color:var(--muted); }',
  '  .legend { display:flex; gap:14px; font-size:12px; color:var(--muted); }',
  '  .legend span { display:flex; align-items:center; gap:5px; }',
  '  .swatch { width:10px; height:10px; border-radius:2px; }',
  '  canvas { width:100%; height:180px; display:block; }',
  '  .control { background:var(--card); border-radius:12px; padding:18px; border:1px solid var(--card-2); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:16px; }',
  '  button { background:var(--accent); color:#0b1120; border:none; padding:10px 20px; border-radius:8px; font-weight:600; cursor:pointer; font-size:14px; }',
  '  button:active { transform:scale(0.97); }',
  '  button.danger { background:var(--bad); color:#fff; }',
  '  button.ok { background:var(--good); color:#0b1120; }',
  '  button.ghost { background:transparent; color:var(--muted); border:1px solid var(--card-2); }',
  '  button.demo { background:var(--orange); color:#0b1120; }',
  '  button.demo-on { background:var(--bad); color:#fff; }',
  '  .modal-backdrop { position:fixed; inset:0; background:rgba(11,17,32,0.85); display:flex; align-items:center; justify-content:center; z-index:100; }',
  '  .modal-backdrop.hidden { display:none; }',
  '  .modal { background:var(--card); border:1px solid var(--card-2); border-radius:16px; padding:28px; max-width:460px; width:90%; }',
  '  .modal h2 { margin:0 0 8px; font-size:20px; }',
  '  .modal p { color:var(--muted); font-size:14px; margin:0 0 20px; }',
  '  .modal input, .modal select { width:100%; padding:12px; background:var(--card-2); border:1px solid var(--card-2); border-radius:8px; color:var(--text); font-size:14px; margin-bottom:10px; }',
  '  .project-btn { display:block; width:100%; text-align:left; padding:16px; margin-bottom:10px; background:var(--card-2); color:var(--text); border:1px solid transparent; border-radius:10px; cursor:pointer; font-size:15px; font-weight:600; }',
  '  .project-btn:hover { border-color:var(--accent); }',
  '  .project-btn small { display:block; font-weight:400; color:var(--muted); font-size:12px; margin-top:4px; }',
  '  .valve-card { display:flex; justify-content:space-between; align-items:center; background:var(--card); border:1px solid var(--card-2); border-radius:12px; padding:18px; margin-bottom:24px; }',
  '  .valve-card.cut { border-color:rgba(52,211,153,0.4); background:rgba(52,211,153,0.06); }',
  '  .valve-card.flowing { border-color:rgba(251,191,36,0.4); background:rgba(251,191,36,0.05); }',
  '  .valve-title { font-size:14px; font-weight:600; }',
  '  .valve-sub { font-size:12px; color:var(--muted); margin-top:2px; }',
  '  .valve-state { font-size:18px; font-weight:800; }',
  '  .valve-card.cut .valve-state { color:var(--good); }',
  '  .valve-card.flowing .valve-state { color:var(--warn); }',
  '  .env-warn { background:rgba(251,146,60,0.12); border:1px solid rgba(251,146,60,0.4); border-radius:10px; padding:12px 16px; margin-bottom:20px; font-size:13px; color:var(--orange); display:none; }',
  '  .env-warn.active { display:block; }',
  '  .auth-panel { max-width:420px; margin:80px auto; background:var(--card); border:1px solid var(--card-2); border-radius:16px; padding:28px; }',
  '  .auth-panel h2 { margin:0 0 18px; font-size:20px; }',
  '  .auth-panel input { width:100%; padding:12px; background:var(--card-2); border:1px solid var(--card-2); border-radius:8px; color:var(--text); font-size:14px; margin-bottom:12px; }',
  '  .auth-tabs { display:flex; gap:10px; margin-bottom:18px; }',
  '  .auth-tab { flex:1; padding:10px; text-align:center; border-radius:8px; background:var(--card-2); color:var(--muted); cursor:pointer; font-weight:600; font-size:14px; border:1px solid transparent; }',
  '  .auth-tab.active { color:var(--text); border-color:var(--accent); }',
  '  .device-list { background:var(--card); border:1px solid var(--card-2); border-radius:12px; padding:18px; margin-bottom:16px; }',
  '  .device-row { display:flex; justify-content:space-between; align-items:flex-start; padding:14px 0; border-bottom:1px solid var(--card-2); font-size:14px; gap:12px; flex-wrap:wrap; }',
  '  .device-row:last-child { border-bottom:none; }',
  '  .device-meta { color:var(--muted); font-size:12px; }',
  '  .muted { color:var(--muted); font-size:12px; }',
  '  .hidden { display:none; }',
  '  .tab-bar { display:flex; gap:8px; margin-bottom:16px; }',
  '  .tab-btn { padding:8px 16px; border-radius:8px; background:var(--card); color:var(--muted); border:1px solid var(--card-2); cursor:pointer; font-weight:600; font-size:13px; }',
  '  .tab-btn.active { color:var(--text); border-color:var(--accent); background:var(--card-2); }',
  '  .device-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(420px,1fr)); gap:16px; }',
  '  .device-card { background:var(--card); border:1px solid var(--card-2); border-radius:12px; padding:16px; min-width:0; }',
  '  .device-card h3 { margin:0 0 4px; font-size:16px; }',
  '  .device-kv { display:grid; grid-template-columns:110px 1fr; gap:4px 10px; font-size:12px; color:var(--muted); margin-top:8px; }',
  '  .device-kv b { color:var(--text); font-weight:600; }',
  '  .serial-console { background:#000; border:1px solid var(--card-2); border-radius:8px; padding:12px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:#34d399; max-height:220px; overflow-y:auto; white-space:pre-wrap; word-break:break-all; }',
  '  .serial-input-row { display:flex; gap:8px; margin-top:10px; }',
  '  .serial-input-row input { flex:1; padding:10px; background:#000; border:1px solid var(--card-2); border-radius:8px; color:#34d399; font-family:ui-monospace,monospace; font-size:12px; }',
  '  .cmd-quick { display:flex; gap:6px; flex-wrap:wrap; margin-top:10px; }',
  '  .cmd-quick button { padding:6px 12px; font-size:12px; background:var(--card-2); color:var(--text); border:1px solid var(--card-2); border-radius:6px; cursor:pointer; }',
  '  .cmd-quick button:hover { border-color:var(--accent); }',
  '  .ping-wrap { display:flex; align-items:center; gap:16px; margin-top:12px; }',
  '  .ping-gauge { width:160px; height:100px; }',
  '  .ping-info { display:flex; flex-direction:column; gap:2px; }',
  '  .ping-info .label { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; }',
  '  .ping-info .val { font-size:26px; font-weight:700; font-variant-numeric:tabular-nums; }',
  '  .ping-info .status { font-size:11px; font-weight:700; letter-spacing:0.08em; }',
  '  .ping-info .status.ok { color:var(--good); }',
  '  .ping-info .status.warn { color:var(--warn); }',
  '  .ping-info .status.bad { color:var(--bad); }',
  '  @media (max-width: 480px) { .device-grid { grid-template-columns: 1fr; } }',
  '</style>',
  '</head>',
  '<body>',

  '<div class="modal-backdrop hidden" id="selectorModal">',
  '  <div class="modal">',
  '    <h2>Choose Project</h2>',
  '    <p>Which dashboard do you want to open?</p>',
  '    <button class="project-btn" data-project="areca">ArecaNet Irrigation<small>Soil · DHT11 · LDR · Rain · Pump</small></button>',
  '    <button class="project-btn" data-project="lpg">GasGuard — LPG Safety<small>MQ5 · MQ7 · DHT11 · Servo Valve</small></button>',
  '  </div>',
  '</div>',

  '<div class="modal-backdrop hidden" id="pairModal">',
  '  <div class="modal">',
  '    <h2>Add Device</h2>',
  '    <p>Enter the pair code shown on the device serial monitor.</p>',
  '    <input id="pairCode" placeholder="e.g. A7K3M9" maxlength="6">',
  '    <button id="pairBtn">Claim Device</button>',
  '    <button class="ghost" id="pairCancel" style="margin-left:8px;">Cancel</button>',
  '  </div>',
  '</div>',

  '<div class="modal-backdrop hidden" id="roleModal">',
  '  <div class="modal">',
  '    <h2>Edit Device Role</h2>',
  '    <p id="roleDeviceName" class="muted"></p>',
  '    <label class="muted" style="display:block;margin-bottom:4px;">Role</label>',
  '    <select id="roleSelect">',
  '      <option value="parent">Parent</option>',
  '      <option value="child">Child</option>',
  '    </select>',
  '    <label class="muted" style="display:block;margin-bottom:4px;">Parent device_id (for child)</label>',
  '    <input id="roleParent" placeholder="e.g. arecanet-siddhanth-01">',
  '    <button id="roleSaveBtn" class="ok">Save Role</button>',
  '    <button id="roleCancelBtn" class="ghost" style="margin-left:8px;">Cancel</button>',
  '  </div>',
  '</div>',

  '<div class="auth-panel" id="authPanel">',
  '  <h2>ArecaNet / GasGuard</h2>',
  '  <div class="auth-tabs">',
  '    <div class="auth-tab active" id="tabLogin">Sign in</div>',
  '    <div class="auth-tab" id="tabSignup">New user</div>',
  '  </div>',
  '  <input id="u" placeholder="Username">',
  '  <input id="p" type="password" placeholder="Password">',
  '  <button id="authSubmit" style="width:100%;">Sign in</button>',
  '</div>',

  '<div id="appShell" class="hidden">',
  '<header>',
  '  <h1 id="title">Areca<span>Net</span></h1>',
  '  <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">',
  '    <div class="status-pill"><span class="dot" id="dot"></span><span id="statusText">waiting…</span></div>',
  '    <button class="ghost" id="addDeviceBtn">Add Device</button>',
  '    <button class="ghost" id="devicesTabBtn">Devices</button>',
  '    <button class="ghost" id="switchBtn">Switch</button>',
  '    <button class="ghost" id="logoutBtn">Logout</button>',
  '  </div>',
  '</header>',

  '<div class="tab-bar">',
  '  <button class="tab-btn active" id="tabDashboard">Dashboard</button>',
  '  <button class="tab-btn" id="tabDevices">Devices</button>',
  '</div>',

  '<div id="dashboardView">',

  '<div id="arecaView">',
  '  <div class="safety-banner safe" id="arecaBanner">',
  '    <div>',
  '      <div class="safety-state">Irrigation Status</div>',
  '      <div class="safety-title" id="arecaTitle">SOIL OPTIMAL</div>',
  '      <div class="safety-sub" id="arecaSub">Root zone moisture is sufficient.</div>',
  '      <div class="hw-strip">',
  '        <div class="hw-pill" id="pillDaylight"><span class="led"></span>Daylight</div>',
  '        <div class="hw-pill warn" id="pillRain"><span class="led"></span>Rain Detected</div>',
  '        <div class="hw-pill alarm" id="pillDry"><span class="led"></span>Deep Zone Dry</div>',
  '        <div class="hw-pill" id="pillPump"><span class="led"></span>Pump</div>',
  '      </div>',
  '    </div>',
  '    <div class="depth-stack">',
  '      <div class="depth-row"><div class="depth-label">15 cm</div><div class="depth-track"><div class="depth-fill" id="d15" style="background:#22d3ee"></div></div><div class="depth-val" id="d15v">–</div></div>',
  '      <div class="depth-row"><div class="depth-label">30 cm</div><div class="depth-track"><div class="depth-fill" id="d30" style="background:#34d399"></div></div><div class="depth-val" id="d30v">–</div></div>',
  '      <div class="depth-row deep"><div class="depth-label">45 cm</div><div class="depth-track"><div class="depth-fill" id="d45" style="background:#fb923c"></div></div><div class="depth-val" id="d45v">–</div></div>',
  '    </div>',
  '  </div>',
  '  <div class="grid">',
  '    <div class="card"><div class="label">Temperature</div><div class="value"><span id="temp">–</span><span class="unit">°C</span></div></div>',
  '    <div class="card"><div class="label">Humidity</div><div class="value"><span id="hum">–</span><span class="unit">%</span></div></div>',
  '    <div class="card"><div class="label">Light (LDR)</div><div class="value"><span id="ldr">–</span><span class="unit">raw</span></div><div class="bar"><div id="ldrbar"></div></div></div>',
  '    <div class="card"><div class="label">Rain Sensor</div><div class="value"><span id="rain">–</span><span class="unit">raw</span></div><div class="bar"><div id="rainbar"></div></div></div>',
  '  </div>',
  '  <div class="panel">',
  '    <div class="panel-header">',
  '      <div class="panel-title">Soil Moisture History</div>',
  '      <div class="legend">',
  '        <span><div class="swatch" style="background:#22d3ee"></div>15cm</span>',
  '        <span><div class="swatch" style="background:#34d399"></div>30cm</span>',
  '        <span><div class="swatch" style="background:#fb923c"></div>45cm</span>',
  '      </div>',
  '    </div>',
  '    <canvas id="arecaChart" width="1200" height="180"></canvas>',
  '  </div>',
  '  <div class="control">',
  '    <div>',
  '      <div style="font-weight:600;">Pump Control</div>',
  '      <div class="muted">Manual pump override</div>',
  '    </div>',
  '    <div style="display:flex;gap:10px;">',
  '      <button id="pumpOnBtn" class="ok">START PUMP</button>',
  '      <button id="pumpOffBtn" class="danger">STOP PUMP</button>',
  '    </div>',
  '  </div>',
  '</div>',

  '<div id="lpgView" class="hidden">',
  '  <div class="safety-banner safe" id="safetyBanner">',
  '    <div>',
  '      <div class="safety-state">System Status</div>',
  '      <div class="safety-title" id="safetyTitle">ALL CLEAR</div>',
  '      <div class="safety-sub" id="safetySub">No combustible gas detected.</div>',
  '      <div class="hw-strip">',
  '        <div class="hw-pill" id="pillBuzzer"><span class="led"></span>Buzzer</div>',
  '        <div class="hw-pill" id="pillFan"><span class="led"></span>Exhaust Fan</div>',
  '        <div class="hw-pill alarm" id="pillRed"><span class="led"></span>Alarm LED</div>',
  '        <div class="hw-pill" id="pillGreen"><span class="led"></span>Safe LED</div>',
  '      </div>',
  '    </div>',
  '    <div class="meter-box">',
  '      <div class="meter-header"><span>Explosion / Leak Risk</span><span id="riskPct">0%</span></div>',
  '      <div class="meter-track"><div class="meter-fill" id="riskFill"></div></div>',
  '      <div class="meter-label">Peak: <b id="riskPeak">0</b> / 1023</div>',
  '    </div>',
  '  </div>',
  '  <div class="env-warn" id="envWarn">⚠ High ambient temperature — LPG expands faster. Ensure ventilation.</div>',
  '  <div class="grid">',
  '    <div class="card"><div class="label">MQ-5 LPG</div><div class="value"><span id="mq5">–</span><span class="unit">raw</span></div><div class="bar"><div id="mq5bar"></div></div></div>',
  '    <div class="card"><div class="label">MQ-7 CO</div><div class="value"><span id="mq7">–</span><span class="unit">raw</span></div><div class="bar"><div id="mq7bar"></div></div></div>',
  '    <div class="card"><div class="label">Temperature</div><div class="value"><span id="lpgTemp">–</span><span class="unit">°C</span></div></div>',
  '    <div class="card"><div class="label">Humidity</div><div class="value"><span id="lpgHum">–</span><span class="unit">%</span></div></div>',
  '  </div>',
  '  <div class="valve-card flowing" id="valveCard">',
  '    <div>',
  '      <div class="valve-title">Main LPG Valve (Servo)</div>',
  '      <div class="valve-sub" id="valveSub">Valve open — gas flowing</div>',
  '    </div>',
  '    <div class="valve-state" id="valveState">OPEN</div>',
  '  </div>',
  '  <div class="panel">',
  '    <div class="panel-header">',
  '      <div class="panel-title">Gas Concentration History</div>',
  '      <div class="legend">',
  '        <span><div class="swatch" style="background:#22d3ee"></div>MQ-5</span>',
  '        <span><div class="swatch" style="background:#fbbf24"></div>MQ-7</span>',
  '      </div>',
  '    </div>',
  '    <canvas id="lpgChart" width="1200" height="180"></canvas>',
  '  </div>',
  '  <div class="control">',
  '    <div>',
  '      <div style="font-weight:600;">Emergency Valve Override</div>',
  '      <div class="muted">Close or reopen the main LPG line manually</div>',
  '    </div>',
  '    <div style="display:flex;gap:10px;">',
  '      <button id="cutValveBtn" class="danger">CUT GAS</button>',
  '      <button id="openValveBtn" class="ok">RESET / OPEN</button>',
  '    </div>',
  '  </div>',
  '  <div class="control">',
  '    <div>',
  '      <div style="font-weight:600;">Demo Mode</div>',
  '      <div class="muted">Simulate an active gas leak — affects only your devices</div>',
  '    </div>',
  '    <button id="demoBtn" class="demo">START DEMO</button>',
  '  </div>',
  '</div>',

  '</div>',

  '<div id="devicesView" class="hidden">',
  '  <div class="panel">',
  '    <div class="panel-header">',
  '      <div class="panel-title">All Devices</div>',
  '    </div>',
  '    <div id="devicesCards" class="device-grid"></div>',
  '  </div>',
  '</div>',

  '</div>',

  '<script>',
  'const $ = id => document.getElementById(id);',
  'let token = localStorage.getItem("arecanet_token") || "";',
  'let me = null;',
  'let currentProject = localStorage.getItem("arecanet_project") || "";',
  'let lastTs = 0;',
  'let polling = false;',
  'let demoOn = false;',
  'let authMode = "login";',
  'let editingDevice = "";',
  'let currentTab = "dashboard";',
  'let deviceState = {};',
  'let devicesInited = "";',

  'function show(id) { $(id).classList.remove("hidden"); }',
  'function hide(id) { $(id).classList.add("hidden"); }',

  'function api(path, opts = {}) {',
  '  opts.headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});',
  '  if (token) opts.headers["Authorization"] = "Bearer " + token;',
  '  return fetch(path, opts).then(r => r.json());',
  '}',

  'function timeAgo(ts) {',
  '  if (!ts) return "never";',
  '  const s = Math.floor((Date.now() - ts) / 1000);',
  '  if (s < 60) return s + "s ago";',
  '  if (s < 3600) return Math.floor(s / 60) + "m ago";',
  '  if (s < 86400) return Math.floor(s / 3600) + "h ago";',
  '  return Math.floor(s / 86400) + "d ago";',
  '}',

  '$("tabLogin").addEventListener("click", () => setAuthMode("login"));',
  '$("tabSignup").addEventListener("click", () => setAuthMode("signup"));',
  'function setAuthMode(mode) {',
  '  authMode = mode;',
  '  $("tabLogin").classList.toggle("active", mode === "login");',
  '  $("tabSignup").classList.toggle("active", mode === "signup");',
  '  $("authSubmit").textContent = mode === "login" ? "Sign in" : "Create account";',
  '}',

  '$("authSubmit").addEventListener("click", async () => {',
  '  const username = $("u").value.trim();',
  '  const password = $("p").value;',
  '  if (!username || !password) { alert("Enter username and password"); return; }',
  '  const endpoint = authMode === "login" ? "/api/auth/login" : "/api/auth/signup";',
  '  const r = await api(endpoint, { method:"POST", body: JSON.stringify({ username, password }) });',
  '  if (!r.ok) { alert(r.error || "auth failed"); return; }',
  '  token = r.token;',
  '  localStorage.setItem("arecanet_token", token);',
  '  await refreshMe();',
  '});',

  '$("logoutBtn").addEventListener("click", async () => {',
  '  await api("/api/auth/logout", { method:"POST" });',
  '  token = ""; localStorage.removeItem("arecanet_token"); localStorage.removeItem("arecanet_project");',
  '  location.reload();',
  '});',

  'async function refreshMe() {',
  '  if (!token) { $("authPanel").style.display = "block"; $("appShell").classList.add("hidden"); return false; }',
  '  const r = await api("/api/auth/me");',
  '  if (!r.ok) { token = ""; localStorage.removeItem("arecanet_token"); $("authPanel").style.display = "block"; $("appShell").classList.add("hidden"); return false; }',
  '  me = r.user;',
  '  demoOn = !!r.demo_lpg;',
  '  $("authPanel").style.display = "none";',
  '  $("appShell").classList.remove("hidden");',
  '  if (!currentProject) show("selectorModal");',
  '  else applyProject(currentProject);',
  '  syncDemoBtn();',
  '  return true;',
  '}',

  '$("selectorModal").addEventListener("click", e => {',
  '  if (e.target.classList.contains("project-btn")) {',
  '    currentProject = e.target.dataset.project;',
  '    localStorage.setItem("arecanet_project", currentProject);',
  '    hide("selectorModal");',
  '    applyProject(currentProject);',
  '  }',
  '});',
  '$("switchBtn").addEventListener("click", () => show("selectorModal"));',

  'function applyProject(project) {',
  '  if (project === "lpg") {',
  '    $("title").innerHTML = "Gas<span>Guard</span>";',
  '    $("arecaView").classList.add("hidden");',
  '    $("lpgView").classList.remove("hidden");',
  '  } else {',
  '    $("title").innerHTML = "Areca<span>Net</span>";',
  '    $("arecaView").classList.remove("hidden");',
  '    $("lpgView").classList.add("hidden");',
  '  }',
  '  lastTs = 0; poll();',
  '}',

  '$("tabDashboard").addEventListener("click", () => setTab("dashboard"));',
  '$("tabDevices").addEventListener("click", () => setTab("devices"));',
  '$("devicesTabBtn").addEventListener("click", () => setTab("devices"));',
  'function setTab(tab) {',
  '  currentTab = tab;',
  '  $("tabDashboard").classList.toggle("active", tab === "dashboard");',
  '  $("tabDevices").classList.toggle("active", tab === "devices");',
  '  $("dashboardView").classList.toggle("hidden", tab !== "dashboard");',
  '  $("devicesView").classList.toggle("hidden", tab !== "devices");',
  '  if (tab === "devices") loadDevices();',
  '}',

  '$("addDeviceBtn").addEventListener("click", () => show("pairModal"));',
  '$("pairCancel").addEventListener("click", () => hide("pairModal"));',
  '$("pairBtn").addEventListener("click", async () => {',
  '  const code = $("pairCode").value.trim().toUpperCase();',
  '  const r = await api("/api/device/claim", { method:"POST", body: JSON.stringify({ pair_code: code }) });',
  '  if (!r.ok) { alert(r.error || "claim failed"); return; }',
  '  hide("pairModal"); alert("Device claimed!"); devicesInited = ""; loadDevices();',
  '});',

  'function openRoleModal(deviceId, currentRole, currentParent) {',
  '  editingDevice = deviceId;',
  '  $("roleDeviceName").textContent = deviceId;',
  '  $("roleSelect").value = currentRole || "parent";',
  '  $("roleParent").value = currentParent || "";',
  '  show("roleModal");',
  '}',
  'window.openRoleModal = openRoleModal;',
  '$("roleCancelBtn").addEventListener("click", () => hide("roleModal"));',
  '$("roleSaveBtn").addEventListener("click", async () => {',
  '  const role = $("roleSelect").value;',
  '  const parent_id = $("roleParent").value.trim();',
  '  const r = await api("/api/device/role", { method:"POST", body: JSON.stringify({ device_id: editingDevice, role, parent_id }) });',
  '  if (!r.ok) { alert(r.error || "role failed"); return; }',
  '  hide("roleModal"); devicesInited = ""; loadDevices();',
  '});',

  'function drawPingGauge(canvasId, pingMs, isOnline) {',
  '  const c = document.getElementById(canvasId);',
  '  if (!c) return;',
  '  const ctx = c.getContext("2d");',
  '  const W = c.width, H = c.height;',
  '  ctx.clearRect(0, 0, W, H);',
  '  const cx = W / 2, cy = H - 8, r = Math.min(W, H * 2) / 2 - 14;',
  '  const startAngle = Math.PI, endAngle = 2 * Math.PI;',
  '  const maxMs = 500;',
  '',
  '  // Base arc — grey track',
  '  ctx.beginPath();',
  '  ctx.arc(cx, cy, r, startAngle, endAngle);',
  '  ctx.strokeStyle = "#273449";',
  '  ctx.lineWidth = 10;',
  '  ctx.stroke();',
  '',
  '  if (!isOnline) {',
  '    // OFFLINE — whole arc red, needle at 0 (left end)',
  '    ctx.beginPath();',
  '    ctx.arc(cx, cy, r, startAngle, endAngle);',
  '    ctx.strokeStyle = "#f87171";',
  '    ctx.lineWidth = 6;',
  '    ctx.stroke();',
  '    const nx = cx + Math.cos(startAngle) * (r - 6);',
  '    const ny = cy + Math.sin(startAngle) * (r - 6);',
  '    ctx.beginPath();',
  '    ctx.moveTo(cx, cy);',
  '    ctx.lineTo(nx, ny);',
  '    ctx.strokeStyle = "#e2e8f0";',
  '    ctx.lineWidth = 2.5;',
  '    ctx.lineCap = "round";',
  '    ctx.stroke();',
  '    ctx.beginPath();',
  '    ctx.arc(cx, cy, 4, 0, Math.PI * 2);',
  '    ctx.fillStyle = "#e2e8f0";',
  '    ctx.fill();',
  '    ctx.fillStyle = "#f87171";',
  '    ctx.font = "bold 10px sans-serif";',
  '    ctx.textAlign = "center";',
  '    ctx.fillText("OFFLINE", cx, cy - 14);',
  '  } else {',
  '    // Segments: green 0-100, yellow 100-250, red 250-500',
  '    const segs = [',
  '      { from: 0, to: 100, color: "#34d399" },',
  '      { from: 100, to: 250, color: "#fbbf24" },',
  '      { from: 250, to: 500, color: "#f87171" },',
  '    ];',
  '    segs.forEach(s => {',
  '      const a0 = startAngle + (s.from / maxMs) * Math.PI;',
  '      const a1 = startAngle + (s.to / maxMs) * Math.PI;',
  '      ctx.beginPath();',
  '      ctx.arc(cx, cy, r, a0, a1);',
  '      ctx.strokeStyle = s.color;',
  '      ctx.lineWidth = 6;',
  '      ctx.stroke();',
  '    });',
  '    const clamped = Math.min(maxMs, Math.max(0, pingMs || 0));',
  '    const needleAngle = startAngle + (clamped / maxMs) * Math.PI;',
  '    const nx = cx + Math.cos(needleAngle) * (r - 6);',
  '    const ny = cy + Math.sin(needleAngle) * (r - 6);',
  '    ctx.beginPath();',
  '    ctx.moveTo(cx, cy);',
  '    ctx.lineTo(nx, ny);',
  '    ctx.strokeStyle = "#e2e8f0";',
  '    ctx.lineWidth = 2.5;',
  '    ctx.lineCap = "round";',
  '    ctx.stroke();',
  '    ctx.beginPath();',
  '    ctx.arc(cx, cy, 4, 0, Math.PI * 2);',
  '    ctx.fillStyle = "#e2e8f0";',
  '    ctx.fill();',
  '    // Ping number above the needle',
  '    ctx.fillStyle = "#e2e8f0";',
  '    ctx.font = "bold 11px sans-serif";',
  '    ctx.textAlign = "center";',
  '    ctx.fillText(Math.round(clamped) + " ms", cx, cy - 14);',
  '  }',
  '',
  '  // 0 and 500 labels',
  '  ctx.fillStyle = "#94a3b8";',
  '  ctx.font = "9px sans-serif";',
  '  ctx.textAlign = "center";',
  '  ctx.fillText("0", cx - r, cy + 14);',
  '  ctx.fillText("500", cx + r, cy + 14);',
  '}',

  'function deviceCardHtml(d) {',
  '  const role = d.role || "parent";',
  '  const parentInfo = role === "child" ? (d.parent_id || "(unassigned)") : "—";',
  '  const status = d.claimed ? "CLAIMED" : "UNCLAIMED";',
  '  const loc = (d.lat && d.lon) ? (d.lat.toFixed(4) + ", " + d.lon.toFixed(4)) : "";',
  '  const id = d.device_id;',
  '  return (',
  '    "<div style=\\"display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;\\">" +',
  '      "<div>" +',
  '        "<h3>" + id + "</h3>" +',
  '        "<div class=\\"muted\\">" + d.project + " · " + status + (d.owner ? " · owner:" + d.owner : "") + "</div>" +',
  '      "</div>" +',
  '      "<div style=\\"display:flex;gap:8px;\\">" +',
  '        "<button class=\\"ghost\\" onclick=\\"openRoleModal(\\x27" + id + "\\x27,\\x27" + role + "\\x27,\\x27" + (d.parent_id || "") + "\\x27)\\">Edit Role</button>" +',
  '      "</div>" +',
  '    "</div>" +',
  '    "<div class=\\"device-kv\\" id=\\"kv-" + id + "\\">" +',
  '      "<span>Role</span><b>" + role + "</b>" +',
  '      "<span>Parent</span><b>" + parentInfo + "</b>" +',
  '      "<span>WiFi SSID</span><b>" + (d.wifi_ssid || "—") + "</b>" +',
  '      "<span>Public IP</span><b>" + (d.public_ip || "—") + "</b>" +',
  '      "<span>Internal IP</span><b>" + (d.ip_address || "—") + "</b>" +',
  '      "<span>Last Online</span><b id=\\"seen-" + id + "\\">" + timeAgo(d.last_seen) + "</b>" +',
  '      "<span>GPS</span><b id=\\"gps-" + id + "\\">" + (loc || "—") + "</b>" +',
  '    "</div>" +',
  '    "<div class=\\"ping-wrap\\">" +',
  '      "<canvas class=\\"ping-gauge\\" id=\\"ping-" + id + "\\" width=\\"160\\" height=\\"100\\"></canvas>" +',
  '      "<div class=\\"ping-info\\">" +',
  '        "<div class=\\"label\\">Live Ping</div>" +',
  '        "<div class=\\"val\\" id=\\"ping-val-" + id + "\\">— ms</div>" +',
  '        "<div class=\\"status\\" id=\\"ping-st-" + id + "\\">OFFLINE</div>" +',
  '      "</div>" +',
  '    "</div>" +',
  '    "<div class=\\"cmd-quick\\">" +',
  '      "<button onclick=\\"sendCmd(\\x27" + id + "\\x27,\\x27status\\x27,\\x27\\x27)\\">status</button>" +',
  '      "<button onclick=\\"sendCmd(\\x27" + id + "\\x27,\\x27ping\\x27,\\x27\\x27)\\">ping</button>" +',
  '      "<button onclick=\\"sendCmd(\\x27" + id + "\\x27,\\x27pair\\x27,\\x27\\x27)\\">pair</button>" +',
  '      "<button onclick=\\"sendCmd(\\x27" + id + "\\x27,\\x27list\\x27,\\x27\\x27)\\">list wifi</button>" +',
  '      "<button onclick=\\"sendCmd(\\x27" + id + "\\x27,\\x27wifi-scan\\x27,\\x27\\x27)\\">wifi-scan</button>" +',
  '      "<button onclick=\\"sendCmd(\\x27" + id + "\\x27,\\x27reboot\\x27,\\x27\\x27)\\">reboot</button>" +',
  '    "</div>" +',
  '    "<div class=\\"serial-input-row\\">" +',
  '      "<input id=\\"cmd-" + id + "\\" placeholder=\\"Type command...\\">" +',
  '      "<button onclick=\\"sendCustomCmd(\\x27" + id + "\\x27)\\">Send</button>" +',
  '    "</div>" +',
  '    "<div class=\\"serial-console\\" id=\\"console-" + id + "\\" style=\\"margin-top:10px;\\">Loading console...</div>"',
  '  );',
  '}',

  'function updatePingUI(d) {',
  '  const isOnline = d.last_seen && (Date.now() - d.last_seen) < 30000;',
  '  const ping = Number(d.ping_ms) || 0;',
  '  const v = document.getElementById("ping-val-" + d.device_id);',
  '  const st = document.getElementById("ping-st-" + d.device_id);',
  '  if (!isOnline) {',
  '    if (v) v.textContent = "— ms";',
  '    if (st) { st.textContent = "OFFLINE"; st.className = "status bad"; }',
  '  } else {',
  '    if (v) v.textContent = ping + " ms";',
  '    if (st) {',
  '      if (ping < 100) { st.textContent = "GOOD"; st.className = "status ok"; }',
  '      else if (ping < 250) { st.textContent = "OK"; st.className = "status warn"; }',
  '      else { st.textContent = "SLOW"; st.className = "status bad"; }',
  '    }',
  '  }',
  '  drawPingGauge("ping-" + d.device_id, ping, isOnline);',
  '}',

  'async function loadDevices() {',
  '  const r = await api("/api/devices");',
  '  if (!r.ok) return;',
  '  const wrap = $("devicesCards");',
  '  const ids = r.devices.map(d => d.device_id).sort().join(",");',
  '  const firstBuild = !devicesInited || devicesInited !== ids;',
  '  if (firstBuild) {',
  '    wrap.innerHTML = "";',
  '    r.devices.forEach(d => {',
  '      const card = document.createElement("div");',
  '      card.className = "device-card";',
  '      card.id = "card-" + d.device_id;',
  '      card.innerHTML = deviceCardHtml(d);',
  '      wrap.appendChild(card);',
  '    });',
  '    devicesInited = ids;',
  '    r.devices.forEach(d => {',
  '      if (d.lat && d.lon) {',
  '        fetch("/api/reverse-geocode?lat=" + d.lat + "&lon=" + d.lon).then(x => x.json()).then(g => {',
  '          if (g.ok) {',
  '            const parts = [g.city, g.state, g.country].filter(Boolean).join(", ");',
  '            const el = document.getElementById("gps-" + d.device_id);',
  '            if (el) el.textContent = d.lat.toFixed(4) + ", " + d.lon.toFixed(4) + (parts ? " · " + parts : "");',
  '          }',
  '        }).catch(() => {});',
  '      }',
  '      loadConsole(d.device_id);',
  '    });',
  '  }',
  '  r.devices.forEach(d => {',
  '    const prev = deviceState[d.device_id] || {};',
  '    if (prev.role !== d.role || prev.parent_id !== d.parent_id || prev.wifi_ssid !== d.wifi_ssid || prev.public_ip !== d.public_ip || prev.ip_address !== d.ip_address) {',
  '      const kv = document.getElementById("kv-" + d.device_id);',
  '      if (kv) {',
  '        const role = d.role || "parent";',
  '        const parentInfo = role === "child" ? (d.parent_id || "(unassigned)") : "—";',
  '        kv.innerHTML =',
  '          "<span>Role</span><b>" + role + "</b>" +',
  '          "<span>Parent</span><b>" + parentInfo + "</b>" +',
  '          "<span>WiFi SSID</span><b>" + (d.wifi_ssid || "—") + "</b>" +',
  '          "<span>Public IP</span><b>" + (d.public_ip || "—") + "</b>" +',
  '          "<span>Internal IP</span><b>" + (d.ip_address || "—") + "</b>" +',
  '          "<span>Last Online</span><b id=\\"seen-" + d.device_id + "\\">" + timeAgo(d.last_seen) + "</b>" +',
  '          "<span>GPS</span><b id=\\"gps-" + d.device_id + "\\">" + (document.getElementById("gps-" + d.device_id)?.textContent || "—") + "</b>";',
  '      }',
  '    } else {',
  '      const seenEl = document.getElementById("seen-" + d.device_id);',
  '      if (seenEl) seenEl.textContent = timeAgo(d.last_seen);',
  '    }',
  '    updatePingUI(d);',
  '    deviceState[d.device_id] = d;',
  '  });',
  '}',

  'window.sendCmd = async function(deviceId, command, args) {',
  '  await api("/api/device/command", { method:"POST", body: JSON.stringify({ device_id: deviceId, command, args: args || "" }) });',
  '  loadConsole(deviceId);',
  '};',
  'window.sendCustomCmd = async function(deviceId) {',
  '  const inp = document.getElementById("cmd-" + deviceId);',
  '  const raw = inp.value.trim();',
  '  if (!raw) return;',
  '  let command = raw, args = "";',
  '  const sp = raw.indexOf(" ");',
  '  if (sp > 0) { command = raw.substring(0, sp); args = raw.substring(sp + 1); }',
  '  inp.value = "";',
  '  await api("/api/device/command", { method:"POST", body: JSON.stringify({ device_id: deviceId, command, args }) });',
  '  loadConsole(deviceId);',
  '};',

  'let lastConsoleHash = {};',
  'async function loadConsole(deviceId) {',
  '  const el = document.getElementById("console-" + deviceId);',
  '  if (!el) return;',
  '  const [cmdsRes, logsRes] = await Promise.all([',
  '    api("/api/device/command-history?device_id=" + deviceId),',
  '    api("/api/device/logs?device_id=" + deviceId)',
  '  ]);',
  '  let html = "";',
  '  if (logsRes.ok && logsRes.logs && logsRes.logs.length) {',
  '    html += "<div style=\\"color:#64748b;\\">--- device log ---</div>";',
  '    logsRes.logs.forEach(l => {',
  '      html += "[" + new Date(l.ts).toLocaleTimeString() + "] " + l.line + "\\n";',
  '    });',
  '  }',
  '  if (cmdsRes.ok && cmdsRes.history && cmdsRes.history.length) {',
  '    html += "<div style=\\"color:#64748b;margin-top:6px;\\">--- commands ---</div>";',
  '    cmdsRes.history.forEach(c => {',
  '      const st = c.status === "done" ? "✔" : c.status === "error" ? "✘" : "…";',
  '      html += st + " " + c.command + (c.args ? " " + c.args : "") + " [" + c.status + "] " + (c.result || "") + "\\n";',
  '    });',
  '  }',
  '  if (!html) html = "No output yet.";',
  '  if (lastConsoleHash[deviceId] !== html) {',
  '    lastConsoleHash[deviceId] = html;',
  '    el.innerHTML = html;',
  '    el.scrollTop = el.scrollHeight;',
  '  }',
  '}',

  'function setBar(id, pct) { $(id).style.width = Math.max(0, Math.min(100, pct)) + "%"; }',
  'function setPill(id, on) { $(id).classList.toggle("on", !!on); }',
  'function drawLineChart(canvasId, rows, series) {',
  '  const canvas = $(canvasId);',
  '  const ctx = canvas.getContext("2d");',
  '  const W = canvas.width, H = canvas.height;',
  '  ctx.clearRect(0, 0, W, H);',
  '  if (!rows || rows.length < 2) {',
  '    ctx.fillStyle = "#64748b"; ctx.font = "13px sans-serif"; ctx.textAlign = "center";',
  '    ctx.fillText("Not enough data yet…", W / 2, H / 2);',
  '    return;',
  '  }',
  '  const padL = 36, padR = 12, padT = 12, padB = 20;',
  '  const plotW = W - padL - padR, plotH = H - padT - padB;',
  '  ctx.strokeStyle = "#273449"; ctx.lineWidth = 1;',
  '  for (let i = 0; i <= 4; i++) {',
  '    const y = padT + (plotH / 4) * i;',
  '    ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(W - padR, y); ctx.stroke();',
  '    ctx.fillStyle = "#64748b"; ctx.font = "10px sans-serif"; ctx.textAlign = "right";',
  '    ctx.fillText(String(1023 - Math.round((1023 / 4) * i)), padL - 6, y + 3);',
  '  }',
  '  series.forEach(s => {',
  '    ctx.beginPath(); ctx.strokeStyle = s.color; ctx.lineWidth = 2;',
  '    rows.forEach((r, i) => {',
  '      const x = padL + (plotW / (rows.length - 1)) * i;',
  '      const y = padT + plotH - (Number(r[s.key]) / 1023) * plotH;',
  '      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);',
  '    });',
  '    ctx.stroke();',
  '  });',
  '}',

  'function renderAreca(d) {',
  '  const s1 = Number(d.s1)||0, s2 = Number(d.s2)||0, s3 = Number(d.s3)||0;',
  '  const ldr = Number(d.ldr)||0, rain = Number(d.rain)||0;',
  '  $("d15v").textContent = s1; $("d30v").textContent = s2; $("d45v").textContent = s3;',
  '  const pct = v => Math.max(0, Math.min(100, (v / 1023) * 100));',
  '  $("d15").style.width = pct(s1) + "%"; $("d30").style.width = pct(s2) + "%"; $("d45").style.width = pct(s3) + "%";',
  '  $("ldr").textContent = ldr; $("rain").textContent = rain;',
  '  $("temp").textContent = d.temp; $("hum").textContent = d.hum;',
  '  setBar("ldrbar", pct(ldr)); setBar("rainbar", pct(rain));',
  '  const deepDry = s3 > 600, shallowDry = s1 > 600, raining = rain < 400, daylight = ldr > 400;',
  '  setPill("pillDaylight", daylight); setPill("pillRain", raining); setPill("pillDry", deepDry);',
  '  const pumpOn = Number(d.pump) === 1;',
  '  setPill("pillPump", pumpOn);',
  '  const banner = $("arecaBanner");',
  '  banner.classList.remove("safe","warn","orange","critical");',
  '  let state = "SOIL OPTIMAL", sub = "Root zone moisture is sufficient.", cls = "safe";',
  '  if (pumpOn) { state = "PUMP RUNNING"; sub = "Irrigation pump active — manual override."; cls = "orange"; }',
  '  else if (raining) { state = "RAIN DETECTED"; sub = "Irrigation suspended."; cls = "warn"; }',
  '  else if (deepDry && daylight) { state = "IRRIGATION RECOMMENDED"; sub = "Deep zone dry."; cls = "orange"; }',
  '  else if (deepDry) { state = "DEEP ZONE DRY"; sub = "Waiting for daylight."; cls = "warn"; }',
  '  else if (shallowDry) { state = "SURFACE DRYING"; sub = "Deep still moist."; cls = "warn"; }',
  '  banner.classList.add(cls);',
  '  $("arecaTitle").textContent = state; $("arecaSub").textContent = sub;',
  '}',

  'function renderLpgSafety(d) {',
  '  const peak = Math.max(Number(d.mq5)||0, Number(d.mq7)||0);',
  '  const riskPct = Math.min(100, Math.round((peak / 1023) * 100));',
  '  $("riskPct").textContent = riskPct + "%"; $("riskFill").style.width = riskPct + "%"; $("riskPeak").textContent = peak;',
  '  const banner = $("safetyBanner");',
  '  banner.classList.remove("safe","warn","critical");',
  '  let state = "ALL CLEAR", sub = "No combustible gas detected.";',
  '  if (Number(d.alarm) || riskPct >= 70) { banner.classList.add("critical"); state = "GAS LEAK DETECTED"; sub = "Alarm active!"; }',
  '  else if (riskPct >= 35) { banner.classList.add("warn"); state = "ELEVATED RISK"; sub = "Monitoring closely."; }',
  '  else banner.classList.add("safe");',
  '  $("safetyTitle").textContent = state; $("safetySub").textContent = sub;',
  '  setPill("pillBuzzer", d.buzzer); setPill("pillFan", d.fan); setPill("pillRed", d.red_led); setPill("pillGreen", d.green_led);',
  '  const cut = Number(d.gas_cut)||0;',
  '  const valveCard = $("valveCard");',
  '  valveCard.classList.toggle("cut", cut === 1); valveCard.classList.toggle("flowing", cut === 0);',
  '  $("valveState").textContent = cut ? "CUT" : "OPEN";',
  '  $("valveSub").textContent = cut ? "Valve rotated 90° — supply closed." : "Valve open — gas flowing.";',
  '  const temp = Number(d.temp)||0;',
  '  $("lpgTemp").textContent = d.temp; $("lpgHum").textContent = d.hum;',
  '  $("envWarn").classList.toggle("active", temp >= 35);',
  '}',

  'async function poll() {',
  '  if (!currentProject || !me || polling) return;',
  '  polling = true;',
  '  try {',
  '    const d = await api("/api/latest?project=" + currentProject);',
  '    if (d.ts && d.ts !== lastTs) {',
  '      lastTs = d.ts;',
  '      const hist = await api("/api/history?project=" + currentProject);',
  '      if (currentProject === "lpg") {',
  '        $("mq5").textContent = d.mq5; $("mq7").textContent = d.mq7;',
  '        setBar("mq5bar", d.mq5 / 1023 * 100); setBar("mq7bar", d.mq7 / 1023 * 100);',
  '        renderLpgSafety(d);',
  '        drawLineChart("lpgChart", hist, [{key:"mq5",color:"#22d3ee"},{key:"mq7",color:"#fbbf24"}]);',
  '      } else {',
  '        renderAreca(d);',
  '        drawLineChart("arecaChart", hist, [{key:"s1",color:"#22d3ee"},{key:"s2",color:"#34d399"},{key:"s3",color:"#fb923c"}]);',
  '      }',
  '    }',
  '    const age = d.ts ? (Date.now() - d.ts) / 1000 : 9999;',
  '    const dot = $("dot");',
  '    dot.className = "dot " + (age < 10 ? "live" : age < 60 ? "stale" : "dead");',
  '    $("statusText").textContent = age < 10 ? "live" : age < 60 ? "stale (" + Math.floor(age) + "s)" : "no data";',
  '  } catch (e) { $("statusText").textContent = "fetch error"; }',
  '  finally { polling = false; }',
  '}',

  '$("cutValveBtn").addEventListener("click", async () => {',
  '  await api("/api/gas-cut", { method:"POST", body: JSON.stringify({ cut: 1 }) });',
  '  lastTs = 0; poll();',
  '});',
  '$("openValveBtn").addEventListener("click", async () => {',
  '  await api("/api/gas-cut", { method:"POST", body: JSON.stringify({ cut: 0 }) });',
  '  lastTs = 0; poll();',
  '});',

  '$("pumpOnBtn").addEventListener("click", async () => {',
  '  await api("/api/pump", { method:"POST", body: JSON.stringify({ pump: 1 }) });',
  '  lastTs = 0; poll();',
  '});',
  '$("pumpOffBtn").addEventListener("click", async () => {',
  '  await api("/api/pump", { method:"POST", body: JSON.stringify({ pump: 0 }) });',
  '  lastTs = 0; poll();',
  '});',

  'function syncDemoBtn() {',
  '  const btn = $("demoBtn");',
  '  if (!btn) return;',
  '  btn.textContent = demoOn ? "STOP DEMO" : "START DEMO";',
  '  btn.className = "demo" + (demoOn ? "-on" : "");',
  '}',
  '$("demoBtn").addEventListener("click", async () => {',
  '  const next = !demoOn;',
  '  const r = await api("/api/demo", { method:"POST", body: JSON.stringify({ on: next ? 1 : 0 }) });',
  '  if (!r.ok) { alert(r.error || "demo failed"); return; }',
  '  demoOn = next;',
  '  syncDemoBtn();',
  '  lastTs = 0; poll();',
  '});',

  '(async () => { await refreshMe(); })();',
  'setInterval(poll, 1000);',
  'setInterval(() => { if (currentTab === "devices" && token) loadDevices(); }, 3000);',
  '</script>',
  '</body>',
  '</html>'
].join('\n');

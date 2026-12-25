// ============================================================
// ArecaNet / GasGuard — Dynamic Sensor System + AI Firmware Generator
// ============================================================

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS });
    }

    if (path === "/api/ping" && method === "GET") return json({ ok: true, ts: Date.now() });

    // ---------- Admin bootstrap ----------
    if (path === "/api/admin/setup" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { username, password } = await request.json();
        if (!username || !password) return json({ ok: false, error: "missing fields" }, 400);
        const ex = await env.DB.prepare(`SELECT id FROM users WHERE username = ?`).bind(username).first();
        if (ex) return json({ ok: false, error: "user exists" }, 409);
        const hash = await hashPassword(password);
        await env.DB.prepare(`INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?, ?, 1, ?)`).bind(username, hash, Date.now()).run();
        return json({ ok: true, username, is_admin: 1 });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- Auth ----------
    if (path === "/api/auth/signup" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { username, password } = await request.json();
        if (!username || !password) return json({ ok: false, error: "missing" }, 400);
        if (username.length < 3) return json({ ok: false, error: "username too short" }, 400);
        if (password.length < 6) return json({ ok: false, error: "password too short" }, 400);
        const ex = await env.DB.prepare(`SELECT id FROM users WHERE username = ?`).bind(username).first();
        if (ex) return json({ ok: false, error: "username taken" }, 409);
        const hash = await hashPassword(password);
        await env.DB.prepare(`INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?, ?, 0, ?)`).bind(username, hash, Date.now()).run();
        const user = await env.DB.prepare(`SELECT id, username, is_admin FROM users WHERE username = ?`).bind(username).first();
        const token = randomHex(32); const now = Date.now();
        await env.DB.prepare(`INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`).bind(token, user.id, now, now + 1000*60*60*24*30).run();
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
        const ok = await verifyPassword(password, user.password_hash);
        if (!ok) return json({ ok: false, error: "invalid credentials" }, 401);
        const token = randomHex(32); const now = Date.now();
        await env.DB.prepare(`INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`).bind(token, user.id, now, now + 1000*60*60*24*30).run();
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

    // ---------- Device register / claim ----------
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

    // ---------- Devices list ----------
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

    // ---------- Device role ----------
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

    // ---------- Device config (ESP polls) ----------
    if (path === "/api/device/config" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const deviceId = url.searchParams.get("device_id") || "";
      if (!deviceId) return json({ ok: false, error: "missing device_id" }, 400);
      try {
        const row = await env.DB.prepare(`SELECT device_id, project, role, parent_id, claimed FROM devices WHERE device_id = ?`).bind(deviceId).first();
        if (!row) return json({ ok: false, error: "not registered" }, 404);
        const { results } = await env.DB.prepare(`SELECT id, sensor_type, label, pin, config FROM device_sensors WHERE device_id = ? ORDER BY id ASC`).bind(deviceId).all();
        return json({ ok: true, ...row, sensors: results || [] });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- Sensor catalog ----------
    if (path === "/api/sensor-catalog" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const { results } = await env.DB.prepare(`SELECT type, label, category, unit, project FROM sensor_catalog ORDER BY label`).all();
        return json({ ok: true, catalog: results || [] });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- Device sensors (list / add / delete) ----------
    if (path === "/api/device/sensors" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      const deviceId = url.searchParams.get("device_id") || "";
      try {
        const { results } = await env.DB.prepare(`SELECT id, device_id, sensor_type, label, pin, config, created_at FROM device_sensors WHERE device_id = ? ORDER BY id ASC`).bind(deviceId).all();
        return json({ ok: true, sensors: results || [] });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    if (path === "/api/device/sensors" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const { device_id, sensor_type, label, pin, config } = await request.json();
        if (!device_id || !sensor_type) return json({ ok: false, error: "missing fields" }, 400);
        const cat = await env.DB.prepare(`SELECT type FROM sensor_catalog WHERE type = ?`).bind(sensor_type).first();
        if (!cat) return json({ ok: false, error: "unknown sensor_type" }, 400);
        await env.DB.prepare(
          `INSERT INTO device_sensors (device_id, sensor_type, label, pin, config, created_at) VALUES (?, ?, ?, ?, ?, ?)`
        ).bind(device_id, sensor_type, label || sensor_type, pin || "", config || "", Date.now()).run();
        return json({ ok: true });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    if (path.startsWith("/api/device/sensors/") && method === "DELETE") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      const id = path.split("/").pop();
      try {
        await env.DB.prepare(`DELETE FROM device_sensors WHERE id = ?`).bind(id).run();
        return json({ ok: true });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- Sensor readings (latest per device/sensor) ----------
    if (path === "/api/sensor-readings/latest" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const deviceId = url.searchParams.get("device_id") || "";
      if (!deviceId) return json({ ok: false, error: "missing device_id" }, 400);
      try {
        const { results } = await env.DB.prepare(
          `SELECT sr.sensor_type, sr.label, sr.value, sr.raw, sr.ts
           FROM sensor_readings sr
           WHERE sr.device_id = ?
           AND sr.id IN (
             SELECT MAX(id) FROM sensor_readings
             WHERE device_id = ? GROUP BY sensor_type, label
           )
           ORDER BY sr.label`
        ).bind(deviceId, deviceId).all();
        return json({ ok: true, readings: results || [] });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- Project latest readings (all devices) ----------
    if (path === "/api/sensor-readings/project" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();
      try {
        const devs = await env.DB.prepare(
          u.is_admin
            ? `SELECT device_id FROM devices WHERE project = ?`
            : `SELECT device_id FROM devices WHERE project = ? AND owner_id = ?`
        ).bind(...(u.is_admin ? [project] : [project, u.id])).all();
        const deviceIds = (devs.results || []).map(d => d.device_id);
        if (deviceIds.length === 0) return json({ ok: true, devices: [] });

        const out = [];
        for (const did of deviceIds) {
          const { results } = await env.DB.prepare(
            `SELECT sr.sensor_type, sr.label, sr.value, sr.raw, sr.ts
             FROM sensor_readings sr
             WHERE sr.device_id = ?
             AND sr.id IN (
               SELECT MAX(id) FROM sensor_readings
               WHERE device_id = ? GROUP BY sensor_type, label
             )
             ORDER BY sr.label`
          ).bind(did, did).all();
          out.push({ device_id: did, readings: results || [] });
        }
        return json({ ok: true, devices: out });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- Sensor readings history ----------
    if (path === "/api/sensor-readings/history" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const deviceId = url.searchParams.get("device_id") || "";
      const sensorType = url.searchParams.get("sensor_type") || "";
      const label = url.searchParams.get("label") || "";
      const limit = Math.min(100, Number(url.searchParams.get("limit")) || 30);
      try {
        const { results } = await env.DB.prepare(
          `SELECT value, raw, ts FROM sensor_readings
           WHERE device_id = ? AND sensor_type = ? AND label = ?
           ORDER BY ts DESC LIMIT ?`
        ).bind(deviceId, sensorType, label, limit).all();
        return json({ ok: true, history: (results || []).reverse() });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- Generic ESP report (new) ----------
    if (path === "/api/report/generic" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const d = await request.json();
        const deviceId = d.device_id || "";
        if (!deviceId || !Array.isArray(d.sensors)) return json({ ok: false, error: "missing device_id or sensors[]" }, 400);
        const ts = Date.now();
        const ping_ms = Number(d.ping_ms) || 0;
        const public_ip = d.public_ip || "";

        // Update device metadata
        await env.DB.prepare(
          `UPDATE devices SET last_seen = ?, ip_address = ?, public_ip = COALESCE(NULLIF(?, ''), public_ip), ping_ms = ?, wifi_ssid = COALESCE(NULLIF(?, ''), wifi_ssid) WHERE device_id = ?`
        ).bind(ts, d.ip || "", public_ip, ping_ms, d.wifi_ssid || "", deviceId).run();
        if (d.lat && d.lon) {
          await env.DB.prepare(`UPDATE devices SET lat = ?, lon = ? WHERE device_id = ?`).bind(Number(d.lat), Number(d.lon), deviceId).run();
        }

        // Insert each sensor reading
        for (const s of d.sensors) {
          if (!s.type) continue;
          await env.DB.prepare(
            `INSERT INTO sensor_readings (device_id, sensor_type, label, value, raw, ts) VALUES (?, ?, ?, ?, ?, ?)`
          ).bind(deviceId, s.type, s.label || s.type, Number(s.value) || 0, s.raw ? JSON.stringify(s.raw) : "", ts).run();
        }

        // Commands in the response — for this device, look up any pending control commands
        const dev = await env.DB.prepare(`SELECT project, role FROM devices WHERE device_id = ?`).bind(deviceId).first();
        const project = dev?.project || "areca";
        const cmd = project === "lpg"
          ? await env.DB.prepare(`SELECT gas_cut FROM commands WHERE project = 'lpg'`).first()
          : await env.DB.prepare(`SELECT pump FROM commands WHERE project = 'areca'`).first();

        return json({
          ok: true,
          ts,
          device_id: deviceId,
          commands: project === "lpg"
            ? { gas_cut: cmd ? Number(cmd.gas_cut) : 0 }
            : { pump: cmd ? Number(cmd.pump) : 0 },
        });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- Legacy report (kept for backward compat) ----------
    if (path === "/api/report" && method === "POST") {
      // ... same as before, unchanged ...
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      try {
        const d = await request.json();
        const project = (d.project || "areca").toLowerCase();
        const ts = Date.now();
        const ping_ms = Number(d.ping_ms) || 0;
        const public_ip = d.public_ip || "";

        if (project === "lpg") {
          const alarm = Number(d.alarm) || 0;
          await env.DB.prepare(`INSERT INTO lpg_readings (mq5, mq7, red_led, green_led, buzzer, fan, alarm, temp, hum, ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).bind(
            Number(d.mq5) || 0, Number(d.mq7) || 0, Number(d.red_led) || 0, Number(d.green_led) || 0,
            Number(d.buzzer) || 0, Number(d.fan) || 0, alarm, Number(d.temp) || 0, Number(d.hum) || 0, ts
          ).run();
          if (d.device_id) await env.DB.prepare(`UPDATE devices SET last_seen = ?, ip_address = ?, public_ip = COALESCE(NULLIF(?, ''), public_ip), ping_ms = ?, wifi_ssid = COALESCE(NULLIF(?, ''), wifi_ssid) WHERE device_id = ?`).bind(ts, d.ip || "", public_ip, ping_ms, d.wifi_ssid || "", d.device_id).run();
          const cmd = await env.DB.prepare(`SELECT gas_cut FROM commands WHERE project = 'lpg'`).first();
          return json({ ok: true, project: "lpg", ts, gas_cut: cmd ? Number(cmd.gas_cut) : 0 });
        }

        let role = "parent", parentId = d.parent_id || "";
        if (d.device_id) {
          const dev = await env.DB.prepare(`SELECT role, parent_id FROM devices WHERE device_id = ?`).bind(d.device_id).first();
          if (dev) { role = dev.role || "parent"; if (role === "child") parentId = parentId || dev.parent_id || ""; }
        }
        if (role === "child") {
          await env.DB.prepare(`INSERT INTO child_readings (device_id, parent_id, s1, s2, s3, ldr, rain, temp, hum, ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).bind(d.device_id || "", parentId, Number(d.s1) || 0, Number(d.s2) || 0, Number(d.s3) || 0, Number(d.ldr) || 0, Number(d.rain) || 0, Number(d.temp) || 0, Number(d.hum) || 0, ts).run();
          return json({ ok: true, project: "areca", role: "child", ts });
        }
        await env.DB.prepare(`INSERT INTO readings (s1, s2, s3, ldr, rain, temp, hum, ts, project) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).bind(Number(d.s1) || 0, Number(d.s2) || 0, Number(d.s3) || 0, Number(d.ldr) || 0, Number(d.rain) || 0, Number(d.temp) || 0, Number(d.hum) || 0, ts, "areca").run();
        if (d.device_id) await env.DB.prepare(`UPDATE devices SET last_seen = ?, ip_address = ?, public_ip = COALESCE(NULLIF(?, ''), public_ip), ping_ms = ?, wifi_ssid = COALESCE(NULLIF(?, ''), wifi_ssid) WHERE device_id = ?`).bind(ts, d.ip || "", public_ip, ping_ms, d.wifi_ssid || "", d.device_id).run();
        const cmd = await env.DB.prepare(`SELECT pump FROM commands WHERE project = 'areca'`).first();
        return json({ ok: true, project: "areca", role: "parent", ts, pump: cmd ? cmd.pump : 0 });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- Latest / history (legacy, kept) ----------
    if (path === "/api/latest" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();
      try {
        if (project === "lpg") {
          const row = await env.DB.prepare(`SELECT mq5, mq7, red_led, green_led, buzzer, fan, alarm, temp, hum, ts, demo FROM lpg_readings ORDER BY id DESC LIMIT 1`).first();
          return json({ ok: true, project: "lpg", latest: row || null });
        }
        const row = await env.DB.prepare(`SELECT s1, s2, s3, ldr, rain, temp, hum, ts FROM readings WHERE project = 'areca' ORDER BY id DESC LIMIT 1`).first();
        return json({ ok: true, project: "areca", latest: row || null });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    if (path === "/api/history" && method === "GET") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();
      const limit = Math.min(200, Number(url.searchParams.get("limit")) || 50);
      try {
        if (project === "lpg") {
          const { results } = await env.DB.prepare(`SELECT mq5, mq7, red_led, green_led, buzzer, fan, alarm, temp, hum, ts FROM lpg_readings ORDER BY id DESC LIMIT ?`).bind(limit).all();
          return json({ ok: true, project: "lpg", history: (results || []).reverse() });
        }
        const { results } = await env.DB.prepare(`SELECT s1, s2, s3, ldr, rain, temp, hum, ts FROM readings WHERE project = 'areca' ORDER BY id DESC LIMIT ?`).bind(limit).all();
        return json({ ok: true, project: "areca", history: (results || []).reverse() });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- Commands (device polls for web-issued commands) ----------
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
        await env.DB.prepare(`UPDATE device_commands SET status = 'done', result = 'no result (timeout)' WHERE status = 'in-flight' AND executed_at < ?`).bind(Date.now() - 60000).run();
        const { results } = await env.DB.prepare(`SELECT id, command, args, created_at FROM device_commands WHERE device_id = ? AND status = 'pending' ORDER BY id ASC LIMIT 5`).bind(deviceId).all();
        const cmds = results || [];
        for (const c of cmds) await env.DB.prepare(`UPDATE device_commands SET status = 'in-flight', executed_at = ? WHERE id = ?`).bind(Date.now(), c.id).run();
        return json({ ok: true, commands: cmds });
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

    // ---------- Device logs ----------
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

    // ---------- Demo mode (LPG) ----------
    if (path === "/api/demo" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const { on } = await request.json();
        const val = Number(on) ? 1 : 0;
        if (!u.is_admin) {
          const own = await env.DB.prepare(`SELECT id FROM devices WHERE owner_id = ? AND project = 'lpg' LIMIT 1`).bind(u.id).first();
          if (!own) return json({ ok: false, error: "forbidden" }, 403);
        }
        await env.DB.prepare(`UPDATE users SET demo_lpg = ? WHERE id = ?`).bind(val, u.id).run();
        const ex = await env.DB.prepare(`SELECT project FROM commands WHERE project = 'lpg'`).first();
        if (ex) await env.DB.prepare(`UPDATE commands SET gas_cut = ?, updated_at = ? WHERE project = 'lpg'`).bind(val, Date.now()).run();
        else await env.DB.prepare(`INSERT INTO commands (project, pump, gas_cut, updated_at) VALUES ('lpg', 0, ?, ?)`).bind(val, Date.now()).run();
        return json({ ok: true, demo_lpg: val });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- Gas cut (LPG) ----------
    if (path === "/api/gas-cut" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const { cut } = await request.json();
        const val = Number(cut) ? 1 : 0;
        const ex = await env.DB.prepare(`SELECT project FROM commands WHERE project = 'lpg'`).first();
        if (ex) await env.DB.prepare(`UPDATE commands SET gas_cut = ?, updated_at = ? WHERE project = 'lpg'`).bind(val, Date.now()).run();
        else await env.DB.prepare(`INSERT INTO commands (project, pump, gas_cut, updated_at) VALUES ('lpg', 0, ?, ?)`).bind(val, Date.now()).run();
        return json({ ok: true, gas_cut: val });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- Pump (Areca) ----------
    if (path === "/api/pump" && method === "POST") {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const { pump } = await request.json();
        const val = Number(pump) ? 1 : 0;
        const ex = await env.DB.prepare(`SELECT project FROM commands WHERE project = 'areca'`).first();
        if (ex) await env.DB.prepare(`UPDATE commands SET pump = ?, updated_at = ? WHERE project = 'areca'`).bind(val, Date.now()).run();
        else await env.DB.prepare(`INSERT INTO commands (project, pump, gas_cut, updated_at) VALUES ('areca', ?, 0, ?)`).bind(val, Date.now()).run();
        return json({ ok: true, pump: val });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- Delete device (cascade) ----------
    if (path.startsWith("/api/device/") && method === "DELETE" && path.split("/").length === 4) {
      if (!env.DB) return json({ ok: false, error: "DB missing" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      const did = decodeURIComponent(path.split("/").pop());
      try {
        const row = await env.DB.prepare(`SELECT id, owner_id FROM devices WHERE device_id = ?`).bind(did).first();
        if (!row) return json({ ok: false, error: "device not found" }, 404);
        if (!u.is_admin && row.owner_id !== u.id) return json({ ok: false, error: "forbidden" }, 403);
        await env.DB.prepare(`DELETE FROM device_sensors WHERE device_id = ?`).bind(did).run();
        await env.DB.prepare(`DELETE FROM sensor_readings WHERE device_id = ?`).bind(did).run();
        await env.DB.prepare(`DELETE FROM device_commands WHERE device_id = ?`).bind(did).run();
        await env.DB.prepare(`DELETE FROM device_logs WHERE device_id = ?`).bind(did).run();
        await env.DB.prepare(`DELETE FROM devices WHERE device_id = ?`).bind(did).run();
        return json({ ok: true, device_id: did });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- Reverse geocode ----------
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

    // ---------- AI Firmware Generator ----------
    if (path === "/api/ai/generate-firmware" && method === "POST") {
      if (!env.GROQ_API_KEY) return json({ ok: false, error: "GROQ_API_KEY not configured in Worker secrets" }, 500);
      const u = await currentUser(request, env);
      if (!u) return json({ ok: false, error: "unauthorized" }, 401);
      try {
        const body = await request.json();
        const deviceType = (body.device_type || "areca").toLowerCase();
        const connection = (body.connection || "wifi").toLowerCase();
        const deviceId = body.device_id || "";
        const sensors = Array.isArray(body.sensors) ? body.sensors : [];

        if (!deviceId) return json({ ok: false, error: "missing device_id" }, 400);

        // Build sensor config from D1 if not supplied
        let sensorList = sensors;
        if (sensorList.length === 0) {
          const r = await env.DB.prepare(`SELECT sensor_type, label, pin, config FROM device_sensors WHERE device_id = ?`).bind(deviceId).all();
          sensorList = r.results || [];
        }

        const REF_SKETCH = [
"/* ===== REFERENCE SKETCH — copy this structure exactly ===== */",
"#include <ESP8266WiFi.h>",
"#include <ESP8266HTTPClient.h>",
"#include <WiFiClientSecure.h>",
"#include <EEPROM.h>",
"#include <ArduinoJson.h>",
"#include <vector>",
"#include <map>",
"",
"const char* WORKER_BASE = \"https://arecanet.msiddhanthjain.workers.dev\";",
"#define EEPROM_SIZE 512",
"#define EEPROM_MAGIC 0xA5",
"#define MAX_NETWORKS 4",
"#define EE_OFF_CLAIMED 202",
"#define EE_OFF_PAIR    203",
"#define EE_OFF_TOKEN   235",
"#define EE_OFF_DEVICE_ID 300",
"#define EE_STR_LEN 32",
"",
"struct Network { char ssid[32]; char pass[64]; };",
"struct SensorCfg { String type; String label; String pin; };",
"std::vector<SensorCfg> sensorList;",
"String deviceId = \"\";",
"String deviceToken = \"\";",
"String pairCode = \"\";",
"bool claimed = false;",
"bool demoMode = false;",
"unsigned long lastReport = 0;",
"unsigned long lastCmdPoll = 0;",
"unsigned long lastStun = 0;",
"int lastPingMs = 0;",
"String publicIp = \"\";",
"",
"int parsePin(String p) {",
"  p.trim(); p.toUpperCase();",
"  if (p == \"A0\") return A0;",
"  if (p.startsWith(\"D\")) return p.substring(1).toInt();",
"  return p.toInt();",
"}",
"",
"void loadSensorList(JsonArray arr) {",
"  sensorList.clear();",
"  for (JsonObject s : arr) {",
"    SensorCfg c;",
"    c.type = String((const char*)(s[\"sensor_type\"] | \"\"));",
"    c.label = String((const char*)(s[\"label\"] | \"\"));",
"    c.pin = String((const char*)(s[\"pin\"] | \"\"));",
"    sensorList.push_back(c);",
"  }",
"}",
"",
"void setup() {",
"  Serial.begin(115200);",
"  EEPROM.begin(EEPROM_SIZE);",
"  // manual clear if magic missing (NEVER EEPROM.format() on ESP8266)",
"  if (EEPROM.read(0) != EEPROM_MAGIC) {",
"    for (int i = 0; i < EEPROM_SIZE; i++) EEPROM.write(i, 0);",
"    EEPROM.write(0, EEPROM_MAGIC);",
"    EEPROM.commit();",
"  }",
"  WiFi.setPhyMode(WIFI_PHY_MODE_11G);",
"  WiFi.setSleepMode(WIFI_NONE_SLEEP);",
"  WiFi.begin(\"SSID\", \"PASS\");",
"  unsigned long t0 = millis();",
"  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 15000) delay(200);",
"  runStun();",
"  registerDevice();",
"  fetchConfig();",
"}",
"",
"void loop() {",
"  pollSerial();",
"  if (millis() - lastReport >= 2000) {",
"    lastReport = millis();",
"    reportTelemetry();",
"  }",
"  if (millis() - lastCmdPoll >= 2000) {",
"    lastCmdPoll = millis();",
"    pollCommands();",
"  }",
"  if (millis() - lastStun >= 30000) { lastStun = millis(); runStun(); }",
"}",
"",
"void reportTelemetry() {",
"  // build sensors[] dynamically from sensorList — see driver table",
"  DynamicJsonDocument doc(4096);",
"  doc[\"device_id\"] = deviceId;",
"  doc[\"wifi_ssid\"] = WiFi.SSID();",
"  doc[\"ip\"] = WiFi.localIP().toString();",
"  doc[\"public_ip\"] = publicIp;",
"  JsonArray arr = doc.createNestedArray(\"sensors\");",
"  for (auto &s : sensorList) {",
"    JsonObject o = arr.createNestedObject();",
"    o[\"type\"] = s.type;",
"    o[\"label\"] = s.label;",
"    // switch on s.type — soil_probe/ldr/rain_analog/mq* => analogRead(parsePin(s.pin))",
"    // dht11/dht22 => temp + raw{temp,hum}",
"    // relay/led/buzzer => digitalRead(parsePin(s.pin))?1:0",
"    // servo => last angle",
"    // gps => top-level lat/lon",
"  }",
"  // two-step ping measurement",
"  unsigned long t0 = millis();",
"  // ... HTTP POST to /api/report/generic ...",
"  lastPingMs = (int)(millis() - t0);",
"  // then send ping_ms in a second small POST? No — measure BEFORE building doc is wrong.",
"  // Correct: build doc WITHOUT ping_ms, measure POST, ping_ms shows up next cycle.",
"}",
"",
"void pollCommands() {",
"  // GET /api/device/commands?device_id=...",
"  // for each: execute(); POST /api/device/command-result",
"  // if command == reboot: POST result FIRST, then ESP.restart()",
"}",
"",
"String executeCommand(String cmd, String args) {",
"  if (cmd == \"reboot\") return \"__REBOOT__\";",
"  if (cmd == \"status\") return \"ok\";",
"  if (cmd == \"ping\") return \"pong\";",
"  if (cmd == \"demo\") { demoMode = (args.indexOf(\"on\") >= 0); return demoMode ? \"demo on\" : \"demo off\"; }",
"  if (cmd == \"relay\") return \"relay \" + args;",
"  return \"unknown\";",
"}",
"",
"void pollSerial() {",
"  if (!Serial.available()) return;",
"  String line = Serial.readStringUntil('\\n'); line.trim();",
"  if (line == \"/help\") Serial.println(\"/id /register /pair /status /ping /reboot /demo /list\");",
"  else if (line == \"/id\") Serial.println(deviceId);",
"  else if (line == \"/demo\") { demoMode = !demoMode; Serial.println(demoMode ? \"demo on\" : \"demo off\"); }",
"  // etc",
"}",
"/* ===== END REFERENCE ===== */"
].join("\n");

        const systemPrompt = "You are an expert Arduino/ESP8266 firmware engineer.\n" +
"Generate a complete, compilable Arduino sketch (.ino) for an ESP8266 board (Wemos D1 R2).\n\n" +
"WORKER_BASE = \"https://arecanet.msiddhanthjain.workers.dev\"\n\n" +
"## Endpoints (exact)\n" +
"- POST  /api/device/register     body: {\"device_id\":\"...\",\"project\":\"areca\"|\"lpg\",\"ip\":\"...\"}    returns: {\"ok\":true,\"pair_code\":\"XXXXXX\",\"claimed\":false,\"device_token\":\"...\",\"role\":\"parent\",\"parent_id\":\"\"}\n" +
"- GET   /api/device/config?device_id=<id>    returns: {\"ok\":true,\"project\":\"areca\",\"role\":\"parent\",\"parent_id\":\"\",\"claimed\":true,\"sensors\":[{\"id\":1,\"sensor_type\":\"soil_probe\",\"label\":\"Deep\",\"pin\":\"A0\",\"config\":\"\"},...]}\n" +
"- POST  /api/report/generic      body: {\"device_id\":\"...\",\"ip\":\"...\",\"wifi_ssid\":\"...\",\"ping_ms\":42,\"public_ip\":\"...\",\"sensors\":[{\"type\":\"soil_probe\",\"label\":\"Deep\",\"value\":512},{\"type\":\"dht11\",\"label\":\"Ambient\",\"value\":29.2,\"raw\":{\"temp\":29.2,\"hum\":64.0}}]}    returns: {\"ok\":true,\"ts\":...,\"commands\":{\"pump\":0}} or {\"commands\":{\"gas_cut\":0}}\n" +
"- GET   /api/device/commands?device_id=<id>    returns: {\"ok\":true,\"commands\":[{\"id\":123,\"command\":\"reboot\",\"args\":\"\"}]}\n" +
"- POST  /api/device/command-result    body: {\"id\":123,\"status\":\"done\",\"result\":\"...\"}   returns: {\"ok\":true}\n" +
"- POST  /api/device/log    body: {\"device_id\":\"...\",\"line\":\"...\"}\n\n" +
"## Device\n" +
"- device_id: " + deviceId + "   (hardcode as const char* DEVICE_ID)\n" +
"- device_type: " + deviceType + "   (project sent to Worker: \"areca\" or \"lpg\")\n" +
"- connection: " + connection + "   (wifi | cellular | satellite | radio)\n" +
"- sensors configured (" + sensorList.length + "):\n" +
sensorList.map(function(s){ return "  - type=" + s.sensor_type + " label=\"" + s.label + "\" pin=" + (s.pin || "auto") + " config=" + (s.config || ""); }).join("\n") + "\n\n" +
"## Sensor driver reference — read and format value per type\n" +
"- soil_probe (analog)    => analogRead(pin)  => value: 0..1023\n" +
"- ldr (analog)           => analogRead(pin)  => value: 0..1023\n" +
"- rain_analog (analog)   => analogRead(pin)  => value: 0..1023\n" +
"- mq5/mq7/mq2 (analog)   => analogRead(pin)  => value: 0..1023\n" +
"- dht11/dht22 (digital)  => dht.readTemperature()/readHumidity() => value = temp, raw = {\"temp\":T,\"hum\":H}\n" +
"- rain_digital (digital) => digitalRead(pin) ? 1023 : 0\n" +
"- relay (control)        => value = pump/gas_cut state from Worker response (0/1); GPIO pin output\n" +
"- servo (control)        => value = angle (0..180); command \"servo N\" sets angle\n" +
"- buzzer (control)       => value = 0/1\n" +
"- led_red / led_green    => value = 0/1\n" +
"- gps (serial, D5/D6)    => TinyGPSPlus via SoftwareSerial; send as two extra top-level fields in the payload: \"lat\":12.914,\"lon\":74.856\n\n" +
"## EEPROM layout (use these exact offsets)\n" +
"- 0        : EEPROM_MAGIC (0xA5)\n" +
"- 1        : netCount (uint8)\n" +
"- 2..201   : Network networks[4] — struct Network { char ssid[32]; char pass[64]; } (50 bytes each)\n" +
"- 300..331 : DEVICE_ID string (32 bytes, null-terminated)\n" +
"- 202      : claimed flag (0/1)\n" +
"- 203..234 : pairCode string (32 bytes)\n" +
"- 235..266 : deviceToken string (32 bytes)\n\n" +
"## Required sketch structure\n" +
"1. setup()\n" +
"   - Serial.begin(115200)\n" +
"   - EEPROM.begin(512)\n" +
"   - Load networks; if first boot (magic missing), write magic + generate 6-char device ID at offset 300\n" +
"   - WiFi connect with 15s timeout, setPhyMode(WIFI_PHY_MODE_11G), setSleepMode(WIFI_NONE_SLEEP)\n" +
"   - If no networks saved: ask for SSID + pass via Serial, save to EEPROM\n" +
"   - POST /api/device/register  => store pair_code, device_token\n" +
"   - GET  /api/device/config    => load sensors[] into RAM\n" +
"   - Print pair code to Serial if not claimed\n" +
"2. loop()\n" +
"   - pollSerial(): commands /register, /switch, /list, /pair, /ping, /status, /reboot, /clear, /help\n" +
"   - every 2000ms: readSensors() => build sensors[] => POST /api/report/generic with ping_ms = round-trip ms\n" +
"   - parse response.commands => drive relay/servo\n" +
"   - every 2000ms: GET /api/device/commands => for each: execute => POST /api/device/command-result\n" +
"   - reboot command: POST result FIRST, THEN ESP.restart()\n\n" +
"## Sensor read rule\n" +
"The sketch must handle sensors dynamically — for each entry in the fetched sensors[] array, switch on sensor_type:\n" +
"  if      (type == \"soil_probe\")   { v = analogRead(pinNum); addSensor(type,label,v,null); }\n" +
"  else if (type == \"dht11\" || type == \"dht22\") { float t=dht.readTemperature(), h=dht.readHumidity(); if(!isnan(t)&&!isnan(h)) addSensor(type,label,t,{\"temp\":t,\"hum\":h}); }\n" +
"  else if (type == \"relay\")        { addSensor(type,label, digitalRead(pinNum)?1:0, null); }\n" +
"  ...etc\n\n" +
"Pin parsing: accept \"A0\"->A0, \"D4\"->4, \"4\"->4. Store pin as a numeric GPIO.\n\n" +
"## Rules — strict\n" +
"- Output ONLY the complete .ino file. NO markdown fences, NO explanation text before or after.\n" +
"- Must include: #include <ESP8266WiFi.h>, <ESP8266HTTPClient.h>, <WiFiClientSecure.h>, <EEPROM.h>, <ArduinoJson.h>, <vector>, <map>\n" +
"- Conditionally include: <DHT.h> if any dht sensor; <Wire.h> + <LiquidCrystal_I2C.h> if LCD; <Servo.h> if any servo; <TinyGPSPlus.h> + <SoftwareSerial.h> if gps\n" +
"- Use WiFiClientSecure with client.setInsecure()\n" +
"- NEVER use EEPROM.format() — does NOT exist on ESP8266. Use a manual loop to clear.\n" +
"- DynamicJsonDocument(4096) — NOT 2048\n" +
"- ping_ms: two-step measurement — build doc WITHOUT ping_ms, POST, measure elapsed, send ping_ms in NEXT report cycle (or accept that ping_ms is one cycle behind; two-step is required to avoid stale value)\n" +
"- Sensor types for relay/controls: use \"relay\" — NOT \"pump\" or \"gas_cut\" (those are command fields, not sensor types)\n" +
"- DEMO MODE mandatory: /demo serial command toggles demoMode; \"demo on|off\" HTTP command sets it; when on, emit sinusoidal fake values per sensor type; print \"DEMO: label=value\" to Serial; RAM only (not EEPROM)\n" +
"- Use Serial.print() / println() — NOT Serial.printf() (non-standard on ESP8266)\n" +
"- Commands to support: \"reboot\", \"status\", \"ping\", \"pair\", \"list\", \"wifi-scan\", \"relay on\", \"relay off\", \"servo N\", \"pump 1\", \"pump 0\", \"gas_cut 1\", \"gas_cut 0\", \"demo on\", \"demo off\"\n" +
"- DHT: guard with isnan(); skip the sensor reading on NaN instead of sending junk\n" +
"- GPS: SoftwareSerial(D5, D6) — D5=RX, D6=TX; TinyGPSPlus gps.encode(nano.read()) each loop; include lat/lon in payload only when valid\n" +
"- STUN: implement via WiFiUDP against stun.l.google.com:19302 (parse XOR-MAPPED-ADDRESS) for public_ip\n" +
"- relay/servo commands arrive BOTH via /api/device/commands (web) AND as the 'commands' field in /api/report/generic response — handle both\n" +
"- If connection == \"cellular\": note in comments that TinyGSM would replace WiFiClient; keep WiFi path working anyway so the sketch compiles today\n" +
"- Max ~500 lines. Must compile on ESP8266 Arduino Core 3.1.2 with only the libraries listed above.\n" +
"- Start the file with a comment header: /* Generated by ArecaNet AI · device=" + deviceId + " · " + deviceType + " · " + connection + " */\n\n" +
"## REFERENCE SKETCH — copy this structure, fill in the sensor loop from the rules above\n" +
REF_SKETCH;

        const userPrompt = "Generate the complete .ino firmware for device " + deviceId + " (" + deviceType + ", " + connection + ") with the sensors listed in the system prompt.\n\n" +
"Follow the REFERENCE SKETCH structure exactly. Fill in the dynamic sensor loop from the sensors[] config fetched from /api/device/config. Do NOT hardcode sensors — always loop over the fetched sensorList.";

        const groqRes = await fetch("https://api.groq.com/openai/v1/chat/completions", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${env.GROQ_API_KEY}`,
          },
          body: JSON.stringify({
            model: "openai/gpt-oss-120b",
            messages: [
              { role: "system", content: systemPrompt },
              { role: "user", content: userPrompt },
            ],
            temperature: 0.3,
            max_tokens: 8000,
          }),
        });

        if (!groqRes.ok) {
          const errText = await groqRes.text();
          return json({ ok: false, error: "Groq API error: " + groqRes.status + " " + errText.slice(0, 200) }, 502);
        }

        const groqData = await groqRes.json();
        let code = groqData?.choices?.[0]?.message?.content || "";
        // Strip markdown fences if the model included them
        code = code.replace(/^```(?:ino|cpp|c\+\+)?\s*/i, "").replace(/```\s*$/i, "").trim();

        if (!code) return json({ ok: false, error: "empty response from Groq" }, 502);

        return json({ ok: true, device_id: deviceId, filename: `${deviceId}.ino`, code });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---------- Dashboard ----------
    if (path === "/" || path === "/dashboard") {
      return new Response(DASHBOARD_HTML, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }

    return new Response("Not found", { status: 404 });
  },
};

// ============================================================
// Helpers
// ============================================================
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...CORS },
  });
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
// DASHBOARD_HTML — dynamic, sensor-driven
// ============================================================
// (Full dynamic dashboard HTML — will follow in the next message)
const DASHBOARD_HTML = [
  '<!DOCTYPE html>',
  '<html lang="en">',
  '<head>',
  '<meta charset="utf-8">',
  '<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">',
  '<title>ArecaNet / GasGuard</title>',
  '<style>',
  '  :root{--bg:#0b1120;--card:#1e293b;--card-2:#273449;--text:#e2e8f0;--muted:#94a3b8;--accent:#22d3ee;--good:#34d399;--warn:#fbbf24;--bad:#f87171;--orange:#fb923c;}',
  '  *{box-sizing:border-box;}',
  '  body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);padding:24px;max-width:1400px;margin:0 auto;}',
  '  header{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px;flex-wrap:wrap;gap:12px;}',
  '  h1{font-size:24px;margin:0;font-weight:700;}',
  '  h1 span{color:var(--accent);}',
  '  .status-pill{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--muted);background:var(--card);padding:6px 14px;border-radius:999px;border:1px solid var(--card-2);}',
  '  .dot{width:8px;height:8px;border-radius:50%;background:var(--muted);}',
  '  .dot.live{background:var(--good);box-shadow:0 0 8px var(--good);}',
  '  .dot.stale{background:var(--warn);}',
  '  .dot.dead{background:var(--bad);}',
  '  button{background:var(--accent);color:#0b1120;border:none;padding:10px 20px;border-radius:8px;font-weight:600;cursor:pointer;font-size:14px;}',
  '  button:active{transform:scale(0.97);}',
  '  button.danger{background:var(--bad);color:#fff;}',
  '  button.ok{background:var(--good);color:#0b1120;}',
  '  button.ghost{background:transparent;color:var(--muted);border:1px solid var(--card-2);}',
  '  button.ghost:hover{color:var(--text);border-color:var(--accent);}',
  '  button.small{padding:6px 12px;font-size:12px;}',
  '  input,select{width:100%;padding:12px;background:var(--card-2);border:1px solid var(--card-2);border-radius:8px;color:var(--text);font-size:14px;margin-bottom:10px;}',
  '  input:focus,select:focus{outline:none;border-color:var(--accent);}',
  '  .modal-backdrop{position:fixed;inset:0;background:rgba(11,17,32,0.85);display:flex;align-items:center;justify-content:center;z-index:100;}',
  '  .modal-backdrop.hidden{display:none;}',
  '  .modal{background:var(--card);border:1px solid var(--card-2);border-radius:16px;padding:28px;max-width:520px;width:90%;max-height:90vh;overflow-y:auto;}',
  '  .modal.wide{max-width:720px;}',
  '  .modal h2{margin:0 0 8px;font-size:20px;}',
  '  .modal p{color:var(--muted);font-size:14px;margin:0 0 20px;}',
  '  .modal label{display:block;font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:0.06em;margin-bottom:4px;margin-top:12px;}',
  '  .auth-panel{max-width:420px;margin:80px auto;background:var(--card);border:1px solid var(--card-2);border-radius:16px;padding:28px;}',
  '  .auth-panel h2{margin:0 0 18px;font-size:20px;}',
  '  .auth-tabs{display:flex;gap:10px;margin-bottom:18px;}',
  '  .auth-tab{flex:1;padding:10px;text-align:center;border-radius:8px;background:var(--card-2);color:var(--muted);cursor:pointer;font-weight:600;font-size:14px;border:1px solid transparent;}',
  '  .auth-tab.active{color:var(--text);border-color:var(--accent);}',
  '  .tab-bar{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap;}',
  '  .tab-btn{padding:8px 16px;border-radius:8px;background:var(--card);color:var(--muted);border:1px solid var(--card-2);cursor:pointer;font-weight:600;font-size:13px;}',
  '  .tab-btn.active{color:var(--text);border-color:var(--accent);background:var(--card-2);}',
  '  .panel{background:var(--card);border-radius:12px;padding:18px;border:1px solid var(--card-2);margin-bottom:24px;}',
  '  .panel-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:8px;}',
  '  .panel-title{font-size:13px;font-weight:600;text-transform:uppercase;color:var(--muted);letter-spacing:0.06em;}',
  '  .device-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:16px;}',
  '  .device-card{background:var(--card);border:1px solid var(--card-2);border-radius:12px;padding:16px;min-width:0;}',
  '  .device-card h3{margin:0 0 4px;font-size:16px;display:flex;align-items:center;gap:8px;}',
  '  .device-card .meta{color:var(--muted);font-size:12px;margin-bottom:8px;}',
  '  .sensor-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-top:12px;}',
  '  .sensor-card{background:var(--card-2);border-radius:10px;padding:12px;border:1px solid transparent;}',
  '  .sensor-card .s-label{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:0.06em;margin-bottom:4px;}',
  '  .sensor-card .s-value{font-size:22px;font-weight:700;font-variant-numeric:tabular-nums;}',
  '  .sensor-card .s-unit{font-size:12px;color:var(--muted);margin-left:2px;}',
  '  .sensor-card .s-type{font-size:10px;color:var(--accent);margin-top:4px;font-family:monospace;}',
  '  .bar{height:5px;background:var(--card-2);border-radius:3px;margin-top:8px;overflow:hidden;}',
  '  .bar > div{height:100%;background:var(--accent);width:0%;transition:width 0.3s ease;}',
  '  .device-kv{display:grid;grid-template-columns:110px 1fr;gap:4px 10px;font-size:12px;color:var(--muted);margin-top:8px;}',
  '  .device-kv b{color:var(--text);font-weight:600;}',
  '  .serial-console{background:#000;border:1px solid var(--card-2);border-radius:8px;padding:12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#34d399;max-height:220px;overflow-y:auto;white-space:pre-wrap;word-break:break-all;}',
  '  .serial-input-row{display:flex;gap:8px;margin-top:10px;}',
  '  .serial-input-row input{flex:1;padding:10px;background:#000;border:1px solid var(--card-2);border-radius:8px;color:#34d399;font-family:ui-monospace,monospace;font-size:12px;margin:0;}',
  '  .cmd-quick{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px;}',
  '  .cmd-quick button{padding:6px 12px;font-size:12px;background:var(--card-2);color:var(--text);border:1px solid var(--card-2);border-radius:6px;cursor:pointer;}',
  '  .cmd-quick button:hover{border-color:var(--accent);}',
  '  .ping-wrap{display:flex;align-items:center;gap:16px;margin-top:12px;}',
  '  .ping-gauge{width:160px;height:100px;}',
  '  .ping-info{display:flex;flex-direction:column;gap:2px;}',
  '  .ping-info .label{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:0.06em;}',
  '  .ping-info .val{font-size:26px;font-weight:700;font-variant-numeric:tabular-nums;}',
  '  .ping-info .status{font-size:11px;font-weight:700;letter-spacing:0.08em;}',
  '  .ping-info .status.ok{color:var(--good);}',
  '  .ping-info .status.warn{color:var(--warn);}',
  '  .ping-info .status.bad{color:var(--bad);}',
  '  .sensor-row{display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid var(--card-2);font-size:13px;}',
  '  .sensor-row:last-child{border-bottom:none;}',
  '  .sensor-row .tag{font-family:monospace;font-size:11px;color:var(--accent);background:rgba(34,211,238,0.1);padding:2px 6px;border-radius:4px;}',
  '  pre.code{background:#000;color:#34d399;padding:14px;border-radius:8px;overflow-x:auto;font-family:ui-monospace,monospace;font-size:11px;max-height:400px;overflow-y:auto;white-space:pre;line-height:1.4;}',
  '  .muted{color:var(--muted);font-size:12px;}',
  '  .hidden{display:none !important;}',
  '  @media (max-width: 480px) { .device-grid{grid-template-columns:1fr;} .modal{padding:20px;} }',
  '</style>',
  '</head>',
  '<body>',

  // ---------- Selector modal ----------
  '<div class="modal-backdrop hidden" id="selectorModal">',
  '  <div class="modal">',
  '    <h2>Choose Project</h2>',
  '    <p>Which dashboard do you want to open?</p>',
  '    <button class="ghost" style="width:100%;text-align:left;padding:16px;margin-bottom:10px;" data-project="areca"><b>ArecaNet Irrigation</b><br><span class="muted">Soil · DHT11 · LDR · Rain · Pump · GPS</span></button>',
  '    <button class="ghost" style="width:100%;text-align:left;padding:16px;" data-project="lpg"><b>GasGuard — LPG Safety</b><br><span class="muted">MQ5 · MQ7 · DHT11 · Servo · Buzzer</span></button>',
  '  </div>',
  '</div>',

  // ---------- Pair modal ----------
  '<div class="modal-backdrop hidden" id="pairModal">',
  '  <div class="modal">',
  '    <h2>Add Device</h2>',
  '    <p>Enter the pair code shown on the device serial monitor.</p>',
  '    <input id="pairCode" placeholder="e.g. A7K3M9" maxlength="6" style="text-transform:uppercase;font-family:monospace;letter-spacing:0.1em;font-size:18px;">',
  '    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px;">',
  '      <button class="ghost" id="pairCancel">Cancel</button>',
  '      <button id="pairBtn">Claim Device</button>',
  '    </div>',
  '  </div>',
  '</div>',

  // ---------- Role modal ----------
  '<div class="modal-backdrop hidden" id="roleModal">',
  '  <div class="modal">',
  '    <h2>Edit Device Role</h2>',
  '    <p id="roleDeviceName" class="muted"></p>',
  '    <label>Role</label>',
  '    <select id="roleSelect"><option value="parent">Parent</option><option value="child">Child</option></select>',
  '    <label>Parent device ID (only for child)</label>',
  '    <input id="roleParent" placeholder="AG-XXXXXX">',
  '    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px;">',
  '      <button class="ghost" id="roleCancelBtn">Cancel</button>',
  '      <button class="ok" id="roleSaveBtn">Save Role</button>',
  '    </div>',
  '  </div>',
  '</div>',

  // ---------- Configure Sensors modal ----------
  '<div class="modal-backdrop hidden" id="sensorsModal">',
  '  <div class="modal wide">',
  '    <h2>Configure Sensors</h2>',
  '    <p id="sensorsDeviceName" class="muted"></p>',
  '    <div id="sensorsList" style="margin-bottom:16px;"></div>',
  '    <div style="border-top:1px solid var(--card-2);padding-top:16px;">',
  '      <div class="panel-title" style="margin-bottom:10px;">Add Sensor</div>',
  '      <label>Sensor type</label>',
  '      <select id="newSensorType"></select>',
  '      <label>Label (how it shows on dashboard)</label>',
  '      <input id="newSensorLabel" placeholder="e.g. Deep probe, Ambient DHT, Pump relay">',
  '      <label>Pin (optional)</label>',
  '      <input id="newSensorPin" placeholder="e.g. A0, D4, D8">',
  '      <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px;">',
  '        <button class="ghost" id="sensorsCloseBtn">Close</button>',
  '        <button class="ok" id="addSensorBtn">Add Sensor</button>',
  '      </div>',
  '    </div>',
  '  </div>',
  '</div>',

  // ---------- AI firmware modal ----------
  '<div class="modal-backdrop hidden" id="aiModal">',
  '  <div class="modal wide">',
  '    <h2>AI Firmware Generator</h2>',
  '    <p id="aiDeviceName" class="muted"></p>',
  '    <div id="aiForm">',
  '      <label>Device type</label>',
  '      <select id="aiType"><option value="areca">Areca (Irrigation)</option><option value="lpg">GasGuard (LPG Safety)</option></select>',
  '      <label>Connection type</label>',
  '      <select id="aiConn"><option value="wifi">WiFi</option><option value="cellular">Cellular</option><option value="satellite">Satellite</option><option value="radio">Radio (LoRa)</option></select>',
  '      <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px;">',
  '        <button class="ghost" id="aiCancelBtn">Cancel</button>',
  '        <button class="ok" id="aiGenBtn">Generate .ino</button>',
  '      </div>',
  '    </div>',
  '    <div id="aiOutput" class="hidden">',
  '      <div style="display:flex;justify-content:space-between;align-items:center;margin-top:16px;margin-bottom:8px;">',
  '        <div class="panel-title">Generated Firmware</div>',
  '        <button class="ok small" id="aiCopyBtn">Copy</button>',
  '      </div>',
  '      <pre class="code" id="aiCode"></pre>',
  '      <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px;">',
  '        <button class="ghost" id="aiDoneBtn">Close</button>',
  '      </div>',
  '    </div>',
  '  </div>',
  '</div>',

  // ---------- Auth panel ----------
  '<div class="auth-panel" id="authPanel">',
  '  <h2>ArecaNet / GasGuard</h2>',
  '  <div class="auth-tabs">',
  '    <div class="auth-tab active" id="tabLogin">Sign in</div>',
  '    <div class="auth-tab" id="tabSignup">New user</div>',
  '  </div>',
  '  <input id="u" placeholder="Username" autocomplete="username">',
  '  <input id="p" type="password" placeholder="Password" autocomplete="current-password">',
  '  <button id="authSubmit" style="width:100%;">Sign in</button>',
  '</div>',

  // ---------- App shell ----------
  '<div id="appShell" class="hidden">',
  '  <header>',
  '    <h1 id="title">Areca<span>Net</span></h1>',
  '    <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">',
  '      <div class="status-pill"><span class="dot" id="dot"></span><span id="statusText">waiting…</span></div>',
  '      <button class="ghost small" id="addDeviceBtn">+ Add Device</button>',
  '      <button class="ghost small" id="switchBtn">Switch Project</button>',
  '      <button class="ghost small" id="logoutBtn">Logout</button>',
  '    </div>',
  '  </header>',
  '  <div class="tab-bar">',
  '    <button class="tab-btn active" id="tabProject">Project</button>',
  '    <button class="tab-btn" id="tabDevices">Devices</button>',
  '  </div>',
  '  <div id="projectView">',
  '    <div id="projectDevices" class="device-grid"></div>',
  '  </div>',
  '  <div id="devicesView" class="hidden">',
  '    <div class="panel">',
  '      <div class="panel-header"><div class="panel-title">All Devices</div></div>',
  '      <div id="devicesCards" class="device-grid"></div>',
  '    </div>',
  '  </div>',
  '</div>',

  '<script>',
  'const $ = id => document.getElementById(id);',
  'let token = localStorage.getItem("arecanet_token") || "";',
  'let me = null;',
  'let currentProject = localStorage.getItem("arecanet_project") || "";',
  'let authMode = "login";',
  'let currentTab = "project";',
  'let editingDevice = "";',
  'let configuringDevice = "";',
  'let aiDevice = "";',
  'let deviceState = {};',
  'let devicesInited = "";',
  'let catalog = [];',
  'let lastConsoleHash = {};',

  'function show(id){ $(id).classList.remove("hidden"); }',
  'function hide(id){ $(id).classList.add("hidden"); }',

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

  // ---------- Auth ----------
  '$("tabLogin").addEventListener("click", () => setAuthMode("login"));',
  '$("tabSignup").addEventListener("click", () => setAuthMode("signup"));',
  'function setAuthMode(m){ authMode = m; $("tabLogin").classList.toggle("active", m==="login"); $("tabSignup").classList.toggle("active", m==="signup"); $("authSubmit").textContent = m==="login" ? "Sign in" : "Create account"; }',

  '$("authSubmit").addEventListener("click", async () => {',
  '  const username = $("u").value.trim(); const password = $("p").value;',
  '  if (!username || !password) { alert("Enter credentials"); return; }',
  '  const ep = authMode === "login" ? "/api/auth/login" : "/api/auth/signup";',
  '  const r = await api(ep, { method:"POST", body: JSON.stringify({ username, password }) });',
  '  if (!r.ok) { alert(r.error || "auth failed"); return; }',
  '  token = r.token; localStorage.setItem("arecanet_token", token);',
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
  '  $("authPanel").style.display = "none";',
  '  $("appShell").classList.remove("hidden");',
  '  await loadCatalog();',
  '  if (!currentProject) show("selectorModal");',
  '  else applyProject(currentProject);',
  '  return true;',
  '}',

  // ---------- Catalog ----------
  'async function loadCatalog() {',
  '  const r = await api("/api/sensor-catalog");',
  '  if (r.ok) catalog = r.catalog || [];',
  '}',

  // ---------- Project selector ----------
  '$("selectorModal").addEventListener("click", e => {',
  '  const btn = e.target.closest("[data-project]");',
  '  if (!btn) return;',
  '  currentProject = btn.dataset.project;',
  '  localStorage.setItem("arecanet_project", currentProject);',
  '  hide("selectorModal");',
  '  applyProject(currentProject);',
  '});',
  '$("switchBtn").addEventListener("click", () => show("selectorModal"));',

  'function applyProject(project) {',
  '  $("title").innerHTML = project === "lpg" ? "Gas<span>Guard</span>" : "Areca<span>Net</span>";',
  '  setTab("project");',
  '}',

  // ---------- Tabs ----------
  '$("tabProject").addEventListener("click", () => setTab("project"));',
  '$("tabDevices").addEventListener("click", () => setTab("devices"));',
  'function setTab(tab) {',
  '  currentTab = tab;',
  '  $("tabProject").classList.toggle("active", tab === "project");',
  '  $("tabDevices").classList.toggle("active", tab === "devices");',
  '  $("projectView").classList.toggle("hidden", tab !== "project");',
  '  $("devicesView").classList.toggle("hidden", tab !== "devices");',
  '  if (tab === "project") loadProject();',
  '  if (tab === "devices") loadDevices();',
  '}',

  // ---------- Add device ----------
  '$("addDeviceBtn").addEventListener("click", () => show("pairModal"));',
  '$("pairCancel").addEventListener("click", () => hide("pairModal"));',
  '$("pairBtn").addEventListener("click", async () => {',
  '  const code = $("pairCode").value.trim().toUpperCase();',
  '  const r = await api("/api/device/claim", { method:"POST", body: JSON.stringify({ pair_code: code }) });',
  '  if (!r.ok) { alert(r.error || "claim failed"); return; }',
  '  hide("pairModal"); $("pairCode").value = "";',
  '  alert("Device claimed! Now configure its sensors in the Devices tab.");',
  '  devicesInited = "";',
  '  setTab("devices");',
  '});',

  // ---------- Role modal ----------
  'window.openRoleModal = function(id, role, parent) {',
  '  editingDevice = id;',
  '  $("roleDeviceName").textContent = id;',
  '  $("roleSelect").value = role || "parent";',
  '  $("roleParent").value = parent || "";',
  '  show("roleModal");',
  '};',
  '$("roleCancelBtn").addEventListener("click", () => hide("roleModal"));',
  '$("roleSaveBtn").addEventListener("click", async () => {',
  '  const role = $("roleSelect").value; const parent_id = $("roleParent").value.trim();',
  '  const r = await api("/api/device/role", { method:"POST", body: JSON.stringify({ device_id: editingDevice, role, parent_id }) });',
  '  if (!r.ok) { alert(r.error || "role failed"); return; }',
  '  hide("roleModal"); devicesInited = ""; loadDevices(); if (currentTab === "project") loadProject();',
  '});',

  // ---------- Sensors modal ----------',
  'window.openSensorsModal = async function(deviceId) {',
  '  configuringDevice = deviceId;',
  '  $("sensorsDeviceName").textContent = deviceId;',
  '  const sel = $("newSensorType");',
  '  sel.innerHTML = "";',
  '  catalog.forEach(c => {',
  '    const opt = document.createElement("option");',
  '    opt.value = c.type;',
  '    opt.textContent = c.label + " (" + c.type + ")";',
  '    sel.appendChild(opt);',
  '  });',
  '  await refreshSensorsList();',
  '  show("sensorsModal");',
  '};',
  'async function refreshSensorsList() {',
  '  const r = await api("/api/device/sensors?device_id=" + configuringDevice);',
  '  const el = $("sensorsList");',
  '  if (!r.ok || !r.sensors || r.sensors.length === 0) {',
  '    el.innerHTML = "<div class=\\"muted\\">No sensors configured. Add one below.</div>";',
  '    return;',
  '  }',
  '  el.innerHTML = "";',
  '  r.sensors.forEach(s => {',
  '    const row = document.createElement("div");',
  '    row.className = "sensor-row";',
  '    row.innerHTML = "<div><b>" + (s.label || s.sensor_type) + "</b> <span class=\\"tag\\">" + s.sensor_type + "</span> <span class=\\"muted\\">pin " + (s.pin || "—") + "</span></div><button class=\\"ghost small\\" onclick=\\"removeSensor(" + s.id + ")\\">Remove</button>";',
  '    el.appendChild(row);',
  '  });',
  '}',
  'window.removeSensor = async function(id) {',
  '  await api("/api/device/sensors/" + id, { method:"DELETE" });',
  '  await refreshSensorsList();',
  '};',
  '$("addSensorBtn").addEventListener("click", async () => {',
  '  const sensor_type = $("newSensorType").value;',
  '  const label = $("newSensorLabel").value.trim() || sensor_type;',
  '  const pin = $("newSensorPin").value.trim();',
  '  const r = await api("/api/device/sensors", { method:"POST", body: JSON.stringify({ device_id: configuringDevice, sensor_type, label, pin }) });',
  '  if (!r.ok) { alert(r.error || "failed"); return; }',
  '  $("newSensorLabel").value = ""; $("newSensorPin").value = "";',
  '  await refreshSensorsList();',
  '});',
  '$("sensorsCloseBtn").addEventListener("click", () => { hide("sensorsModal"); devicesInited = ""; loadDevices(); });',

  // ---------- AI firmware modal ----------
  'window.openAiModal = function(deviceId) {',
  '  aiDevice = deviceId;',
  '  $("aiDeviceName").textContent = deviceId;',
  '  $("aiForm").classList.remove("hidden");',
  '  $("aiOutput").classList.add("hidden");',
  '  $("aiCode").textContent = "";',
  '  show("aiModal");',
  '};',
  '$("aiCancelBtn").addEventListener("click", () => hide("aiModal"));',
  '$("aiDoneBtn").addEventListener("click", () => hide("aiModal"));',
  '$("aiCopyBtn").addEventListener("click", () => {',
  '  const code = $("aiCode").textContent;',
  '  navigator.clipboard.writeText(code).then(() => { $("aiCopyBtn").textContent = "Copied!"; setTimeout(() => $("aiCopyBtn").textContent = "Copy", 2000); });',
  '});',
  '$("aiGenBtn").addEventListener("click", async () => {',
  '  const btn = $("aiGenBtn");',
  '  btn.disabled = true; btn.textContent = "Generating...";',
  '  try {',
  '    const r = await api("/api/ai/generate-firmware", { method:"POST", body: JSON.stringify({ device_id: aiDevice, device_type: $("aiType").value, connection: $("aiConn").value }) });',
  '    if (!r.ok) { alert(r.error || "generation failed"); return; }',
  '    $("aiCode").textContent = r.code || "// empty response";',
  '    $("aiForm").classList.add("hidden");',
  '    $("aiOutput").classList.remove("hidden");',
  '  } catch (e) { alert("Error: " + e.message); }',
  '  finally { btn.disabled = false; btn.textContent = "Generate .ino"; }',
  '});',

  // ---------- Project view: dynamic per-device sensors ----------
  'async function loadProject() {',
  '  const wrap = $("projectDevices");',
  '  const r = await api("/api/sensor-readings/project?project=" + currentProject);',
  '  if (!r.ok) { wrap.innerHTML = "<div class=\\"muted\\">Failed to load: " + (r.error || "unknown") + "</div>"; return; }',
  '  const devs = r.devices || [];',
  '  if (devs.length === 0) { wrap.innerHTML = "<div class=\\"muted\\">No devices in this project yet. Add one from the Devices tab.</div>"; return; }',
  '  const devList = await api("/api/devices");',
  '  const devMeta = {};',
  '  if (devList.ok) devList.devices.forEach(d => devMeta[d.device_id] = d);',
  '  wrap.innerHTML = "";',
  '  devs.forEach(dev => {',
  '    const meta = devMeta[dev.device_id] || {};',
  '    const card = document.createElement("div");',
  '    card.className = "device-card";',
  '    const seen = meta.last_seen || 0;',
  '    const ageSec = Math.floor((Date.now() - seen) / 1000);',
  '    const dotCls = ageSec < 10 ? "live" : ageSec < 60 ? "stale" : "dead";',
  '    let html = "<h3><span class=\\"dot " + dotCls + "\\"></span>" + dev.device_id + "</h3>";',
  '    html += "<div class=\\"meta\\">" + (meta.role || "parent") + (meta.parent_id ? " → " + meta.parent_id : "") + " · last seen " + timeAgo(seen) + (meta.ip_address ? " · " + meta.ip_address : "") + "</div>";',
  '    if (dev.readings && dev.readings.length > 0) {',
  '      html += "<div class=\\"sensor-grid\\">";',
  '      dev.readings.forEach(sr => {',
  '        const cat = catalog.find(c => c.type === sr.sensor_type);',
  '        const unit = cat ? cat.unit : "";',
  '        let displayVal = sr.value;',
  '        let raw = null;',
  '        try { raw = sr.raw ? JSON.parse(sr.raw) : null; } catch {}',
  '        if (raw && (sr.sensor_type === "dht11" || sr.sensor_type === "dht22")) {',
  '          displayVal = raw.temp != null ? raw.temp.toFixed(1) + "°C / " + (raw.hum || 0).toFixed(0) + "%" : sr.value;',
  '        } else if (sr.sensor_type === "relay" || sr.sensor_type === "led_red" || sr.sensor_type === "led_green" || sr.sensor_type === "buzzer") {',
  '          displayVal = sr.value ? "ON" : "OFF";',
  '        } else if (sr.sensor_type === "servo") {',
  '          displayVal = sr.value + "°";',
  '        } else if (sr.sensor_type === "rain_digital") {',
  '          displayVal = sr.value ? "WET" : "DRY";',
  '        } else if (sr.sensor_type === "gps") {',
  '          if (raw && raw.lat) displayVal = raw.lat.toFixed(4) + ", " + raw.lon.toFixed(4);',
  '          else displayVal = sr.value;',
  '        }',
  '        html += "<div class=\\"sensor-card\\"><div class=\\"s-label\\">" + (sr.label || sr.sensor_type) + "</div><div class=\\"s-value\\">" + displayVal + "</div><div class=\\"s-type\\">" + sr.sensor_type + "</div></div>";',
  '      });',
  '      html += "</div>";',
  '    } else {',
  '      html += "<div class=\\"muted\\" style=\\"margin-top:12px;\\">No sensor data yet. Configure sensors in Devices tab.</div>";',
  '    }',
  '    card.innerHTML = html;',
  '    wrap.appendChild(card);',
  '  });',
  '  const age = devs.length > 0 ? Math.min(...devs.map(d => Date.now() - (devMeta[d.device_id]?.last_seen || 0))) / 1000 : 9999;',
  '  $("dot").className = "dot " + (age < 10 ? "live" : age < 60 ? "stale" : "dead");',
  '  $("statusText").textContent = age < 10 ? "live" : age < 60 ? "stale (" + Math.floor(age) + "s)" : "no data";',
  '}',

  // ---------- Devices tab: management + serial console ----------
  'function drawPingGauge(canvasId, pingMs, isOnline) {',
  '  const c = document.getElementById(canvasId); if (!c) return;',
  '  const ctx = c.getContext("2d"); const W = c.width, H = c.height;',
  '  ctx.clearRect(0, 0, W, H);',
  '  const cx = W / 2, cy = H - 8, r = Math.min(W, H * 2) / 2 - 14;',
  '  const startAngle = Math.PI, endAngle = 2 * Math.PI; const maxMs = 500;',
  '  ctx.beginPath(); ctx.arc(cx, cy, r, startAngle, endAngle); ctx.strokeStyle = "#273449"; ctx.lineWidth = 10; ctx.stroke();',
  '  if (!isOnline) {',
  '    ctx.beginPath(); ctx.arc(cx, cy, r, startAngle, endAngle); ctx.strokeStyle = "#f87171"; ctx.lineWidth = 6; ctx.stroke();',
  '    const nx = cx + Math.cos(startAngle) * (r - 6); const ny = cy + Math.sin(startAngle) * (r - 6);',
  '    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(nx, ny); ctx.strokeStyle = "#e2e8f0"; ctx.lineWidth = 2.5; ctx.lineCap = "round"; ctx.stroke();',
  '    ctx.beginPath(); ctx.arc(cx, cy, 4, 0, Math.PI * 2); ctx.fillStyle = "#e2e8f0"; ctx.fill();',
  '    ctx.fillStyle = "#f87171"; ctx.font = "bold 10px sans-serif"; ctx.textAlign = "center"; ctx.fillText("OFFLINE", cx, cy - 14);',
  '  } else {',
  '    const segs = [{from:0,to:100,color:"#34d399"},{from:100,to:250,color:"#fbbf24"},{from:250,to:500,color:"#f87171"}];',
  '    segs.forEach(s => { const a0 = startAngle + (s.from/maxMs)*Math.PI; const a1 = startAngle + (s.to/maxMs)*Math.PI; ctx.beginPath(); ctx.arc(cx, cy, r, a0, a1); ctx.strokeStyle = s.color; ctx.lineWidth = 6; ctx.stroke(); });',
  '    const clamped = Math.min(maxMs, Math.max(0, pingMs || 0));',
  '    const needleAngle = startAngle + (clamped / maxMs) * Math.PI;',
  '    const nx = cx + Math.cos(needleAngle) * (r - 6); const ny = cy + Math.sin(needleAngle) * (r - 6);',
  '    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(nx, ny); ctx.strokeStyle = "#e2e8f0"; ctx.lineWidth = 2.5; ctx.lineCap = "round"; ctx.stroke();',
  '    ctx.beginPath(); ctx.arc(cx, cy, 4, 0, Math.PI * 2); ctx.fillStyle = "#e2e8f0"; ctx.fill();',
  '    ctx.fillStyle = "#e2e8f0"; ctx.font = "bold 11px sans-serif"; ctx.textAlign = "center"; ctx.fillText(Math.round(clamped) + " ms", cx, cy - 14);',
  '  }',
  '  ctx.fillStyle = "#94a3b8"; ctx.font = "9px sans-serif"; ctx.textAlign = "center"; ctx.fillText("0", cx - r, cy + 14); ctx.fillText("500", cx + r, cy + 14);',
  '}',

  'function deviceCardHtml(d) {',
  '  const role = d.role || "parent";',
  '  const parentInfo = role === "child" ? (d.parent_id || "(unassigned)") : "—";',
  '  const status = d.claimed ? "CLAIMED" : "UNCLAIMED";',
  '  const loc = (d.lat && d.lon) ? (d.lat.toFixed(4) + ", " + d.lon.toFixed(4)) : "";',
  '  const id = d.device_id;',
  '  return (',
  '    "<div style=\\"display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;\\">" +',
  '      "<div><h3>" + id + "</h3>" +',
  '      "<div class=\\"muted\\">" + d.project + " · " + status + (d.owner ? " · owner:" + d.owner : "") + "</div></div>" +',
  '      "<div style=\\"display:flex;gap:6px;flex-wrap:wrap;\\">" +',
  '        "<button class=\\"ghost small\\" onclick=\\"openRoleModal(\\x27" + id + "\\x27,\\x27" + role + "\\x27,\\x27" + (d.parent_id || "") + "\\x27)\\">Role</button>" +',
  '        "<button class=\\"ok small\\" onclick=\\"openSensorsModal(\\x27" + id + "\\x27)\\">Sensors</button>" +',
  '        "<button class=\\"ghost small\\" onclick=\\"openAiModal(\\x27" + id + "\\x27)\\">AI Firmware</button>" +',
'        "<button class=\\"ghost small\\" style=\\"color:var(--bad);border-color:var(--bad);\\" onclick=\\"deleteDevice(\\x27" + id + "\\x27)\\">Delete</button>" +',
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
  '    "<div class=\\"ping-wrap\\"><canvas class=\\"ping-gauge\\" id=\\"ping-" + id + "\\" width=\\"160\\" height=\\"100\\"></canvas>" +',
  '      "<div class=\\"ping-info\\"><div class=\\"label\\">Live Ping</div><div class=\\"val\\" id=\\"ping-val-" + id + "\\">— ms</div><div class=\\"status\\" id=\\"ping-st-" + id + "\\">OFFLINE</div></div></div>" +',
  '    "<div class=\\"cmd-quick\\">" +',
  '      "<button onclick=\\"sendCmd(\\x27" + id + "\\x27,\\x27status\\x27,\\x27\\x27)\\">status</button>" +',
  '      "<button onclick=\\"sendCmd(\\x27" + id + "\\x27,\\x27ping\\x27,\\x27\\x27)\\">ping</button>" +',
  '      "<button onclick=\\"sendCmd(\\x27" + id + "\\x27,\\x27pair\\x27,\\x27\\x27)\\">pair</button>" +',
  '      "<button onclick=\\"sendCmd(\\x27" + id + "\\x27,\\x27wifi-scan\\x27,\\x27\\x27)\\">wifi-scan</button>" +',
  '      "<button onclick=\\"sendCmd(\\x27" + id + "\\x27,\\x27reboot\\x27,\\x27\\x27)\\">reboot</button>" +',
  '    "</div>" +',
  '    "<div class=\\"serial-input-row\\"><input id=\\"cmd-" + id + "\\" placeholder=\\"Type command...\\"><button onclick=\\"sendCustomCmd(\\x27" + id + "\\x27)\\">Send</button></div>" +',
  '    "<div class=\\"serial-console\\" id=\\"console-" + id + "\\" style=\\"margin-top:10px;\\">Loading console...</div>"',
  '  );',
  '}',

  'function updatePingUI(d) {',
  '  const isOnline = d.last_seen && (Date.now() - d.last_seen) < 30000;',
  '  const ping = Number(d.ping_ms) || 0;',
  '  const v = document.getElementById("ping-val-" + d.device_id);',
  '  const st = document.getElementById("ping-st-" + d.device_id);',
  '  if (!isOnline) { if (v) v.textContent = "— ms"; if (st) { st.textContent = "OFFLINE"; st.className = "status bad"; } }',
  '  else { if (v) v.textContent = ping + " ms"; if (st) { if (ping < 100) { st.textContent = "GOOD"; st.className = "status ok"; } else if (ping < 250) { st.textContent = "OK"; st.className = "status warn"; } else { st.textContent = "SLOW"; st.className = "status bad"; } } }',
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
  '      card.className = "device-card"; card.id = "card-" + d.device_id;',
  '      card.innerHTML = deviceCardHtml(d);',
  '      wrap.appendChild(card);',
  '    });',
  '    devicesInited = ids;',
  '    r.devices.forEach(d => {',
  '      if (d.lat && d.lon) {',
  '        fetch("/api/reverse-geocode?lat=" + d.lat + "&lon=" + d.lon).then(x => x.json()).then(g => {',
  '          if (g.ok) { const parts = [g.city, g.state, g.country].filter(Boolean).join(", "); const el = document.getElementById("gps-" + d.device_id); if (el) el.textContent = d.lat.toFixed(4) + ", " + d.lon.toFixed(4) + (parts ? " · " + parts : ""); }',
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
  '        kv.innerHTML = "<span>Role</span><b>" + role + "</b><span>Parent</span><b>" + parentInfo + "</b><span>WiFi SSID</span><b>" + (d.wifi_ssid || "—") + "</b><span>Public IP</span><b>" + (d.public_ip || "—") + "</b><span>Internal IP</span><b>" + (d.ip_address || "—") + "</b><span>Last Online</span><b id=\\"seen-" + d.device_id + "\\">" + timeAgo(d.last_seen) + "</b><span>GPS</span><b id=\\"gps-" + d.device_id + "\\">" + (document.getElementById("gps-" + d.device_id)?.textContent || "—") + "</b>";',
  '      }',
  '    } else { const seenEl = document.getElementById("seen-" + d.device_id); if (seenEl) seenEl.textContent = timeAgo(d.last_seen); }',
  '    updatePingUI(d);',
  '    deviceState[d.device_id] = d;',
  '  });',
  '}',

  'window.deleteDevice = async function(deviceId) {',
'  if (!confirm("Delete device " + deviceId + "?\\n\\nThis removes its sensors, readings, commands, and logs.\\n\\nIf the ESP is still powered it will re-register on next boot — power it off first or run /clear on it.")) return;',
'  const r = await api("/api/device/" + encodeURIComponent(deviceId), { method: "DELETE" });',
'  if (!r.ok) { alert(r.error || "delete failed"); return; }',
'  devicesInited = "";',
'  delete deviceState[deviceId];',
'  delete lastConsoleHash[deviceId];',
'  loadDevices();',
'  if (currentTab === "project") loadProject();',
'};',
'',
'window.sendCmd = async function(deviceId, command, args) {',
  '  await api("/api/device/command", { method:"POST", body: JSON.stringify({ device_id: deviceId, command, args: args || "" }) });',
  '  loadConsole(deviceId);',
  '};',
  'window.sendCustomCmd = async function(deviceId) {',
  '  const inp = document.getElementById("cmd-" + deviceId);',
  '  const raw = inp.value.trim(); if (!raw) return;',
  '  let command = raw, args = ""; const sp = raw.indexOf(" ");',
  '  if (sp > 0) { command = raw.substring(0, sp); args = raw.substring(sp + 1); }',
  '  inp.value = "";',
  '  await api("/api/device/command", { method:"POST", body: JSON.stringify({ device_id: deviceId, command, args }) });',
  '  loadConsole(deviceId);',
  '};',

  'async function loadConsole(deviceId) {',
  '  const el = document.getElementById("console-" + deviceId); if (!el) return;',
  '  const [cmdsRes, logsRes] = await Promise.all([api("/api/device/command-history?device_id=" + deviceId), api("/api/device/logs?device_id=" + deviceId)]);',
  '  let html = "";',
  '  if (logsRes.ok && logsRes.logs && logsRes.logs.length) { html += "<div style=\\"color:#64748b;\\">--- device log ---</div>"; logsRes.logs.forEach(l => { html += "[" + new Date(l.ts).toLocaleTimeString() + "] " + l.line + "\\n"; }); }',
  '  if (cmdsRes.ok && cmdsRes.history && cmdsRes.history.length) { html += "<div style=\\"color:#64748b;margin-top:6px;\\">--- commands ---</div>"; cmdsRes.history.forEach(c => { const st = c.status === "done" ? "✔" : c.status === "error" ? "✘" : "…"; html += st + " " + c.command + (c.args ? " " + c.args : "") + " [" + c.status + "] " + (c.result || "") + "\\n"; }); }',
  '  if (!html) html = "No output yet.";',
  '  if (lastConsoleHash[deviceId] !== html) { lastConsoleHash[deviceId] = html; el.innerHTML = html; el.scrollTop = el.scrollHeight; }',
  '}',

  '(async () => { await refreshMe(); })();',
  'setInterval(() => { if (currentTab === "project" && token && currentProject) loadProject(); }, 3000);',
  'setInterval(() => { if (currentTab === "devices" && token) loadDevices(); }, 3000);',
  '</script>',
  '</body>',
  '</html>'
].join('\n');

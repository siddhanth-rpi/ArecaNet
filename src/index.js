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
    if (path === "/api/latest" && method === "GET") { /* unchanged — paste previous version */ }
    if (path === "/api/history" && method === "GET") { /* unchanged — paste previous version */ }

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

        const systemPrompt = `You are an expert Arduino/ESP8266 firmware engineer.
Generate a complete, compilable Arduino sketch (.ino) for an ESP8266 board (Wemos D1 R2).

The device will:
1. Connect to WiFi using the credentials stored in EEPROM (first-boot wizard if no networks saved)
2. Use EEPROM to persist: WiFi networks (up to 4), device pairing state, device ID
3. Register with the Worker at boot: POST /api/device/register
4. Fetch its sensor config from the Worker at boot: GET /api/device/config?device_id=<id>
5. Every 2 seconds: read all configured sensors and POST to /api/report/generic with payload:
   {"device_id":"...","ip":"...","wifi_ssid":"...","ping_ms":<round-trip-ms>,"public_ip":"...","sensors":[{"type":"soil_probe","label":"Deep","value":512},{"type":"dht11","label":"Ambient","value":29.2,"raw":{"temp":29.2,"hum":64.0}}]}
6. Poll for commands: GET /api/device/commands?device_id=<id>, execute them, POST result to /api/device/command-result
7. Handle reboot safely: post result BEFORE calling ESP.restart()

Sensor types the firmware must support:
- soil_probe (analog, A0): analogRead(pin)
- dht11 / dht22 (digital, D4): DHT library, sends two readings (temp + hum) as raw {temp, hum}
- ldr (analog, A0): analogRead(pin)
- rain_analog (analog, A0): analogRead(pin)
- rain_digital (digital, D3): digitalRead(pin) ? 1023 : 0
- mq5 / mq7 / mq2 (analog, A0): analogRead(pin)
- relay (control, D8): state from command {"relay":"on"/"off"}; report 0 or 1
- servo (control, D2): angle 0-90-180 from command; report angle
- buzzer (control, D7): 0/1
- led_red / led_green (control, D5/D6): 0/1
- gps (serial, D5/D6): NEO-6M via TinyGPSPlus; sends lat/lon as separate payload fields

Connection type: ${connection}
Device type: ${deviceType}
Device ID: ${deviceId}
Configured sensors (${sensorList.length}):
${sensorList.map(s => `  - type=${s.sensor_type} label="${s.label}" pin=${s.pin || "auto"} config=${s.config || ""}`).join("\n")}

Rules:
- Output ONLY the complete .ino file. No markdown fences, no explanation before or after.
- Use #include <ESP8266WiFi.h>, <ESP8266HTTPClient.h>, <WiFiClientSecure.h>, <EEPROM.h>
- Include DHT.h, Wire.h, LiquidCrystal_I2C.h, Servo.h, TinyGPSPlus.h only if needed
- Define DEVICE_ID as a String, initialized from EEPROM (generate 6-char ID like "AG-XXXXXX" on first boot, store at offset 300)
- WiFi wizard via Serial Monitor: /register, /switch, /list, /pair, /ping, /status, /reboot, /clear, /help
- No LCD required — optional
- Commands: "reboot", "status", "ping", "pair", "list", "wifi-scan", "relay on/off", "servo N"
- Reboot safely: post command-result BEFORE ESP.restart()
- For connection=cellular/satellite/radio: use the appropriate modem library (TinyGSM for cellular) — but for now assume WiFi is available
- Keep the code under 500 lines, compile-clean for ESP8266 Arduino Core 3.1.2`;

        const userPrompt = `Generate the complete .ino firmware for this device.`;

        const groqRes = await fetch("https://api.groq.com/openai/v1/chat/completions", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${env.GROQ_API_KEY}`,
          },
          body: JSON.stringify({
            model: "llama-3.3-70b-versatile",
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
const DASHBOARD_HTML = "<!DOCTYPE html><html><body><h1>Dashboard loading...</h1></body></html>";

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // ============================================================
    // POST /api/report
    // ============================================================
    if (url.pathname === "/api/report" && request.method === "POST") {
      if (!env.DB) return json({ ok: false, error: "D1 binding 'DB' missing" }, 500);
      try {
        const d = await request.json();
        const project = (d.project || "areca").toString().toLowerCase();
        const ts = Date.now();

        if (project === "lpg") {
          const alarm = Number(d.alarm) || 0;

          await env.DB.prepare(
            `INSERT INTO lpg_readings
             (mq5, mq7, red_led, green_led, buzzer, fan, alarm, temp, hum, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
            .bind(
              Number(d.mq5) || 0,
              Number(d.mq7) || 0,
              Number(d.red_led) || 0,
              Number(d.green_led) || 0,
              Number(d.buzzer) || 0,
              Number(d.fan) || 0,
              alarm,
              Number(d.temp) || 0,
              Number(d.hum) || 0,
              ts
            )
            .run();

          const cmd = await env.DB.prepare(
            `SELECT gas_cut FROM commands WHERE project = 'lpg'`
          ).first();

          return json({
            ok: true,
            project: "lpg",
            ts,
            gas_cut: cmd ? Number(cmd.gas_cut) : 0,
          });
        }

        await env.DB.prepare(
          `INSERT INTO readings (s1, s2, s3, ldr, rain, temp, hum, ts, project)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
          .bind(
            Number(d.s1) || 0,
            Number(d.s2) || 0,
            Number(d.s3) || 0,
            Number(d.ldr) || 0,
            Number(d.rain) || 0,
            Number(d.temp) || 0,
            Number(d.hum) || 0,
            ts,
            "areca"
          )
          .run();

        const cmd = await env.DB.prepare(
          `SELECT pump FROM commands WHERE project = 'areca'`
        ).first();

        return json({ ok: true, project: "areca", ts, pump: cmd ? cmd.pump : 0 });
      } catch (e) {
        return json({ ok: false, error: e.message }, 400);
      }
    }

    // ============================================================
    // GET /api/latest
    // ============================================================
    if (url.pathname === "/api/latest" && request.method === "GET") {
      if (!env.DB) return json({ ok: false, error: "D1 binding 'DB' missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();

      try {
        if (project === "lpg") {
          const row = await env.DB.prepare(
            `SELECT mq5, mq7, red_led, green_led, buzzer, fan, alarm, temp, hum, ts
             FROM lpg_readings ORDER BY id DESC LIMIT 1`
          ).first();

          const cmd = await env.DB.prepare(
            `SELECT gas_cut FROM commands WHERE project = 'lpg'`
          ).first();

          return json({
            ...(row || {
              mq5: 0, mq7: 0, red_led: 0, green_led: 0,
              buzzer: 0, fan: 0, alarm: 0, temp: 0, hum: 0, ts: 0,
            }),
            gas_cut: cmd ? Number(cmd.gas_cut) : 0,
          });
        }

        const row = await env.DB.prepare(
          `SELECT s1, s2, s3, ldr, rain, temp, hum, ts
           FROM readings
           WHERE project = 'areca' OR project IS NULL
           ORDER BY id DESC LIMIT 1`
        ).first();

        return json(
          row || { s1: 0, s2: 0, s3: 0, ldr: 0, rain: 0, temp: 0, hum: 0, ts: 0 }
        );
      } catch (e) {
        return json({ ok: false, error: e.message }, 500);
      }
    }

    // ============================================================
    // GET /api/history
    // ============================================================
    if (url.pathname === "/api/history" && request.method === "GET") {
      if (!env.DB) return json({ ok: false, error: "D1 binding 'DB' missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();

      try {
        if (project === "lpg") {
          const { results } = await env.DB.prepare(
            `SELECT mq5, mq7, alarm, temp, hum, ts
             FROM lpg_readings ORDER BY id DESC LIMIT 30`
          ).all();
          return json((results || []).reverse());
        }

        const { results } = await env.DB.prepare(
          `SELECT s1, s2, s3, ldr, rain, temp, hum, ts
           FROM readings
           WHERE project = 'areca' OR project IS NULL
           ORDER BY id DESC LIMIT 30`
        ).all();
        return json((results || []).reverse());
      } catch (e) {
        return json({ ok: false, error: e.message }, 500);
      }
    }

    // ============================================================
    // POST /api/gas-cut
    // ============================================================
    if (url.pathname === "/api/gas-cut" && request.method === "POST") {
      if (!env.DB) return json({ ok: false, error: "D1 binding 'DB' missing" }, 500);
      try {
        const { cut } = await request.json();
        const v = Number(cut) ? 1 : 0;
        const ts = Date.now();

        await env.DB.prepare(
          `INSERT INTO commands (project, gas_cut, updated_at)
           VALUES ('lpg', ?, ?)
           ON CONFLICT(project) DO UPDATE SET gas_cut = ?, updated_at = ?`
        )
          .bind(v, ts, v, ts)
          .run();

        return json({ ok: true, gas_cut: v });
      } catch (e) {
        return json({ ok: false, error: e.message }, 400);
      }
    }

    // ============================================================
    // POST /api/pump
    // ============================================================
    if (url.pathname === "/api/pump" && request.method === "POST") {
      if (!env.DB) return json({ ok: false, error: "D1 binding 'DB' missing" }, 500);
      try {
        const { pump } = await request.json();
        const v = Number(pump) ? 1 : 0;
        const ts = Date.now();

        await env.DB.prepare(
          `INSERT INTO commands (project, pump, updated_at)
           VALUES ('areca', ?, ?)
           ON CONFLICT(project) DO UPDATE SET pump = ?, updated_at = ?`
        )
          .bind(v, ts, v, ts)
          .run();

        return json({ ok: true, pump: v });
      } catch (e) {
        return json({ ok: false, error: e.message }, 400);
      }
    }

    // ============================================================
    // POST /api/push/register
    // ============================================================
    if (url.pathname === "/api/push/register" && request.method === "POST") {
      if (!env.DB) return json({ ok: false, error: "D1 binding 'DB' missing" }, 500);
      try {
        const { project, token } = await request.json();
        if (!project || !token) return json({ ok: false, error: "missing fields" }, 400);
        await env.DB.prepare(
          `INSERT OR IGNORE INTO push_tokens (project, token, created_at)
           VALUES (?, ?, ?)`
        )
          .bind(project.toLowerCase(), token, Date.now())
          .run();
        return json({ ok: true });
      } catch (e) {
        return json({ ok: false, error: e.message }, 400);
      }
    }

    // ============================================================
    // GET /api/commands
    // ============================================================
    if (url.pathname === "/api/commands" && request.method === "GET") {
      if (!env.DB) return json({ ok: false, error: "D1 binding 'DB' missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();
      try {
        const row = await env.DB.prepare(
          `SELECT pump, gas_cut, updated_at FROM commands WHERE project = ?`
        )
          .bind(project)
          .first();
        return json(row || { pump: 0, gas_cut: 0, updated_at: 0 });
      } catch (e) {
        return json({ ok: false, error: e.message }, 500);
      }
    }

    // ============================================================
    // Dashboard UI
    // ============================================================
    if (url.pathname === "/" || url.pathname === "/dashboard") {
      return new Response(DASHBOARD_HTML, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    return new Response("Not found", { status: 404 });
  },
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}

// ================================================================
// DASHBOARD UI — no backticks inside this block
// ================================================================
const DASHBOARD_HTML = [
  '<!DOCTYPE html>',
  '<html lang="en">',
  '<head>',
  '<meta charset="utf-8">',
  '<meta name="viewport" content="width=device-width, initial-scale=1">',
  '<title>ArecaNet / GasGuard Dashboard</title>',
  '<style>',
  '  :root {',
  '    --bg: #0b1120; --card: #1e293b; --card-2: #273449;',
  '    --text: #e2e8f0; --muted: #94a3b8;',
  '    --accent: #22d3ee; --good: #34d399; --warn: #fbbf24; --bad: #f87171; --orange: #fb923c;',
  '  }',
  '  * { box-sizing: border-box; }',
  '  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 24px; max-width: 1400px; margin: 0 auto; }',
  '  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; flex-wrap: wrap; gap: 12px; }',
  '  h1 { font-size: 24px; margin: 0; font-weight: 700; letter-spacing: -0.02em; }',
  '  h1 span { color: var(--accent); }',
  '  .status-pill { display: flex; align-items: center; gap: 8px; font-size: 13px; color: var(--muted); background: var(--card); padding: 6px 14px; border-radius: 999px; border: 1px solid var(--card-2); }',
  '  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--muted); }',
  '  .dot.live { background: var(--good); box-shadow: 0 0 8px var(--good); }',
  '  .dot.stale { background: var(--warn); }',
  '  .dot.dead { background: var(--bad); }',
  '  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 16px; margin-bottom: 24px; }',
  '  .card { background: var(--card); border-radius: 12px; padding: 18px; border: 1px solid var(--card-2); }',
  '  .card .label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 6px; }',
  '  .card .value { font-size: 28px; font-weight: 700; font-variant-numeric: tabular-nums; }',
  '  .card .unit { font-size: 13px; color: var(--muted); margin-left: 4px; font-weight: 400; }',
  '  .bar { height: 5px; background: var(--card-2); border-radius: 3px; margin-top: 12px; overflow: hidden; }',
  '  .bar > div { height: 100%; background: var(--accent); width: 0%; transition: width 0.3s ease; }',
  '  .safety-banner { border-radius: 14px; padding: 24px; margin-bottom: 24px; border: 1px solid var(--card-2); background: linear-gradient(135deg, #132a1f, #0b1120); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 20px; transition: all 0.4s ease; }',
  '  .safety-banner.warn { background: linear-gradient(135deg, #3a2c0a, #0b1120); border-color: rgba(251, 191, 36, 0.4); }',
  '  .safety-banner.orange { background: linear-gradient(135deg, #3a1e0a, #0b1120); border-color: rgba(251, 146, 60, 0.4); }',
  '  .safety-banner.critical { background: linear-gradient(135deg, #450a0a, #0b1120); border-color: rgba(248, 113, 113, 0.6); animation: pulseBorder 1.2s infinite; }',
  '  @keyframes pulseBorder { 0%,100% { box-shadow: 0 0 0 0 rgba(248, 113, 113, 0.4); } 50% { box-shadow: 0 0 24px 4px rgba(248, 113, 113, 0.35); } }',
  '  .safety-state { font-size: 13px; text-transform: uppercase; letter-spacing: 0.12em; color: var(--muted); margin-bottom: 6px; }',
  '  .safety-title { font-size: 32px; font-weight: 800; letter-spacing: -0.02em; line-height: 1.1; }',
  '  .safety-banner.safe .safety-title { color: var(--good); }',
  '  .safety-banner.warn .safety-title { color: var(--warn); }',
  '  .safety-banner.orange .safety-title { color: var(--orange); }',
  '  .safety-banner.critical .safety-title { color: var(--bad); }',
  '  .safety-sub { color: var(--muted); font-size: 13px; margin-top: 6px; max-width: 560px; }',
  '  .hw-strip { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 14px; }',
  '  .hw-pill { display: flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 600; padding: 6px 12px; border-radius: 999px; background: var(--card-2); color: var(--muted); border: 1px solid transparent; }',
  '  .hw-pill .led { width: 8px; height: 8px; border-radius: 50%; background: #475569; }',
  '  .hw-pill.on { color: var(--text); border-color: rgba(52, 211, 153, 0.35); background: rgba(52, 211, 153, 0.1); }',
  '  .hw-pill.on .led { background: var(--good); box-shadow: 0 0 8px var(--good); }',
  '  .hw-pill.alarm.on { border-color: rgba(248, 113, 113, 0.45); background: rgba(248, 113, 113, 0.12); }',
  '  .hw-pill.alarm.on .led { background: var(--bad); box-shadow: 0 0 8px var(--bad); }',
  '  .hw-pill.warn.on { border-color: rgba(251, 191, 36, 0.45); background: rgba(251, 191, 36, 0.12); }',
  '  .hw-pill.warn.on .led { background: var(--warn); box-shadow: 0 0 8px var(--warn); }',
  '  .meter-box { min-width: 260px; flex: 1; }',
  '  .meter-header { display: flex; justify-content: space-between; font-size: 12px; color: var(--muted); margin-bottom: 8px; text-transform: uppercase; letter-spacing: 0.08em; }',
  '  .meter-track { height: 12px; background: var(--card-2); border-radius: 999px; overflow: hidden; position: relative; }',
  '  .meter-fill { height: 100%; width: 0%; border-radius: 999px; background: linear-gradient(90deg, #34d399, #fbbf24, #f87171); transition: width 0.5s ease; }',
  '  .meter-label { margin-top: 8px; font-size: 13px; color: var(--muted); }',
  '  .meter-label b { color: var(--text); }',
  '  .depth-stack { display: flex; flex-direction: column; gap: 10px; min-width: 280px; flex: 1; }',
  '  .depth-row { display: flex; align-items: center; gap: 12px; }',
  '  .depth-label { font-size: 12px; color: var(--muted); width: 50px; text-align: right; font-variant-numeric: tabular-nums; }',
  '  .depth-track { flex: 1; height: 10px; background: var(--card-2); border-radius: 999px; overflow: hidden; }',
  '  .depth-fill { height: 100%; width: 0%; border-radius: 999px; transition: width 0.4s ease; }',
  '  .depth-val { font-size: 13px; width: 44px; text-align: right; font-variant-numeric: tabular-nums; color: var(--text); }',
  '  .depth-row.deep .depth-label { color: var(--orange); font-weight: 700; }',
  '  .panel { background: var(--card); border-radius: 12px; padding: 18px; border: 1px solid var(--card-2); margin-bottom: 24px; }',
  '  .panel-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; flex-wrap: wrap; gap: 10px; }',
  '  .panel-title { font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }',
  '  .legend { display: flex; gap: 14px; font-size: 12px; color: var(--muted); }',
  '  .legend span { display: flex; align-items: center; gap: 5px; }',
  '  .swatch { width: 10px; height: 10px; border-radius: 2px; }',
  '  canvas { width: 100%; height: 180px; display: block; }',
  '  .control { background: var(--card); border-radius: 12px; padding: 18px; border: 1px solid var(--card-2); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 16px; }',
  '  button { background: var(--accent); color: #0b1120; border: none; padding: 10px 20px; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 14px; }',
  '  button:active { transform: scale(0.97); }',
  '  button.danger { background: var(--bad); color: #fff; }',
  '  button.ok { background: var(--good); color: #0b1120; }',
  '  button.ghost { background: transparent; color: var(--muted); border: 1px solid var(--card-2); }',
  '  .modal-backdrop { position: fixed; inset: 0; background: rgba(11, 17, 32, 0.85); display: flex; align-items: center; justify-content: center; z-index: 100; }',
  '  .modal-backdrop.hidden { display: none; }',
  '  .modal { background: var(--card); border: 1px solid var(--card-2); border-radius: 16px; padding: 28px; max-width: 460px; width: 90%; }',
  '  .modal h2 { margin: 0 0 8px; font-size: 20px; }',
  '  .modal p { color: var(--muted); font-size: 14px; margin: 0 0 20px; line-height: 1.5; }',
  '  .project-btn { display: block; width: 100%; text-align: left; padding: 16px; margin-bottom: 10px; background: var(--card-2); color: var(--text); border: 1px solid transparent; border-radius: 10px; cursor: pointer; font-size: 15px; font-weight: 600; }',
  '  .project-btn:hover { border-color: var(--accent); }',
  '  .project-btn small { display: block; font-weight: 400; color: var(--muted); font-size: 12px; margin-top: 4px; }',
  '  .valve-card { display: flex; justify-content: space-between; align-items: center; background: var(--card); border: 1px solid var(--card-2); border-radius: 12px; padding: 18px; margin-bottom: 24px; }',
  '  .valve-card.cut { border-color: rgba(52, 211, 153, 0.4); background: rgba(52, 211, 153, 0.06); }',
  '  .valve-card.flowing { border-color: rgba(251, 191, 36, 0.4); background: rgba(251, 191, 36, 0.05); }',
  '  .valve-title { font-size: 14px; font-weight: 600; }',
  '  .valve-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }',
  '  .valve-state { font-size: 18px; font-weight: 800; letter-spacing: 0.04em; }',
  '  .valve-card.cut .valve-state { color: var(--good); }',
  '  .valve-card.flowing .valve-state { color: var(--warn); }',
  '  .env-warn { background: rgba(251, 146, 60, 0.12); border: 1px solid rgba(251, 146, 60, 0.4); border-radius: 10px; padding: 12px 16px; margin-bottom: 20px; font-size: 13px; color: var(--orange); display: none; }',
  '  .env-warn.active { display: block; }',
  '</style>',
  '</head>',
  '<body>',
  '<div class="modal-backdrop" id="selectorModal">',
  '  <div class="modal">',
  '    <h2>Choose Project</h2>',
  '    <p>Which dashboard do you want to open?</p>',
  '    <button class="project-btn" data-project="areca">ArecaNet Irrigation<small>3-depth soil moisture · DHT11 · LDR · Rain · Pump</small></button>',
  '    <button class="project-btn" data-project="lpg">GasGuard — LPG Safety<small>MQ5 · MQ7 · DHT11 · Exhaust · Auto Valve Cut</small></button>',
  '  </div>',
  '</div>',
  '<header>',
  '  <h1 id="title">Areca<span>Net</span> Irrigation</h1>',
  '  <div style="display:flex;align-items:center;gap:12px;">',
  '    <div class="status-pill"><span class="dot" id="dot"></span><span id="statusText">waiting for data…</span></div>',
  '    <button class="ghost" id="switchBtn">Switch</button>',
  '  </div>',
  '</header>',

  '<!-- ARECA VIEW -->',
  '<div id="arecaView">',
  '  <div class="safety-banner safe" id="arecaBanner">',
  '    <div>',
  '      <div class="safety-state">Irrigation Status</div>',
  '      <div class="safety-title" id="arecaTitle">SOIL OPTIMAL</div>',
  '      <div class="safety-sub" id="arecaSub">Root zone moisture is sufficient. No irrigation needed.</div>',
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
  '      <div class="panel-title">Soil Moisture History — 3 Depths</div>',
  '      <div class="legend">',
  '        <span><div class="swatch" style="background:#22d3ee"></div>15cm</span>',
  '        <span><div class="swatch" style="background:#34d399"></div>30cm</span>',
  '        <span><div class="swatch" style="background:#fb923c"></div>45cm</span>',
  '      </div>',
  '    </div>',
  '    <canvas id="arecaChart" width="1200" height="180"></canvas>',
  '  </div>',
  '</div>',

  '<!-- LPG VIEW -->',
  '<div id="lpgView" style="display:none;">',
  '  <div class="safety-banner safe" id="safetyBanner">',
  '    <div>',
  '      <div class="safety-state">System Status</div>',
  '      <div class="safety-title" id="safetyTitle">ALL CLEAR</div>',
  '      <div class="safety-sub" id="safetySub">No combustible gas or CO detected in the monitored zone.</div>',
  '      <div class="hw-strip">',
  '        <div class="hw-pill" id="pillBuzzer"><span class="led"></span>Buzzer</div>',
  '        <div class="hw-pill" id="pillFan"><span class="led"></span>Exhaust Fan</div>',
  '        <div class="hw-pill alarm" id="pillRed"><span class="led"></span>Alarm LED</div>',
  '        <div class="hw-pill" id="pillGreen"><span class="led"></span>Safe LED</div>',
  '      </div>',
  '    </div>',
  '    <div class="meter-box">',
  '      <div class="meter-header"><span>Explosion / Leak Risk Factor</span><span id="riskPct">0%</span></div>',
  '      <div class="meter-track"><div class="meter-fill" id="riskFill"></div></div>',
  '      <div class="meter-label">Highest sensor: <b id="riskPeak">0</b> / 1023</div>',
  '    </div>',
  '  </div>',
  '  <div class="env-warn" id="envWarn">⚠ High ambient temperature detected — LPG expands faster and risk rises. Ensure ventilation.</div>',
  '  <div class="grid">',
  '    <div class="card"><div class="label">MQ-5 — LPG / Combustible</div><div class="value"><span id="mq5">–</span><span class="unit">raw</span></div><div class="bar"><div id="mq5bar"></div></div></div>',
  '    <div class="card"><div class="label">MQ-7 — Carbon Monoxide</div><div class="value"><span id="mq7">–</span><span class="unit">raw</span></div><div class="bar"><div id="mq7bar"></div></div></div>',
  '    <div class="card"><div class="label">Temperature</div><div class="value"><span id="lpgTemp">–</span><span class="unit">°C</span></div></div>',
  '    <div class="card"><div class="label">Humidity</div><div class="value"><span id="lpgHum">–</span><span class="unit">%</span></div></div>',
  '  </div>',
  '  <div class="valve-card flowing" id="valveCard">',
  '    <div>',
  '      <div class="valve-title">Main LPG Supply Valve (Servo)</div>',
  '      <div class="valve-sub" id="valveSub">Valve open — gas flowing to appliances</div>',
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
  '      <div style="font-weight:600;margin-bottom:4px;">Emergency Valve Override</div>',
  '      <div style="font-size:13px;color:var(--muted);">Close or reopen the main LPG line manually from here</div>',
  '    </div>',
  '    <div style="display:flex;gap:10px;">',
  '      <button id="cutValveBtn" class="danger">CUT GAS</button>',
  '      <button id="openValveBtn" class="ok">RESET / OPEN</button>',
  '    </div>',
  '  </div>',
  '</div>',

  '<script>',
  'const $ = id => document.getElementById(id);',
  'let currentProject = localStorage.getItem("arecanet_project") || "";',
  'let lastTs = 0;',
  'let polling = false;',
  'function openSelector() { $("selectorModal").classList.remove("hidden"); }',
  'function closeSelector() { $("selectorModal").classList.add("hidden"); }',
  'function applyProject(project) {',
  '  currentProject = project;',
  '  localStorage.setItem("arecanet_project", project);',
  '  lastTs = 0;',
  '  closeSelector();',
  '  if (project === "lpg") {',
  '    $("title").innerHTML = "Gas<span>Guard</span> Safety";',
  '    $("arecaView").style.display = "none";',
  '    $("lpgView").style.display = "block";',
  '  } else {',
  '    $("title").innerHTML = "Areca<span>Net</span> Irrigation";',
  '    $("arecaView").style.display = "block";',
  '    $("lpgView").style.display = "none";',
  '  }',
  '  poll();',
  '}',
  'document.querySelectorAll(".project-btn").forEach(btn => {',
  '  btn.addEventListener("click", () => applyProject(btn.dataset.project));',
  '});',
  '$("switchBtn").addEventListener("click", openSelector);',
  'function setBar(id, pct) { $(id).style.width = Math.max(0, Math.min(100, pct)) + "%"; }',
  'function setPill(id, on) { $(id).classList.toggle("on", !!on); }',
  'function drawLineChart(canvasId, rows, series) {',
  '  const canvas = $(canvasId);',
  '  const ctx = canvas.getContext("2d");',
  '  const W = canvas.width, H = canvas.height;',
  '  ctx.clearRect(0, 0, W, H);',
  '  if (!rows || rows.length < 2) {',
  '    ctx.fillStyle = "#64748b";',
  '    ctx.font = "13px sans-serif";',
  '    ctx.textAlign = "center";',
  '    ctx.fillText("Not enough data yet — waiting for readings…", W / 2, H / 2);',
  '    return;',
  '  }',
  '  const padL = 36, padR = 12, padT = 12, padB = 20;',
  '  const plotW = W - padL - padR;',
  '  const plotH = H - padT - padB;',
  '  ctx.strokeStyle = "#273449";',
  '  ctx.lineWidth = 1;',
  '  for (let i = 0; i <= 4; i++) {',
  '    const y = padT + (plotH / 4) * i;',
  '    ctx.beginPath();',
  '    ctx.moveTo(padL, y);',
  '    ctx.lineTo(W - padR, y);',
  '    ctx.stroke();',
  '    ctx.fillStyle = "#64748b";',
  '    ctx.font = "10px sans-serif";',
  '    ctx.textAlign = "right";',
  '    ctx.fillText(String(1023 - Math.round((1023 / 4) * i)), padL - 6, y + 3);',
  '  }',
  '  series.forEach(s => {',
  '    ctx.beginPath();',
  '    ctx.strokeStyle = s.color;',
  '    ctx.lineWidth = 2;',
  '    rows.forEach((r, i) => {',
  '      const x = padL + (plotW / (rows.length - 1)) * i;',
  '      const y = padT + plotH - (Number(r[s.key]) / 1023) * plotH;',
  '      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);',
  '    });',
  '    ctx.stroke();',
  '  });',
  '}',
  'function renderAreca(d) {',
  '  const s1 = Number(d.s1) || 0;',
  '  const s2 = Number(d.s2) || 0;',
  '  const s3 = Number(d.s3) || 0;',
  '  const ldr = Number(d.ldr) || 0;',
  '  const rain = Number(d.rain) || 0;',
  '  $("d15v").textContent = s1;',
  '  $("d30v").textContent = s2;',
  '  $("d45v").textContent = s3;',
  '  const pct = v => Math.max(0, Math.min(100, (v / 1023) * 100));',
  '  $("d15").style.width = pct(s1) + "%";',
  '  $("d30").style.width = pct(s2) + "%";',
  '  $("d45").style.width = pct(s3) + "%";',
  '  $("ldr").textContent = ldr;',
  '  $("rain").textContent = rain;',
  '  $("temp").textContent = d.temp;',
  '  $("hum").textContent = d.hum;',
  '  setBar("ldrbar", pct(ldr));',
  '  setBar("rainbar", pct(rain));',
  '  const deepDry = s3 > 600;',
  '  const shallowDry = s1 > 600;',
  '  const raining = rain < 400;',
  '  const daylight = ldr > 400;',
  '  setPill("pillDaylight", daylight);',
  '  setPill("pillRain", raining);',
  '  setPill("pillDry", deepDry);',
  '  const banner = $("arecaBanner");',
  '  banner.classList.remove("safe", "warn", "orange", "critical");',
  '  let state = "SOIL OPTIMAL";',
  '  let sub = "Root zone moisture is sufficient. No irrigation needed.";',
  '  let cls = "safe";',
  '  if (raining) {',
  '    state = "RAIN DETECTED";',
  '    sub = "Rain sensor triggered — irrigation suspended until dry.";',
  '    cls = "warn";',
  '  } else if (deepDry && daylight) {',
  '    state = "IRRIGATION RECOMMENDED";',
  '    sub = "Deep root zone (45cm) dry during daylight — soil profile depleted.";',
  '    cls = "orange";',
  '  } else if (deepDry) {',
  '    state = "DEEP ZONE DRY";',
  '    sub = "45cm probe dry, but not daylight yet — waiting for natural sun.";',
  '    cls = "warn";',
  '  } else if (shallowDry) {',
  '    state = "SURFACE DRYING";',
  '    sub = "Top layer drying but deep roots still moist. Holding off.";',
  '    cls = "warn";',
  '  }',
  '  banner.classList.add(cls);',
  '  $("arecaTitle").textContent = state;',
  '  $("arecaSub").textContent = sub;',
  '}',
  'function renderLpgSafety(d) {',
  '  const peak = Math.max(Number(d.mq5) || 0, Number(d.mq7) || 0);',
  '  const riskPct = Math.min(100, Math.round((peak / 1023) * 100));',
  '  $("riskPct").textContent = riskPct + "%";',
  '  $("riskFill").style.width = riskPct + "%";',
  '  $("riskPeak").textContent = peak;',
  '  const banner = $("safetyBanner");',
  '  banner.classList.remove("safe", "warn", "critical");',
  '  let state = "ALL CLEAR";',
  '  let sub = "No combustible gas or CO detected in the monitored zone.";',
  '  if (Number(d.alarm) || riskPct >= 70) {',
  '    banner.classList.add("critical");',
  '    state = "GAS LEAK DETECTED";',
  '    sub = "Alarm active — exhaust running, main valve cutting.";',
  '  } else if (riskPct >= 35) {',
  '    banner.classList.add("warn");',
  '    state = "ELEVATED RISK";',
  '    sub = "Gas concentration rising. Monitoring closely.";',
  '  } else {',
  '    banner.classList.add("safe");',
  '  }',
  '  $("safetyTitle").textContent = state;',
  '  $("safetySub").textContent = sub;',
  '  setPill("pillBuzzer", d.buzzer);',
  '  setPill("pillFan", d.fan);',
  '  setPill("pillRed", d.red_led);',
  '  setPill("pillGreen", d.green_led);',
  '  const cut = Number(d.gas_cut) || 0;',
  '  const valveCard = $("valveCard");',
  '  valveCard.classList.toggle("cut", cut === 1);',
  '  valveCard.classList.toggle("flowing", cut === 0);',
  '  $("valveState").textContent = cut ? "CUT" : "OPEN";',
  '  $("valveSub").textContent = cut ? "Servo rotated 90° — supply line physically closed." : "Valve open — gas flowing to appliances.";',
  '  const temp = Number(d.temp) || 0;',
  '  $("lpgTemp").textContent = d.temp;',
  '  $("lpgHum").textContent = d.hum;',
  '  $("envWarn").classList.toggle("active", temp >= 35);',
  '}',
  'async function poll() {',
  '  if (!currentProject || polling) return;',
  '  polling = true;',
  '  try {',
  '    const r = await fetch("/api/latest?project=" + currentProject);',
  '    const d = await r.json();',
  '    if (d.ts && d.ts !== lastTs) {',
  '      lastTs = d.ts;',
  '      const histRes = await fetch("/api/history?project=" + currentProject);',
  '      const hist = await histRes.json();',
  '      if (currentProject === "lpg") {',
  '        $("mq5").textContent = d.mq5;',
  '        $("mq7").textContent = d.mq7;',
  '        setBar("mq5bar", d.mq5 / 1023 * 100);',
  '        setBar("mq7bar", d.mq7 / 1023 * 100);',
  '        renderLpgSafety(d);',
  '        drawLineChart("lpgChart", hist, [',
  '          { key: "mq5", color: "#22d3ee" },',
  '          { key: "mq7", color: "#fbbf24" },',
  '        ]);',
  '      } else {',
  '        renderAreca(d);',
  '        drawLineChart("arecaChart", hist, [',
  '          { key: "s1", color: "#22d3ee" },',
  '          { key: "s2", color: "#34d399" },',
  '          { key: "s3", color: "#fb923c" },',
  '        ]);',
  '      }',
  '    }',
  '    const age = d.ts ? (Date.now() - d.ts) / 1000 : 9999;',
  '    const dot = $("dot");',
  '    dot.className = "dot " + (age < 10 ? "live" : age < 60 ? "stale" : "dead");',
  '    $("statusText").textContent = age < 10 ? "live" : age < 60 ? "stale (" + Math.floor(age) + "s)" : "no data";',
  '  } catch (e) {',
  '    $("statusText").textContent = "fetch error";',
  '  } finally {',
  '    polling = false;',
  '  }',
  '}',
  '$("cutValveBtn").addEventListener("click", async () => {',
  '  await fetch("/api/gas-cut", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ cut: 1 }) });',
  '  lastTs = 0;',
  '  poll();',
  '});',
  '$("openValveBtn").addEventListener("click", async () => {',
  '  await fetch("/api/gas-cut", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ cut: 0 }) });',
  '  lastTs = 0;',
  '  poll();',
  '});',
  'if (currentProject) { applyProject(currentProject); } else { openSelector(); }',
  'setInterval(poll, 1000);',
  '</script>',
  '</body>',
  '</html>'
].join('\n');

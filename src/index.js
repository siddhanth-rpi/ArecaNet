export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // ============================================================
    // POST /api/report — ESP telemetry for both projects
    // ============================================================
    if (url.pathname === "/api/report" && request.method === "POST") {
      if (!env.DB) return json({ ok: false, error: "D1 binding 'DB' missing" }, 500);
      try {
        const d = await request.json();
        const project = (d.project || "areca").toString().toLowerCase();
        const ts = Date.now();

        // ---------- LPG / Gas Safety project ----------
        if (project === "lpg") {
          const alarm = Number(d.alarm) || 0;

          await env.DB.prepare(
            `INSERT INTO lpg_readings
             (mq5, mq7, red_led, green_led, buzzer, fan, alarm, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
          )
            .bind(
              Number(d.mq5) || 0,
              Number(d.mq7) || 0,
              Number(d.red_led) || 0,
              Number(d.green_led) || 0,
              Number(d.buzzer) || 0,
              Number(d.fan) || 0,
              alarm,
              ts
            )
            .run();

          const cmd = await env.DB.prepare(
            `SELECT gas_cut FROM commands WHERE project = 'lpg'`
          ).first();

          const gas_cut = cmd ? Number(cmd.gas_cut) : 0;

          return json({ ok: true, project: "lpg", ts, gas_cut });
        }

        // ---------- Areca Irrigation project ----------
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
    // GET /api/latest?project=areca|lpg
    // ============================================================
    if (url.pathname === "/api/latest" && request.method === "GET") {
      if (!env.DB) return json({ ok: false, error: "D1 binding 'DB' missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();

      try {
        if (project === "lpg") {
          const row = await env.DB.prepare(
            `SELECT mq5, mq7, red_led, green_led, buzzer, fan, alarm, ts
             FROM lpg_readings ORDER BY id DESC LIMIT 1`
          ).first();

          const cmd = await env.DB.prepare(
            `SELECT gas_cut FROM commands WHERE project = 'lpg'`
          ).first();

          return json({
            ...(row || {
              mq5: 0, mq7: 0, red_led: 0, green_led: 0,
              buzzer: 0, fan: 0, alarm: 0, ts: 0,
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
    // GET /api/history?project=areca|lpg
    // ============================================================
    if (url.pathname === "/api/history" && request.method === "GET") {
      if (!env.DB) return json({ ok: false, error: "D1 binding 'DB' missing" }, 500);
      const project = (url.searchParams.get("project") || "areca").toLowerCase();

      try {
        if (project === "lpg") {
          const { results } = await env.DB.prepare(
            `SELECT mq5, mq7, alarm, ts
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
    // POST /api/gas-cut — Manually cut LPG gas valve via servo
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
    // POST /api/pump — Future areca pump control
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
    // POST /api/push/register — Android FCM token registration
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
    // GET /api/commands?project=lpg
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
// DASHBOARD UI
// ================================================================
const DASHBOARD_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ArecaNet / GasGuard Dashboard</title>
<style>
  :root {
    --bg: #0b1120;
    --card: #1e293b;
    --card-2: #273449;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #22d3ee;
    --good: #34d399;
    --warn: #fbbf24;
    --bad: #f87171;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    padding: 24px;
    max-width: 1400px;
    margin: 0 auto;
  }
  header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 24px;
    flex-wrap: wrap;
    gap: 12px;
  }
  h1 {
    font-size: 24px;
    margin: 0;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  h1 span { color: var(--accent); }
  .status-pill {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    color: var(--muted);
    background: var(--card);
    padding: 6px 14px;
    border-radius: 999px;
    border: 1px solid var(--card-2);
  }
  .dot {
    width: 8px; height: 8px; border-radius: 50%;
    background: var(--muted);
  }
  .dot.live { background: var(--good); box-shadow: 0 0 8px var(--good); }
  .dot.stale { background: var(--warn); }
  .dot.dead { background: var(--bad); }

  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
  }
  .card {
    background: var(--card);
    border-radius: 12px;
    padding: 18px;
    border: 1px solid var(--card-2);
  }
  .card .label {
    font-size: 11px;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin-bottom: 6px;
  }
  .card .value {
    font-size: 28px;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }
  .card .unit {
    font-size: 13px;
    color: var(--muted);
    margin-left: 4px;
    font-weight: 400;
  }
  .bar {
    height: 5px;
    background: var(--card-2);
    border-radius: 3px;
    margin-top: 12px;
    overflow: hidden;
  }
  .bar > div {
    height: 100%;
    background: var(--accent);
    width: 0%;
    transition: width 0.3s ease;
  }

  /* ===== IMMERSIVE SAFETY HEADER FOR LPG ===== */
  .safety-banner {
    border-radius: 14px;
    padding: 24px;
    margin-bottom: 24px;
    border: 1px solid var(--card-2);
    background: linear-gradient(135deg, #132a1f, #0b1120);
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 20px;
    transition: all 0.4s ease;
  }
  .safety-banner.warn {
    background: linear-gradient(135deg, #3a2c0a, #0b1120);
    border-color: rgba(251, 191, 36, 0.4);
  }
  .safety-banner.critical {
    background: linear-gradient(135deg, #450a0a, #0b1120);
    border-color: rgba(248, 113, 113, 0.6);
    animation: pulseBorder 1.2s infinite;
  }
  @keyframes pulseBorder {
    0%,100% { box-shadow: 0 0 0 0 rgba(248, 113, 113, 0.4); }
    50% { box-shadow: 0 0 24px 4px rgba(248, 113, 113, 0.35); }
  }
  .safety-state {
    font-size: 13px;
    text-transform: uppercase;
    letter-spacing: 0.12em;
    color: var(--muted);
    margin-bottom: 6px;
  }
  .safety-title {
    font-size: 32px;
    font-weight: 800;
    letter-spacing: -0.02em;
    line-height: 1.1;
  }
  .safety-banner.safe .safety-title { color: var(--good); }
  .safety-banner.warn .safety-title { color: var(--warn); }
  .safety-banner.critical .safety-title { color: var(--bad); }

  .safety-sub {
    color: var(--muted);
    font-size: 13px;
    margin-top: 6px;
  }

  /* Risk gauge */
  .risk-box {
    min-width: 260px;
    flex: 1;
  }
  .risk-header {
    display: flex;
    justify-content: space-between;
    font-size: 12px;
    color: var(--muted);
    margin-bottom: 8px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
  }
  .risk-track {
    height: 12px;
    background: var(--card-2);
    border-radius: 999px;
    overflow: hidden;
    position: relative;
  }
  .risk-fill {
    height: 100%;
    width: 0%;
    border-radius: 999px;
    background: linear-gradient(90deg, #34d399, #fbbf24, #f87171);
    transition: width 0.5s ease;
  }
  .risk-label {
    margin-top: 8px;
    font-size: 13px;
    color: var(--muted);
  }
  .risk-label b { color: var(--text); }

  /* Hardware action pills */
  .hw-strip {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    margin-top: 12px;
  }
  .hw-pill {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    font-weight: 600;
    padding: 6px 12px;
    border-radius: 999px;
    background: var(--card-2);
    color: var(--muted);
    border: 1px solid transparent;
  }
  .hw-pill .led {
    width: 8px; height: 8px; border-radius: 50%;
    background: #475569;
  }
  .hw-pill.on {
    color: var(--text);
    border-color: rgba(52, 211, 153, 0.35);
    background: rgba(52, 211, 153, 0.1);
  }
  .hw-pill.on .led {
    background: var(--good);
    box-shadow: 0 0 8px var(--good);
  }
  .hw-pill.alarm.on {
    border-color: rgba(248, 113, 113, 0.45);
    background: rgba(248, 113, 113, 0.12);
  }
  .hw-pill.alarm.on .led {
    background: var(--bad);
    box-shadow: 0 0 8px var(--bad);
  }

  .panel {
    background: var(--card);
    border-radius: 12px;
    padding: 18px;
    border: 1px solid var(--card-2);
    margin-bottom: 24px;
  }
  .panel-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 12px;
  }
  .panel-title {
    font-size: 13px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
  }
  .legend {
    display: flex;
    gap: 14px;
    font-size: 12px;
    color: var(--muted);
  }
  .legend span {
    display: flex;
    align-items: center;
    gap: 5px;
  }
  .swatch { width: 10px; height: 10px; border-radius: 2px; }
  canvas {
    width: 100%;
    height: 180px;
    display: block;
  }

  .control {
    background: var(--card);
    border-radius: 12px;
    padding: 18px;
    border: 1px solid var(--card-2);
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 16px;
  }
  button {
    background: var(--accent);
    color: #0b1120;
    border: none;
    padding: 10px 20px;
    border-radius: 8px;
    font-weight: 600;
    cursor: pointer;
    font-size: 14px;
  }
  button:active { transform: scale(0.97); }
  button.danger { background: var(--bad); color: #fff; }
  button.ok { background: var(--good); color: #0b1120; }
  button.ghost { background: transparent; color: var(--muted); border: 1px solid var(--card-2); }

  .modal-backdrop {
    position: fixed; inset: 0;
    background: rgba(11, 17, 32, 0.85);
    display: flex; align-items: center; justify-content: center;
    z-index: 100;
  }
  .modal-backdrop.hidden { display: none; }
  .modal {
    background: var(--card);
    border: 1px solid var(--card-2);
    border-radius: 16px;
    padding: 28px;
    max-width: 460px;
    width: 90%;
  }
  .modal h2 { margin: 0 0 8px; font-size: 20px; }
  .modal p { color: var(--muted); font-size: 14px; margin: 0 0 20px; line-height: 1.5; }
  .project-btn {
    display: block; width: 100%; text-align: left;
    padding: 16px; margin-bottom: 10px;
    background: var(--card-2); color: var(--text);
    border: 1px solid transparent; border-radius: 10px;
    cursor: pointer; font-size: 15px; font-weight: 600;
  }
  .project-btn:hover { border-color: var(--accent); }
  .project-btn small {
    display: block; font-weight: 400; color: var(--muted);
    font-size: 12px; margin-top: 4px;
  }

  .valve-card {
    display: flex;
    justify-content: space-between;
    align-items: center;
    background: var(--card);
    border: 1px solid var(--card-2);
    border-radius: 12px;
    padding: 18px;
    margin-bottom: 24px;
  }
  .valve-card.cut {
    border-color: rgba(52, 211, 153, 0.4);
    background: rgba(52, 211, 153, 0.06);
  }
  .valve-card.flowing {
    border-color: rgba(251, 191, 36, 0.4);
    background: rgba(251, 191, 36, 0.05);
  }
  .valve-title { font-size: 14px; font-weight: 600; }
  .valve-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .valve-state {
    font-size: 18px;
    font-weight: 800;
    letter-spacing: 0.04em;
  }
  .valve-card.cut .valve-state { color: var(--good); }
  .valve-card.flowing .valve-state { color: var(--warn); }
</style>
</head>
<body>

  <div class="modal-backdrop" id="selectorModal">
    <div class="modal">
      <h2>Choose Project</h2>
      <p>Which dashboard do you want to open?</p>
      <button class="project-btn" data-project="areca">
        ArecaNet Irrigation
        <small>Soil moisture · DHT11 · LDR · Rain · Pump</small>
      </button>
      <button class="project-btn" data-project="lpg">
        GasGuard — LPG Safety
        <small>MQ5 · MQ7 · Exhaust · Auto Valve Cut</small>
      </button>
    </div>
  </div>

  <header>
    <h1 id="title">Areca<span>Net</span> Irrigation</h1>
    <div style="display:flex;align-items:center;gap:12px;">
      <div class="status-pill">
        <span class="dot" id="dot"></span>
        <span id="statusText">waiting for data…</span>
      </div>
      <button class="ghost" id="switchBtn">Switch</button>
    </div>
  </header>

  <!-- ================= ARECA VIEW ================= -->
  <div id="arecaView">
    <div class="grid">
      <div class="card"><div class="label">Soil 15 cm</div><div class="value"><span id="s1">–</span><span class="unit">raw</span></div><div class="bar"><div id="s1bar"></div></div></div>
      <div class="card"><div class="label">Soil 30 cm</div><div class="value"><span id="s2">–</span><span class="unit">raw</span></div><div class="bar"><div id="s2bar"></div></div></div>
      <div class="card"><div class="label">Soil 45 cm</div><div class="value"><span id="s3">–</span><span class="unit">raw</span></div><div class="bar"><div id="s3bar"></div></div></div>
      <div class="card"><div class="label">Light (LDR)</div><div class="value"><span id="ldr">–</span><span class="unit">raw</span></div><div class="bar"><div id="ldrbar"></div></div></div>
      <div class="card"><div class="label">Rain Sensor</div><div class="value"><span id="rain">–</span><span class="unit">raw</span></div><div class="bar"><div id="rainbar"></div></div></div>
      <div class="card"><div class="label">Temperature</div><div class="value"><span id="temp">–</span><span class="unit">°C</span></div></div>
      <div class="card"><div class="label">Humidity</div><div class="value"><span id="hum">–</span><span class="unit">%</span></div></div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Soil Moisture History</div>
        <div class="legend">
          <span><div class="swatch" style="background:#22d3ee"></div>15cm</span>
          <span><div class="swatch" style="background:#34d399"></div>30cm</span>
          <span><div class="swatch" style="background:#fbbf24"></div>45cm</span>
        </div>
      </div>
      <canvas id="arecaChart" width="1200" height="180"></canvas>
    </div>
  </div>

  <!-- ================= LPG VIEW ================= -->
  <div id="lpgView" style="display:none;">

    <!-- Immersive Safety Banner + Risk Factor -->
    <div class="safety-banner safe" id="safetyBanner">
      <div>
        <div class="safety-state" id="safetyState">System Status</div>
        <div class="safety-title" id="safetyTitle">ALL CLEAR</div>
        <div class="safety-sub" id="safetySub">No combustible gas or CO detected in the monitored zone.</div>
        <div class="hw-strip">
          <div class="hw-pill" id="pillBuzzer"><span class="led"></span>Buzzer</div>
          <div class="hw-pill" id="pillFan"><span class="led"></span>Exhaust Fan</div>
          <div class="hw-pill alarm" id="pillRed"><span class="led"></span>Alarm LED</div>
          <div class="hw-pill" id="pillGreen"><span class="led"></span>Safe LED</div>
        </div>
      </div>

      <div class="risk-box">
        <div class="risk-header">
          <span>Explosion / Leak Risk Factor</span>
          <span id="riskPct">0%</span>
        </div>
        <div class="risk-track"><div class="risk-fill" id="riskFill"></div></div>
        <div class="risk-label">Highest sensor: <b id="riskPeak">0</b> / 1023</div>
      </div>
    </div>

    <!-- Sensor cards -->
    <div class="grid">
      <div class="card"><div class="label">MQ-5 — LPG / Combustible</div><div class="value"><span id="mq5">–</span><span class="unit">raw</span></div><div class="bar"><div id="mq5bar"></div></div></div>
      <div class="card"><div class="label">MQ-7 — Carbon Monoxide</div><div class="value"><span id="mq7">–</span><span class="unit">raw</span></div><div class="bar"><div id="mq7bar"></div></div></div>
    </div>

    <!-- Gas Valve status bar -->
    <div class="valve-card flowing" id="valveCard">
      <div>
        <div class="valve-title">Main LPG Supply Valve (Servo)</div>
        <div class="valve-sub" id="valveSub">Valve open — gas flowing to appliances</div>
      </div>
      <div class="valve-state" id="valveState">OPEN</div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Gas Concentration History</div>
        <div class="legend">
          <span><div class="swatch" style="background:#22d3ee"></div>MQ-5</span>
          <span><div class="swatch" style="background:#fbbf24"></div>MQ-7</span>
        </div>
      </div>
      <canvas id="lpgChart" width="1200" height="180"></canvas>
    </div>

    <div class="control">
      <div>
        <div style="font-weight:600;margin-bottom:4px;">Emergency Valve Override</div>
        <div style="font-size:13px;color:var(--muted);">Close or reopen the main LPG line manually from here</div>
      </div>
      <div style="display:flex;gap:10px;">
        <button id="cutValveBtn" class="danger">CUT GAS</button>
        <button id="openValveBtn" class="ok">RESET / OPEN</button>
      </div>
    </div>
  </div>

<script>
const $ = id => document.getElementById(id);
let currentProject = localStorage.getItem("arecanet_project") || "";
let lastTs = 0;
let polling = false;

function openSelector() { $("selectorModal").classList.remove("hidden"); }
function closeSelector() { $("selectorModal").classList.add("hidden"); }

function applyProject(project) {
  currentProject = project;
  localStorage.setItem("arecanet_project", project);
  lastTs = 0;
  closeSelector();

  if (project === "lpg") {
    $("title").innerHTML = "Gas<span>Guard</span> Safety";
    $("arecaView").style.display = "none";
    $("lpgView").style.display = "block";
  } else {
    $("title").innerHTML = "Areca<span>Net</span> Irrigation";
    $("arecaView").style.display = "block";
    $("lpgView").style.display = "none";
  }
  poll();
}

document.querySelectorAll(".project-btn").forEach(btn => {
  btn.addEventListener("click", () => applyProject(btn.dataset.project));
});
$("switchBtn").addEventListener("click", openSelector);

function setBar(id, pct) {
  $(id).style.width = Math.max(0, Math.min(100, pct)) + "%";
}

function setPill(id, on) {
  $(id).classList.toggle("on", !!on);
}

function drawLineChart(canvasId, rows, series) {
  const canvas = $(canvasId);
  const ctx = canvas.getContext("2d");
  const W = canvas.width, H = canvas.height;
  ctx.clearRect(0, 0, W, H);

  if (!rows || rows.length < 2) {
    ctx.fillStyle = "#64748b";
    ctx.font = "13px sans-serif";
    ctx.textAlign = "center";
    ctx.fillText("Not enough data yet — waiting for readings…", W / 2, H / 2);
    return;
  }

  const padL = 36, padR = 12, padT = 12, padB = 20;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  ctx.strokeStyle = "#273449";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH / 4) * i;
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(W - padR, y);
    ctx.stroke();
    ctx.fillStyle = "#64748b";
    ctx.font = "10px sans-serif";
    ctx.textAlign = "right";
    ctx.fillText(String(1023 - Math.round((1023 / 4) * i)), padL - 6, y + 3);
  }

  series.forEach(s => {
    ctx.beginPath();
    ctx.strokeStyle = s.color;
    ctx.lineWidth = 2;
    rows.forEach((r, i) => {
      const x = padL + (plotW / (rows.length - 1)) * i;
      const y = padT + plotH - (Number(r[s.key]) / 1023) * plotH;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
  });
}

function renderLpgSafety(d) {
  const peak = Math.max(Number(d.mq5) || 0, Number(d.mq7) || 0);
  const riskPct = Math.min(100, Math.round((peak / 1023) * 100));

  $("riskPct").textContent = riskPct + "%";
  $("riskFill").style.width = riskPct + "%";
  $("riskPeak").textContent = peak;

  const banner = $("safetyBanner");
  banner.classList.remove("safe", "warn", "critical");

  let state = "ALL CLEAR";
  let sub = "No combustible gas or CO detected in the monitored zone.";

  if (Number(d.alarm) || riskPct >= 70) {
    banner.classList.add("critical");
    state = "GAS LEAK DETECTED";
    sub = "Alarm active — exhaust running, main valve cutting.";
  } else if (riskPct >= 35) {
    banner.classList.add("warn");
    state = "ELEVATED RISK";
    sub = "Gas concentration rising. Monitoring closely.";
  } else {
    banner.classList.add("safe");
  }

  $("safetyTitle").textContent = state;
  $("safetyState").textContent = "System Status";
  $("safetySub").textContent = sub;

  setPill("pillBuzzer", d.buzzer);
  setPill("pillFan", d.fan);
  setPill("pillRed", d.red_led);
  setPill("pillGreen", d.green_led);

  const cut = Number(d.gas_cut) || 0;
  const valveCard = $("valveCard");
  valveCard.classList.toggle("cut", cut === 1);
  valveCard.classList.toggle("flowing", cut === 0);
  $("valveState").textContent = cut ? "CUT" : "OPEN";
  $("valveSub").textContent = cut
    ? "Servo rotated 90° — supply line physically closed."
    : "Valve open — gas flowing to appliances.";
}

async function poll() {
  if (!currentProject || polling) return;
  polling = true;
  try {
    const r = await fetch("/api/latest?project=" + currentProject);
    const d = await r.json();

    if (d.ts && d.ts !== lastTs) {
      lastTs = d.ts;
      const histRes = await fetch("/api/history?project=" + currentProject);
      const hist = await histRes.json();

      if (currentProject === "lpg") {
        $("mq5").textContent = d.mq5;
        $("mq7").textContent = d.mq7;

        setBar("mq5bar", d.mq5 / 1023 * 100);
        setBar("mq7bar", d.mq7 / 1023 * 100);

        renderLpgSafety(d);

        drawLineChart("lpgChart", hist, [
          { key: "mq5", color: "#22d3ee" },
          { key: "mq7", color: "#fbbf24" },
        ]);
      } else {
        $("s1").textContent = d.s1;
        $("s2").textContent = d.s2;
        $("s3").textContent = d.s3;
        $("ldr").textContent = d.ldr;
        $("rain").textContent = d.rain;
        $("temp").textContent = d.temp;
        $("hum").textContent = d.hum;

        setBar("s1bar", d.s1 / 1023 * 100);
        setBar("s2bar", d.s2 / 1023 * 100);
        setBar("s3bar", d.s3 / 1023 * 100);
        setBar("ldrbar", d.ldr / 1023 * 100);
        setBar("rainbar", d.rain / 1023 * 100);

        drawLineChart("arecaChart", hist, [
          { key: "s1", color: "#22d3ee" },
          { key: "s2", color: "#34d399" },
          { key: "s3", color: "#fbbf24" },
        ]);
      }
    }

    const age = d.ts ? (Date.now() - d.ts) / 1000 : 9999;
    const dot = $("dot");
    dot.className = "dot " + (age < 10 ? "live" : age < 60 ? "stale" : "dead");
    $("statusText").textContent =
      age < 10 ? "live" :
      age < 60 ? "stale (" + Math.floor(age) + "s)" :
      "no data";
  } catch (e) {
    $("statusText").textContent = "fetch error";
  } finally {
    polling = false;
  }
}

$("cutValveBtn").addEventListener("click", async () => {
  await fetch("/api/gas-cut", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ cut: 1 }),
  });
  lastTs = 0;
  poll();
});

$("openValveBtn").addEventListener("click", async () => {
  await fetch("/api/gas-cut", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ cut: 0 }),
  });
  lastTs = 0;
  poll();
});

if (currentProject) {
  applyProject(currentProject);
} else {
  openSelector();
}
setInterval(poll, 1000);
</script>
</body>
</html>`;

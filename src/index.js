export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // POST /api/report — ESP8266 sends sensor data here
    if (url.pathname === "/api/report" && request.method === "POST") {
      if (!env.DB) {
        return json({ ok: false, error: "D1 binding 'DB' is not configured" }, 500);
      }
      try {
        const d = await request.json();
        const ts = Date.now();

        await env.DB.prepare(
          `INSERT INTO readings (s1, s2, s3, ldr, rain, temp, hum, ts)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
          .bind(
            Number(d.s1) || 0,
            Number(d.s2) || 0,
            Number(d.s3) || 0,
            Number(d.ldr) || 0,
            Number(d.rain) || 0,
            Number(d.temp) || 0,
            Number(d.hum) || 0,
            ts
          )
          .run();

        return json({ ok: true, ts });
      } catch (e) {
        return json({ ok: false, error: e.message }, 400);
      }
    }

    // GET /api/latest — latest single reading for dashboard cards
    if (url.pathname === "/api/latest" && request.method === "GET") {
      if (!env.DB) {
        return json({ ok: false, error: "D1 binding 'DB' is not configured" }, 500);
      }
      try {
        const row = await env.DB.prepare(
          `SELECT s1, s2, s3, ldr, rain, temp, hum, ts
           FROM readings ORDER BY id DESC LIMIT 1`
        ).first();

        return json(
          row || { s1: 0, s2: 0, s3: 0, ldr: 0, rain: 0, temp: 0, hum: 0, ts: 0 }
        );
      } catch (e) {
        return json({ ok: false, error: e.message }, 500);
      }
    }

    // GET /api/history — last 30 readings for the line chart
    if (url.pathname === "/api/history" && request.method === "GET") {
      if (!env.DB) {
        return json({ ok: false, error: "D1 binding 'DB' is not configured" }, 500);
      }
      try {
        const { results } = await env.DB.prepare(
          `SELECT s1, s2, s3, ldr, rain, temp, hum, ts
           FROM readings ORDER BY id DESC LIMIT 30`
        ).all();

        return json((results || []).reverse());
      } catch (e) {
        return json({ ok: false, error: e.message }, 500);
      }
    }

    // Dashboard UI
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

const DASHBOARD_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ArecaNet — Irrigation Dashboard</title>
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
  .status {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    color: var(--muted);
    background: var(--card);
    padding: 6px 12px;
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
    transition: width 0.4s ease;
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
  .swatch {
    width: 10px; height: 10px; border-radius: 2px;
  }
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
  }
  button {
    background: var(--accent);
    color: #0b1120;
    border: none;
    padding: 10px 22px;
    border-radius: 8px;
    font-weight: 600;
    cursor: pointer;
    font-size: 14px;
    transition: transform 0.1s ease, opacity 0.2s ease;
  }
  button:active { transform: scale(0.97); }
  button.off { background: var(--bad); color: #fff; }
</style>
</head>
<body>
  <header>
    <h1>Areca<span>Net</span> Irrigation</h1>
    <div class="status">
      <span class="dot" id="dot"></span>
      <span id="statusText">waiting for data…</span>
    </div>
  </header>

  <div class="grid">
    <div class="card">
      <div class="label">Soil 15 cm</div>
      <div class="value"><span id="s1">–</span><span class="unit">raw</span></div>
      <div class="bar"><div id="s1bar"></div></div>
    </div>
    <div class="card">
      <div class="label">Soil 30 cm</div>
      <div class="value"><span id="s2">–</span><span class="unit">raw</span></div>
      <div class="bar"><div id="s2bar"></div></div>
    </div>
    <div class="card">
      <div class="label">Soil 45 cm</div>
      <div class="value"><span id="s3">–</span><span class="unit">raw</span></div>
      <div class="bar"><div id="s3bar"></div></div>
    </div>
    <div class="card">
      <div class="label">Light (LDR)</div>
      <div class="value"><span id="ldr">–</span><span class="unit">raw</span></div>
      <div class="bar"><div id="ldrbar"></div></div>
    </div>
    <div class="card">
      <div class="label">Rain sensor</div>
      <div class="value"><span id="rain">–</span><span class="unit">raw</span></div>
      <div class="bar"><div id="rainbar"></div></div>
    </div>
    <div class="card">
      <div class="label">Temperature</div>
      <div class="value"><span id="temp">–</span><span class="unit">°C</span></div>
    </div>
    <div class="card">
      <div class="label">Humidity</div>
      <div class="value"><span id="hum">–</span><span class="unit">%</span></div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header">
      <div class="panel-title">Soil Moisture History (last 30 readings)</div>
      <div class="legend">
        <span><div class="swatch" style="background:#22d3ee"></div>15cm</span>
        <span><div class="swatch" style="background:#34d399"></div>30cm</span>
        <span><div class="swatch" style="background:#fbbf24"></div>45cm</span>
      </div>
    </div>
    <canvas id="chart" width="1200" height="180"></canvas>
  </div>

  <div class="control">
    <div>
      <div style="font-weight:600;margin-bottom:4px;">Pump</div>
      <div style="font-size:13px;color:var(--muted);">Manual override (not wired yet)</div>
    </div>
    <button id="pumpBtn" class="off">OFF</button>
  </div>

<script>
const $ = id => document.getElementById(id);
let pumpOn = false;
let lastTs = 0;
let polling = false;

function setBar(id, pct) {
  $(id).style.width = Math.max(0, Math.min(100, pct)) + "%";
}

function drawChart(rows) {
  const canvas = $("chart");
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

  const series = [
    { key: "s1", color: "#22d3ee" },
    { key: "s2", color: "#34d399" },
    { key: "s3", color: "#fbbf24" },
  ];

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

async function poll() {
  if (polling) return;
  polling = true;
  try {
    const r = await fetch("/api/latest");
    const d = await r.json();

    // Only update DOM and fetch history when a new reading arrives
    if (d.ts && d.ts !== lastTs) {
      lastTs = d.ts;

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

      const histRes = await fetch("/api/history");
      const hist = await histRes.json();
      drawChart(hist);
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

$("pumpBtn").addEventListener("click", () => {
  pumpOn = !pumpOn;
  $("pumpBtn").textContent = pumpOn ? "ON" : "OFF";
  $("pumpBtn").className = pumpOn ? "" : "off";
});

poll();
setInterval(poll, 1000);
</script>
</body>
</html>`;

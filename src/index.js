export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // POST /api/report — ESP sends sensor data here
    if (url.pathname === "/api/report" && request.method === "POST") {
      try {
        const data = await request.json();
        // For now just echo it back; later we'll store in D1
        return json({ ok: true, received: data, ts: Date.now() });
      } catch (e) {
        return json({ ok: false, error: "invalid json" }, 400);
      }
    }

    // GET /api/latest — dashboard polls this
    if (url.pathname === "/api/latest" && request.method === "GET") {
      // Stub: returns zeros until we wire D1
      return json({
        s1: 0, s2: 0, s3: 0,
        ldr: 0, rain: 0,
        temp: 0, hum: 0,
        ts: 0,
      });
    }

    // Everything else → dashboard HTML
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
    headers: { "Content-Type": "application/json" },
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
    --bg: #0f172a;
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
    font-size: 22px;
    margin: 0;
    font-weight: 600;
  }
  h1 span { color: var(--accent); }
  .status {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    color: var(--muted);
  }
  .dot {
    width: 9px; height: 9px; border-radius: 50%;
    background: var(--muted);
  }
  .dot.live { background: var(--good); box-shadow: 0 0 8px var(--good); }
  .dot.stale { background: var(--warn); }
  .dot.dead { background: var(--bad); }

  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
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
    font-size: 12px;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-bottom: 6px;
  }
  .card .value {
    font-size: 28px;
    font-weight: 600;
  }
  .card .unit {
    font-size: 13px;
    color: var(--muted);
    margin-left: 4px;
  }
  .bar {
    height: 6px;
    background: var(--card-2);
    border-radius: 3px;
    margin-top: 10px;
    overflow: hidden;
  }
  .bar > div {
    height: 100%;
    background: var(--accent);
    width: 0%;
    transition: width 0.4s ease;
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
    color: #0f172a;
    border: none;
    padding: 10px 20px;
    border-radius: 8px;
    font-weight: 600;
    cursor: pointer;
    font-size: 14px;
  }
  button:active { transform: scale(0.97); }
  button.off { background: var(--bad); }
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

function setBar(id, pct) {
  $(id).style.width = Math.max(0, Math.min(100, pct)) + "%";
}

async function poll() {
  try {
    const res = await fetch("/api/latest");
    const d = await res.json();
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

    const age = (Date.now() - d.ts) / 1000;
    const dot = $("dot");
    dot.className = "dot " + (age < 30 ? "live" : age < 120 ? "stale" : "dead");
    $("statusText").textContent =
      age < 30 ? "live" :
      age < 120 ? "stale (" + Math.floor(age) + "s)" :
      "no data";
  } catch (e) {
    $("statusText").textContent = "fetch error";
  }
}

$("pumpBtn").addEventListener("click", () => {
  pumpOn = !pumpOn;
  $("pumpBtn").textContent = pumpOn ? "ON" : "OFF";
  $("pumpBtn").className = pumpOn ? "" : "off";
});

poll();
setInterval(poll, 2000);
</script>
</body>
</html>`;

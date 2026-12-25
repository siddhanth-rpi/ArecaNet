export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    const CORS = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    };
    if (method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });

    const json = (o, s = 200) => new Response(JSON.stringify(o), {
      status: s, headers: { "Content-Type": "application/json", ...CORS }
    });

    if (path === "/api/ping") return json({ ok: true, ts: Date.now() });

    // Simple auth (username only, no password hashing - fast demo)
    if (path === "/api/auth/login" && method === "POST") {
      const { username } = await request.json();
      return json({ ok: true, token: "demo-token", user: { username: username || "demo", is_admin: 1 } });
    }
    if (path === "/api/auth/me") {
      return json({ ok: true, user: { username: "demo", is_admin: 1 } });
    }

    // --- LPG telemetry ---
    if (path === "/api/report" && method === "POST") {
      const d = await request.json();
      const ts = Date.now();
      const gas = Number(d.mq5) || 0;
      const alarm = gas > 600 ? 1 : 0;
      // store latest in memory / DB
      if (env.DB) {
        try {
          await env.DB.prepare(
            `INSERT INTO lpg_readings (mq5, mq7, red_led, green_led, buzzer, fan, alarm, temp, hum, ts) VALUES (?,?,?,?,?,?,?,?,?,?)`
          ).bind(gas, Number(d.mq7)||0, alarm, alarm?0:1, alarm, alarm, alarm, Number(d.temp)||0, Number(d.hum)||0, ts).run();
        } catch(e) {}
      }
      // return command: gas_cut
      let gas_cut = 0;
      if (env.DB) {
        try {
          const cmd = await env.DB.prepare(`SELECT gas_cut FROM commands WHERE project='lpg'`).first();
          if (cmd) gas_cut = Number(cmd.gas_cut) || 0;
        } catch(e) {}
      }
      return json({ ok: true, ts, gas_cut });
    }

    // --- Gas cut control ---
    if (path === "/api/gas-cut" && method === "POST") {
      const { cut } = await request.json();
      const val = Number(cut) ? 1 : 0;
      if (env.DB) {
        try {
          const ex = await env.DB.prepare(`SELECT project FROM commands WHERE project='lpg'`).first();
          if (ex) await env.DB.prepare(`UPDATE commands SET gas_cut=? WHERE project='lpg'`).bind(val).run();
          else await env.DB.prepare(`INSERT INTO commands (project, pump, gas_cut, updated_at) VALUES ('lpg',0,?,?)`).bind(val, Date.now()).run();
        } catch(e) {}
      }
      return json({ ok: true, gas_cut: val });
    }

    // --- Pump control ---
    if (path === "/api/pump" && method === "POST") {
      const { pump } = await request.json();
      const val = Number(pump) ? 1 : 0;
      if (env.DB) {
        try {
          const ex = await env.DB.prepare(`SELECT project FROM commands WHERE project='areca'`).first();
          if (ex) await env.DB.prepare(`UPDATE commands SET pump=? WHERE project='areca'`).bind(val).run();
          else await env.DB.prepare(`INSERT INTO commands (project, pump, gas_cut, updated_at) VALUES ('areca',?,0,?)`).bind(val, Date.now()).run();
        } catch(e) {}
      }
      return json({ ok: true, pump: val });
    }

    // --- Latest readings for dashboard ---
    if (path === "/api/latest" && method === "GET") {
      const project = url.searchParams.get("project") || "lpg";
      if (env.DB && project === "lpg") {
        try {
          const r = await env.DB.prepare(`SELECT * FROM lpg_readings ORDER BY id DESC LIMIT 1`).first();
          return json({ ok: true, project: "lpg", latest: r || null });
        } catch(e) {}
      }
      return json({ ok: true, latest: null });
    }

    // --- Simple Dashboard HTML ---
    if (path === "/" || path === "/dashboard") {
      const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>GasGuard</title>
<style>body{background:#0b1120;color:#e2e8f0;font-family:sans-serif;padding:20px;text-align:center;}
.card{background:#1e293b;border-radius:12px;padding:20px;max-width:400px;margin:20px auto;border:1px solid #273449;}
.gas{font-size:48px;font-weight:bold;color:#22d3ee;margin:10px 0;}
.alarm{color:#f87171;} .ok{color:#34d399;}
button{padding:12px 24px;border-radius:8px;border:none;font-weight:bold;cursor:pointer;margin:5px;font-size:16px;}
.cut{background:#f87171;color:#fff;} .reset{background:#34d399;color:#0b1120;}</style></head>
<body><h1>GasGuard LPG Safety</h1>
<div class="card">
  <div>Live Gas Level (MQ5)</div>
  <div class="gas" id="gas">--</div>
  <div id="status" class="ok">SAFE</div>
  <div style="margin-top:15px;font-size:14px;color:#94a3b8;">Temp: <span id="temp">--</span>°C | Hum: <span id="hum">--</span>%</div>
  <div style="margin-top:20px;">
    <button class="cut" onclick="setCut(1)">GAS CUT OFF</button>
    <button class="reset" onclick="setCut(0)">RESET VALVE</button>
  </div>
</div>
<script>
async function poll(){try{const r=await fetch('/api/latest?project=lpg');const d=await r.json();
if(d.latest){const l=d.latest;document.getElementById('gas').innerText=l.mq5;
const s=document.getElementById('status');s.innerText=l.alarm?'ALARM':'SAFE';s.className=l.alarm?'alarm':'ok';
document.getElementById('temp').innerText=l.temp;document.getElementById('hum').innerText=l.hum;}}catch(e){}}
async function setCut(v){await fetch('/api/gas-cut',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({cut:v})});}
setInterval(poll,1000);poll();
</script></body></html>`;
      return new Response(html, { headers: { "Content-Type": "text/html" } });
    }

    return json({ ok: false, error: "not found" }, 404);
  }
};

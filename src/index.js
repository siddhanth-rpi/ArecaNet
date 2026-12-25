export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const m = request.method;

    if (m === "OPTIONS") return new Response(null, { status: 204, headers: CORS });

    if (path === "/api/ping") return json({ ok: true, ts: Date.now() });

    // ---------- AREAC NET REPORT ----------
    if (path === "/api/report/areca" && m === "POST") {
      try {
        const d = await request.json();
        const ts = Date.now();
        await env.DB.prepare(
          `UPDATE areca_live SET
            s1=?, s2=?, s3=?,
            dht_ok=?, temp=?, hum=?,
            ldr_ok=?, ldr=?,
            rain_ok=?, rain=?,
            tank_ok=?, pump=?, ts=?
           WHERE id=1`
        ).bind(
          Number(d.s1) || 0, Number(d.s2) || 0, Number(d.s3) || 0,
          Number(d.dht_ok) || 0, Number(d.temp) || 0, Number(d.hum) || 0,
          Number(d.ldr_ok) || 0, Number(d.ldr) || 0,
          Number(d.rain_ok) || 0, Number(d.rain) || 0,
          Number(d.tank_ok) || 0, Number(d.pump) || 0, ts
        ).run();

        await env.DB.prepare(
          `INSERT INTO areca_history (s1, temp, hum, tank_ok, pump, ts) VALUES (?,?,?,?,?,?)`
        ).bind(Number(d.s1) || 0, Number(d.temp) || 0, Number(d.hum) || 0, Number(d.tank_ok) || 0, Number(d.pump) || 0, ts).run();

        // pump safety: if tank empty, force pump off
        if (Number(d.tank_ok) === 0) {
          await env.DB.prepare(`UPDATE areca_live SET pump=0 WHERE id=1`).run();
        }
        return json({ ok: true, ts });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- LPG REPORT ----------
    if (path === "/api/report/lpg" && m === "POST") {
      try {
        const d = await request.json();
        const ts = Date.now();
        await env.DB.prepare(
          `UPDATE lpg_live SET
            mq5_ok=?, mq5=?,
            mq7_ok=?, mq7=?,
            dht_ok=?, temp=?, hum=?,
            servo=?, alarm=?, ts=?
           WHERE id=1`
        ).bind(
          Number(d.mq5_ok) || 0, Number(d.mq5) || 0,
          Number(d.mq7_ok) || 0, Number(d.mq7) || 0,
          Number(d.dht_ok) || 0, Number(d.temp) || 0, Number(d.hum) || 0,
          Number(d.servo) || 0, Number(d.alarm) || 0, ts
        ).run();

        await env.DB.prepare(
          `INSERT INTO lpg_history (mq5, mq7, alarm, ts) VALUES (?,?,?,?)`
        ).bind(Number(d.mq5) || 0, Number(d.mq7) || 0, Number(d.alarm) || 0, ts).run();

        return json({ ok: true, ts });
      } catch (e) { return json({ ok: false, error: e.message }, 400); }
    }

    // ---------- LATEST ----------
    if (path === "/api/latest/lpg") {
      const row = await env.DB.prepare(`SELECT * FROM lpg_live WHERE id=1`).first();
      if (row && row.demo === 1) {
        return json({
          mq5_ok: 1, mq5: 940, mq7_ok: 1, mq7: 860,
          dht_ok: 1, temp: 41.5, hum: 22.0,
          servo: 1, alarm: 1, demo: 1, ts: Date.now(),
          history: []
        });
      }
      const hist = await env.DB.prepare(`SELECT * FROM lpg_history ORDER BY id DESC LIMIT 30`).all();
      return json({ ...(row || {}), history: (hist.results || []).reverse() });
    }
    if (path === "/api/latest/lpg") {
      const row = await env.DB.prepare(`SELECT * FROM lpg_live WHERE id=1`).first();
      if (row && row.demo === 1) {
        return json({
          mq5_ok: 1, mq5: 940, mq7_ok: 1, mq7: 860,
          dht_ok: 1, temp: 41.5, hum: 22.0,
          servo: 1, alarm: 1, demo: 1, ts: Date.now(),
          history: []
        });
      }
      const hist = await env.DB.prepare(`SELECT * FROM lpg_history ORDER BY id DESC LIMIT 30`).all();
      return json({ ...(row || {}), history: (hist.results || []).reverse() });
    }

    // ---------- DEMO toggle ----------
    if (path === "/api/demo" && m === "POST") {
      const { project, on } = await request.json();
      if (project === "lpg") {
        await env.DB.prepare(`UPDATE lpg_live SET demo=? WHERE id=1`).bind(on ? 1 : 0).run();
      } else {
        await env.DB.prepare(`UPDATE areca_live SET demo=? WHERE id=1`).bind(on ? 1 : 0).run();
      }
      return json({ ok: true });
    }

    // ---------- COMMAND (only pump / gas cut) ----------
    if (path === "/api/cmd/pump" && m === "POST") {
      const { state } = await request.json();
      await env.DB.prepare(`UPDATE areca_live SET pump=? WHERE id=1`).bind(state ? 1 : 0).run();
      return json({ ok: true });
    }
    if (path === "/api/cmd/gas" && m === "POST") {
      const { state } = await request.json();
      await env.DB.prepare(`UPDATE lpg_live SET servo=? WHERE id=1`).bind(state ? 1 : 0).run();
      return json({ ok: true });
    }

    // ---------- DASHBOARD ----------
    if (path === "/" || path === "/dashboard") {
      return new Response(HTML, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }

    return new Response("Not found", { status: 404 });
  }
};

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type"
};
function json(o, s = 200) {
  return new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...CORS } });
}

const HTML = [
'<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
'<title>ArecaNet / GasGuard</title>',
'<style>',
':root{--bg:#0b1120;--card:#1e293b;--c2:#273449;--text:#e2e8f0;--mut:#94a3b8;--acc:#22d3ee;--good:#34d399;--warn:#fbbf24;--bad:#f87171;--org:#fb923c}',
'*{box-sizing:border-box}body{margin:0;font-family:-apple-system,sans-serif;background:var(--bg);color:var(--text);padding:24px;max-width:1300px;margin:0 auto}',
'header{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;flex-wrap:wrap;gap:12px}',
'h1{font-size:24px;margin:0;font-weight:700}h1 span{color:var(--acc)}',
'.pill{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--mut);background:var(--card);padding:6px 14px;border-radius:999px;border:1px solid var(--c2)}',
'.dot{width:8px;height:8px;border-radius:50%;background:var(--mut)}',
'.dot.live{background:var(--good);box-shadow:0 0 8px var(--good)}.dot.stale{background:var(--warn)}.dot.dead{background:var(--bad)}',
'.tabs{display:flex;gap:8px;margin-bottom:16px}',
'.tab{padding:8px 18px;border-radius:8px;background:var(--card);color:var(--mut);border:1px solid var(--c2);cursor:pointer;font-weight:600;font-size:13px}',
'.tab.on{color:var(--text);border-color:var(--acc);background:var(--c2)}',
'.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:20px}',
'.card{background:var(--card);border-radius:12px;padding:16px;border:1px solid var(--c2)}',
'.card.off{opacity:0.45}',
'.lbl{font-size:11px;color:var(--mut);text-transform:uppercase;letter-spacing:.06em;margin-bottom:6px}',
'.val{font-size:26px;font-weight:700;font-variant-numeric:tabular-nums}',
'.unit{font-size:13px;color:var(--mut);margin-left:3px;font-weight:400}',
'.bar{height:5px;background:var(--c2);border-radius:3px;margin-top:10px;overflow:hidden}.bar>div{height:100%;background:var(--acc);width:0%;transition:width .3s}',
'.banner{border-radius:14px;padding:20px;margin-bottom:20px;border:1px solid var(--c2);display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:16px}',
'.banner.safe{background:linear-gradient(135deg,#132a1f,#0b1120)}',
'.banner.warn{background:linear-gradient(135deg,#3a2c0a,#0b1120);border-color:rgba(251,191,36,.4)}',
'.banner.crit{background:linear-gradient(135deg,#450a0a,#0b1120);border-color:rgba(248,113,113,.6);animation:pulse 1s infinite}',
'@keyframes pulse{50%{box-shadow:0 0 22px 4px rgba(248,113,113,.35)}}',
'.banner h2{margin:0;font-size:26px;font-weight:800}',
'.banner.safe h2{color:var(--good)}.banner.warn h2{color:var(--warn)}.banner.crit h2{color:var(--bad)}',
'.bsub{font-size:13px;color:var(--mut);margin-top:4px}',
'.panel{background:var(--card);border-radius:12px;padding:16px;border:1px solid var(--c2);margin-bottom:20px}',
'.ptitle{font-size:12px;color:var(--mut);text-transform:uppercase;letter-spacing:.08em;margin-bottom:10px;font-weight:600}',
'canvas{width:100%;height:180px;display:block}',
'button{background:var(--acc);color:#0b1120;border:none;padding:10px 20px;border-radius:8px;font-weight:600;cursor:pointer;font-size:14px}',
'button.danger{background:var(--bad);color:#fff}button.ok{background:var(--good);color:#0b1120}',
'.ctrl{background:var(--card);border-radius:12px;padding:16px;border:1px solid var(--c2);display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:14px}',
'.hidden{display:none!important}',
'</style></head><body>',
'<header><h1 id="title">Areca<span>Net</span></h1>',
'<div class="pill"><span class="dot" id="dot"></span><span id="status">waiting…</span></div></header>',
'<div class="tabs"><div class="tab on" id="tabAreca">ArecaNet</div><div class="tab" id="tabLpg">GasGuard</div></div>',

'<div id="arecaView">',
'<div class="banner safe" id="aBanner"><div><div class="bsub">IRRIGATION STATUS</div><h2 id="aTitle">SOIL OPTIMAL</h2><div class="bsub" id="aSub">Root zone wet — no action needed</div></div><div id="aTank" class="bsub">Tank: —</div></div>',
'<div class="grid">',
'<div class="card" id="cS1"><div class="lbl">Soil 15 cm</div><div class="val"><span id="s1">–</span><span class="unit">raw</span></div><div class="bar"><div id="s1b"></div></div></div>',
'<div class="card" id="cS2"><div class="lbl">Soil 30 cm</div><div class="val"><span id="s2">–</span><span class="unit">raw</span></div><div class="bar"><div id="s2b"></div></div></div>',
'<div class="card" id="cS3"><div class="lbl">Soil 45 cm (deep)</div><div class="val"><span id="s3">–</span><span class="unit">raw</span></div><div class="bar"><div id="s3b"></div></div></div>',
'<div class="card" id="cTemp"><div class="lbl">Temperature</div><div class="val"><span id="temp">–</span><span class="unit">°C</span></div></div>',
'<div class="card" id="cHum"><div class="lbl">Humidity</div><div class="val"><span id="hum">–</span><span class="unit">%</span></div></div>',
'<div class="card" id="cLdr"><div class="lbl">Light</div><div class="val"><span id="ldr">–</span><span class="unit">raw</span></div><div class="bar"><div id="ldrb"></div></div></div>',
'<div class="card" id="cRain"><div class="lbl">Rain</div><div class="val"><span id="rain">–</span><span class="unit">raw</span></div><div class="bar"><div id="rainb"></div></div></div>',
'</div>',
'<div class="panel"><div class="ptitle">Soil Moisture · last 30 readings</div><canvas id="aChart" width="1200" height="180"></canvas></div>',
'<div class="ctrl"><div><div style="font-weight:600">Pump Control</div><div class="bsub">Manual override · auto-stops on low tank</div></div><div style="display:flex;gap:8px"><button id="pumpOn" class="ok">START PUMP</button><button id="pumpOff" class="danger">STOP PUMP</button></div></div>',
'</div>',

'<div id="lpgView" class="hidden">',
'<div class="banner safe" id="lBanner"><div><div class="bsub">SAFETY STATUS</div><h2 id="lTitle">ALL CLEAR</h2><div class="bsub" id="lSub">No gas detected</div></div><div id="lRisk" class="bsub">Risk: 0%</div></div>',
'<div class="grid">',
'<div class="card" id="cMq5"><div class="lbl">MQ-5 · LPG</div><div class="val"><span id="mq5">–</span><span class="unit">raw</span></div><div class="bar"><div id="mq5b"></div></div></div>',
'<div class="card" id="cMq7"><div class="lbl">MQ-7 · CO</div><div class="val"><span id="mq7">–</span><span class="unit">raw</span></div><div class="bar"><div id="mq7b"></div></div></div>',
'<div class="card" id="cLTemp"><div class="lbl">Temperature</div><div class="val"><span id="lTemp">–</span><span class="unit">°C</span></div></div>',
'<div class="card" id="cLHum"><div class="lbl">Humidity</div><div class="val"><span id="lHum">–</span><span class="unit">%</span></div></div>',
'</div>',
'<div class="panel"><div class="ptitle">Gas concentration · last 30 readings</div><canvas id="lChart" width="1200" height="180"></canvas></div>',
'<div class="ctrl"><div><div style="font-weight:600">Gas Valve (Servo)</div><div class="bsub" id="valveSub">Open</div></div><div style="display:flex;gap:8px"><button id="cutGas" class="danger">CUT GAS</button><button id="openGas" class="ok">OPEN VALVE</button></div></div>',
'</div>',

'<script>',
'const $=i=>document.getElementById(i);',
'let tab="areca";',
'function setTab(t){tab=t;$("tabAreca").classList.toggle("on",t=="areca");$("tabLpg").classList.toggle("on",t=="lpg");$("arecaView").classList.toggle("hidden",t!="areca");$("lpgView").classList.toggle("hidden",t!="lpg");$("title").innerHTML=t=="lpg"?"Gas<span>Guard</span>":"Areca<span>Net</span>";poll()}',
'$("tabAreca").onclick=()=>setTab("areca");$("tabLpg").onclick=()=>setTab("lpg");',
'function setBar(id,v){$(id).style.width=Math.max(0,Math.min(100,v))+"%"}',
'function chart(id,rows,series){const c=$(id),ctx=c.getContext("2d"),W=c.width,H=c.height;ctx.clearRect(0,0,W,H);if(!rows||rows.length<2){ctx.fillStyle="#64748b";ctx.font="13px sans-serif";ctx.textAlign="center";ctx.fillText("waiting for data…",W/2,H/2);return}const pL=36,pR=12,pT=12,pB=20,pW=W-pL-pR,pH=H-pT-pB;ctx.strokeStyle="#273449";for(let i=0;i<=4;i++){const y=pT+(pH/4)*i;ctx.beginPath();ctx.moveTo(pL,y);ctx.lineTo(W-pR,y);ctx.stroke();ctx.fillStyle="#64748b";ctx.font="10px sans-serif";ctx.textAlign="right";ctx.fillText(String(1023-Math.round(1023/4*i)),pL-6,y+3)}series.forEach(s=>{ctx.beginPath();ctx.strokeStyle=s.c;ctx.lineWidth=2;rows.forEach((r,i)=>{const x=pL+(pW/(rows.length-1))*i;const v=Math.min(1023,Math.max(0,Number(r[s.k])||0));const y=pT+pH-(v/1023)*pH;i?ctx.lineTo(x,y):ctx.moveTo(x,y)});ctx.stroke()})}',
'async function poll(){try{const url=tab=="areca"?"/api/latest/areca":"/api/latest/lpg";const d=await(await fetch(url)).json();',
'  if(d.ts){const age=Math.floor((Date.now()-d.ts)/1000);$("dot").className="dot "+(age<10?"live":age<60?"stale":"dead");$("status").textContent=age<10?"live":age<60?age+"s ago":"no data"}',
'  if(tab=="areca"){',
'    if(d.s1!=null){$("s1").textContent=d.s1;$("s2").textContent=d.s2;$("s3").textContent=d.s3;setBar("s1b",d.s1/1023*100);setBar("s2b",d.s2/1023*100);setBar("s3b",d.s3/1023*100)}',
'    $("cS1").classList.toggle("off",!d.s1&&!d.s2);',
'    $("cTemp").classList.toggle("off",!d.dht_ok);$("cHum").classList.toggle("off",!d.dht_ok);',
'    $("temp").textContent=d.dht_ok?d.temp.toFixed(1):"—";$("hum").textContent=d.dht_ok?d.hum.toFixed(0):"—";',
'    $("cLdr").classList.toggle("off",!d.ldr_ok);$("ldr").textContent=d.ldr_ok?d.ldr:"—";setBar("ldrb",(d.ldr||0)/1023*100);',
'    $("cRain").classList.toggle("off",!d.rain_ok);$("rain").textContent=d.rain_ok?d.rain:"—";setBar("rainb",(d.rain||0)/1023*100);',
'    const tankBad=Number(d.tank_ok)===0;const rain=d.rain_ok&&d.rain<400;const deepDry=d.s3>600;const shallowDry=d.s1>600;',
'    let cls="safe",t="SOIL OPTIMAL",sub="Root zone wet — no action needed";',
'    if(!d.ts){cls="warn";t="AWAITING DATA";sub="Node not reporting yet"}',
'    else if(tankBad){cls="crit";t="TANK EMPTY — PUMP LOCKED";sub="Refill water tank — system halted"}',
'    else if(d.pump){cls="safe";t="PUMP RUNNING";sub="Irrigation active"}',
'    else if(rain){cls="warn";t="RAIN DETECTED";sub="Irrigation suspended"}',
'    else if(deepDry){cls="warn";t="DEEP ZONE DRY";sub="Irrigation recommended"}',
'    else if(shallowDry){cls="warn";t="SURFACE DRYING";sub="Deep still wet"}',
'    $("aBanner").className="banner "+cls;$("aTitle").textContent=t;$("aSub").textContent=sub;$("aTank").textContent="Tank: "+(tankBad?"EMPTY":"OK")+(d.pump?" · Pump ON":" · Pump OFF");',
'    chart("aChart",d.history||[],[{k:"s1",c:"#22d3ee"},{k:"s2",c:"#34d399"},{k:"s3",c:"#fb923c"}])',
'  }else{',
'    if(d.mq5!=null){$("mq5").textContent=d.mq5;$("mq7").textContent=d.mq7;setBar("mq5b",d.mq5/1023*100);setBar("mq7b",d.mq7/1023*100)}',
'    $("cMq5").classList.toggle("off",!d.mq5_ok);$("cMq7").classList.toggle("off",!d.mq7_ok);',
'    $("cLTemp").classList.toggle("off",!d.dht_ok);$("cLHum").classList.toggle("off",!d.dht_ok);',
'    $("lTemp").textContent=d.dht_ok?d.temp.toFixed(1):"—";$("lHum").textContent=d.dht_ok?d.hum.toFixed(0):"—";',
'    const peak=Math.max(d.mq5||0,d.mq7||0),risk=Math.min(100,Math.round(peak/1023*100));',
'    let cls="safe",t="ALL CLEAR",sub="No gas detected";',
'    if(!d.ts){cls="warn";t="AWAITING DATA";sub="Node not reporting yet"}',
'    else if(d.alarm){cls="crit";t="GAS LEAK DETECTED";sub="Alarm active — valve closing"}',
'    else if(risk>=40){cls="warn";t="ELEVATED RISK";sub="Monitoring closely"}',
'    $("lBanner").className="banner "+cls;$("lTitle").textContent=t;$("lSub").textContent=sub;$("lRisk").textContent="Risk: "+risk+"%";',
'    $("valveSub").textContent=Number(d.servo)===1?"CLOSED (safe)":"OPEN";',
'    chart("lChart",d.history||[],[{k:"mq5",c:"#22d3ee"},{k:"mq7",c:"#fbbf24"}])',
'  }',
'}catch(e){$("status").textContent="fetch error"}}',
'$("pumpOn").onclick=async()=>{await fetch("/api/cmd/pump",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({state:1})});poll()};',
'$("pumpOff").onclick=async()=>{await fetch("/api/cmd/pump",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({state:0})});poll()};',
'$("cutGas").onclick=async()=>{await fetch("/api/cmd/gas",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({state:1})});poll()};',
'$("openGas").onclick=async()=>{await fetch("/api/cmd/gas",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({state:0})});poll()};',
'poll();setInterval(poll,1500);',
'</script></body></html>'
].join('\n');

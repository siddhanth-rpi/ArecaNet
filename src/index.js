export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    
    if (url.pathname === "/api/report" && request.method === "POST") {
      const data = await request.json();
      // 这里先简单返回，后续接 D1
      return new Response(JSON.stringify({ 
        ok: true, 
        received: data,
        ts: Date.now()
      }), {
        headers: { "Content-Type": "application/json" }
      });
    }
    
    return new Response("Irrigation Worker running");
  }
};

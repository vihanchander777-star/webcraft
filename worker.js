
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return Response.json({
        status: "Webcraft backend is running"
      });
    }

    if (url.pathname === "/api/db-check") {
      try {
        const result = await env.DB
          .prepare("SELECT 1 AS connected")
          .first();

        return Response.json({
          database: "connected",
          result
        });
      } catch (error) {
        return Response.json({
          database: "error"
        }, { status: 500 });
      }
    }

    return env.ASSETS.fetch(request);
  }
};

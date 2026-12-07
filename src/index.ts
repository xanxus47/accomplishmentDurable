import { DurableObject } from "cloudflare:workers";
import { Hono } from "hono";
import { cors } from "hono/cors";

export interface Env {
  MY_DURABLE_OBJECT: DurableObjectNamespace<MyDurableObject>;
}

export interface AccomplishmentReport {
  id: string;
  author: string;
  department: string;
  summary: string;
  submitted_at: string;
}

export class MyDurableObject extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS accomplishments (
        id TEXT PRIMARY KEY,
        author TEXT NOT NULL,
        department TEXT NOT NULL DEFAULT '',
        summary TEXT NOT NULL,
        submitted_at TEXT NOT NULL
      );
    `);
  }

  private listReports(): AccomplishmentReport[] {
    return this.ctx.storage.sql
      .exec<AccomplishmentReport>(
        `SELECT id, author, department, summary, submitted_at
         FROM accomplishments
         ORDER BY submitted_at DESC`
      )
      .toArray();
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    // 1. WebSocket connection for instant live updates
    if (request.headers.get("Upgrade") === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);

      this.ctx.acceptWebSocket(server);
      server.send(
        JSON.stringify({
          type: "init",
          items: this.listReports(),
        })
      );

      return new Response(null, { status: 101, webSocket: client });
    }

    // 2. REST read for initial load or plain PHP fallback
    if (request.method === "GET" && url.pathname === "/items") {
      return Response.json({ items: this.listReports() });
    }

    // 3. Save new report to SQLite & broadcast to all connected dashboards
    if (request.method === "POST" && url.pathname === "/submit") {
      const report = await request.json<AccomplishmentReport>();

      this.ctx.storage.sql.exec(
        `INSERT INTO accomplishments (id, author, department, summary, submitted_at)
         VALUES (?, ?, ?, ?, ?)`,
        report.id,
        report.author,
        report.department,
        report.summary,
        report.submitted_at
      );

      const payload = JSON.stringify({
        type: "new_report",
        report,
      });

      for (const ws of this.ctx.getWebSockets()) {
        ws.send(payload);
      }

      return Response.json({ ok: true, report }, { status: 201 });
    }

    return new Response("Not found", { status: 404 });
  }

  webSocketClose(ws: WebSocket) {
    ws.close();
  }
}

const app = new Hono<{ Bindings: Env }>();

// Allow your SvelteKit Pages app and officemate's PHP frontend to call the API
app.use("/api/*", cors({ origin: "*" }));

function getBoardStub(env: Env, dateParam?: string) {
  // Uses Philippines time (UTC+8) for daily partitioning unless ?date=YYYY-MM-DD is passed
  const phToday = new Date(Date.now() + 8 * 60 * 60 * 1000)
    .toISOString()
    .slice(0, 10);
  const day = dateParam || phToday;
  const id = env.MY_DURABLE_OBJECT.idFromName(`accomplishments-${day}`);
  return env.MY_DURABLE_OBJECT.get(id);
}

// GET today's (or ?date=YYYY-MM-DD) accomplishment reports
app.get("/api/accomplishments", async (c) => {
  const stub = getBoardStub(c.env, c.req.query("date"));
  return stub.fetch("https://do-internal/items");
});

// POST a new daily accomplishment report
app.post("/api/accomplishments", async (c) => {
  const body = await c.req.json<{
    author?: string;
    department?: string;
    summary?: string;
    date?: string;
  }>();

  const summary = body.summary?.trim() || "";
  if (!summary) {
    return c.json({ error: "Summary is required" }, 400);
  }

  const report: AccomplishmentReport = {
    id: crypto.randomUUID(),
    author: body.author?.trim() || "Anonymous",
    department: body.department?.trim() || "",
    summary,
    submitted_at: new Date().toISOString(),
  };

  const stub = getBoardStub(c.env, body.date || c.req.query("date"));
  return stub.fetch("https://do-internal/submit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(report),
  });
});

// WebSocket endpoint for live dashboard updates
app.get("/ws", async (c) => {
  const stub = getBoardStub(c.env, c.req.query("date"));
  return stub.fetch(c.req.raw);
});

export default app;

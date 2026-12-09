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

const CHAT_ROOM = "accomplishment-chat";
const HISTORY_LIMIT = 500;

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
    this.ctx.storage.sql.exec(`
      CREATE INDEX IF NOT EXISTS idx_accomplishments_submitted_at
      ON accomplishments (submitted_at);
    `);
  }

  private listReports(date?: string): AccomplishmentReport[] {
    if (date) {
      return this.ctx.storage.sql
        .exec<AccomplishmentReport>(
          `SELECT id, author, department, summary, submitted_at
           FROM accomplishments
           WHERE submitted_at >= ? AND submitted_at < ?
           ORDER BY submitted_at ASC
           LIMIT ?`,
          `${date}T00:00:00.000Z`,
          `${date}T23:59:59.999Z`,
          HISTORY_LIMIT
        )
        .toArray();
    }

    return this.ctx.storage.sql
      .exec<AccomplishmentReport>(
        `SELECT id, author, department, summary, submitted_at
         FROM (
           SELECT id, author, department, summary, submitted_at
           FROM accomplishments
           ORDER BY submitted_at DESC
           LIMIT ?
         )
         ORDER BY submitted_at ASC`,
        HISTORY_LIMIT
      )
      .toArray();
  }

  private broadcast(payload: string) {
    for (const ws of this.ctx.getWebSockets()) {
      ws.send(payload);
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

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

    if (request.method === "GET" && url.pathname === "/items") {
      return Response.json({ items: this.listReports(url.searchParams.get("date") ?? undefined) });
    }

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

      this.broadcast(
        JSON.stringify({
          type: "new_report",
          report,
        })
      );

      return Response.json({ ok: true, report }, { status: 201 });
    }

    return new Response("Not found", { status: 404 });
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string) {
    if (code >= 1000 && code < 5000 && ![1004, 1005, 1006, 1015].includes(code)) {
      ws.close(code, reason);
    } else {
      ws.close();
    }
  }
}

const app = new Hono<{ Bindings: Env }>();

app.use("/api/*", cors({ origin: "*" }));

function getChatStub(env: Env) {
  const id = env.MY_DURABLE_OBJECT.idFromName(CHAT_ROOM);
  return env.MY_DURABLE_OBJECT.get(id);
}

app.get("/api/accomplishments", async (c) => {
  const stub = getChatStub(c.env);
  const date = c.req.query("date");
  const path = date
    ? `https://do-internal/items?date=${encodeURIComponent(date)}`
    : "https://do-internal/items";
  return stub.fetch(path);
});

app.post("/api/accomplishments", async (c) => {
  const body = await c.req.json<{
    author?: string;
    department?: string;
    summary?: string;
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

  const stub = getChatStub(c.env);
  return stub.fetch("https://do-internal/submit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(report),
  });
});

app.get("/ws", async (c) => {
  const stub = getChatStub(c.env);
  return stub.fetch(c.req.raw);
});

export default app;

import { DurableObject } from "cloudflare:workers";
import { Hono } from "hono";
import { cors } from "hono/cors";
import {
  hashPassword,
  hashToken,
  normalizeDisplayName,
  normalizeUsername,
  publicUser,
  randomToken,
  SESSION_TTL_MS,
  validatePassword,
  validateUsername,
  verifyPassword,
  type PublicUser,
} from "./auth";

export interface Env {
  MY_DURABLE_OBJECT: DurableObjectNamespace<MyDurableObject>;
}

export interface AccomplishmentReport {
  id: string;
  author_id: string;
  author: string;
  department: string;
  summary: string;
  submitted_at: string;
  edited_at: string | null;
}

type UserRow = {
  id: string;
  username: string;
  display_name: string;
  department: string;
  password_hash: string;
  login_failures: number;
  locked_until: string | null;
};

const CHAT_ROOM = "accomplishment-chat";
const HISTORY_LIMIT = 500;
const MAX_LOGIN_FAILURES = 8;
const LOCKOUT_MS = 15 * 60 * 1000;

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
    this.ensureColumn("accomplishments", "author_id", "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn("accomplishments", "edited_at", "TEXT");
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        department TEXT NOT NULL DEFAULT '',
        password_hash TEXT NOT NULL,
        login_failures INTEGER NOT NULL DEFAULT 0,
        locked_until TEXT,
        created_at TEXT NOT NULL
      );
    `);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `);
  }

  private ensureColumn(table: string, column: string, definition: string) {
    const columns = this.ctx.storage.sql
      .exec<{ name: string }>(`PRAGMA table_info(${table})`)
      .toArray();
    if (columns.some((col) => col.name === column)) return;
    this.ctx.storage.sql.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }

  private listReports(date?: string): AccomplishmentReport[] {
    if (date) {
      return this.ctx.storage.sql
        .exec<AccomplishmentReport>(
          `SELECT id, author_id, author, department, summary, submitted_at, edited_at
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
        `SELECT id, author_id, author, department, summary, submitted_at, edited_at
         FROM (
           SELECT id, author_id, author, department, summary, submitted_at, edited_at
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

  private findUserByUsername(username: string): UserRow | null {
    return (
      this.ctx.storage.sql
        .exec<UserRow>(
          `SELECT id, username, display_name, department, password_hash, login_failures, locked_until
           FROM users WHERE username = ?`,
          username
        )
        .toArray()[0] ?? null
    );
  }

  private findUserById(id: string): UserRow | null {
    return (
      this.ctx.storage.sql
        .exec<UserRow>(
          `SELECT id, username, display_name, department, password_hash, login_failures, locked_until
           FROM users WHERE id = ?`,
          id
        )
        .toArray()[0] ?? null
    );
  }

  private async createSession(userId: string): Promise<string> {
    const token = randomToken();
    const now = Date.now();
    this.ctx.storage.sql.exec(
      `INSERT INTO sessions (token_hash, user_id, expires_at, created_at)
       VALUES (?, ?, ?, ?)`,
      await hashToken(token),
      userId,
      new Date(now + SESSION_TTL_MS).toISOString(),
      new Date(now).toISOString()
    );
    return token;
  }

  private async resolveSession(token: string): Promise<PublicUser | null> {
    if (!token) return null;
    const row =
      this.ctx.storage.sql
        .exec<{ user_id: string; expires_at: string }>(
          `SELECT user_id, expires_at FROM sessions WHERE token_hash = ?`,
          await hashToken(token)
        )
        .toArray()[0] ?? null;
    if (!row) return null;
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      this.ctx.storage.sql.exec(`DELETE FROM sessions WHERE token_hash = ?`, await hashToken(token));
      return null;
    }
    const user = this.findUserById(row.user_id);
    return user ? publicUser(user) : null;
  }

  private jsonError(message: string, status: number) {
    return Response.json({ error: message }, { status });
  }

  private async handleSignup(body: {
    username?: string;
    password?: string;
    displayName?: string;
    department?: string;
  }): Promise<Response> {
    const username = normalizeUsername(body.username ?? "");
    const displayName = normalizeDisplayName(body.displayName || body.username || "");
    const department = (body.department ?? "").trim();
    const password = body.password ?? "";

    const usernameError = validateUsername(username);
    if (usernameError) return this.jsonError(usernameError, 400);
    if (displayName.length < 2) return this.jsonError("Display name is required.", 400);
    const passwordError = validatePassword(password);
    if (passwordError) return this.jsonError(passwordError, 400);

    if (this.findUserByUsername(username)) {
      return this.jsonError("That username is already taken.", 409);
    }

    const id = crypto.randomUUID();
    this.ctx.storage.sql.exec(
      `INSERT INTO users (id, username, display_name, department, password_hash, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      id,
      username,
      displayName,
      department,
      await hashPassword(password),
      new Date().toISOString()
    );

    const user = publicUser({
      id,
      username,
      display_name: displayName,
      department,
    });
    const token = await this.createSession(id);
    return Response.json({ token, user }, { status: 201 });
  }

  private async handleLogin(body: { username?: string; password?: string }): Promise<Response> {
    const username = normalizeUsername(body.username ?? "");
    const password = body.password ?? "";
    const user = this.findUserByUsername(username);

    if (!user) return this.jsonError("Incorrect username or password.", 401);

    if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
      return this.jsonError("Too many failed attempts. Try again in a few minutes.", 429);
    }

    const ok = await verifyPassword(password, user.password_hash);
    if (!ok) {
      const failures = user.login_failures + 1;
      const lockedUntil =
        failures >= MAX_LOGIN_FAILURES ? new Date(Date.now() + LOCKOUT_MS).toISOString() : null;
      this.ctx.storage.sql.exec(
        `UPDATE users SET login_failures = ?, locked_until = ? WHERE id = ?`,
        failures,
        lockedUntil,
        user.id
      );
      return this.jsonError("Incorrect username or password.", 401);
    }

    this.ctx.storage.sql.exec(
      `UPDATE users SET login_failures = 0, locked_until = NULL WHERE id = ?`,
      user.id
    );
    const token = await this.createSession(user.id);
    return Response.json({ token, user: publicUser(user) });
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

    if (request.method === "POST" && url.pathname === "/auth/signup") {
      return this.handleSignup(await request.json());
    }

    if (request.method === "POST" && url.pathname === "/auth/login") {
      return this.handleLogin(await request.json());
    }

    if (request.method === "GET" && url.pathname === "/auth/me") {
      const user = await this.resolveSession(tokenFromRequest(request, url));
      if (!user) return this.jsonError("Not signed in.", 401);
      return Response.json({ user });
    }

    if (request.method === "POST" && url.pathname === "/auth/logout") {
      const token = ((await request.json<{ token?: string }>()) ?? {}).token ?? "";
      if (token) {
        this.ctx.storage.sql.exec(`DELETE FROM sessions WHERE token_hash = ?`, await hashToken(token));
      }
      return Response.json({ ok: true });
    }

    if (request.method === "GET" && url.pathname === "/items") {
      return Response.json({ items: this.listReports(url.searchParams.get("date") ?? undefined) });
    }

    if (request.method === "POST" && url.pathname === "/submit") {
      const report = await request.json<AccomplishmentReport>();
      this.ctx.storage.sql.exec(
        `INSERT INTO accomplishments (id, author_id, author, department, summary, submitted_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        report.id,
        report.author_id,
        report.author,
        report.department,
        report.summary,
        report.submitted_at
      );
      this.broadcast(JSON.stringify({ type: "new_report", report }));
      return Response.json({ ok: true, report }, { status: 201 });
    }

    const itemMatch = url.pathname.match(/^\/item\/([^/]+)$/);
    if (itemMatch) {
      const id = decodeURIComponent(itemMatch[1]);
      const existing =
        this.ctx.storage.sql
          .exec<AccomplishmentReport>(
            `SELECT id, author_id, author, department, summary, submitted_at, edited_at
             FROM accomplishments WHERE id = ?`,
            id
          )
          .toArray()[0] ?? null;
      if (!existing) return this.jsonError("Message not found.", 404);

      const actor = await this.resolveSession(tokenFromRequest(request, url));
      if (!actor) return this.jsonError("Sign in required.", 401);
      const owns =
        existing.author_id === actor.id ||
        (!existing.author_id &&
          existing.author.trim().toLowerCase() === actor.displayName.trim().toLowerCase());
      if (!owns) return this.jsonError("You can only change your own messages.", 403);

      if (request.method === "PATCH") {
        const body = await request.json<{ summary?: string }>();
        const summary = body.summary?.trim() || "";
        if (!summary) return this.jsonError("Summary is required", 400);
        const editedAt = new Date().toISOString();
        this.ctx.storage.sql.exec(
          `UPDATE accomplishments SET summary = ?, edited_at = ? WHERE id = ?`,
          summary,
          editedAt,
          id
        );
        const report = { ...existing, summary, edited_at: editedAt };
        this.broadcast(JSON.stringify({ type: "edit_report", report }));
        return Response.json({ ok: true, report });
      }

      if (request.method === "DELETE") {
        this.ctx.storage.sql.exec(`DELETE FROM accomplishments WHERE id = ?`, id);
        this.broadcast(JSON.stringify({ type: "delete_report", id }));
        return Response.json({ ok: true, id });
      }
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

app.use(
  "/api/*",
  cors({
    origin: "*",
    allowHeaders: ["Content-Type", "Authorization"],
    allowMethods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
  })
);

function getChatStub(env: Env) {
  const id = env.MY_DURABLE_OBJECT.idFromName(CHAT_ROOM);
  return env.MY_DURABLE_OBJECT.get(id);
}

function bearerToken(header: string | undefined): string {
  const match = /^(?:Bearer)\s+(.+)$/i.exec(header ?? "");
  return match?.[1]?.trim() ?? "";
}

function tokenFromRequest(request: Request, url: URL): string {
  return bearerToken(request.headers.get("Authorization") ?? undefined) || url.searchParams.get("token") || "";
}

async function requireUser(c: { env: Env; req: { header: (name: string) => string | undefined } }) {
  const token = bearerToken(c.req.header("Authorization"));
  if (!token) return { user: null as PublicUser | null, token: "" };
  const res = await getChatStub(c.env).fetch("https://do-internal/auth/me", {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) return { user: null as PublicUser | null, token };
  const data = (await res.json()) as { user?: PublicUser };
  return { user: data.user ?? null, token };
}

app.post("/api/auth/signup", async (c) => {
  return getChatStub(c.env).fetch("https://do-internal/auth/signup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(await c.req.json()),
  });
});

app.post("/api/auth/login", async (c) => {
  return getChatStub(c.env).fetch("https://do-internal/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(await c.req.json()),
  });
});

app.get("/api/auth/me", async (c) => {
  const { user } = await requireUser(c);
  if (!user) return c.json({ error: "Not signed in." }, 401);
  return c.json({ user });
});

app.post("/api/auth/logout", async (c) => {
  const token = bearerToken(c.req.header("Authorization"));
  return getChatStub(c.env).fetch("https://do-internal/auth/logout", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
});

app.get("/api/accomplishments", async (c) => {
  const date = c.req.query("date");
  const path = date
    ? `https://do-internal/items?date=${encodeURIComponent(date)}`
    : "https://do-internal/items";
  return getChatStub(c.env).fetch(path);
});

app.post("/api/accomplishments", async (c) => {
  const { user } = await requireUser(c);
  if (!user) return c.json({ error: "Sign in required." }, 401);

  const body = await c.req.json<{ summary?: string }>();
  const summary = body.summary?.trim() || "";
  if (!summary) return c.json({ error: "Summary is required" }, 400);

  const report: AccomplishmentReport = {
    id: crypto.randomUUID(),
    author_id: user.id,
    author: user.displayName,
    department: user.department,
    summary,
    submitted_at: new Date().toISOString(),
    edited_at: null,
  };

  return getChatStub(c.env).fetch("https://do-internal/submit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(report),
  });
});

app.patch("/api/accomplishments/:id", async (c) => {
  const { token, user } = await requireUser(c);
  if (!user) return c.json({ error: "Sign in required." }, 401);
  const id = c.req.param("id");
  return getChatStub(c.env).fetch(`https://do-internal/item/${encodeURIComponent(id)}`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(await c.req.json()),
  });
});

app.delete("/api/accomplishments/:id", async (c) => {
  const { token, user } = await requireUser(c);
  if (!user) return c.json({ error: "Sign in required." }, 401);
  const id = c.req.param("id");
  return getChatStub(c.env).fetch(`https://do-internal/item/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${token}` },
  });
});

app.get("/ws", async (c) => {
  return getChatStub(c.env).fetch(c.req.raw);
});

export default app;

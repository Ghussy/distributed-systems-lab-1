import { Database } from "bun:sqlite";
import { jwt } from "@elysiajs/jwt";
import { swagger } from "@elysiajs/swagger";
import { Elysia, t } from "elysia";

const db = new Database("data.db");

db.run(`
  PRAGMA foreign_keys = ON;
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    address TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS games (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    publisher TEXT NOT NULL,
    year INTEGER NOT NULL,
    system TEXT NOT NULL,
    condition TEXT NOT NULL,
    previous_owners INTEGER,
    owner_id INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

const maxYear = new Date().getFullYear();
const conditionSchema = t.Union([
  t.Literal("mint"),
  t.Literal("good"),
  t.Literal("fair"),
  t.Literal("poor"),
]);

const errorBody = (message: string) => ({ error: { message } });

const userLinks = (id: number) => ({
  self: { href: `/users/${id}` },
  update: { href: `/users/${id}`, method: "PUT" },
  games: { href: `/users/${id}/games` },
  createGame: { href: "/games", method: "POST" },
});

const gameLinks = (id: number, ownerId: number) => ({
  self: { href: `/games/${id}` },
  update: { href: `/games/${id}`, method: "PUT" },
  delete: { href: `/games/${id}`, method: "DELETE" },
  owner: { href: `/users/${ownerId}` },
});

const toId = (value: string) => {
  const id = Number(value);
  if (!Number.isInteger(id) || id <= 0) return null;
  return id;
};

const app = new Elysia()
  .use(
    swagger({
      path: "/docs",
      documentation: {
        info: {
          title: "Retro Video Game Exchange API",
          version: "1.0.0",
        },
      },
    })
  )
  .use(
    jwt({
      name: "jwt",
      secret: Bun.env.JWT_SECRET || "dev_secret",
    })
  )
  .derive(async ({ headers, jwt }) => {
    const auth = headers.authorization;
    if (!auth) return { authUser: null };
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    if (!token) return { authUser: null };
    try {
      const payload = await jwt.verify(token);
      if (!payload || typeof payload.sub !== "string")
        return { authUser: null };
      const id = Number(payload.sub);
      if (!Number.isInteger(id) || id <= 0) return { authUser: null };
      return { authUser: { id } };
    } catch {
      return { authUser: null };
    }
  })
  .get("/", () => ({
    _links: {
      self: { href: "/" },
      register: { href: "/users", method: "POST" },
      login: { href: "/auth/login", method: "POST" },
      games: { href: "/games" },
      docs: { href: "/docs" },
    },
  }))
  .post(
    "/users",
    async ({ body, set }) => {
      const existing = db
        .query("SELECT id FROM users WHERE email = ?")
        .get(body.email) as { id: number } | null;
      if (existing) {
        set.status = 409;
        return errorBody("Email already registered");
      }
      const passwordHash = await Bun.password.hash(body.password);
      const result = db
        .prepare(
          "INSERT INTO users (name, email, password_hash, address) VALUES (?, ?, ?, ?)"
        )
        .run(body.name, body.email, passwordHash, body.address);
      const id = Number(result.lastInsertRowid);
      set.status = 201;
      return {
        id,
        name: body.name,
        email: body.email,
        address: body.address,
        _links: userLinks(id),
      };
    },
    {
      body: t.Object({
        name: t.String({ minLength: 1 }),
        email: t.String({ format: "email" }),
        password: t.String({ minLength: 6 }),
        address: t.String({ minLength: 1 }),
      }),
    }
  )
  .post(
    "/auth/login",
    async ({ body, set, jwt }) => {
      const user = db
        .query(
          "SELECT id, name, email, password_hash FROM users WHERE email = ?"
        )
        .get(body.email) as {
        id: number;
        name: string;
        email: string;
        password_hash: string;
      } | null;
      if (!user) {
        set.status = 401;
        return errorBody("Invalid credentials");
      }
      const valid = await Bun.password.verify(
        body.password,
        user.password_hash
      );
      if (!valid) {
        set.status = 401;
        return errorBody("Invalid credentials");
      }
      const token = await jwt.sign({ sub: String(user.id) });
      return {
        token,
        token_type: "Bearer",
        user: { id: user.id, name: user.name, email: user.email },
        _links: {
          self: { href: "/auth/login", method: "POST" },
          me: { href: `/users/${user.id}` },
          games: { href: "/games" },
        },
      };
    },
    {
      body: t.Object({
        email: t.String({ format: "email" }),
        password: t.String({ minLength: 6 }),
      }),
    }
  )
  .get(
    "/users/:id",
    ({ params, set, authUser }) => {
      if (!authUser) {
        set.status = 401;
        return errorBody("Unauthorized");
      }
      const id = toId(params.id);
      if (!id) {
        set.status = 400;
        return errorBody("Invalid user id");
      }
      if (authUser.id !== id) {
        set.status = 403;
        return errorBody("Forbidden");
      }
      const user = db
        .query("SELECT id, name, email, address FROM users WHERE id = ?")
        .get(id) as {
        id: number;
        name: string;
        email: string;
        address: string;
      } | null;
      if (!user) {
        set.status = 404;
        return errorBody("User not found");
      }
      return {
        ...user,
        _links: userLinks(user.id),
      };
    },
    {
      params: t.Object({
        id: t.String(),
      }),
    }
  )
  .put(
    "/users/:id",
    ({ params, body, set, authUser }) => {
      if (!authUser) {
        set.status = 401;
        return errorBody("Unauthorized");
      }
      const id = toId(params.id);
      if (!id) {
        set.status = 400;
        return errorBody("Invalid user id");
      }
      if (authUser.id !== id) {
        set.status = 403;
        return errorBody("Forbidden");
      }
      const existing = db
        .query("SELECT id FROM users WHERE id = ?")
        .get(id) as { id: number } | null;
      if (!existing) {
        set.status = 404;
        return errorBody("User not found");
      }
      const updates: string[] = [];
      const values: Array<string | number> = [];
      if (body.name !== undefined) {
        updates.push("name = ?");
        values.push(body.name);
      }
      if (body.address !== undefined) {
        updates.push("address = ?");
        values.push(body.address);
      }
      if (updates.length === 0) {
        set.status = 400;
        return errorBody("No updatable fields");
      }
      values.push(id);
      db.prepare(`UPDATE users SET ${updates.join(", ")} WHERE id = ?`).run(
        ...values
      );
      set.status = 204;
      return null;
    },
    {
      params: t.Object({
        id: t.String(),
      }),
      body: t.Object({
        name: t.Optional(t.String({ minLength: 1 })),
        address: t.Optional(t.String({ minLength: 1 })),
      }),
    }
  )
  .post(
    "/games",
    ({ body, set, authUser }) => {
      if (!authUser) {
        set.status = 401;
        return errorBody("Unauthorized");
      }
      const result = db
        .prepare(
          "INSERT INTO games (name, publisher, year, system, condition, previous_owners, owner_id) VALUES (?, ?, ?, ?, ?, ?, ?)"
        )
        .run(
          body.name,
          body.publisher,
          body.year,
          body.system,
          body.condition,
          body.previousOwners ?? null,
          authUser.id
        );
      const id = Number(result.lastInsertRowid);
      set.status = 201;
      return {
        id,
        ownerId: authUser.id,
        name: body.name,
        publisher: body.publisher,
        year: body.year,
        system: body.system,
        condition: body.condition,
        previousOwners: body.previousOwners ?? null,
        _links: gameLinks(id, authUser.id),
      };
    },
    {
      body: t.Object({
        name: t.String({ minLength: 1 }),
        publisher: t.String({ minLength: 1 }),
        year: t.Integer({ minimum: 1970, maximum: maxYear }),
        system: t.String({ minLength: 1 }),
        condition: conditionSchema,
        previousOwners: t.Optional(t.Integer({ minimum: 0 })),
      }),
    }
  )
  .get(
    "/games",
    ({ query, set, authUser }) => {
      if (!authUser) {
        set.status = 401;
        return errorBody("Unauthorized");
      }
      const filters: string[] = [];
      const values: Array<string | number> = [];
      if (query.name) {
        filters.push("name LIKE ?");
        values.push(`%${query.name}%`);
      }
      if (query.publisher) {
        filters.push("publisher LIKE ?");
        values.push(`%${query.publisher}%`);
      }
      if (query.system) {
        filters.push("system = ?");
        values.push(query.system);
      }
      if (query.ownerId) {
        const ownerId = toId(query.ownerId);
        if (!ownerId) {
          set.status = 400;
          return errorBody("Invalid owner id");
        }
        filters.push("owner_id = ?");
        values.push(ownerId);
      }
      const where = filters.length ? `WHERE ${filters.join(" AND ")}` : "";
      const rows = db
        .query(
          `SELECT id, name, publisher, year, system, condition, previous_owners, owner_id FROM games ${where} ORDER BY id`
        )
        .all(...values) as Array<{
        id: number;
        name: string;
        publisher: string;
        year: number;
        system: string;
        condition: string;
        previous_owners: number | null;
        owner_id: number;
      }>;
      const items = rows.map((row) => ({
        id: row.id,
        ownerId: row.owner_id,
        name: row.name,
        publisher: row.publisher,
        year: row.year,
        system: row.system,
        condition: row.condition,
        previousOwners: row.previous_owners,
        _links: gameLinks(row.id, row.owner_id),
      }));
      return {
        count: items.length,
        items,
        _links: {
          self: { href: "/games" },
          create: { href: "/games", method: "POST" },
        },
      };
    },
    {
      query: t.Object({
        name: t.Optional(t.String()),
        publisher: t.Optional(t.String()),
        system: t.Optional(t.String()),
        ownerId: t.Optional(t.String()),
      }),
    }
  )
  .get(
    "/games/:id",
    ({ params, set, authUser }) => {
      if (!authUser) {
        set.status = 401;
        return errorBody("Unauthorized");
      }
      const id = toId(params.id);
      if (!id) {
        set.status = 400;
        return errorBody("Invalid game id");
      }
      const row = db
        .query(
          "SELECT id, name, publisher, year, system, condition, previous_owners, owner_id FROM games WHERE id = ?"
        )
        .get(id) as {
        id: number;
        name: string;
        publisher: string;
        year: number;
        system: string;
        condition: string;
        previous_owners: number | null;
        owner_id: number;
      } | null;
      if (!row) {
        set.status = 404;
        return errorBody("Game not found");
      }
      return {
        id: row.id,
        ownerId: row.owner_id,
        name: row.name,
        publisher: row.publisher,
        year: row.year,
        system: row.system,
        condition: row.condition,
        previousOwners: row.previous_owners,
        _links: gameLinks(row.id, row.owner_id),
      };
    },
    {
      params: t.Object({
        id: t.String(),
      }),
    }
  )
  .put(
    "/games/:id",
    ({ params, body, set, authUser }) => {
      if (!authUser) {
        set.status = 401;
        return errorBody("Unauthorized");
      }
      const id = toId(params.id);
      if (!id) {
        set.status = 400;
        return errorBody("Invalid game id");
      }
      const existing = db
        .query("SELECT owner_id FROM games WHERE id = ?")
        .get(id) as { owner_id: number } | null;
      if (!existing) {
        set.status = 404;
        return errorBody("Game not found");
      }
      if (existing.owner_id !== authUser.id) {
        set.status = 403;
        return errorBody("Forbidden");
      }
      const updates: string[] = [];
      const values: Array<string | number | null> = [];
      if (body.name !== undefined) {
        updates.push("name = ?");
        values.push(body.name);
      }
      if (body.publisher !== undefined) {
        updates.push("publisher = ?");
        values.push(body.publisher);
      }
      if (body.year !== undefined) {
        updates.push("year = ?");
        values.push(body.year);
      }
      if (body.system !== undefined) {
        updates.push("system = ?");
        values.push(body.system);
      }
      if (body.condition !== undefined) {
        updates.push("condition = ?");
        values.push(body.condition);
      }
      if (body.previousOwners !== undefined) {
        updates.push("previous_owners = ?");
        values.push(body.previousOwners);
      }
      if (updates.length === 0) {
        set.status = 400;
        return errorBody("No updatable fields");
      }
      values.push(id);
      db.prepare(`UPDATE games SET ${updates.join(", ")} WHERE id = ?`).run(
        ...values
      );
      set.status = 204;
      return null;
    },
    {
      params: t.Object({
        id: t.String(),
      }),
      body: t.Object({
        name: t.Optional(t.String({ minLength: 1 })),
        publisher: t.Optional(t.String({ minLength: 1 })),
        year: t.Optional(t.Integer({ minimum: 1970, maximum: maxYear })),
        system: t.Optional(t.String({ minLength: 1 })),
        condition: t.Optional(conditionSchema),
        previousOwners: t.Optional(t.Integer({ minimum: 0 })),
      }),
    }
  )
  .delete(
    "/games/:id",
    ({ params, set, authUser }) => {
      if (!authUser) {
        set.status = 401;
        return errorBody("Unauthorized");
      }
      const id = toId(params.id);
      if (!id) {
        set.status = 400;
        return errorBody("Invalid game id");
      }
      const existing = db
        .query("SELECT owner_id FROM games WHERE id = ?")
        .get(id) as { owner_id: number } | null;
      if (!existing) {
        set.status = 404;
        return errorBody("Game not found");
      }
      if (existing.owner_id !== authUser.id) {
        set.status = 403;
        return errorBody("Forbidden");
      }
      db.prepare("DELETE FROM games WHERE id = ?").run(id);
      set.status = 204;
      return null;
    },
    {
      params: t.Object({
        id: t.String(),
      }),
    }
  )
  .get(
    "/users/:id/games",
    ({ params, set, authUser }) => {
      if (!authUser) {
        set.status = 401;
        return errorBody("Unauthorized");
      }
      const userId = toId(params.id);
      if (!userId) {
        set.status = 400;
        return errorBody("Invalid user id");
      }
      const user = db
        .query("SELECT id FROM users WHERE id = ?")
        .get(userId) as { id: number } | null;
      if (!user) {
        set.status = 404;
        return errorBody("User not found");
      }
      const rows = db
        .query(
          "SELECT id, name, publisher, year, system, condition, previous_owners, owner_id FROM games WHERE owner_id = ? ORDER BY id"
        )
        .all(userId) as Array<{
        id: number;
        name: string;
        publisher: string;
        year: number;
        system: string;
        condition: string;
        previous_owners: number | null;
        owner_id: number;
      }>;
      const items = rows.map((row) => ({
        id: row.id,
        ownerId: row.owner_id,
        name: row.name,
        publisher: row.publisher,
        year: row.year,
        system: row.system,
        condition: row.condition,
        previousOwners: row.previous_owners,
        _links: gameLinks(row.id, row.owner_id),
      }));
      return {
        count: items.length,
        items,
        _links: {
          self: { href: `/users/${userId}/games` },
          games: { href: "/games" },
        },
      };
    },
    {
      params: t.Object({
        id: t.String(),
      }),
    }
  )
  .onError(({ code, error, set }) => {
    if (code === "VALIDATION") {
      set.status = 400;
      return errorBody("Validation failed");
    }
    const currentStatus = typeof set.status === "number" ? set.status : 500;
    set.status = currentStatus >= 400 ? currentStatus : 500;
    const message =
      error instanceof Error
        ? error.message
        : typeof error === "string"
        ? error
        : "Server error";
    return errorBody(message);
  });

const port = Bun.env.PORT ? Number(Bun.env.PORT) : 3000;
app.listen(port);
console.log(
  `Retro Video Game Exchange API running on http://localhost:${port}`
);
console.log(`Docs: http://localhost:${port}/docs`);

export type App = typeof app;

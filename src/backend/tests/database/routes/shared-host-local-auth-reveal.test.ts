/**
 * The local-connection-auth route hands a shared host's login to the client.
 * A credential the recipient holds at use level must never come back through
 * it, even when the recipient sets it as their own login for the host.
 */

import express, {
  type NextFunction,
  type Request,
  type Response,
} from "express";
import request from "supertest";
import { sql } from "drizzle-orm";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DatabaseContext } from "../../../database/repositories/database-context.js";

const state = vi.hoisted(() => ({
  ctx: null as null | { drizzle: unknown },
}));
const OWNER_SNAPSHOT = "owner-snapshot-secret";

const OWNER = "owner-1";
const USER = "user-1";
const SECRET = "owner-secret-value";
const pass = (_req: Request, _res: Response, next: NextFunction) => next();

vi.mock("../../../database/db/index.js", () => ({
  getDb: () => state.ctx!.drizzle,
  getSqlite: () => null,
}));
vi.mock("../../../utils/database-save-trigger.js", () => ({
  DatabaseSaveTrigger: {
    triggerSave: vi.fn(),
    forceSave: vi.fn(async () => {}),
    batched: <T>(work: T) => work,
  },
}));
vi.mock("../../../utils/system-crypto.js", () => ({
  SystemCrypto: {
    getInstance: () => ({
      getEncryptionKey: async () => Buffer.alloc(32, 7),
      getJWTSecret: async () => "secret",
    }),
  },
}));
vi.mock("../../../utils/data-crypto.js", () => ({
  DataCrypto: {
    getUserDataKey: () => Buffer.alloc(32, 3),
    validateUserAccess: () => Buffer.alloc(32, 3),
    encryptRecord: (_table: string, record: unknown) => record,
    decryptRecord: (_table: string, record: unknown) => record,
    decryptRecords: (_table: string, records: unknown) => records,
  },
}));
vi.mock(
  "../../../utils/shared-credential-secrets-manager.js",
  async (orig) => ({
    ...(await orig<Record<string, unknown>>()),
    SharedCredentialSecretsManager: {
      getInstance: () => ({
        getSecretForUser: async () => ({
          username: "root",
          authType: "password",
          password: SECRET,
          privateKey: null,
          keyPassword: null,
        }),
        snapshotForUser: async () => {},
      }),
    },
  }),
);
vi.mock("../../../utils/auth-manager.js", () => ({
  AuthManager: {
    getInstance: () => ({
      createAuthMiddleware:
        () => (req: Request, _res: Response, next: NextFunction) => {
          (req as Request & { userId: string }).userId = USER;
          next();
        },
      createDataAccessMiddleware: () => pass,
      createAdminMiddleware: () => pass,
    }),
  },
}));
vi.mock("../../../utils/shared-host-secrets-manager.js", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  SharedHostSecretsManager: {
    getInstance: () => ({
      getSecretForUser: async () => ({
        username: "root",
        authType: "password",
        password: OWNER_SNAPSHOT,
      }),
      snapshotForUser: async () => {},
    }),
  },
}));
vi.mock("../../../utils/permission-manager.js", () => ({
  PermissionManager: {
    getInstance: () => ({
      requirePermission: () => pass,
      canAccessHost: async () => ({
        hasAccess: true,
        isOwner: false,
        isShared: true,
        permissionLevel: "edit",
      }),
      hasPermission: async () => true,
      isAdmin: async () => false,
      getUserPermissions: async () => [],
    }),
  },
}));
vi.mock("../../../utils/audit-logger.js", () => ({
  logAudit: async () => {},
  getAuditUsername: async () => USER,
  getRequestMeta: () => ({ ipAddress: "127.0.0.1", userAgent: "test" }),
}));

const { TestSqliteDatabase } = await import("../repositories/test-support.js");
const {
  hosts,
  hostAccess,
  sshCredentials,
  credentialAccess,
  sharedHostAuthOverrides,
} = await import("../../../database/db/schema.js");
const { default: hostRouter } =
  await import("../../../database/routes/host.js");

const app = express();
app.use(express.json());
app.use("/host", hostRouter);

let db: InstanceType<typeof TestSqliteDatabase>;
let ctx: DatabaseContext;
let credentialId: number;
let hostId: number;

beforeEach(async () => {
  db = new TestSqliteDatabase("sqlite");
  ctx = await db.connect();
  state.ctx = ctx;
  for (const id of [OWNER, USER]) {
    await ctx.drizzle.run(
      sql`INSERT INTO users (id, username, password_hash, is_admin) VALUES (${id}, ${id}, '', 0)`,
    );
  }
  const [credential] = await ctx.drizzle
    .insert(sshCredentials)
    .values({
      userId: OWNER,
      name: "ops",
      username: "root",
      authType: "password",
      password: SECRET,
    })
    .returning({ id: sshCredentials.id });
  credentialId = credential.id;
  const [host] = await ctx.drizzle
    .insert(hosts)
    .values({
      userId: OWNER,
      name: "web",
      ip: "10.0.0.5",
      port: 22,
      username: "root",
      authType: "none",
    })
    .returning({ id: hosts.id });
  hostId = host.id;
  await ctx.drizzle.insert(hostAccess).values({
    hostId,
    userId: USER,
    grantedBy: OWNER,
    permissionLevel: "edit",
  });
  await ctx.drizzle.insert(sharedHostAuthOverrides).values({
    hostId,
    userId: USER,
    protocol: "ssh",
    credentialId,
  });
});

afterEach(async () => {
  await db.close();
});

async function shareCredential(level: "use" | "manage") {
  await ctx.drizzle.insert(credentialAccess).values({
    credentialId,
    userId: USER,
    grantedBy: OWNER,
    permissionLevel: level,
  });
}

describe("shared host local connection auth", () => {
  it("refuses a personal login backed by a use level credential", async () => {
    await shareCredential("use");
    const res = await request(app).get(
      `/host/db/host/${hostId}/local-connection-auth`,
    );
    expect(res.status).toBe(403);
    expect(JSON.stringify(res.body)).not.toContain(SECRET);
  });

  it("returns the login when the credential is shared at manage level", async () => {
    await shareCredential("manage");
    const res = await request(app).get(
      `/host/db/host/${hostId}/local-connection-auth`,
    );
    expect(res.status).toBe(200);
    expect(res.body.password).toBe(SECRET);
  });

  it("refuses the owner's login when it comes from a credential the owner may only use", async () => {
    // OWNER holds a use grant on a credential from a third account and
    // points the shared host at it.
    await ctx.drizzle.run(
      sql`INSERT INTO users (id, username, password_hash, is_admin) VALUES ('third', 'third', '', 0)`,
    );
    const [foreign] = await ctx.drizzle
      .insert(sshCredentials)
      .values({
        userId: "third",
        name: "theirs",
        username: "root",
        authType: "password",
        password: OWNER_SNAPSHOT,
      })
      .returning({ id: sshCredentials.id });
    await ctx.drizzle.insert(credentialAccess).values({
      credentialId: foreign.id,
      userId: OWNER,
      grantedBy: "third",
      permissionLevel: "use",
    });
    await ctx.drizzle.delete(sharedHostAuthOverrides);
    await ctx.drizzle
      .update(hosts)
      .set({
        authType: "credential",
        credentialId: foreign.id,
        shareSshAuth: true,
      })
      .where(sql`id = ${hostId}`);
    const res = await request(app).get(
      `/host/db/host/${hostId}/local-connection-auth`,
    );
    expect(res.status).toBe(403);
    expect(JSON.stringify(res.body)).not.toContain(OWNER_SNAPSHOT);
  });

  it("returns the owner's login from the owner's own credential", async () => {
    await ctx.drizzle.delete(sharedHostAuthOverrides);
    await ctx.drizzle
      .update(hosts)
      .set({ authType: "credential", credentialId, shareSshAuth: true })
      .where(sql`id = ${hostId}`);
    const res = await request(app).get(
      `/host/db/host/${hostId}/local-connection-auth`,
    );
    expect(res.status).toBe(200);
  });
});

import { beforeEach, describe, expect, it, vi } from "vitest";

const held = vi.hoisted(() => new Map<string, string[]>());
const admins = vi.hoisted(() => new Set<string>());

vi.mock("../../utils/permission-manager.js", () => {
  const has = (userId: string, permission: string) => {
    const list = held.get(userId) ?? [];
    if (list.includes("*") || list.includes(permission)) return true;
    const parts = permission.split(".");
    for (let i = parts.length; i > 0; i--) {
      if (list.includes(`${parts.slice(0, i).join(".")}.*`)) return true;
    }
    return admins.has(userId);
  };
  const instance = {
    isAdmin: async (userId: string) => admins.has(userId),
    hasPermission: async (userId: string, permission: string) =>
      has(userId, permission),
    getUserPermissions: async (userId: string) => held.get(userId) ?? [],
  };
  return { PermissionManager: { getInstance: () => instance } };
});

const { canManageAccount } = await import("../../auth/user-admin-access.js");

describe("canManageAccount", () => {
  beforeEach(() => {
    held.clear();
    admins.clear();
    held.set("helpdesk", ["admin.users.manage"]);
  });

  it("lets an admin manage anyone", async () => {
    admins.add("root");
    expect(await canManageAccount("root", { id: "other", isAdmin: true })).toBe(
      true,
    );
  });

  it("never lets a delegated manager touch an admin", async () => {
    expect(
      await canManageAccount("helpdesk", { id: "boss", isAdmin: true }),
    ).toBe(false);
  });

  it("lets a delegated manager manage an account with fewer rights", async () => {
    held.set("intern", ["hosts.view"]);
    held.set("helpdesk", ["admin.users.manage", "hosts.view"]);
    expect(
      await canManageAccount("helpdesk", { id: "intern", isAdmin: false }),
    ).toBe(true);
  });

  it("refuses an account holding a permission the manager lacks", async () => {
    held.set("ops", ["admin.plugins.manage"]);
    expect(
      await canManageAccount("helpdesk", { id: "ops", isAdmin: false }),
    ).toBe(false);
  });

  it("refuses without the managing permission", async () => {
    expect(
      await canManageAccount("nobody", { id: "intern", isAdmin: false }),
    ).toBe(false);
  });
});

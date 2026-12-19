/**
 * Express routes paths case-insensitively, so the plugin-session blocklist
 * must refuse case variants of the routes it guards.
 */

import { describe, expect, it, vi } from "vitest";

vi.mock("../../auth/registry.js", () => ({
  listSecondFactors: () => [{ pluginId: "keys" }],
}));

const { allowsPluginSession } = await import("../../auth/session-access.js");

describe("plugin sessions and case variants of blocked routes", () => {
  it.each([
    "/users/api-keys",
    "/USERS/API-KEYS",
    "/users/Api-Keys",
    "/Users/Change-Password",
    "/users/Admin/Reset-Password",
    "/users/LINK-EXTERNAL-TO-PASSWORD",
    "/users/admin/abc/Second-Factors",
    "/plugin-api/KEYS/enroll",
  ])("refuses %s", (path) => {
    expect(allowsPluginSession(path)).toBe(false);
  });

  it("still allows ordinary routes", () => {
    expect(allowsPluginSession("/users/me")).toBe(true);
    expect(allowsPluginSession("/hosts/db/host")).toBe(true);
  });
});

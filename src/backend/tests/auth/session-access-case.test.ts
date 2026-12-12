/**
 * Express matches routes without regard to case, so the paths a plugin
 * minted session is refused on must be refused in every spelling.
 */
import { describe, expect, it } from "vitest";
import { allowsPluginSession } from "../../auth/session-access.js";

describe("allowsPluginSession", () => {
  it("refuses blocked routes whatever their case", () => {
    for (const path of [
      "/users/api-keys",
      "/Users/API-Keys",
      "/USERS/CHANGE-PASSWORD",
      "/users/admin/RESET-PASSWORD",
      "/users/admin/u1/Second-Factors",
    ]) {
      expect(allowsPluginSession(path), path).toBe(false);
    }
  });

  it("still allows ordinary routes", () => {
    expect(allowsPluginSession("/users/me")).toBe(true);
    expect(allowsPluginSession("/host/db/host")).toBe(true);
  });
});

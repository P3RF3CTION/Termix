import { PermissionManager } from "../utils/permission-manager.js";

export const USERS_VIEW = "admin.users.view";
export const USERS_MANAGE = "admin.users.manage";
export const SESSIONS_MANAGE = "admin.sessions.manage";
export const AUDIT_VIEW = "admin.audit.view";

/** Whether the caller may see account details in the admin user list. */
export function canViewUsers(actorId: string | undefined): Promise<boolean> {
  if (!actorId) return Promise.resolve(false);
  return PermissionManager.getInstance().hasPermission(actorId, USERS_VIEW);
}

/** Whether the caller holds a permission (admins hold every one). */
export function actorHas(
  actorId: string | undefined,
  permission: string,
): Promise<boolean> {
  if (!actorId) return Promise.resolve(false);
  return PermissionManager.getInstance().hasPermission(actorId, permission);
}

/**
 * Whether the caller may change this account. Admins may change anyone.
 * Someone holding only a delegated permission never touches an admin, nor an
 * account that holds a permission the caller lacks, so a helpdesk role can't
 * reset the password of a colleague with more rights and take over.
 */
export async function canManageAccount(
  actorId: string | undefined,
  target: { id: string; isAdmin: boolean },
  permission: string = USERS_MANAGE,
): Promise<boolean> {
  if (!actorId) return false;
  const permissions = PermissionManager.getInstance();
  if (await permissions.isAdmin(actorId)) return true;
  if (target.isAdmin) return false;
  if (!(await permissions.hasPermission(actorId, permission))) return false;
  if (target.id === actorId) return true;
  for (const held of await permissions.getUserPermissions(target.id)) {
    if (!(await permissions.hasPermission(actorId, held))) return false;
  }
  return true;
}

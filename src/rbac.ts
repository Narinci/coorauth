import type { Principal } from "./types.js";

export type AuthErrorCode = "UNAUTHENTICATED" | "FORBIDDEN";

export class AuthError extends Error {
  readonly code: AuthErrorCode;
  readonly status: 401 | 403;

  constructor(code: AuthErrorCode, message?: string) {
    super(message ?? code);
    this.name = "AuthError";
    this.code = code;
    this.status = code === "UNAUTHENTICATED" ? 401 : 403;
  }
}

export interface AccessPolicy {
  roles?: readonly string[];
  tenantId?: string;
  bypassTenantRoles?: readonly string[];
}

export function assertAccess(principal: Principal | null | undefined, policy?: AccessPolicy): Principal {
  if (!principal) {
    throw new AuthError("UNAUTHENTICATED", "Authentication required");
  }
  if (policy?.roles && !policy.roles.includes(principal.role)) {
    throw new AuthError("FORBIDDEN", "Insufficient role");
  }
  if (policy?.tenantId) {
    const canBypass = policy.bypassTenantRoles?.includes(principal.role) ?? false;
    if (!canBypass && principal.tenantId !== policy.tenantId) {
      throw new AuthError("FORBIDDEN", "Tenant access denied");
    }
  }
  return principal;
}

import { describe, expect, it } from "vitest";
import { AuthError, assertAccess } from "../src/rbac.js";

describe("rbac guard", () => {
  it("throws 401 when principal is missing", () => {
    expect(() => assertAccess(null)).toThrowError(AuthError);
    try {
      assertAccess(null);
    } catch (error) {
      expect(error).toBeInstanceOf(AuthError);
      expect((error as AuthError).status).toBe(401);
      expect((error as AuthError).code).toBe("UNAUTHENTICATED");
    }
  });

  it("allows matching role and tenant", () => {
    const principal = { userId: "u1", tenantId: "org-1", role: "company_admin" };
    expect(assertAccess(principal, { roles: ["company_admin"], tenantId: "org-1" })).toEqual(principal);
  });

  it("rejects mismatched role or cross-tenant access with 403", () => {
    const principal = { userId: "u1", tenantId: "org-1", role: "company_admin" };

    expect(() => assertAccess(principal, { roles: ["superadmin"] })).toThrowError(AuthError);
    expect(() => assertAccess(principal, { roles: ["company_admin"], tenantId: "org-2" })).toThrowError(AuthError);
    try {
      assertAccess(principal, { roles: ["company_admin"], tenantId: "org-2" });
    } catch (error) {
      expect((error as AuthError).status).toBe(403);
      expect((error as AuthError).code).toBe("FORBIDDEN");
    }
  });

  it("allows platform-wide roles to bypass tenant check only when explicitly listed", () => {
    const superadmin = { userId: "sa1", tenantId: null, role: "superadmin" };
    expect(
      assertAccess(superadmin, {
        roles: ["superadmin", "company_admin"],
        tenantId: "org-2",
        bypassTenantRoles: ["superadmin"],
      }),
    ).toEqual(superadmin);

    expect(() =>
      assertAccess(superadmin, {
        roles: ["superadmin", "company_admin"],
        tenantId: "org-2",
      }),
    ).toThrowError(AuthError);
  });
});

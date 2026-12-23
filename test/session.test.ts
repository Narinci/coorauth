import { describe, expect, it } from "vitest";
import { createSessionManager } from "../src/session.js";
import type { SessionAdapter, SessionRecord } from "../src/types.js";

function createMemorySessionAdapter(): { adapter: SessionAdapter; store: Map<string, SessionRecord> } {
  const store = new Map<string, SessionRecord>();
  return {
    store,
    adapter: {
      async createSession(record) {
        store.set(record.tokenHash, record);
      },
      async findSessionByTokenHash(tokenHash) {
        return store.get(tokenHash) ?? null;
      },
      async deleteSessionByTokenHash(tokenHash) {
        store.delete(tokenHash);
      },
      async deleteSessionsByUserId(userId) {
        for (const [key, value] of store) {
          if (value.userId === userId) store.delete(key);
        }
      },
    },
  };
}

describe("session manager", () => {
  it("creates a session storing only the hashed token and verifies it", async () => {
    const { adapter, store } = createMemorySessionAdapter();
    let currentTime = new Date("2026-01-01T00:00:00Z").getTime();
    const sessions = createSessionManager({ adapter, ttlMs: 60_000, now: () => new Date(currentTime) });

    const created = await sessions.create({ userId: "u1", tenantId: "t1", role: "company_admin" });
    expect(store.has(created.token)).toBe(false);
    expect(store.size).toBe(1);

    const verified = await sessions.verify(created.token);
    expect(verified?.userId).toBe("u1");
    expect(verified?.tenantId).toBe("t1");
    expect(verified?.role).toBe("company_admin");
  });

  it("rejects and cleans up expired sessions", async () => {
    const { adapter, store } = createMemorySessionAdapter();
    let currentTime = new Date("2026-01-01T00:00:00Z").getTime();
    const sessions = createSessionManager({ adapter, ttlMs: 1_000, now: () => new Date(currentTime) });

    const created = await sessions.create({ userId: "u1", tenantId: "t1", role: "company_admin" });
    currentTime += 1_001;

    expect(await sessions.verify(created.token)).toBeNull();
    expect(store.size).toBe(0);
  });

  it("revokes single and all user sessions", async () => {
    const { adapter } = createMemorySessionAdapter();
    const sessions = createSessionManager({ adapter });

    const first = await sessions.create({ userId: "u1", tenantId: "t1", role: "system_admin" });
    const second = await sessions.create({ userId: "u1", tenantId: "t1", role: "system_admin" });
    const other = await sessions.create({ userId: "u2", tenantId: "t1", role: "system_admin" });

    await sessions.revoke(first.token);
    expect(await sessions.verify(first.token)).toBeNull();
    expect(await sessions.verify(second.token)).not.toBeNull();

    await sessions.revokeAll("u1");
    expect(await sessions.verify(second.token)).toBeNull();
    expect(await sessions.verify(other.token)).not.toBeNull();
  });

  it("serializes, reads, and clears HttpOnly session cookies", () => {
    const { adapter } = createMemorySessionAdapter();
    const sessions = createSessionManager({ adapter, cookieName: "coorauth_session", secure: true });

    const cookie = sessions.serializeCookie("tok_123", new Date("2026-01-02T00:00:00Z"));
    expect(cookie).toContain("coorauth_session=tok_123");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).toContain("Path=/");

    expect(sessions.readCookie("foo=bar; coorauth_session=tok_123; baz=1")).toBe("tok_123");
    expect(sessions.readCookie("foo=bar")).toBeNull();
    expect(sessions.readCookie(null)).toBeNull();

    const cleared = sessions.clearCookie();
    expect(cleared).toContain("coorauth_session=");
    expect(cleared).toContain("Max-Age=0");
  });
});

import { describe, expect, it } from "vitest";
import { createTokenManager, signAccessToken, verifyAccessToken } from "../src/jwt.js";
import type { RefreshTokenAdapter, RefreshTokenRecord } from "../src/types.js";

const SECRET = "a-very-strong-secret-key-at-least-32-bytes-long";

function createMemoryRefreshAdapter(): { adapter: RefreshTokenAdapter; store: Map<string, RefreshTokenRecord> } {
  const store = new Map<string, RefreshTokenRecord>();
  return {
    store,
    adapter: {
      async createRefreshToken(record) {
        store.set(record.tokenHash, record);
      },
      async findRefreshTokenByHash(tokenHash) {
        return store.get(tokenHash) ?? null;
      },
      async revokeRefreshToken(tokenHash, revokedAt) {
        const record = store.get(tokenHash);
        if (record) record.revokedAt = revokedAt;
      },
      async revokeRefreshTokenFamily(familyId, revokedAt) {
        for (const record of store.values()) {
          if (record.familyId === familyId && !record.revokedAt) {
            record.revokedAt = revokedAt;
          }
        }
      },
    },
  };
}

describe("access tokens", () => {
  it("signs and verifies a valid HS256 token", () => {
    const now = new Date("2026-01-01T00:00:00Z");
    const token = signAccessToken(
      { userId: "u1", tenantId: "t1", role: "candidate" },
      { secret: SECRET, ttlSeconds: 900, issuer: "coorexam", now },
    );
    const verified = verifyAccessToken(token, { secret: SECRET, issuer: "coorexam", now });
    expect(verified).toEqual({
      userId: "u1",
      tenantId: "t1",
      role: "candidate",
      iat: Math.floor(now.getTime() / 1000),
      exp: Math.floor(now.getTime() / 1000) + 900,
      iss: "coorexam",
    });
  });

  it("rejects short secrets", () => {
    expect(() =>
      signAccessToken({ userId: "u1", tenantId: null, role: "superadmin" }, { secret: "too-short" }),
    ).toThrow();
  });

  it("rejects expired, tampered, wrong-secret, and alg:none tokens", () => {
    const now = new Date("2026-01-01T00:00:00Z");
    const token = signAccessToken(
      { userId: "u1", tenantId: "t1", role: "candidate" },
      { secret: SECRET, ttlSeconds: 60, now },
    );

    expect(verifyAccessToken(token, { secret: SECRET, now: new Date("2026-01-01T00:01:01Z") })).toBeNull();
    expect(verifyAccessToken(token, { secret: "another-very-strong-secret-key-at-least-32-bytes" })).toBeNull();

    const parts = token.split(".");
    const tamperedPayload = Buffer.from(JSON.stringify({ userId: "u1", tenantId: "t1", role: "superadmin", iat: 1, exp: 9999999999 })).toString("base64url");
    expect(verifyAccessToken(`${parts[0]}.${tamperedPayload}.${parts[2]}`, { secret: SECRET, now })).toBeNull();

    const noneHeader = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
    expect(verifyAccessToken(`${noneHeader}.${parts[1]}.`, { secret: SECRET, now })).toBeNull();
  });
});

describe("refresh token rotation", () => {
  it("rotates refresh tokens and revokes the entire family on replay", async () => {
    const { adapter, store } = createMemoryRefreshAdapter();
    let currentTime = new Date("2026-01-01T00:00:00Z").getTime();
    const tokens = createTokenManager({
      adapter,
      secret: SECRET,
      accessTtlSeconds: 900,
      refreshTtlMs: 86_400_000,
      now: () => new Date(currentTime),
    });

    const first = await tokens.issue({ userId: "c1", tenantId: "t1", role: "candidate" });
    expect(store.has(first.refreshToken)).toBe(false);

    const second = await tokens.refresh(first.refreshToken);
    expect(second).not.toBeNull();
    expect(second!.refreshToken).not.toBe(first.refreshToken);

    const replay = await tokens.refresh(first.refreshToken);
    expect(replay).toBeNull();

    const afterReplay = await tokens.refresh(second!.refreshToken);
    expect(afterReplay).toBeNull();
  });

  it("rejects expired refresh tokens", async () => {
    const { adapter } = createMemoryRefreshAdapter();
    let currentTime = new Date("2026-01-01T00:00:00Z").getTime();
    const tokens = createTokenManager({
      adapter,
      secret: SECRET,
      refreshTtlMs: 1_000,
      now: () => new Date(currentTime),
    });

    const pair = await tokens.issue({ userId: "c1", tenantId: "t1", role: "candidate" });
    currentTime += 1_001;

    expect(await tokens.refresh(pair.refreshToken)).toBeNull();
  });
});

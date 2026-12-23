import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { generateToken, hashToken } from "./token.js";
import type { Principal, RefreshTokenAdapter, RefreshTokenRecord } from "./types.js";

const MIN_SECRET_BYTES = 32;
const HEADER_B64 = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");

export interface AccessTokenClaims extends Principal {
  iat: number;
  exp: number;
  iss?: string;
}

export interface SignAccessTokenOptions {
  secret: string;
  ttlSeconds?: number;
  issuer?: string;
  now?: Date;
}

export interface VerifyAccessTokenOptions {
  secret: string;
  issuer?: string;
  now?: Date;
}

export interface TokenManagerOptions {
  adapter: RefreshTokenAdapter;
  secret: string;
  accessTtlSeconds?: number;
  refreshTtlMs?: number;
  issuer?: string;
  now?: () => Date;
}

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  accessExpiresAt: Date;
  refreshExpiresAt: Date;
}

function assertSecret(secret: string): void {
  if (Buffer.byteLength(secret, "utf8") < MIN_SECRET_BYTES) {
    throw new Error("Signing secret must be at least 32 bytes");
  }
}

function signInput(input: string, secret: string): Buffer {
  return createHmac("sha256", secret).update(input).digest();
}

export function signAccessToken(principal: Principal, options: SignAccessTokenOptions): string {
  assertSecret(options.secret);
  const nowSec = Math.floor((options.now ?? new Date()).getTime() / 1000);
  const ttlSeconds = options.ttlSeconds ?? 900;
  const payload: AccessTokenClaims = {
    userId: principal.userId,
    tenantId: principal.tenantId,
    role: principal.role,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
    ...(options.issuer ? { iss: options.issuer } : {}),
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signingInput = `${HEADER_B64}.${payloadB64}`;
  const signature = signInput(signingInput, options.secret).toString("base64url");
  return `${signingInput}.${signature}`;
}

export function verifyAccessToken(token: string, options: VerifyAccessTokenOptions): AccessTokenClaims | null {
  assertSecret(options.secret);
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) return null;

  try {
    const header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8")) as Record<string, unknown>;
    if (header.alg !== "HS256" || header.typ !== "JWT") return null;

    const expectedSig = signInput(`${headerB64}.${payloadB64}`, options.secret);
    const actualSig = Buffer.from(sigB64, "base64url");
    if (actualSig.length !== expectedSig.length || !timingSafeEqual(actualSig, expectedSig)) {
      return null;
    }

    const claims = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as Record<string, unknown>;
    if (
      typeof claims.userId !== "string" ||
      typeof claims.role !== "string" ||
      (claims.tenantId !== null && typeof claims.tenantId !== "string") ||
      typeof claims.iat !== "number" ||
      typeof claims.exp !== "number"
    ) {
      return null;
    }

    const nowSec = Math.floor((options.now ?? new Date()).getTime() / 1000);
    if (claims.exp <= nowSec) return null;
    if (options.issuer && claims.iss !== options.issuer) return null;

    return {
      userId: claims.userId,
      tenantId: claims.tenantId,
      role: claims.role,
      iat: claims.iat,
      exp: claims.exp,
      ...(typeof claims.iss === "string" ? { iss: claims.iss } : {}),
    };
  } catch {
    return null;
  }
}

export function createTokenManager(options: TokenManagerOptions) {
  assertSecret(options.secret);
  const accessTtlSeconds = options.accessTtlSeconds ?? 900;
  const refreshTtlMs = options.refreshTtlMs ?? 30 * 24 * 60 * 60 * 1000;
  const now = options.now ?? (() => new Date());

  async function issueForFamily(principal: Principal, familyId: string): Promise<TokenPair> {
    const current = now();
    const accessToken = signAccessToken(principal, {
      secret: options.secret,
      ttlSeconds: accessTtlSeconds,
      issuer: options.issuer,
      now: current,
    });
    const refreshToken = generateToken(32);
    const refreshExpiresAt = new Date(current.getTime() + refreshTtlMs);
    const record: RefreshTokenRecord = {
      id: randomUUID(),
      familyId,
      tokenHash: hashToken(refreshToken),
      userId: principal.userId,
      tenantId: principal.tenantId,
      role: principal.role,
      createdAt: current,
      expiresAt: refreshExpiresAt,
      revokedAt: null,
    };
    await options.adapter.createRefreshToken(record);
    return {
      accessToken,
      refreshToken,
      accessExpiresAt: new Date(current.getTime() + accessTtlSeconds * 1000),
      refreshExpiresAt,
    };
  }

  return {
    issue(principal: Principal): Promise<TokenPair> {
      return issueForFamily(principal, randomUUID());
    },

    verifyAccess(token: string): AccessTokenClaims | null {
      return verifyAccessToken(token, {
        secret: options.secret,
        issuer: options.issuer,
        now: now(),
      });
    },

    async refresh(rawRefreshToken: string): Promise<TokenPair | null> {
      if (!rawRefreshToken) return null;
      const current = now();
      const tokenHash = hashToken(rawRefreshToken);
      const existing = await options.adapter.findRefreshTokenByHash(tokenHash);
      if (!existing) return null;

      if (existing.revokedAt) {
        await options.adapter.revokeRefreshTokenFamily(existing.familyId, current);
        return null;
      }

      if (existing.expiresAt.getTime() <= current.getTime()) {
        await options.adapter.revokeRefreshToken(tokenHash, current);
        return null;
      }

      await options.adapter.revokeRefreshToken(tokenHash, current);
      return issueForFamily(
        { userId: existing.userId, tenantId: existing.tenantId, role: existing.role },
        existing.familyId,
      );
    },

    async revoke(rawRefreshToken: string): Promise<void> {
      if (!rawRefreshToken) return;
      await options.adapter.revokeRefreshToken(hashToken(rawRefreshToken), now());
    },
  };
}

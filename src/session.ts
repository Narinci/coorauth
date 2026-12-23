import { randomUUID } from "node:crypto";
import { generateToken, hashToken } from "./token.js";
import type { Principal, SessionAdapter, SessionRecord } from "./types.js";

export interface SessionManagerOptions {
  adapter: SessionAdapter;
  ttlMs?: number;
  cookieName?: string;
  secure?: boolean;
  sameSite?: "Lax" | "Strict" | "None";
  now?: () => Date;
}

const DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export function createSessionManager(options: SessionManagerOptions) {
  const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
  const cookieName = options.cookieName ?? "coorauth_session";
  const secure = options.secure ?? true;
  const sameSite = options.sameSite ?? "Lax";
  const now = options.now ?? (() => new Date());

  return {
    async create(principal: Principal): Promise<{ token: string; session: SessionRecord }> {
      const token = generateToken(32);
      const createdAt = now();
      const session: SessionRecord = {
        id: randomUUID(),
        tokenHash: hashToken(token),
        userId: principal.userId,
        tenantId: principal.tenantId,
        role: principal.role,
        createdAt,
        expiresAt: new Date(createdAt.getTime() + ttlMs),
      };
      await options.adapter.createSession(session);
      return { token, session };
    },

    async verify(rawToken: string): Promise<SessionRecord | null> {
      if (!rawToken) return null;
      const tokenHash = hashToken(rawToken);
      const session = await options.adapter.findSessionByTokenHash(tokenHash);
      if (!session) return null;
      if (session.expiresAt.getTime() <= now().getTime()) {
        await options.adapter.deleteSessionByTokenHash(tokenHash);
        return null;
      }
      return session;
    },

    async revoke(rawToken: string): Promise<void> {
      if (!rawToken) return;
      await options.adapter.deleteSessionByTokenHash(hashToken(rawToken));
    },

    async revokeAll(userId: string): Promise<void> {
      await options.adapter.deleteSessionsByUserId(userId);
    },

    serializeCookie(rawToken: string, expiresAt: Date): string {
      const parts = [
        `${cookieName}=${rawToken}`,
        "Path=/",
        "HttpOnly",
        `SameSite=${sameSite}`,
        `Expires=${expiresAt.toUTCString()}`,
      ];
      if (secure) parts.push("Secure");
      return parts.join("; ");
    },

    clearCookie(): string {
      const parts = [
        `${cookieName}=`,
        "Path=/",
        "HttpOnly",
        `SameSite=${sameSite}`,
        "Max-Age=0",
      ];
      if (secure) parts.push("Secure");
      return parts.join("; ");
    },

    readCookie(cookieHeader: string | null | undefined): string | null {
      if (!cookieHeader) return null;
      const prefix = `${cookieName}=`;
      for (const part of cookieHeader.split(";")) {
        const trimmed = part.trim();
        if (trimmed.startsWith(prefix)) {
          const value = trimmed.slice(prefix.length);
          return value || null;
        }
      }
      return null;
    },
  };
}

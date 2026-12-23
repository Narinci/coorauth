export { hashPassword, verifyPassword } from "./password.js";
export { generateAccessCode, generateToken, hashToken, verifyTokenHash } from "./token.js";
export { createSessionManager } from "./session.js";
export type { SessionManagerOptions } from "./session.js";
export { createTokenManager, signAccessToken, verifyAccessToken } from "./jwt.js";
export type {
  AccessTokenClaims,
  SignAccessTokenOptions,
  TokenManagerOptions,
  TokenPair,
  VerifyAccessTokenOptions,
} from "./jwt.js";
export { AuthError, assertAccess } from "./rbac.js";
export type { AccessPolicy, AuthErrorCode } from "./rbac.js";
export type {
  Principal,
  RefreshTokenAdapter,
  RefreshTokenRecord,
  SessionAdapter,
  SessionRecord,
} from "./types.js";

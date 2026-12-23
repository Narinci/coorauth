# coorauth

Zero-dependency authentication and multi-tenant RBAC library for Node.js and TypeScript, built by **Narinci**.

## Features

- **Password hashing** (`hashPassword`, `verifyPassword`) â€” Node `crypto.scrypt` with random per-password salts and constant-time verification.
- **One-time access codes & token hashing** (`generateAccessCode`, `generateToken`, `hashToken`, `verifyTokenHash`) â€” unbiased printable codes without ambiguous characters (`0/O/1/I/L`) and SHA-256 token hashing.
- **Web sessions** (`createSessionManager`) â€” opaque random tokens stored SHA-256 hashed through your database adapter, with `HttpOnly; Secure; SameSite=Lax` cookie helpers.
- **Desktop & API tokens** (`signAccessToken`, `verifyAccessToken`, `createTokenManager`) â€” strict `HS256` JWTs paired with rotating hashed refresh tokens and automatic token-family revocation on replay.
- **Multi-tenant RBAC guard** (`assertAccess`, `AuthError`) â€” fail-closed role and tenant isolation checks.

## Install

```bash
npm install coorauth
```

Or directly from GitHub before publishing to npm:

```bash
pnpm add github:Narinci/coorauth
```

## Quick Start

```ts
import {
  hashPassword,
  verifyPassword,
  createSessionManager,
  createTokenManager,
  assertAccess,
} from "coorauth";

const hash = await hashPassword("my-secret-password");
const ok = await verifyPassword("my-secret-password", hash);

const sessions = createSessionManager({ adapter: mySessionAdapter });
const { token, session } = await sessions.create({
  userId: "user_1",
  tenantId: "org_1",
  role: "company_admin",
});
const setCookie = sessions.serializeCookie(token, session.expiresAt);

const tokens = createTokenManager({
  adapter: myRefreshAdapter,
  secret: process.env.AUTH_SECRET!,
});
const pair = await tokens.issue({
  userId: "cand_1",
  tenantId: "org_1",
  role: "candidate",
});

assertAccess(session, { roles: ["company_admin"], tenantId: "org_1" });
```

## Scripts

```bash
pnpm typecheck
pnpm test
pnpm build
```

## Publishing to npm

```bash
npm login
npm publish
```

`prepublishOnly` automatically runs `typecheck`, `test`, and `build` before publishing.

## License

MIT Â© Narinci

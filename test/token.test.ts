import { describe, expect, it } from "vitest";
import { generateAccessCode, generateToken, hashToken, verifyTokenHash } from "../src/token.js";

describe("token and access code", () => {
  it("generates a printable access code without ambiguous characters", () => {
    const code = generateAccessCode(8);
    expect(code).toMatch(/^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}$/);
  });

  it("hashes and verifies tokens in constant time", () => {
    const raw = generateToken();
    const hashed = hashToken(raw);
    expect(hashed).not.toBe(raw);
    expect(verifyTokenHash(raw, hashed)).toBe(true);
    expect(verifyTokenHash("wrong-token", hashed)).toBe(false);
  });

  it("rejects malformed hashes", () => {
    expect(verifyTokenHash("abc", "")).toBe(false);
    expect(verifyTokenHash("abc", "short")).toBe(false);
  });
});

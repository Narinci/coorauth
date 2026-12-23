import { createHash, randomBytes, randomInt, timingSafeEqual } from "node:crypto";

const CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";

export function generateToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

export function generateAccessCode(length = 8): string {
  if (!Number.isInteger(length) || length < 4) {
    throw new Error("Access code length must be an integer >= 4");
  }
  let raw = "";
  for (let i = 0; i < length; i++) {
    raw += CODE_ALPHABET[randomInt(0, CODE_ALPHABET.length)];
  }
  return raw.match(/.{1,4}/g)!.join("-");
}

export function hashToken(raw: string): string {
  return createHash("sha256").update(raw).digest("hex");
}

export function verifyTokenHash(raw: string, expectedHex: string): boolean {
  if (!raw || !expectedHex || !/^[0-9a-f]{64}$/i.test(expectedHex)) return false;
  const actual = Buffer.from(hashToken(raw), "hex");
  const expected = Buffer.from(expectedHex, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

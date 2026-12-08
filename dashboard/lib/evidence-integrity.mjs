import { createHash, createHmac, timingSafeEqual } from "node:crypto";

/** @param {unknown} value @returns {string} */
function canonicalize(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const record = /** @type {Record<string, unknown>} */ (value);
  return `{${Object.keys(record).sort().map(key => `${JSON.stringify(key)}:${canonicalize(record[key])}`).join(",")}}`;
}

/** @param {unknown} value */
export function canonicalizeJson(value) {
  return canonicalize(JSON.parse(JSON.stringify(value)));
}

/** @param {Record<string, string | undefined>} env */
function signingKey(env) {
  const secret = env.MONOLITH_EVIDENCE_SIGNING_SECRET?.trim() || "";
  return secret.length >= 32 && !/[\r\n\0]/.test(secret) ? secret : null;
}

/**
 * @param {Record<string, unknown>} body
 * @param {Record<string, string | undefined>} env
 * @returns {import("./types").EvidenceIntegrity}
 */
export function computeEvidenceIntegrity(body, env = process.env) {
  const canonical = canonicalizeJson(body);
  const canonical_sha256 = createHash("sha256").update(canonical).digest("hex");
  const key = signingKey(env);
  return key ? {
    algorithm: "HMAC-SHA256", canonical_sha256,
    signature: createHmac("sha256", key).update(canonical).digest("hex"),
  } : { algorithm: "SHA-256", canonical_sha256, signature: null };
}

/** @param {unknown} bundle @param {Record<string, string | undefined>} env */
export function verifyEvidenceIntegrity(bundle, env = process.env) {
  const invalid = { intact: false, authenticated: false, reason: "the bundle carries no valid integrity block" };
  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) return invalid;
  const { integrity, ...body } = /** @type {Record<string, unknown>} */ (bundle);
  if (!integrity || typeof integrity !== "object" || Array.isArray(integrity)) return invalid;
  const { algorithm, canonical_sha256, signature } = /** @type {Record<string, unknown>} */ (integrity);
  const hex = /^[a-f0-9]{64}$/;
  if (typeof canonical_sha256 !== "string" || !hex.test(canonical_sha256) ||
      (algorithm === "SHA-256" ? signature !== null :
        algorithm !== "HMAC-SHA256" || typeof signature !== "string" || !hex.test(signature))) return invalid;
  const expected = computeEvidenceIntegrity(body, env);
  if (expected.canonical_sha256 !== canonical_sha256) {
    return { ...invalid, reason: "the bundle contents do not match the recorded digest" };
  }
  if (signature === null) {
    return { intact: true, authenticated: false, reason: "the bundle is intact but not authenticated" };
  }
  if (!expected.signature) {
    return { intact: true, authenticated: false, reason: "no usable evidence signing key is configured" };
  }
  const authenticated = typeof signature === "string" &&
    timingSafeEqual(Buffer.from(expected.signature, "hex"), Buffer.from(signature, "hex"));
  return {
    intact: true, authenticated,
    reason: authenticated ? "the bundle is intact and its signature verifies" : "the signature does not match the bundle contents",
  };
}

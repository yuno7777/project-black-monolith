import { computeEvidenceIntegrity } from "./evidence-integrity.mjs";
import type { EvidenceIntegrity } from "./types";

export function downloadEvidence(body: Record<string, unknown>, filename: string, integrity?: EvidenceIntegrity) {
  const payload = { ...body, integrity: integrity ?? computeEvidenceIntegrity(body) };
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Disposition": `attachment; filename="${filename}"`,
    "Cache-Control": "private, no-store",
    "X-Monolith-Evidence-Algorithm": payload.integrity.algorithm,
    "X-Monolith-Evidence-SHA256": payload.integrity.canonical_sha256,
    "X-Monolith-Evidence-Signed": String(payload.integrity.signature !== null),
  };
  if (payload.integrity.signature) headers["X-Monolith-Evidence-Signature"] = `hmac-sha256=${payload.integrity.signature}`;
  return new Response(`${JSON.stringify(payload, null, 2)}\n`, { headers });
}

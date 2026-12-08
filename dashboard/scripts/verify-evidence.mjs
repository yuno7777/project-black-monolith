import { createReadStream } from "node:fs";
import { verifyEvidenceIntegrity } from "../lib/evidence-integrity.mjs";

const args = process.argv.slice(2);
const allowUnsigned = args[0] === "--allow-unsigned";
const remaining = allowUnsigned ? args.slice(1) : args;
const forReceipt = remaining[0] === "--receipt-tenant";
const tenant = forReceipt ? remaining[1] : undefined;
const paths = forReceipt ? remaining.slice(2) : remaining;
if (paths.length !== 1 || paths[0].startsWith("-") || (forReceipt && !tenant)) {
  console.error("Usage: node dashboard/scripts/verify-evidence.mjs [--allow-unsigned] [--receipt-tenant TENANT] FILE");
  process.exit(2);
}

try {
  const stream = createReadStream(paths[0]);
  const chunks = [];
  let size = 0;
  for await (const chunk of stream) {
    size += chunk.length;
    if (size > 16 * 1024 * 1024) throw new Error("file too large");
    chunks.push(chunk);
  }
  const bundle = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)));
  const result = verifyEvidenceIntegrity(bundle);
  const unsigned = bundle?.integrity?.algorithm === "SHA-256";
  if (!result.intact || (!result.authenticated && !(allowUnsigned && unsigned))) process.exitCode = 1;
  if (tenant) {
    const action = bundle?.action;
    const confirmedGitHub = bundle?.schema === "project-black-monolith/github-approval-evidence@1" &&
      action?.tenant_id === tenant && action.status === "succeeded" &&
      (action.kind === "reply" ? typeof action.github_comment_id === "string" && /^[1-9]\d*$/.test(action.github_comment_id) :
        ["add_label", "remove_label"].includes(action.kind) && [200, 204].includes(action.github_status));
    const confirmedBusiness = bundle?.schema === "project-black-monolith/business-case-evidence@1" &&
      bundle.case?.tenant_id === tenant && Array.isArray(bundle.decisions) && bundle.decisions.some(row =>
        row?.status === "succeeded" && typeof row.reference === "string" && row.reference.trim() !== "");
    const receipt_verified = !process.exitCode && Boolean(confirmedGitHub || confirmedBusiness);
    if (!receipt_verified) process.exitCode = 1;
    console.log(JSON.stringify({ ...result, receipt_verified }));
  } else {
    console.log(JSON.stringify(result));
  }
} catch {
  console.error("Cannot read an evidence JSON file of up to 16 MiB.");
  process.exitCode = 2;
}

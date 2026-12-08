import { createReadStream } from "node:fs";
import { verifyEvidenceIntegrity } from "../lib/evidence-integrity.mjs";

const args = process.argv.slice(2);
const allowUnsigned = args[0] === "--allow-unsigned";
const paths = allowUnsigned ? args.slice(1) : args;
if (paths.length !== 1 || paths[0].startsWith("-")) {
  console.error("Usage: node dashboard/scripts/verify-evidence.mjs [--allow-unsigned] FILE");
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
  console.log(JSON.stringify(result));
  if (!result.intact || (!result.authenticated && !(allowUnsigned && unsigned))) process.exitCode = 1;
} catch {
  console.error("Cannot read an evidence JSON file of up to 16 MiB.");
  process.exitCode = 2;
}

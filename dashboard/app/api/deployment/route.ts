import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { withTenantDb } from "@/lib/db";
import { probeModuleRuntimes } from "@/lib/operations-store";
import { requireOperator } from "@/lib/route-auth";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const manifestName = "RELEASE-MANIFEST.json";
const schemaName = "event-envelope.v2.schema.json";
const schemaPath = `contracts/schemas/${schemaName}`;

async function readIdentity() {
  const bundled = resolve("release-identity");
  const sourceRoot = resolve("..");
  let manifest: Buffer;
  let schema: Buffer;
  try {
    manifest = await readFile(resolve(bundled, manifestName));
    schema = await readFile(resolve(bundled, schemaName));
  } catch {
    try {
      manifest = await readFile(resolve(sourceRoot, manifestName));
      schema = await readFile(resolve(sourceRoot, schemaPath));
    } catch {
      return null;
    }
  }
  try {
    const { version, commit, files } = JSON.parse(manifest.toString("utf8"));
    const schemaSha256 = createHash("sha256").update(schema).digest("hex");
    if (typeof version !== "string" || !/^\d+\.\d+\.\d+(?:-[a-z0-9.]+)?$/.test(version) ||
        typeof commit !== "string" || !/^[a-f0-9]{40}$/.test(commit) || files?.[schemaPath] !== schemaSha256) return null;
    return { version, commit, schema_sha256: schemaSha256, manifest_sha256: createHash("sha256").update(manifest).digest("hex") };
  } catch {
    return null;
  }
}

export async function GET(req: Request) {
  const operator = await requireOperator(req, "viewer");
  if (operator instanceof Response) return operator;
  if (operator.actor === "auth-disabled") return Response.json({ error: "Operator authentication is required." }, { status: 403 });
  const [identity, migrations, modules] = await Promise.all([
    readIdentity(),
    withTenantDb(operator.tenant_id, async db => {
      const { rows } = await db.query<{ version: string; checksum: string | null }>(
        "select version,checksum from monolith.schema_migrations order by version limit 1001",
      );
      return rows.length > 1000 ? null : Object.fromEntries(rows.map(({ version, checksum }) => [version, checksum]));
    }).catch(() => null),
    probeModuleRuntimes(),
  ]);
  return Response.json({
    release: identity, database: migrations !== null, migrations, tenant_id: operator.tenant_id,
    modules: modules.map(({ module, configured, reachable }) => ({ module, configured, reachable })),
  }, { headers: { "Cache-Control": "private, no-store" } });
}

import { moduleAdminToken, vectorAnchorUrl } from "@/lib/onboarding-store";
import { requireOperator } from "@/lib/route-auth";
import { jsonBodyError, readJsonBody } from "@/lib/request-body";

async function permissions(req: Request) {
  const identity = await requireOperator(req, "admin");
  if (identity instanceof Response) return identity;
  const url = vectorAnchorUrl("/admin/source-access");
  const token = moduleAdminToken();
  if (!url || !token) return Response.json({ error: "VectorAnchor is unavailable" }, { status: 503 });
  let body: string | undefined;
  if (req.method === "POST") {
    try {
      body = JSON.stringify(await readJsonBody(req, 4096));
    } catch (error) {
      return jsonBodyError(error) ?? Response.json({ error: "Invalid JSON" }, { status: 400 });
    }
  }
  try {
    const result = await fetch(url, {
      method: req.method, body, cache: "no-store", redirect: "error", signal: AbortSignal.timeout(5000),
      headers: { authorization: `Bearer ${token}`, "x-monolith-tenant-id": identity.tenant_id, "content-type": "application/json" },
    });
    if (!result.ok) {
      let error = "Source permission request failed";
      if (result.status === 409) {
        const { detail } = await result.json();
        error = detail === "Source access changed. Refresh and preview again."
          ? detail
          : "Source permissions are disabled";
      }
      return Response.json({ error }, { status: result.status });
    }
    return Response.json(await result.json());
  } catch {
    return Response.json({ error: "VectorAnchor is unreachable" }, { status: 503 });
  }
}

export { permissions as GET, permissions as POST };

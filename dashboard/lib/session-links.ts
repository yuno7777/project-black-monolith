const SETUP_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export function isSetupId(value: unknown): value is string {
  return typeof value === "string" && SETUP_ID.test(value);
}

export function investigationForSession(session: string, agent?: string | null): string {
  const params = new URLSearchParams({ session });
  if (agent) params.set("agent", agent);
  return `/investigate?${params}`;
}

export type NativeProviderReadinessReason =
  | "missing"
  | "disabled"
  | "not_installed"
  | "unavailable"
  | "unhealthy"
  | "signed_out"
  | "sign_in_unknown"
  | "stale_check"
  | "no_model"
  | "model_unavailable";

export type NativeProviderReadiness =
  | { readonly ready: true; readonly model: string }
  | { readonly ready: false; readonly reason: NativeProviderReadinessReason };

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function matchesNativeProvider(row: unknown, instanceId: string): row is Record<string, unknown> {
  return isRecord(row) && row.instanceId === instanceId && row.driver === instanceId;
}

/** A failed engine refresh may return a previously ready snapshot unchanged. */
export function classifyNativeProviderReadiness(
  row: unknown,
  instanceId: string,
  requestedModel: string | undefined,
  probeStartedAtMs: number,
): NativeProviderReadiness {
  if (!matchesNativeProvider(row, instanceId)) return { ready: false, reason: "missing" };
  if (row.enabled !== true) return { ready: false, reason: "disabled" };
  if (row.installed !== true) return { ready: false, reason: "not_installed" };
  if (row.availability !== undefined && row.availability !== "available") {
    return { ready: false, reason: "unavailable" };
  }
  // Signed-out providers can also report a warning. Give the actionable reason first.
  const auth = isRecord(row.auth) ? row.auth.status : undefined;
  if (auth === "unauthenticated") return { ready: false, reason: "signed_out" };
  if (auth !== "authenticated") return { ready: false, reason: "sign_in_unknown" };
  if (row.status !== "ready") return { ready: false, reason: "unhealthy" };
  if (typeof row.checkedAt !== "string" || !(Date.parse(row.checkedAt) >= probeStartedAtMs)) {
    return { ready: false, reason: "stale_check" };
  }

  const models = Array.isArray(row.models)
    ? row.models.filter((model: unknown): model is Record<string, unknown> & { slug: string } =>
        isRecord(model) && typeof model.slug === "string" && model.slug.trim().length > 0)
    : [];
  if (requestedModel !== undefined) {
    const match = models.find((model) => model.slug === requestedModel) ??
      models.find((model) => Array.isArray(model.aliases) && model.aliases.includes(requestedModel));
    return match ? { ready: true, model: match.slug } : { ready: false, reason: "model_unavailable" };
  }
  const preferred = models.find((model) => model.isDefault === true) ?? models[0];
  return preferred ? { ready: true, model: preferred.slug } : { ready: false, reason: "no_model" };
}

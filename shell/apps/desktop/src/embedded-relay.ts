export function deriveDefaultRelayUrl(apiUrl: string): string {
  const origin = new URL(apiUrl);
  return `${origin.protocol === "http:" ? "ws:" : "wss:"}//${origin.host}/relay/v1`;
}

export function repairLegacyRelayUrl(apiUrl: string, enrollment: {
  readonly cloud_url?: string | null;
  readonly relay_url?: string | null;
}): string | null {
  const origin = new URL(apiUrl);
  if (origin.protocol !== "https:" || !origin.hostname.startsWith("api.") ||
      ![origin.origin, origin.origin + "/"].includes(enrollment.cloud_url ?? "")) {
    return null;
  }
  const expected = deriveDefaultRelayUrl(apiUrl);
  return enrollment.relay_url === expected.replace("wss://api.", "wss://relay.") ? expected : null;
}

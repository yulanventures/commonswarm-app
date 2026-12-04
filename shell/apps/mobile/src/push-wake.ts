/**
 * Opaque-wake push notification parser for CommonSwarm Mobile (Milestone A3, blueprint §3.3 & §7).
 *
 * Apple APNs and Google FCM carry opaque wake payloads ONLY — never workspace message bodies,
 * titles, credentials, or tokens. Any non-allowlisted fields are dropped immediately before
 * triggering a PinnedAccountContext-fenced fetch directly from `api.commonswarm.com`.
 */
export class MobilePushSecurityError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "MobilePushSecurityError";
    this.code = code;
  }
}

export interface OpaqueWakeSignal {
  readonly kind: "workspace_wake";
  readonly workspaceId: string;
  readonly conversationId: string | null;
  readonly wakeId: string | null;
}

const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

export function parseOpaqueWakePayload(raw: unknown): OpaqueWakeSignal {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new MobilePushSecurityError("invalid_wake_payload", "Push wake payload must be a plain object.");
  }
  const obj = raw as Record<string, unknown>;
  if (obj.kind !== undefined && obj.kind !== "workspace_wake") {
    throw new MobilePushSecurityError("unsupported_wake_kind", "Push payload must use opaque workspace_wake kind.");
  }
  if (typeof obj.workspaceId !== "string" || !ID_RE.test(obj.workspaceId)) {
    throw new MobilePushSecurityError("invalid_workspace_id", "Opaque push wake requires a valid workspaceId.");
  }
  const conversationId =
    typeof obj.conversationId === "string" && ID_RE.test(obj.conversationId)
      ? obj.conversationId
      : null;
  const wakeId =
    typeof obj.wakeId === "string" && ID_RE.test(obj.wakeId)
      ? obj.wakeId
      : null;

  // Strictly drop any message body, title, preview, or token fields that an untrusted gateway
  // or malformed sender may have attached.
  return Object.freeze({
    kind: "workspace_wake",
    workspaceId: obj.workspaceId,
    conversationId,
    wakeId,
  });
}

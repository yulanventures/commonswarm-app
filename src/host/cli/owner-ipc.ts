/**
 * Local `owner.sock` UDS IPC client for Host Broker owner-admin operations.
 *
 * Talks strictly to `<stateDir>/owner.sock` (which verifies kernel peer UID via
 * `LOCAL_PEERCRED` / `SO_PEERCRED` inside `BrokerIpcServer`).
 */
import {
  type HostBroker,
  HostBrokerError,
  type PreparedHostIdentityRotation,
  type RemoveLocalBindingReceipt,
} from "../broker/broker.js";
import { BrokerIpcClient } from "../broker/ipc.js";
import type {
  HostPolicy,
  LocalBindingRecord,
  TrustedControlKeyRecord,
  TrustedDelegatedLeadKeyRecord,
} from "../broker/policy.js";

export interface BrokerOwnerStatusResult {
  readonly verified_channel_wake_providers?: readonly string[];
  readonly device_id: string;
  readonly device_generation: number;
  readonly owner_user_id?: string;
  readonly cloud_origin?: string;
  readonly identity_pubkey_ed25519?: string;
  readonly identity_fingerprint_sha256?: string;
  readonly identity_sas: string;
  readonly engine?: {
    readonly ready: boolean;
    readonly error: string | null;
  };
  readonly policy: HostPolicy;
  readonly bindings: readonly LocalBindingRecord[];
  readonly active_binding_ids?: readonly string[];
  readonly trusted_control_keys: readonly TrustedControlKeyRecord[];
  readonly delegated_lead_keys?: readonly TrustedDelegatedLeadKeyRecord[];
  readonly active_delegated_session_ids?: readonly string[];
}

export type BrokerLiveThreadBindingResolution = ReturnType<HostBroker["resolveCommittedLiveThreadBinding"]>;

export class BrokerOwnerUnavailableError extends Error {
  readonly code = "broker_unavailable";
  readonly socketPath: string;

  constructor(socketPath: string, causeMessage?: string) {
    super(
      `Host Broker owner socket is not reachable at ${socketPath}${
        causeMessage ? ` (${causeMessage})` : ""
      }. Start the host runtime with "cswarm host run" and retry.`,
    );
    this.name = "BrokerOwnerUnavailableError";
    this.socketPath = socketPath;
  }
}

export function isBrokerUnavailableError(error: unknown): boolean {
  if (error instanceof BrokerOwnerUnavailableError) return true;
  if (error instanceof HostBrokerError) {
    return error.code === "ipc_not_connected" || error.code === "ipc_closed";
  }
  const code = (error as NodeJS.ErrnoException | null)?.code;
  return (
    code === "ENOENT" ||
    code === "ECONNREFUSED" ||
    code === "ECONNRESET" ||
    code === "EPIPE" ||
    code === "ENOTSOCK"
  );
}

export async function callBrokerOwnerSocket<TResult = unknown>(
  ownerSocketPath: string,
  method: string,
  params: Record<string, unknown> = {},
  timeoutMs = 5_000,
): Promise<TResult> {
  const client = new BrokerIpcClient(ownerSocketPath);
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    const work = (async () => {
      await client.connect();
      return await client.call<TResult>(method, params);
    })();
    const timeoutPromise = new Promise<never>((_, rejectTimeout) => {
      timer = setTimeout(() => {
        client.close();
        rejectTimeout(new BrokerOwnerUnavailableError(ownerSocketPath, `timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref?.();
    });
    return await Promise.race([work, timeoutPromise]);
  } catch (error) {
    if (error instanceof BrokerOwnerUnavailableError) throw error;
    if (isBrokerUnavailableError(error)) {
      const msg = error instanceof Error ? error.message : String(error);
      throw new BrokerOwnerUnavailableError(ownerSocketPath, msg);
    }
    throw error;
  } finally {
    if (timer) clearTimeout(timer);
    client.close();
  }
}

export function getBrokerOwnerStatus(
  ownerSocketPath: string,
  timeoutMs = 3_000,
  options: { readonly probeEngine?: boolean } = {},
): Promise<BrokerOwnerStatusResult> {
  return callBrokerOwnerSocket<BrokerOwnerStatusResult>(
    ownerSocketPath,
    "status",
    options.probeEngine ? { probe_engine: true } : {},
    timeoutMs,
  );
}

export function approveControlKeyViaBroker(
  ownerSocketPath: string,
  key: Omit<TrustedControlKeyRecord, "approved_at" | "revoked_at">,
  timeoutMs = 5_000,
): Promise<TrustedControlKeyRecord> {
  return callBrokerOwnerSocket<TrustedControlKeyRecord>(
    ownerSocketPath,
    "approve_control_key",
    { key },
    timeoutMs,
  );
}

export function revokeControlKeyViaBroker(
  ownerSocketPath: string,
  keyId: string,
  timeoutMs = 5_000,
): Promise<{ readonly revoked: boolean }> {
  return callBrokerOwnerSocket<{ readonly revoked: boolean }>(
    ownerSocketPath,
    "revoke_control_key_locally",
    { key_id: keyId },
    timeoutMs,
  );
}

export function approveDelegatedLeadKeyViaBroker(
  ownerSocketPath: string,
  key: Omit<TrustedDelegatedLeadKeyRecord, "approved_at" | "revoked_at">,
  timeoutMs = 5_000,
): Promise<TrustedDelegatedLeadKeyRecord> {
  return callBrokerOwnerSocket<TrustedDelegatedLeadKeyRecord>(
    ownerSocketPath,
    "approve_delegated_lead_key",
    { key },
    timeoutMs,
  );
}

export function revokeDelegatedLeadKeyViaBroker(
  ownerSocketPath: string,
  keyId: string,
  timeoutMs = 5_000,
): Promise<{ readonly revoked: boolean }> {
  return callBrokerOwnerSocket<{ readonly revoked: boolean }>(
    ownerSocketPath,
    "revoke_delegated_lead_key_locally",
    { key_id: keyId },
    timeoutMs,
  );
}

export function addOrUpdateBindingViaBroker(
  ownerSocketPath: string,
  binding: LocalBindingRecord,
  timeoutMs = 5_000,
): Promise<LocalBindingRecord> {
  return callBrokerOwnerSocket<LocalBindingRecord>(
    ownerSocketPath,
    "add_local_binding",
    { binding },
    timeoutMs,
  );
}

export function markChannelExposedViaBroker(
  ownerSocketPath: string,
  placement: Pick<LocalBindingRecord, "binding_id" | "binding_epoch" | "principal_id" | "workspace_id" |
    "provider" | "engine_env_id" | "engine_project_id" | "engine_thread_id"> &
    Required<Pick<BrokerOwnerStatusResult, "owner_user_id" | "device_id" | "device_generation">>,
  timeoutMs = 5_000,
): Promise<LocalBindingRecord> {
  return callBrokerOwnerSocket<LocalBindingRecord>(ownerSocketPath, "mark_channel_exposed", placement, timeoutMs);
}

export function removeBindingViaBroker(
  ownerSocketPath: string,
  bindingId: string,
  reason: "local_unbind" | "policy_change" | "epoch_bump" = "local_unbind",
  timeoutMs = 5_000,
  options: { readonly force?: boolean } = {},
): Promise<RemoveLocalBindingReceipt> {
  return callBrokerOwnerSocket<RemoveLocalBindingReceipt>(
    ownerSocketPath,
    "remove_local_binding",
    { binding_id: bindingId, reason, ...(options.force ? { force: true } : {}) },
    timeoutMs,
  );
}

export function prepareHostIdentityRotationViaBroker(
  ownerSocketPath: string,
  timeoutMs = 5_000,
): Promise<PreparedHostIdentityRotation> {
  return callBrokerOwnerSocket<PreparedHostIdentityRotation>(
    ownerSocketPath,
    "prepare_host_identity_rotation",
    {},
    timeoutMs,
  );
}

export function commitHostIdentityRotationViaBroker(
  ownerSocketPath: string,
  deviceGeneration: number,
  identityFingerprintSha256: string,
  timeoutMs = 5_000,
): Promise<{
  readonly committed: true;
  readonly device_id: string;
  readonly device_generation: number;
  readonly identity_pubkey_ed25519: string;
  readonly identity_fingerprint_sha256: string;
}> {
  if (!/^[a-f0-9]{64}$/i.test(identityFingerprintSha256)) {
    return Promise.reject(
      new HostBrokerError(
        "missing_identity_fingerprint",
        "commitHostIdentityRotationViaBroker requires a valid 64-hex identity_fingerprint_sha256.",
        400,
      ),
    );
  }
  return callBrokerOwnerSocket(
    ownerSocketPath,
    "commit_host_identity_rotation",
    {
      device_generation: deviceGeneration,
      identity_fingerprint_sha256: identityFingerprintSha256.toLowerCase(),
    },
    timeoutMs,
  );
}

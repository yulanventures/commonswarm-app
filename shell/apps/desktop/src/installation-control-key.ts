import { generateOwnerControlKeyP256, signOwnerCommand, type OwnerControlKeyPair } from "../../../../src/host/broker/crypto.js";
import { isOwnerCommandKind } from "../../../../src/host/engine-adapter/types.js";
import type { BrokerOwnerStatusResult } from "../../../../src/host/cli/owner-ipc.js";
import type { KeyValueStoragePort, PinnedAccountContext } from "../../../packages/contracts/src/index.ts";
import type { OwnerControlKeyMetadata } from "../../../packages/session-client/src/types.ts";
import { DesktopIpcSecurityError } from "./ipc-guard.js";

interface InstallationRecord {
  readonly scope: string;
  readonly key: OwnerControlKeyPair;
  readonly createdAt: string;
  readonly sequence: number;
  readonly host?: {
    readonly deviceId: string;
    readonly deviceGeneration: number;
    readonly identityPubEd25519: string;
  };
}

function metadata({ key, createdAt }: InstallationRecord): OwnerControlKeyMetadata {
  return {
    keyId: key.keyId, algorithm: "ecdsa-p256", publicKeyP256: key.publicKey,
    fingerprintSha256: key.fingerprintSha256, sasFingerprint: key.sasFingerprint,
    label: "CommonSwarm Desktop", clientKind: "desktop", createdAt,
  };
}

/** The installation's private keys and command sequence numbers live only in main's encrypted vault. */
export class InstallationControlKeys {
  constructor(private readonly vault: KeyValueStoragePort, private readonly origin: string) {}

  private read(userId: string): InstallationRecord | null {
    const scope = JSON.stringify([this.origin, userId]);
    const raw = this.vault.getItem(scope);
    if (raw === null) return null;
    const record: InstallationRecord = JSON.parse(raw);
    if (record.scope !== scope || record.key.algorithm !== "ecdsa-p256" ||
        !Number.isSafeInteger(record.sequence) || record.sequence < 0) {
      throw new Error("Invalid installation control key record.");
    }
    return record;
  }

  getOrCreate(userId: string): OwnerControlKeyMetadata {
    const existing = this.read(userId);
    if (existing) return metadata(existing);
    const record: InstallationRecord = {
      scope: JSON.stringify([this.origin, userId]), key: generateOwnerControlKeyP256(),
      createdAt: new Date().toISOString(), sequence: 0,
    };
    this.vault.setItem(record.scope, JSON.stringify(record));
    return metadata(record);
  }

  forgetRevokedKey(userId: string, keyId: string): void {
    const record = this.read(userId);
    if (record?.key.keyId === keyId) this.vault.removeItem(record.scope);
  }

  rememberPairing(userId: string, keyId: string, host: NonNullable<InstallationRecord["host"]>): void {
    const record = this.read(userId);
    if (!record || record.key.keyId !== keyId) throw new Error("Installation key changed during pairing.");
    this.vault.setItem(record.scope, JSON.stringify({ ...record, host }));
  }

  private approved(userId: string, status: BrokerOwnerStatusResult): InstallationRecord | null {
    const record = this.read(userId);
    if (!record?.host || status.owner_user_id !== userId ||
        status.device_id !== record.host.deviceId || status.device_generation !== record.host.deviceGeneration ||
        status.identity_pubkey_ed25519 !== record.host.identityPubEd25519 ||
        !status.trusted_control_keys?.some((k) => !k.revoked_at && k.key_id === record.key.keyId &&
          k.algorithm === "ecdsa-p256" && k.public_key === record.key.publicKey)) return null;
    return record;
  }

  approvedMetadata(userId: string, status: BrokerOwnerStatusResult): OwnerControlKeyMetadata | null {
    const record = this.approved(userId, status);
    return record && metadata(record);
  }

  signForLocalDispatch(pinned: PinnedAccountContext, status: BrokerOwnerStatusResult,
    command: Record<string, unknown>, bindingId: string, bindingEpoch: number) {
    const record = this.approved(pinned.userId, status);
    if (!record || !pinned.workspaceId || !pinned.isCurrent(pinned.workspaceId) ||
        command.key_id !== record.key.keyId || command.device_id !== status.device_id ||
        command.device_generation !== status.device_generation ||
        command.binding_id !== bindingId || command.binding_epoch !== bindingEpoch) {
      throw new DesktopIpcSecurityError("forbidden", "Command does not match the paired Mac and current workspace.");
    }
    const validBinding = bindingId === "-" ? bindingEpoch === 0 :
      status.active_binding_ids?.includes(bindingId) && status.bindings.some((binding) =>
        binding.binding_id === bindingId && binding.binding_epoch === bindingEpoch &&
        binding.workspace_id === pinned.workspaceId);
    if (!validBinding) throw new DesktopIpcSecurityError("forbidden", "Invalid local binding scope.");
    if (!isOwnerCommandKind(command.command_kind) || typeof command.command_id !== "string" ||
        !/^[a-zA-Z0-9_-]{1,128}$/.test(command.command_id) || typeof command.canonical_payload_utf8 !== "string" ||
        "signature" in command) {
      throw new DesktopIpcSecurityError("invalid_payload", "Invalid local owner command.");
    }
    const payload = JSON.parse(command.canonical_payload_utf8);
    if (!payload || typeof payload !== "object" || Array.isArray(payload) ||
        ((command.command_kind === "binding.bind" || command.command_kind === "binding.channel_wake") && payload.workspace_id !== pinned.workspaceId)) {
      throw new DesktopIpcSecurityError("invalid_payload", "Invalid local owner command payload.");
    }
    const sequence = record.sequence + 1;
    if (!Number.isSafeInteger(sequence)) throw new Error("Installation command sequence exhausted.");
    const now = Date.now();
    this.vault.setItem(record.scope, JSON.stringify({ ...record, sequence }));
    return signOwnerCommand({
      device_id: status.device_id, device_generation: status.device_generation, binding_id: bindingId,
      binding_epoch: bindingEpoch, key_id: record.key.keyId, client_seq: sequence,
      command_id: command.command_id, command_kind: command.command_kind, canonical_payload_utf8: command.canonical_payload_utf8,
      issued_at_ms: now, expires_at_ms: now + 60_000,
    }, record.key);
  }
}

/**
 * Browser-safe re-export of PQC Slice D App-Owned 256-Bit Local Vault (`commonswarm-local-vault-v2`)
 * for `@commonswarm/session-client` (Web, Electron Desktop, Expo Mobile / Hermes).
 *
 * Zero `node:*`, `Buffer`, or `localStorage` dependencies.
 * Browser private material uses either `EphemeralBrowserVaultV2` (ephemeral pairing / memory-only)
 * or a user-unlocked `LocalVaultV2` backed by `createProvisionedUnlockKeyHandle`.
 * Origin compromise remains an endpoint compromise.
 */
export * from "../../../../src/host/broker/local-vault-v2.ts";

import {
  BROWSER_ORIGIN_COMPROMISE_WARNING,
  EphemeralBrowserVaultV2,
  LocalVaultV2,
  createProvisionedUnlockKeyHandle,
  type VaultKeyHandle,
} from "../../../../src/host/broker/local-vault-v2.ts";
import type { PqCryptoProvider } from "./pq-crypto.ts";

export type BrowserVaultPosture =
  | {
      readonly mode: "ephemeral_memory_only";
      readonly warning: typeof BROWSER_ORIGIN_COMPROMISE_WARNING;
      readonly vault: EphemeralBrowserVaultV2;
    }
  | {
      readonly mode: "user_unlocked_v2";
      readonly warning: typeof BROWSER_ORIGIN_COMPROMISE_WARNING;
      readonly handle: VaultKeyHandle;
      readonly vault: LocalVaultV2;
    };

/**
 * Create a browser-safe private material container:
 * - When `userUnlockKey` is omitted, defaults to ephemeral in-memory storage (zero `localStorage` writes).
 * - When a separately provisioned 256-bit `userUnlockKey` is supplied, creates a `LocalVaultV2`
 *   with `provisioned_unlock_key` trust class and explicit origin-compromise notice.
 */
export function createBrowserVaultPostureV2(options?: {
  readonly vaultId?: string;
  readonly handleId?: string;
  readonly userUnlockKey?: Uint8Array | null;
  readonly provider?: PqCryptoProvider;
}): BrowserVaultPosture {
  if (!options?.userUnlockKey) {
    return {
      mode: "ephemeral_memory_only",
      warning: BROWSER_ORIGIN_COMPROMISE_WARNING,
      vault: new EphemeralBrowserVaultV2(),
    };
  }
  const handle = createProvisionedUnlockKeyHandle({
    handleId: options.handleId ?? "browser-user-unlock-v2",
    unlockKey: options.userUnlockKey,
    provider: options.provider,
  });
  const vault = new LocalVaultV2({
    vaultId: options.vaultId ?? "commonswarm-browser-vault-v2",
    keyHandle: handle,
    provider: options.provider,
  });
  return {
    mode: "user_unlocked_v2",
    warning: BROWSER_ORIGIN_COMPROMISE_WARNING,
    handle,
    vault,
  };
}

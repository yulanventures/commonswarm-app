/**
 * Pure upstream desktop backend bootstrap schemas and HMAC readiness/bootstrap-token helpers,
 * generated from byte-identical upstream mirrors (`shell/UPSTREAM_PIN.json`).
 */
import * as Mac from "effect/crypto/Mac";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import { DesktopBackendBootstrap } from "./generated/contracts/desktopBootstrap.ts";
import {
  currentDesktopBootstrapToken,
  isValidDesktopBootstrapToken,
} from "./generated/shared/desktopBootstrapToken.ts";
import {
  desktopReadinessProof,
  isValidDesktopReadinessProof,
} from "./generated/shared/desktopReadinessProof.ts";

export * from "./generated/contracts/desktopBootstrap.ts";
export * from "./generated/shared/desktopBootstrapToken.ts";
export * from "./generated/shared/desktopReadinessProof.ts";

const desktopMacLayer = Layer.provide(Mac.layerWebCrypto, SecureRandom.layerWebCrypto);

/** Decode and validate an unknown value against the mirrored upstream `DesktopBackendBootstrap` Effect Schema. */
export const decodeDesktopBackendBootstrap = Schema.decodeUnknownSync(DesktopBackendBootstrap);

/** Derive the upstream HMAC-SHA256 desktop readiness proof for `(secret, challenge)`. */
export function deriveDesktopReadinessProof(secret: string, challenge: string): Promise<string> {
  return Effect.runPromise(
    desktopReadinessProof(secret, challenge).pipe(Effect.provide(desktopMacLayer)),
  );
}

/** Verify an upstream desktop readiness proof in constant time. */
export function verifyDesktopReadinessProof(
  secret: string,
  challenge: string,
  proof: string,
): Promise<boolean> {
  return Effect.runPromise(
    isValidDesktopReadinessProof(secret, challenge, proof).pipe(Effect.provide(desktopMacLayer)),
  );
}

/** Derive the current rotating upstream desktop bootstrap token for `(secret, nowMs)`. */
export function deriveDesktopBootstrapToken(secret: string, nowMs = Date.now()): Promise<string> {
  return Effect.runPromise(
    currentDesktopBootstrapToken(secret, nowMs).pipe(Effect.provide(desktopMacLayer)),
  );
}

/** Verify a rotating upstream desktop bootstrap token across the active time windows. */
export function verifyDesktopBootstrapToken(
  secret: string,
  token: string,
  nowMs = Date.now(),
): Promise<boolean> {
  return Effect.runPromise(
    isValidDesktopBootstrapToken(secret, token, nowMs).pipe(Effect.provide(desktopMacLayer)),
  );
}

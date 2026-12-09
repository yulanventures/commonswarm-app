import type {
  AuthClientMetadata, AuthConnectDeviceRequest, AuthEnvironmentScope,
  AuthSessionId, AuthSessionState, ServerAuthSessionMethod,
} from "@stock/contracts";
import * as Effect from "effect/Effect";
import { runPrimaryHttp } from "../../lib/runtime";
import { PrimaryEnvironmentHttpClient } from "./httpClient";

export interface ServerPairingLinkRecord {
  readonly id: string;
  readonly scopes: ReadonlyArray<AuthEnvironmentScope>;
  readonly subject: string;
  readonly label?: string;
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly connectDeviceRequest?: AuthConnectDeviceRequest;
}

export interface ServerClientSessionRecord {
  readonly sessionId: AuthSessionId;
  readonly subject: string;
  readonly scopes: ReadonlyArray<AuthEnvironmentScope>;
  readonly method: ServerAuthSessionMethod;
  readonly client: AuthClientMetadata;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly lastConnectedAt: string | null;
  readonly connected: boolean;
  readonly current: boolean;
}

export class PrimaryEnvironmentRequestError extends Error {}
export class PrimaryEnvironmentPairingCredentialRejectedError extends PrimaryEnvironmentRequestError {}

export function peekPairingTokenFromUrl(): null { return null; }
export function takePairingTokenFromUrl(): null { return null; }
export function stripPairingTokenFromUrl(): void {}
export function __resetServerAuthBootstrapForTests(): void {}

export async function submitServerAuthCredential(_credential: string): Promise<never> {
  throw new PrimaryEnvironmentPairingCredentialRejectedError("Desktop manages the local engine session.");
}

export async function resolveInitialServerAuthGateState(): Promise<
  { status: "authenticated" } | { status: "requires-auth"; auth: AuthSessionState["auth"]; errorMessage?: string }
> {
  try {
    const state = await runPrimaryHttp(PrimaryEnvironmentHttpClient.pipe(
      Effect.flatMap((client) => client.auth.session({ headers: {} })),
    ));
    return state.authenticated ? { status: "authenticated" } : { status: "requires-auth", auth: state.auth };
  } catch {
    return {
      status: "requires-auth",
      auth: { policy: "desktop-managed-local", bootstrapMethods: [], sessionMethods: [], sessionCookieName: "unused" },
    };
  }
}

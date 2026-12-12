import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { readdir, unlink } from "node:fs/promises";
import { DeliveryCommandClient } from "../../cloud/delivery.js";
import { agentCredentialArtifact, mintedExpiry, parseAgentCredentialInput } from "../../cloud/agent-credential-input.js";
import { agentCredentialStore, credentialLineageKey } from "../../cloud/agent-credential.js";
import type { AgentProfile } from "../../cloud/agent-profile.js";
import { CONNECT_PROFILE_FILES } from "../../cloud/connect-profile-files.js";
import type { CloudTarget } from "../../cloud/config.js";
import { AgentCredentialSession } from "../../cloud/renewal.js";
import { AgentSessionClient } from "../../cloud/session-client.js";
import { assertLocalSessionBinding, newSessionBinding, readSessionContextIfPresent, sessionProofOf, writeSessionContext } from "../../cloud/session-context.js";
import { AgentSessionError, agentSessionErrorFromBody } from "../../cloud/session-errors.js";
import { bindSessionProof } from "../../cloud/session-proof.js";
import { readAgentSignalDirectory } from "../../cloud/signals.js";
import { readSecureJsonFileIfPresent, withFileLock, writeSecureJsonFile } from "../../cloud/storage.js";
import { LOCAL_PROVIDER_NAMES } from "../engine-adapter/provider-usage-types.js";
import type { LocalBindingRecord } from "../broker/policy.js";
import { ensurePrivateBridgeDir, writePrivateBridgeJsonSync, type BridgeWakeSeatConfig } from "./wake-journal.js";

export class SeatNotEnabled extends Error {
  constructor() { super("not_enabled"); }
}

type ProvisionSeatInput = {
  readonly target: CloudTarget;
  readonly binding: LocalBindingRecord;
  readonly ownerId: string;
  readonly deviceId: string;
  readonly ownerToken: () => Promise<string>;
  readonly fetcher: typeof fetch;
  readonly assertCurrent: () => void;
} & (
  | { readonly issue: false; readonly mint?: never }
  | { readonly issue?: true; readonly mint: (commandId: string, command: Record<string, unknown>) => Promise<Record<string, unknown>> }
);

export function wakeSeatDir(root: string, bindingId: string, epoch: number): string {
  if (!/^[a-f0-9-]{36}$/i.test(bindingId) || !Number.isSafeInteger(epoch) || epoch < 1) {
    throw new Error("Invalid channel wake placement.");
  }
  return join(root, bindingId + "." + epoch);
}

const receiptPrefix = "presented-";
const signalUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function recordPresentedMention(dir: string, signalId: string): void {
  if (!signalUuid.test(signalId)) throw new Error("Invalid presented signal.");
  writePrivateBridgeJsonSync(join(dir, receiptPrefix + signalId), { signal_id: signalId });
}

export async function flushPresentedMentions(dir: string, target: CloudTarget, workspaceId: string, credential: string, fetcher: typeof fetch) {
  const client = new DeliveryCommandClient(target, fetcher);
  const files = (await readdir(dir)).filter(name => name.startsWith(receiptPrefix));
  for (const name of files) {
    const signalId = name.slice(receiptPrefix.length);
    if (!signalUuid.test(signalId)) continue;
    try {
      await client.observeQueuedAgentDelivery({ workspaceId, credential, commandId: randomUUID(), signalId, surfaced: true });
      await unlink(join(dir, name));
    } catch {
      // Presentation may beat the bridge's queued acknowledgement. Retry on the next reconciliation.
    }
  }
}

async function loadOrMintCredential(input: ProvisionSeatInput, dir: string, file: string) {
  const stored = await readSecureJsonFileIfPresent(file, 8192);
  const source = { kind: "file" as const, path: file };
  if (stored !== null) return parseAgentCredentialInput(stored, source);
  if (input.issue === false) throw new SeatNotEnabled();
  const journal = join(dir, "mint.json");
  const raw = await readSecureJsonFileIfPresent(journal, 2048);
  const fresh = () => ({ commandId: randomUUID(), runId: randomUUID(), taskId: randomUUID() });
  const attempt = raw === null ? fresh() : JSON.parse(raw) as ReturnType<typeof fresh>;
  input.assertCurrent();
  if (raw === null) await writeSecureJsonFile(journal, JSON.stringify(attempt));
  input.assertCurrent();
  const response = await input.mint(attempt.commandId, {
    kind: "mint_agent_token", principal_id: input.binding.principal_id, device_id: input.deviceId,
    run_id: attempt.runId, task_id: attempt.taskId, epoch: 0, renewal_kind: "standing",
  });
  input.assertCurrent();
  if (response.status !== "accepted") throw new Error("Seat credential issuance was refused.");
  if (!response.agent_token) {
    // A replay has no secret. Only rotate this unpublished attempt, never an installed credential.
    await writeSecureJsonFile(journal, JSON.stringify(fresh()));
    throw new Error("Retrying incomplete seat credential issuance.");
  }
  if (response.run_id !== attempt.runId || typeof response.token_id !== "string" || typeof response.agent_token !== "string") {
    throw new Error("The service returned an invalid seat credential.");
  }
  const artifact = JSON.stringify(agentCredentialArtifact({
    principalId: input.binding.principal_id, runId: attempt.runId, token: response.agent_token,
    tokenId: response.token_id, expiresAt: mintedExpiry(response),
  }));
  const credential = parseAgentCredentialInput(artifact, source);
  await writeSecureJsonFile(file, artifact);
  return credential;
}

export interface SeatAccess {
  readonly dir: string;
  readonly profilePath: string;
  readonly hostSessionId: string;
}

export function isNativeSeatProvider(provider: string): provider is keyof typeof LOCAL_PROVIDER_NAMES {
  return Object.hasOwn(LOCAL_PROVIDER_NAMES, provider);
}

export async function provisionSeatAccess(input: ProvisionSeatInput & { readonly dir: string }): Promise<SeatAccess> {
  const { binding, dir } = input;
  if (input.issue === false) {
    // Check before even taking the inner lock, which creates its parent directory.
    if (await readSecureJsonFileIfPresent(join(dir, CONNECT_PROFILE_FILES.credential), 8192) === null) throw new SeatNotEnabled();
  } else {
    ensurePrivateBridgeDir(dir);
  }
  return withFileLock(dir, "provision", async () => {
    await provisionLocked(input, dir);
    return { dir, profilePath: join(dir, "profile.json"), hostSessionId: binding.binding_id };
  });
}

export async function provisionBridgeWakeSeat(
  input: ProvisionSeatInput & { readonly wakeStateDir: string },
): Promise<BridgeWakeSeatConfig> {
  const { binding, target } = input;
  if (binding.provider !== "codex") throw new Error("Channel execution is unavailable for this provider.");
  const dir = ensurePrivateBridgeDir(wakeSeatDir(input.wakeStateDir, binding.binding_id, binding.binding_epoch));
  return withFileLock(dir, "provision", async () => {
    const { token, proof } = await provisionLocked(input, dir);
    await flushPresentedMentions(dir, target, binding.workspace_id, token, bindSessionProof(input.fetcher, proof));
    return {
      binding_id: binding.binding_id, binding_epoch: binding.binding_epoch, principal_id: binding.principal_id,
      workspace_id: binding.workspace_id, wake_thread_mode: binding.engine_thread_id ? "inbox" : "new_thread",
      channel_mentions_only: true, take_over: false, agent_token_file: join(dir, "bearer.json"), session_context_file: join(dir, "session.json"),
    };
  });
}

async function provisionLocked(input: ProvisionSeatInput, dir: string) {
  input.assertCurrent();
  const { binding, target } = input;
  const provider = binding.provider;
  if (!isNativeSeatProvider(provider)) throw new Error("Unsupported seat provider.");
  const file = join(dir, CONNECT_PROFILE_FILES.credential);
  const credential = await loadOrMintCredential(input, dir, file);
  if (credential.principalId !== binding.principal_id) throw new Error("Seat credential principal changed.");
  const profile: AgentProfile = {
    version: 1, url: target.url, anon_key: target.anonKey, workspace_id: binding.workspace_id,
    principal_id: binding.principal_id, credential_file: file, host_session_id: binding.binding_id,
  };
  const contextPath = join(dir, "session.json");
  let context = await readSessionContextIfPresent(contextPath);
  if (context && context.provider !== provider) throw new Error("Seat provider changed.");
  if (context) assertLocalSessionBinding(context, { target, tokenPrincipalId: binding.principal_id,
    flagWorkspaceId: binding.workspace_id, hostSessionId: binding.binding_id, tokenFile: file });
  const client = new AgentSessionClient({ target, fetcher: input.fetcher });
  const ensureLiveSession = async (activeToken: string) => {
    const proof = context ? sessionProofOf(context) : null;
    if (proof) {
      try {
        await client.renew(activeToken, binding.workspace_id, proof);
      } catch (error) {
        if (!(error instanceof AgentSessionError) || !["session_expired", "session_retired"].includes(error.code)) throw error;
        context = null;
      }
    }
    if (!context || !sessionProofOf(context)) {
      const newContext = () => newSessionBinding({ target, workspaceId: binding.workspace_id, principalId: binding.principal_id,
        provider, mode: "interactive", hostSessionId: binding.binding_id, tokenFile: file });
      context ??= newContext();
      input.assertCurrent();
      await writeSessionContext(contextPath, context);
      const acquire = () => client.acquire({ credential: activeToken, workspaceId: binding.workspace_id, context: context! });
      let acquired;
      try {
        acquired = await acquire();
      } catch (error) {
        if (!(error instanceof AgentSessionError)) throw error;
        if (error.code === "session_not_managed") {
          // Turning management on uses the owner's credential, so only an owner action may do it.
          if (input.issue === false) throw new SeatNotEnabled();
          await client.enable({ principalId: binding.principal_id, credential: await input.ownerToken(), workspaceId: binding.workspace_id });
        } else if (error.code === "session_retired" || error.code === "session_expired") {
          context = newContext();
          input.assertCurrent();
          await writeSessionContext(contextPath, context);
        } else {
          throw error;
        }
        acquired = await acquire();
      }
      context = { ...context, generation: acquired.generation, enforcement: "enabled" };
      input.assertCurrent();
      await writeSessionContext(contextPath, context);
    }
  };
  let lastSessionError: AgentSessionError | null = null;
  const sessionAwareFetcher: typeof fetch = (async (url: URL | RequestInfo, init?: RequestInit) => {
    const bound = bindSessionProof(input.fetcher, context ? sessionProofOf(context) : null);
    const response = await bound(url, init);
    if (response.status === 401 || response.status === 403) {
      const parsed = await response.clone().json().catch(() => null);
      const sessionErr = agentSessionErrorFromBody(response.status, parsed);
      if (sessionErr) lastSessionError = sessionErr;
    }
    return response;
  }) as typeof fetch;
  const store = await agentCredentialStore({ target, lineageKey: credentialLineageKey(credential.token), stateDirectory: dir });
  const session = await AgentCredentialSession.open({ target, workspaceId: binding.workspace_id, presented: credential, store, fetcher: sessionAwareFetcher });
  const verifyDirectoryIdentity = async (bearerToken: string) => {
    const directory = await readAgentSignalDirectory(target, bearerToken, binding.workspace_id, {
      fetcher: input.fetcher,
    });
    if (
      directory.identity?.credential_valid !== true ||
      directory.identity.workspace_id !== binding.workspace_id ||
      directory.identity.principal_id !== binding.principal_id ||
      directory.identity.owner_user_id !== input.ownerId
    ) {
      throw new Error("The service could not verify the seat identity.");
    }
  };
  // When credential renewal is due and the current bearer is still unexpired, verify the
  // current bearer's live owner/workspace/principal identity in the directory FIRST before
  // any managed session recovery, session.json write, or owner-authorized enable runs.
  let sessionEnsured = false;
  if (session.renewalDue && (session.expiry === null || session.expiry > Date.now())) {
    await verifyDirectoryIdentity(session.current);
    input.assertCurrent();
    await ensureLiveSession(session.current);
    sessionEnsured = true;
  }
  let token: string;
  try {
    token = await session.bearer();
  } catch (error) {
    if (lastSessionError) throw lastSessionError;
    throw error;
  }
  await verifyDirectoryIdentity(token);
  if (!sessionEnsured) {
    await ensureLiveSession(token);
  }
  input.assertCurrent();
  await writeSecureJsonFile(join(dir, "profile.json"), JSON.stringify(profile));
  const activeTokenFile = join(dir, "bearer.json");
  input.assertCurrent();
  await writeSecureJsonFile(activeTokenFile, JSON.stringify({ token }));
  const activeContext = await readSessionContextIfPresent(contextPath);
  const proof = activeContext && sessionProofOf(activeContext);
  if (!proof) throw new Error("Seat session proof unavailable.");
  return { token, proof };
}

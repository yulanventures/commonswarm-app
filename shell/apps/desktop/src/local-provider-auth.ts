/**
 * Main-process local-owner provider setup, managed runtime installation, and interactive
 * provider authentication manager for CommonSwarm Desktop.
 *
 * Security invariants:
 * - Strictly local embedded host owner only: every call verifies the pinned account context,
 *   the verified local embedded host owner identity, the current boot owner auth token, and
 *   host `policy.allowed_providers` BEFORE and AFTER async boundaries.
 * - Never touches external host profiles, remote relays, or stock tunnels.
 * - Reuses a single DPoP loopback engine session while an auth or install stream is active
 *   so concurrent provider actions never displace the active DPoP session.
 * - Cancels any active auth or install flow and closes the transport immediately on account
 *   switch, sign-out, host stop, or shutdown.
 * - Never logs or persists user-entered auth codes or credentials.
 */
import type { EngineTransport } from "../../../../src/host/engine-adapter/client.js";
import {
  assertAllowedLocalProvider,
  configureLocalEngineProvider,
  listLocalEngineProviders,
  LocalProviderAuthError,
  sanitizeLocalProviderAuthState,
  sanitizeLocalProviderInstallState,
  type BuiltinLocalProviderId,
  type LocalProviderAuthResponseInput,
  type LocalProviderAuthState,
  type LocalProviderInstallState,
  type LocalProviderSummary,
  type VerifyLocalBinaryPathOptions,
} from "../../../../src/host/engine-adapter/local-provider-auth.js";
import { readPrivateBrokerJsonSync, validateHostPolicy } from "../../../../src/host/broker/policy.js";
import { resolveHostStatePaths } from "../../../../src/host/cli/state.js";
import type { PinnedAccountContext } from "../../../packages/runtime/src/index.ts";

export interface LocalProviderAuthHostPort {
  readonly stateDir: string;
  getStatus(): {
    readonly mode: string;
    readonly state: string;
    readonly ownerUserId: string | null;
  };
  getOwnerAuthToken(): string | null;
  openLocalOwnerEngineTransport(
    scopes: readonly ("orchestration:read" | "settings:write" | "providers:manage")[],
  ): Promise<{ readonly transport: EngineTransport; readonly close: () => Promise<void> }>;
}

export interface DesktopLocalProviderAuthManagerOptions {
  readonly getHost: () => LocalProviderAuthHostPort | null;
  readonly onAuthEvent?: (event: LocalProviderAuthState) => void;
  readonly onInstallEvent?: (event: LocalProviderInstallState) => void;
  readonly binaryOptions?: VerifyLocalBinaryPathOptions;
}

interface ActiveProviderSession {
  readonly loginId: string;
  readonly ownerUserId: string;
  readonly bootToken: string;
  readonly transport: EngineTransport;
  readonly closeTransport: () => Promise<void>;
  auth: {
    readonly instanceId: BuiltinLocalProviderId;
    flowId: string | null;
    unsubscribe: () => Promise<void>;
    latest: LocalProviderAuthState | null;
  } | null;
  install: {
    readonly instanceId: BuiltinLocalProviderId;
    operationId: string | null;
    unsubscribe: () => Promise<void>;
    latest: LocalProviderInstallState | null;
  } | null;
}

const PROVIDER_SCOPES = ["orchestration:read", "settings:write", "providers:manage"] as const;
const MAX_CREDENTIAL_FIELDS = 8;
const MAX_CREDENTIAL_VALUE_CHARS = 4096;

function validateResponseInput(raw: unknown): LocalProviderAuthResponseInput {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new LocalProviderAuthError("invalid_auth_response", "Invalid sign-in response.");
  }
  const obj = raw as Record<string, unknown>;
  if (obj.type === "browser") {
    if (obj.action !== "accept" && obj.action !== "decline") {
      throw new LocalProviderAuthError("invalid_auth_response", "Invalid browser sign-in action.");
    }
    return { type: "browser", action: obj.action };
  }
  if (obj.type === "credentials") {
    const rawValues = obj.values;
    if (!rawValues || typeof rawValues !== "object" || Array.isArray(rawValues)) {
      throw new LocalProviderAuthError("invalid_auth_response", "Credentials values are required.");
    }
    const entries = Object.entries(rawValues as Record<string, unknown>);
    if (entries.length === 0 || entries.length > MAX_CREDENTIAL_FIELDS) {
      throw new LocalProviderAuthError("invalid_auth_response", "Provide between 1 and 8 sign-in fields.");
    }
    const values: Record<string, string> = {};
    for (const [key, val] of entries) {
      if (!key || key.length > 64 || key in Object.prototype || typeof val !== "string" || val.length > MAX_CREDENTIAL_VALUE_CHARS) {
        throw new LocalProviderAuthError("invalid_auth_response", "Invalid sign-in field value.");
      }
      values[key] = val;
    }
    return { type: "credentials", values };
  }
  throw new LocalProviderAuthError("invalid_auth_response", "Unsupported sign-in response type.");
}

export class DesktopLocalProviderAuthManager {
  private readonly getHost: () => LocalProviderAuthHostPort | null;
  private readonly onAuthEvent: ((event: LocalProviderAuthState) => void) | null;
  private readonly onInstallEvent: ((event: LocalProviderInstallState) => void) | null;
  private readonly binaryOptions: VerifyLocalBinaryPathOptions | undefined;
  private session: ActiveProviderSession | null = null;
  private opChain: Promise<unknown> = Promise.resolve();

  constructor(options: DesktopLocalProviderAuthManagerOptions) {
    this.getHost = options.getHost;
    this.onAuthEvent = options.onAuthEvent ?? null;
    this.onInstallEvent = options.onInstallEvent ?? null;
    this.binaryOptions = options.binaryOptions;
  }

  private serialize<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.opChain.then(fn, fn);
    this.opChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private verifyOwnerAuthority(pinned: PinnedAccountContext): {
    readonly host: LocalProviderAuthHostPort;
    readonly bootToken: string;
    readonly allowedProviders: readonly string[];
    readonly assertCurrent: (requiredProvider?: BuiltinLocalProviderId) => void;
  } {
    if (!pinned.isCurrent()) {
      throw new LocalProviderAuthError("stale_context", "Account or workspace context changed.");
    }
    const host = this.getHost();
    if (!host) {
      throw new LocalProviderAuthError("local_host_unavailable", "Local host is unavailable.");
    }
    const status = host.getStatus();
    const bootToken = host.getOwnerAuthToken();
    if (
      status.mode !== "embedded" ||
      status.state !== "running" ||
      !bootToken ||
      !status.ownerUserId ||
      status.ownerUserId.trim().toLowerCase() !== pinned.userId.trim().toLowerCase()
    ) {
      throw new LocalProviderAuthError(
        "local_owner_required",
        "Local provider settings require your signed-in local host to be running.",
      );
    }
    const readAllowedProviders = (): readonly string[] => {
      const policy = validateHostPolicy(
        readPrivateBrokerJsonSync(resolveHostStatePaths(host.stateDir).policyPath),
      );
      return policy.allowed_providers;
    };
    const allowedProviders = readAllowedProviders();
    const assertCurrent = (requiredProvider?: BuiltinLocalProviderId) => {
      if (!pinned.isCurrent()) {
        throw new LocalProviderAuthError("stale_context", "Account or workspace context changed.");
      }
      const liveHost = this.getHost();
      const liveStatus = liveHost?.getStatus();
      if (
        liveHost !== host ||
        !liveStatus ||
        liveStatus.mode !== "embedded" ||
        liveStatus.state !== "running" ||
        liveHost.getOwnerAuthToken() !== bootToken ||
        !liveStatus.ownerUserId ||
        liveStatus.ownerUserId.trim().toLowerCase() !== pinned.userId.trim().toLowerCase()
      ) {
        throw new LocalProviderAuthError("local_host_changed", "Local host state changed.");
      }
      if (requiredProvider) {
        assertAllowedLocalProvider(requiredProvider, readAllowedProviders());
      }
    };
    return { host, bootToken, allowedProviders, assertCurrent };
  }

  private async ensureSession(
    pinned: PinnedAccountContext,
    host: LocalProviderAuthHostPort,
    bootToken: string,
    assertCurrent: () => void,
  ): Promise<{ readonly session: ActiveProviderSession; readonly ephemeral: boolean }> {
    const existing = this.session;
    if (
      existing &&
      existing.loginId === pinned.loginId &&
      existing.ownerUserId === pinned.userId &&
      existing.bootToken === bootToken
    ) {
      assertCurrent();
      return { session: existing, ephemeral: false };
    }
    if (existing) {
      await this.teardownSessionUnlocked(existing);
    }
    assertCurrent();
    const opened = await host.openLocalOwnerEngineTransport(PROVIDER_SCOPES);
    try {
      assertCurrent();
    } catch (error) {
      await opened.close().catch(() => undefined);
      throw error;
    }
    const created: ActiveProviderSession = {
      loginId: pinned.loginId,
      ownerUserId: pinned.userId,
      bootToken,
      transport: opened.transport,
      closeTransport: opened.close,
      auth: null,
      install: null,
    };
    return { session: created, ephemeral: true };
  }

  private async teardownSessionUnlocked(target: ActiveProviderSession): Promise<void> {
    if (this.session === target) {
      this.session = null;
    }
    if (target.auth) {
      const auth = target.auth;
      target.auth = null;
      if (auth.flowId) {
        await target.transport
          .call("provider.auth.cancel", { instanceId: auth.instanceId, flowId: auth.flowId })
          .catch(() => undefined);
      }
      await auth.unsubscribe().catch(() => undefined);
    }
    if (target.install) {
      const install = target.install;
      target.install = null;
      if (install.operationId) {
        await target.transport
          .call("provider.install.cancel", { instanceId: install.instanceId, operationId: install.operationId })
          .catch(() => undefined);
      }
      await install.unsubscribe().catch(() => undefined);
    }
    await target.closeTransport().catch(() => undefined);
  }

  private async releaseSessionIfIdleUnlocked(target: ActiveProviderSession): Promise<void> {
    if (!target.auth && !target.install) {
      await this.teardownSessionUnlocked(target);
    }
  }

  async reset(): Promise<void> {
    await this.serialize(async () => {
      if (this.session) {
        await this.teardownSessionUnlocked(this.session);
      }
    });
  }

  async listProviders(
    pinned: PinnedAccountContext,
    options?: { readonly refresh?: boolean; readonly instanceId?: string },
  ): Promise<{ readonly providers: readonly LocalProviderSummary[] }> {
    return this.serialize(async () => {
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const targetInstance =
        options?.instanceId !== undefined
          ? assertAllowedLocalProvider(options.instanceId, allowedProviders)
          : undefined;
      const assertTargetCurrent = targetInstance ? () => assertCurrent(targetInstance) : assertCurrent;
      const { session, ephemeral } = await this.ensureSession(pinned, host, bootToken, assertTargetCurrent);
      try {
        const providers = await listLocalEngineProviders(
          session.transport,
          allowedProviders,
          assertTargetCurrent,
          {
            refresh: options?.refresh === true,
            ...(targetInstance ? { instanceId: targetInstance } : {}),
          },
        );
        return { providers };
      } finally {
        if (ephemeral && this.session !== session) {
          await session.closeTransport().catch(() => undefined);
        }
      }
    });
  }

  async configureProvider(
    pinned: PinnedAccountContext,
    input: {
      readonly instanceId: string;
      readonly enabled: boolean;
      readonly binaryPath?: string | null;
    },
  ): Promise<{ readonly provider: LocalProviderSummary }> {
    return this.serialize(async () => {
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const assertAllowedCurrent = () => assertCurrent(instanceId);
      const { session, ephemeral } = await this.ensureSession(pinned, host, bootToken, assertAllowedCurrent);
      try {
        const provider = await configureLocalEngineProvider(
          session.transport,
          input,
          allowedProviders,
          assertAllowedCurrent,
          this.binaryOptions,
        );
        return { provider };
      } finally {
        if (ephemeral && this.session !== session) {
          await session.closeTransport().catch(() => undefined);
        }
      }
    });
  }

  async startAuth(
    pinned: PinnedAccountContext,
    input: { readonly instanceId: string; readonly methodId?: string },
  ): Promise<{ readonly auth: LocalProviderAuthState }> {
    return this.serialize(async () => {
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const { session } = await this.ensureSession(pinned, host, bootToken, () => assertCurrent(instanceId));
      this.session = session;

      if (session.auth) {
        const prev = session.auth;
        session.auth = null;
        if (prev.flowId) {
          await session.transport
            .call("provider.auth.cancel", { instanceId: prev.instanceId, flowId: prev.flowId })
            .catch(() => undefined);
        }
        await prev.unsubscribe().catch(() => undefined);
      }

      const authSlot: NonNullable<ActiveProviderSession["auth"]> = {
        instanceId,
        flowId: null,
        unsubscribe: async () => undefined,
        latest: null,
      };
      session.auth = authSlot;

      try {
        if (!session.transport.subscribe) {
          throw new LocalProviderAuthError("provider_auth_unavailable", "Local engine does not support provider sign-in subscriptions.");
        }
        const rawUnsub = await session.transport.subscribe(
          "provider.auth.subscribe",
          { instanceId },
          {
            onItem: (raw) => {
              if (this.session !== session || session.auth !== authSlot) return;
              try {
                assertCurrent(instanceId);
              } catch {
                void this.reset();
                return;
              }
              const sanitized = sanitizeLocalProviderAuthState(raw, instanceId);
              if (!sanitized) return;
              if (sanitized.flowId) authSlot.flowId = sanitized.flowId;
              authSlot.latest = sanitized;
              this.onAuthEvent?.(sanitized);
              if (
                sanitized.phase === "succeeded" ||
                sanitized.phase === "failed" ||
                sanitized.phase === "cancelled"
              ) {
                const succeeded = sanitized.phase === "succeeded";
                void this.serialize(async () => {
                  if (this.session !== session || session.auth !== authSlot) return;
                  if (succeeded) {
                    await session.transport
                      .call("server.refreshProviders", { instanceId })
                      .catch(() => undefined);
                  }
                  session.auth = null;
                  await authSlot.unsubscribe().catch(() => undefined);
                  await this.releaseSessionIfIdleUnlocked(session);
                });
              }
            },
            onError: () => {
              if (this.session !== session || session.auth !== authSlot) return;
              void this.serialize(async () => {
                if (this.session !== session || session.auth !== authSlot) return;
                session.auth = null;
                await authSlot.unsubscribe().catch(() => undefined);
                await this.releaseSessionIfIdleUnlocked(session);
              });
            },
          },
        );
        authSlot.unsubscribe = async () => {
          await Promise.resolve(rawUnsub());
        };
        assertCurrent(instanceId);
        const methodId =
          typeof input.methodId === "string" && input.methodId.trim().length > 0 && input.methodId.trim().length <= 64
            ? input.methodId.trim()
            : undefined;
        const startedRaw = await session.transport.call<Record<string, unknown>>("provider.auth.start", {
          instanceId,
          ...(methodId ? { methodId } : {}),
        });
        assertCurrent(instanceId);
        const started =
          sanitizeLocalProviderAuthState(startedRaw, instanceId) ??
          authSlot.latest ?? {
            instanceId,
            phase: "starting" as const,
            flowId: null,
            authorizationUrl: null,
            expiresAt: null,
            message: "Starting sign-in.",
            interaction: null,
          };
        if (started.flowId) authSlot.flowId = started.flowId;
        authSlot.latest = started;
        return { auth: started };
      } catch (error) {
        if (session.auth === authSlot) {
          session.auth = null;
        }
        await authSlot.unsubscribe().catch(() => undefined);
        await this.releaseSessionIfIdleUnlocked(session);
        throw error;
      }
    });
  }

  async respondAuth(
    pinned: PinnedAccountContext,
    input: {
      readonly instanceId: string;
      readonly flowId: string;
      readonly interactionId: string;
      readonly response: unknown;
    },
  ): Promise<{ readonly auth: LocalProviderAuthState }> {
    return this.serialize(async () => {
      const { bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const response = validateResponseInput(input.response);
      const session = this.session;
      const flowId = typeof input.flowId === "string" ? input.flowId.trim() : "";
      const interactionId = typeof input.interactionId === "string" ? input.interactionId.trim() : "";
      if (
        !flowId ||
        !interactionId ||
        !session ||
        !session.auth ||
        session.loginId !== pinned.loginId ||
        session.ownerUserId !== pinned.userId ||
        session.bootToken !== bootToken ||
        session.auth.instanceId !== instanceId ||
        session.auth.flowId === null ||
        session.auth.flowId !== flowId
      ) {
        throw new LocalProviderAuthError("auth_flow_not_active", "Start provider sign-in again.");
      }
      assertCurrent(instanceId);
      const raw = await session.transport.call<Record<string, unknown>>("provider.auth.respond", {
        instanceId,
        flowId,
        interactionId,
        response,
      });
      assertCurrent(instanceId);
      const updated = sanitizeLocalProviderAuthState(raw, instanceId) ?? {
        instanceId,
        phase: "verifying" as const,
        flowId,
        authorizationUrl: null,
        expiresAt: null,
        message: "Verifying sign-in.",
        interaction: null,
      };
      session.auth.latest = updated;
      return { auth: updated };
    });
  }

  async cancelAuth(
    pinned: PinnedAccountContext,
    input: { readonly instanceId: string; readonly flowId: string },
  ): Promise<{ readonly cancelled: boolean }> {
    return this.serialize(async () => {
      const { bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const requestedFlowId = typeof input.flowId === "string" ? input.flowId.trim() : "";
      const session = this.session;
      if (
        !requestedFlowId ||
        !session ||
        !session.auth ||
        session.loginId !== pinned.loginId ||
        session.ownerUserId !== pinned.userId ||
        session.bootToken !== bootToken ||
        session.auth.instanceId !== instanceId ||
        session.auth.flowId === null ||
        session.auth.flowId !== requestedFlowId
      ) {
        return { cancelled: false };
      }
      assertCurrent(instanceId);
      const flowId = session.auth.flowId;
      const auth = session.auth;
      session.auth = null;
      await session.transport
        .call("provider.auth.cancel", { instanceId, flowId })
        .catch(() => undefined);
      await auth.unsubscribe().catch(() => undefined);
      await this.releaseSessionIfIdleUnlocked(session);
      return { cancelled: true };
    });
  }

  async logoutAuth(
    pinned: PinnedAccountContext,
    input: { readonly instanceId: string },
  ): Promise<{ readonly provider: LocalProviderSummary | null }> {
    return this.serialize(async () => {
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const { session, ephemeral } = await this.ensureSession(pinned, host, bootToken, () => assertCurrent(instanceId));
      try {
        assertCurrent(instanceId);
        await session.transport.call("provider.auth.logout", { instanceId });
        assertCurrent(instanceId);
        const providers = await listLocalEngineProviders(
          session.transport,
          allowedProviders,
          () => assertCurrent(instanceId),
          { refresh: true, instanceId },
        );
        return { provider: providers.find((entry) => entry.instanceId === instanceId) ?? null };
      } finally {
        if (ephemeral && this.session !== session) {
          await session.closeTransport().catch(() => undefined);
        }
      }
    });
  }

  async startInstall(
    pinned: PinnedAccountContext,
    input: { readonly instanceId: string },
  ): Promise<{ readonly install: LocalProviderInstallState }> {
    return this.serialize(async () => {
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const { session } = await this.ensureSession(pinned, host, bootToken, () => assertCurrent(instanceId));
      this.session = session;

      if (session.install) {
        const prev = session.install;
        session.install = null;
        if (prev.operationId) {
          await session.transport
            .call("provider.install.cancel", { instanceId: prev.instanceId, operationId: prev.operationId })
            .catch(() => undefined);
        }
        await prev.unsubscribe().catch(() => undefined);
      }

      const installSlot: NonNullable<ActiveProviderSession["install"]> = {
        instanceId,
        operationId: null,
        unsubscribe: async () => undefined,
        latest: null,
      };
      session.install = installSlot;

      try {
        if (!session.transport.subscribe) {
          throw new LocalProviderAuthError("provider_install_unavailable", "Local engine does not support provider install subscriptions.");
        }
        const rawUnsub = await session.transport.subscribe(
          "provider.install.subscribe",
          { instanceId },
          {
            onItem: (raw) => {
              if (this.session !== session || session.install !== installSlot) return;
              try {
                assertCurrent(instanceId);
              } catch {
                void this.reset();
                return;
              }
              const sanitized = sanitizeLocalProviderInstallState(raw, instanceId);
              if (!sanitized) return;
              if (sanitized.operationId) installSlot.operationId = sanitized.operationId;
              installSlot.latest = sanitized;
              this.onInstallEvent?.(sanitized);
              if (
                sanitized.phase === "installed" ||
                sanitized.phase === "failed" ||
                sanitized.phase === "cancelled"
              ) {
                const done = sanitized.phase === "installed";
                void this.serialize(async () => {
                  if (this.session !== session || session.install !== installSlot) return;
                  if (done) {
                    await session.transport
                      .call("server.refreshProviders", { instanceId })
                      .catch(() => undefined);
                  }
                  session.install = null;
                  await installSlot.unsubscribe().catch(() => undefined);
                  await this.releaseSessionIfIdleUnlocked(session);
                });
              }
            },
            onError: () => {
              if (this.session !== session || session.install !== installSlot) return;
              void this.serialize(async () => {
                if (this.session !== session || session.install !== installSlot) return;
                session.install = null;
                await installSlot.unsubscribe().catch(() => undefined);
                await this.releaseSessionIfIdleUnlocked(session);
              });
            },
          },
        );
        installSlot.unsubscribe = async () => {
          await Promise.resolve(rawUnsub());
        };
        assertCurrent(instanceId);
        const raw = await session.transport.call<Record<string, unknown>>("provider.install.start", {
          instanceId,
        });
        assertCurrent(instanceId);
        const started =
          sanitizeLocalProviderInstallState(raw, instanceId) ??
          installSlot.latest ?? {
            instanceId,
            phase: "downloading" as const,
            operationId: null,
            version: null,
            installedVersion: null,
            downloadedBytes: null,
            totalBytes: null,
            canRemove: false,
            message: "Installing managed runtime.",
          };
        if (started.operationId) installSlot.operationId = started.operationId;
        installSlot.latest = started;
        return { install: started };
      } catch (error) {
        if (session.install === installSlot) {
          session.install = null;
        }
        await installSlot.unsubscribe().catch(() => undefined);
        await this.releaseSessionIfIdleUnlocked(session);
        throw error;
      }
    });
  }

  async cancelInstall(
    pinned: PinnedAccountContext,
    input: { readonly instanceId: string; readonly operationId: string },
  ): Promise<{ readonly cancelled: boolean }> {
    return this.serialize(async () => {
      const { bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const requestedOperationId = typeof input.operationId === "string" ? input.operationId.trim() : "";
      const session = this.session;
      if (
        !requestedOperationId ||
        !session ||
        !session.install ||
        session.loginId !== pinned.loginId ||
        session.ownerUserId !== pinned.userId ||
        session.bootToken !== bootToken ||
        session.install.instanceId !== instanceId ||
        session.install.operationId === null ||
        session.install.operationId !== requestedOperationId
      ) {
        return { cancelled: false };
      }
      assertCurrent(instanceId);
      const operationId = session.install.operationId;
      const install = session.install;
      session.install = null;
      await session.transport
        .call("provider.install.cancel", { instanceId, operationId })
        .catch(() => undefined);
      await install.unsubscribe().catch(() => undefined);
      await this.releaseSessionIfIdleUnlocked(session);
      return { cancelled: true };
    });
  }
}

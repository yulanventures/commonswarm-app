/**
 * Renderer-side EnvironmentTransportPort backed by `window.commonswarmDesktop` IPC bridge.
 *
 * Allows the exact Phase A React UI + WorkspaceController to run inside Electron Desktop
 * while keeping ALL access/refresh tokens exclusively inside the Electron main process.
 */
import type {
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  PinnedAccountContext,
  SubscriptionHandle,
  TransportCommandRequest,
  TransportReadRequest,
  WorkspaceSignalEvent,
} from "../../../packages/contracts/src/index.ts";
import type { CommonSwarmDesktopBridge } from "./preload.ts";

export class DesktopIpcTransportError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = code === "auth_expired" ? "CloudAuthExpiredError" : "DesktopIpcTransportError";
    this.code = code;
  }
}

const DEFAULT_DESKTOP_CAPABILITIES: EnvironmentCapabilities = Object.freeze({
  supportsCloudWorkspaces: true,
  supportsRealtimeSignals: true,
  supportsLocalWorktrees: false,
  supportsInlineDiffs: false,
  supportsTerminal: false,
  supportsAcpProviders: false,
});

export class DesktopIpcTransportAdapter implements EnvironmentTransportPort {
  private readonly bridge: CommonSwarmDesktopBridge;
  private capabilities: EnvironmentCapabilities = DEFAULT_DESKTOP_CAPABILITIES;

  constructor(bridge: CommonSwarmDesktopBridge) {
    this.bridge = bridge;
  }

  getCapabilities(): EnvironmentCapabilities {
    return this.capabilities;
  }

  async connect(pinned: PinnedAccountContext): Promise<void> {
    if (!pinned.isCurrent()) {
      throw new DesktopIpcTransportError("stale_context", "Pinned desktop context is no longer current.");
    }
    const res = await this.bridge.getCapabilities();
    if (!res.ok) {
      throw new DesktopIpcTransportError(res.error.code, res.error.message);
    }
    this.capabilities = res.data;
  }

  async disconnect(): Promise<void> {}

  async read<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportReadRequest,
  ): Promise<T> {
    const res = await this.bridge.read<T>({
      context: {
        loginId: pinned.loginId,
        workspaceId: pinned.workspaceId,
        viewGeneration: pinned.viewGeneration,
      },
      resource: request.resource,
      ...(request.workspaceId ? { workspaceId: request.workspaceId } : {}),
      ...(request.payload ? { payload: request.payload } : {}),
    });
    if (!res.ok) {
      throw new DesktopIpcTransportError(res.error.code, res.error.message);
    }
    return res.data;
  }

  async command<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportCommandRequest,
  ): Promise<T> {
    const res = await this.bridge.command<T>({
      context: {
        loginId: pinned.loginId,
        workspaceId: pinned.workspaceId,
        viewGeneration: pinned.viewGeneration,
      },
      commandId: request.commandId,
      workspaceId: request.workspaceId,
      ...(request.scope ? { scope: request.scope } : {}),
      command: request.command,
    });
    if (!res.ok) {
      throw new DesktopIpcTransportError(res.error.code, res.error.message);
    }
    return res.data;
  }

  async subscribeWorkspaceSignals(
    _pinned: PinnedAccountContext,
    _workspaceId: string,
    _handlers: {
      onSignal(event: WorkspaceSignalEvent): void;
      onDisconnect(reason: string): void;
      onAuthExpired(reason: string): void;
    },
  ): Promise<SubscriptionHandle> {
    // Phase A desktop relays signals via main-process push events; returns clean handle.
    return { unsubscribe() {} };
  }
}

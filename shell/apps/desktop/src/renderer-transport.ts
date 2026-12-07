/**
 * Renderer-side EnvironmentTransportPort backed by `window.commonswarmDesktop` IPC bridge.
 *
 * Allows the exact Phase A React UI + WorkspaceController to run inside Electron Desktop
 * while keeping ALL access/refresh tokens exclusively inside the Electron main process.
 */
import {
  CHAT_ATTACHMENT_MAX_BYTES,
  resolveSafeStorageUrl,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type PinnedAccountContext,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
  type TransportStorageDownloadRequest,
  type TransportStorageUploadRequest,
  type WorkspaceSignalEvent,
} from "../../../packages/contracts/src/index.ts";
import type { CommonSwarmDesktopBridge } from "./preload.ts";

export class DesktopIpcTransportError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly detail: string | null;

  constructor(
    code: string,
    message: string,
    options?: { readonly status?: number; readonly detail?: string | null },
  ) {
    super(message);
    this.name =
      code === "auth_expired"
        ? "CloudAuthExpiredError"
        : code === "request_timeout"
          ? "CloudRequestTimeoutError"
          : "DesktopIpcTransportError";
    this.code = code;
    if (typeof options?.status === "number" && Number.isSafeInteger(options.status)) {
      this.status = options.status;
    }
    this.detail =
      typeof options?.detail === "string" && options.detail.trim().length > 0
        ? options.detail.trim()
        : null;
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
      throw new DesktopIpcTransportError(res.error.code, res.error.message, {
        status: res.error.status,
        detail: res.error.detail,
      });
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
      throw new DesktopIpcTransportError(res.error.code, res.error.message, {
        status: res.error.status,
        detail: res.error.detail,
      });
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
      throw new DesktopIpcTransportError(res.error.code, res.error.message, {
        status: res.error.status,
        detail: res.error.detail,
      });
    }
    return res.data;
  }

  async uploadStorageBytes(
    pinned: PinnedAccountContext,
    request: TransportStorageUploadRequest,
  ): Promise<{ readonly ok: boolean; readonly status: number }> {
    if (!pinned.isCurrent(request.workspaceId)) {
      throw new DesktopIpcTransportError("stale_context", "Pinned desktop context is no longer current.", { status: 409 });
    }
    if (request.body.size > CHAT_ATTACHMENT_MAX_BYTES) {
      throw new DesktopIpcTransportError("file_too_large", "Attachment exceeds maximum allowed size (25 MB).", {
        status: 413,
      });
    }
    try {
      resolveSafeStorageUrl("https://storage.local", request.uploadPath);
    } catch {
      throw new DesktopIpcTransportError("unsafe_storage_path", "CommonSwarm did not return a safe upload path.", {
        status: 502,
      });
    }
    const bytes = new Uint8Array(await request.body.arrayBuffer());
    if (bytes.byteLength > CHAT_ATTACHMENT_MAX_BYTES) {
      throw new DesktopIpcTransportError("file_too_large", "Attachment exceeds maximum allowed size (25 MB).", {
        status: 413,
      });
    }
    if (!pinned.isCurrent(request.workspaceId)) {
      throw new DesktopIpcTransportError("stale_context", "Pinned desktop context changed before upload.", { status: 409 });
    }
    const res = await this.bridge.uploadStorage({
      context: {
        loginId: pinned.loginId,
        workspaceId: pinned.workspaceId,
        viewGeneration: pinned.viewGeneration,
      },
      workspaceId: request.workspaceId,
      uploadPath: request.uploadPath,
      contentType: request.contentType,
      bytes,
    });
    if (!res.ok) {
      throw new DesktopIpcTransportError(res.error.code, res.error.message, {
        status: res.error.status,
        detail: res.error.detail,
      });
    }
    return { ok: Boolean(res.data.ok), status: Number(res.data.status) };
  }

  async downloadStorageBytes(
    pinned: PinnedAccountContext,
    request: TransportStorageDownloadRequest,
  ): Promise<Blob> {
    if (!pinned.isCurrent(request.workspaceId)) {
      throw new DesktopIpcTransportError("stale_context", "Pinned desktop context is no longer current.", { status: 409 });
    }
    try {
      resolveSafeStorageUrl("https://storage.local", request.downloadPath);
    } catch {
      throw new DesktopIpcTransportError("unsafe_storage_path", "CommonSwarm did not return a safe download path.", {
        status: 502,
      });
    }
    const maxBytes =
      typeof request.maxBytes === "number" && Number.isSafeInteger(request.maxBytes) && request.maxBytes > 0
        ? Math.min(request.maxBytes, CHAT_ATTACHMENT_MAX_BYTES)
        : CHAT_ATTACHMENT_MAX_BYTES;
    const res = await this.bridge.downloadStorage({
      context: {
        loginId: pinned.loginId,
        workspaceId: pinned.workspaceId,
        viewGeneration: pinned.viewGeneration,
      },
      workspaceId: request.workspaceId,
      downloadPath: request.downloadPath,
      maxBytes,
    });
    if (!res.ok) {
      throw new DesktopIpcTransportError(res.error.code, res.error.message, {
        status: res.error.status,
        detail: res.error.detail,
      });
    }
    const raw = res.data.bytes;
    const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw as ArrayBuffer);
    if (bytes.byteLength > maxBytes) {
      throw new DesktopIpcTransportError("file_too_large", "Attachment exceeds maximum allowed size.", { status: 413 });
    }
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    return new Blob([copy], { type: res.data.contentType || "" });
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

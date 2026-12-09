import type { DesktopUpdateState as StockUpdateState } from "../../../../packages/upstream-orchestration/src/generated/contracts/ipc.ts";
import * as channel from "../../upstream/src/ipc/channels.ts";
import { createInitialDesktopUpdateState } from "../../upstream/src/updates/updateMachine.ts";
import { DESKTOP_IPC_CHANNELS, type DesktopIpcChannel } from "../constants.ts";
import type { DesktopIpcResult } from "../desktop-host.ts";
import type { DesktopUpdateActionResult, DesktopUpdateState } from "../desktop-update-machine.ts";
import type { DesktopUpdateCheckResult } from "../desktop-updates.ts";
import { assertShellIpcSender, assertStrictPayloadObject, DesktopIpcSecurityError, type IpcEventLike, type IpcFrameLike } from "../ipc-guard.ts";

export const STOCK_UPDATE_EVENT = channel.UPDATE_STATE_CHANNEL;
export const STOCK_FULLSCREEN_EVENT = channel.WINDOW_FULLSCREEN_STATE_CHANNEL;

function arch(value: string): "arm64" | "x64" | "other" {
  return value === "arm64" || value === "x64" ? value : "other";
}

export function stockUpdateState(state: DesktopUpdateState): StockUpdateState {
  return {
    ...createInitialDesktopUpdateState(state.currentVersion, {
      appArch: arch(state.appArch),
      hostArch: arch(state.hostArch),
      runningUnderArm64Translation: state.runningUnderArm64Translation,
    }, "latest"),
    enabled: state.enabled,
    status: state.status,
    availableVersion: state.availableVersion,
    downloadedVersion: state.downloadedVersion,
    downloadPercent: state.downloadPercent,
    checkedAt: state.checkedAt,
    message: state.message,
    errorContext: state.errorContext,
    canRetry: state.canRetry,
    ...(state.notAppliedVersion ? { notAppliedVersion: state.notAppliedVersion } : {}),
  };
}

function noPayload(payload: unknown): void {
  if (payload !== undefined) throw new DesktopIpcSecurityError("invalid_payload", "Unexpected Desktop bridge payload.");
}

export function registerStockDesktopBridge(options: {
  handle(channel: string, handler: (event: IpcEventLike, ...args: unknown[]) => Promise<unknown>): void;
  getShell: () => { readonly mainFrame: IpcFrameLike } | null;
  origins: ReadonlySet<string>;
  dispatch: (channel: DesktopIpcChannel, event: IpcEventLike, payload?: unknown) => Promise<DesktopIpcResult>;
  getUpdateState: () => DesktopUpdateState;
  revealWindow: () => void;
  pickFolder: () => Promise<string | null>;
}): void {
  const register = (
    name: string,
    handler: (event: IpcEventLike, payload: unknown, secondary: unknown) => Promise<unknown>,
    args = 1,
  ) => options.handle(name, async (event, ...payload) => {
    assertShellIpcSender(event, options.getShell(), options.origins);
    if (payload.length > args) throw new DesktopIpcSecurityError("invalid_payload", "Unexpected Desktop bridge arguments.");
    return handler(event, payload[0], payload[1]);
  });

  const dispatch = async (name: DesktopIpcChannel, event: IpcEventLike, payload?: unknown): Promise<unknown> => {
    const result = await options.dispatch(name, event, payload);
    if (!result.ok) throw new DesktopIpcSecurityError(result.error.code, result.error.message, result.error.status);
    return result.data;
  };

  register(channel.REVEAL_WINDOW_CHANNEL, async () => options.revealWindow(), 0);
  register(channel.PICK_FOLDER_CHANNEL, async (_event, payload) => {
    if (payload !== undefined) {
      const input = assertStrictPayloadObject(payload, new Set(["initialPath", "targetEnvironmentId"]), "desktop:pick-folder");
      if ((input.initialPath !== undefined && input.initialPath !== null &&
          (typeof input.initialPath !== "string" || input.initialPath.length > 4096)) ||
          (input.targetEnvironmentId !== undefined && (typeof input.targetEnvironmentId !== "string" || input.targetEnvironmentId.length > 128))) {
        throw new DesktopIpcSecurityError("invalid_payload", "Invalid folder picker options.");
      }
      if (input.targetEnvironmentId !== undefined) return null;
    }
    return options.pickFolder();
  });
  register(channel.OPEN_EXTERNAL_CHANNEL, async (event, payload) => {
    await dispatch(DESKTOP_IPC_CHANNELS.SHELL_OPEN_EXTERNAL, event, { url: payload });
    return true;
  });
  register(channel.UPDATE_GET_STATE_CHANNEL, async (event) => {
    const state = await dispatch(DESKTOP_IPC_CHANNELS.APP_GET_UPDATE_STATE, event) as DesktopUpdateState;
    return stockUpdateState(state);
  }, 0);
  register(channel.UPDATE_CHECK_CHANNEL, async (event) => {
    const result = await dispatch(DESKTOP_IPC_CHANNELS.APP_CHECK_UPDATES, event) as DesktopUpdateCheckResult;
    return { checked: result.status !== "error", state: stockUpdateState(options.getUpdateState()) };
  }, 0);
  register(channel.UPDATE_SET_CHANNEL_CHANNEL, async (_event, track, minimumVersion) => {
    if (track !== "latest" || minimumVersion !== undefined) {
      throw new DesktopIpcSecurityError("invalid_payload", "Only the stable CommonSwarm release channel is available.");
    }
    return stockUpdateState(options.getUpdateState());
  }, 2);
  const action = (method: typeof DESKTOP_IPC_CHANNELS.APP_DOWNLOAD_UPDATE | typeof DESKTOP_IPC_CHANNELS.APP_INSTALL_UPDATE) =>
    async (event: IpcEventLike, expectedVersion: unknown) => {
      if (method === DESKTOP_IPC_CHANNELS.APP_DOWNLOAD_UPDATE) noPayload(expectedVersion);
      const payload = expectedVersion === undefined ? undefined : { expectedVersion };
      const result = await dispatch(method, event, payload) as DesktopUpdateActionResult;
      return { ...result, state: stockUpdateState(result.state) };
    };
  register(channel.UPDATE_DOWNLOAD_CHANNEL, action(DESKTOP_IPC_CHANNELS.APP_DOWNLOAD_UPDATE), 0);
  register(channel.UPDATE_INSTALL_CHANNEL, action(DESKTOP_IPC_CHANNELS.APP_INSTALL_UPDATE));
}

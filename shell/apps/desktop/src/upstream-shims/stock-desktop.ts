import type { DesktopUpdateState as StockUpdateState } from "../../../../packages/upstream-orchestration/src/generated/contracts/ipc.ts";
import * as channel from "../../upstream/src/ipc/channels.ts";
import { DesktopCliCommandManager, type DesktopCliCommandPort } from "../cli-command.ts";
import { CANCEL_UPDATE_WAIT, DESKTOP_IPC_CHANNELS, type DesktopIpcChannel } from "../constants.ts";
import { parseContextMenuRequest, type DesktopContextMenuRequest } from "../context-menu.ts";
import type { DesktopHost, DesktopIpcResult } from "../desktop-host.ts";
import type { DesktopUpdateActionResult, DesktopUpdateState } from "../desktop-updates.ts";
import { parseSemver } from "../desktop-updates.ts";
import { assertShellIpcSender, assertStrictPayloadObject, DesktopIpcSecurityError, sanitizeIpcError, stripSecretsFromIpcResponse, type IpcEventLike, type IpcFrameLike } from "../ipc-guard.ts";

export const STOCK_UPDATE_EVENT = channel.UPDATE_STATE_CHANNEL;
export const STOCK_FULLSCREEN_EVENT = channel.WINDOW_FULLSCREEN_STATE_CHANNEL;

export function stockUpdateState({
  nativeUpdaterSupported: _nativeUpdaterSupported,
  canAutoInstall: _canAutoInstall,
  releaseTag: _releaseTag,
  releaseUrl: _releaseUrl,
  downloadUrl: _downloadUrl,
  assetName: _assetName,
  zipAssetName: _zipAssetName,
  ...state
}: DesktopUpdateState): StockUpdateState {
  return stripSecretsFromIpcResponse(state);
}

export function registerStockDesktopBridge(options: {
  handle(channel: string, handler: (event: IpcEventLike, ...args: unknown[]) => Promise<unknown>): void;
  getShell: () => { readonly mainFrame: IpcFrameLike } | null;
  origins: ReadonlySet<string>;
  dispatch: (channel: DesktopIpcChannel, event: IpcEventLike, payload?: unknown) => Promise<DesktopIpcResult>;
  cancelUpdate: () => boolean;
  updater: Pick<DesktopHost, "getUpdateState" | "checkForUpdates" | "downloadUpdate" | "installUpdate">;
  cliCommand?: DesktopCliCommandPort;
  revealWindow: () => void;
  pickFolder: () => Promise<string | null>;
  /** Draw a system context menu and answer with the picked id. Absent: every menu answers null. */
  showContextMenu?: (request: DesktopContextMenuRequest) => Promise<string | null>;
}): void {
  const register = (
    name: string,
    handler: (event: IpcEventLike, payload: unknown, secondary: unknown) => Promise<unknown>,
    args = 1,
  ) => options.handle(name, async (event, ...payload) => {
    assertShellIpcSender(event, options.getShell(), options.origins);
    if (payload.length > args) throw new DesktopIpcSecurityError("invalid_payload", "Unexpected Desktop bridge arguments.");
    try {
      return await handler(event, payload[0], payload[1]);
    } catch (error) {
      const safe = sanitizeIpcError(error instanceof DesktopIpcSecurityError
        ? error
        : new DesktopIpcSecurityError("ipc_error", "Desktop operation failed."));
      throw new DesktopIpcSecurityError(safe.code, safe.message, safe.status);
    }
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
  // The renderer decides what a picked item means; this only draws the menu it described.
  register(channel.CONTEXT_MENU_CHANNEL, async (_event, payload) => {
    const request = parseContextMenuRequest(payload);
    return (await options.showContextMenu?.(request)) ?? null;
  });
  register(channel.OPEN_EXTERNAL_CHANNEL, async (event, payload) => {
    await dispatch(DESKTOP_IPC_CHANNELS.SHELL_OPEN_EXTERNAL, event, { url: payload });
    return true;
  });
  const { updater } = options;
  register(channel.UPDATE_GET_STATE_CHANNEL, async () => stockUpdateState(updater.getUpdateState()), 0);
  register(channel.UPDATE_CHECK_CHANNEL, async () => {
    if (!updater.getUpdateState().enabled) return { checked: false, state: stockUpdateState(updater.getUpdateState()) };
    const result = await updater.checkForUpdates();
    return { checked: result.status !== "error", state: stockUpdateState(updater.getUpdateState()) };
  }, 0);
  register(channel.UPDATE_SET_CHANNEL_CHANNEL, async (_event, track, minimumVersion) => {
    if (track !== "latest" || minimumVersion !== undefined) {
      throw new DesktopIpcSecurityError("invalid_payload", "Only the stable CommonSwarm release channel is available.");
    }
    return stockUpdateState(updater.getUpdateState());
  }, 2);
  const actionResult = ({ state, ...result }: DesktopUpdateActionResult) => ({
    ...result,
    state: stockUpdateState(state),
  });
  register(CANCEL_UPDATE_WAIT, async () => options.cancelUpdate(), 0);
  register(channel.UPDATE_DOWNLOAD_CHANNEL, async () => actionResult(await updater.downloadUpdate()), 0);
  register(channel.UPDATE_INSTALL_CHANNEL, async (_event, version) => {
    if (version !== undefined && (typeof version !== "string" || !parseSemver(version))) {
      throw new DesktopIpcSecurityError("invalid_update_version", "Expected a valid update version.");
    }
    return actionResult(await updater.installUpdate(version?.trim()));
  });
  const cliCommand = options.cliCommand ?? new DesktopCliCommandManager();
  register(channel.CLI_COMMAND_GET_STATE_CHANNEL, async () => stripSecretsFromIpcResponse(await cliCommand.getState()), 0);
  register(channel.CLI_COMMAND_INSTALL_CHANNEL, async () => stripSecretsFromIpcResponse(await cliCommand.install()), 0);
  register(channel.CLI_COMMAND_UNINSTALL_CHANNEL, async () => stripSecretsFromIpcResponse(await cliCommand.uninstall()), 0);
  register(channel.CLI_COMMAND_ADD_TO_PATH_CHANNEL, async () => stripSecretsFromIpcResponse(await cliCommand.addToPath()), 0);
}

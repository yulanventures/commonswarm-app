/**
 * Minimal sandboxed Electron preload bridge (`contextIsolation: true`, `sandbox: true`,
 * `nodeIntegration: false`).
 *
 * Exposes ONLY narrow typed IPC methods on `window.commonswarmDesktop` — NEVER exposes
 * raw `ipcRenderer`, Node APIs, or credential material.
 */
import type {
  EnvironmentCapabilities,
  ShellAuthProvider,
  ShellSignInPurpose,
} from "../../../packages/contracts/src/index.ts";
import { DESKTOP_EVENT_CHANNELS, DESKTOP_IPC_CHANNELS } from "./constants.ts";
import type { DesktopAuthStateSnapshot, DesktopIpcResult } from "./desktop-host.ts";
import type { DesktopAuthoritativeClaim } from "./ipc-guard.ts";
import type { DesktopUiPrefs } from "./safe-storage.ts";

export interface ElectronPreloadBindings {
  contextBridge: {
    exposeInMainWorld(apiKey: string, api: unknown): void;
  };
  ipcRenderer: {
    invoke(channel: string, payload?: unknown): Promise<unknown>;
    on(channel: string, listener: (_event: unknown, data: unknown) => void): void;
    removeListener(channel: string, listener: (_event: unknown, data: unknown) => void): void;
  };
}

export interface CommonSwarmDesktopBridge {
  getAuthState(): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  beginOAuthSignIn(input: {
    provider: ShellAuthProvider;
    purpose: ShellSignInPurpose;
  }): Promise<DesktopIpcResult<{ started: boolean; callbackMode: string }>>;
  switchAccount(input: {
    context: DesktopAuthoritativeClaim;
    targetLoginId: string;
  }): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  signOut(input: {
    context: DesktopAuthoritativeClaim;
    targetLoginId?: string;
  }): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  signOutAll(input?: {
    context?: DesktopAuthoritativeClaim;
  }): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  setActiveWorkspace(input: {
    context: DesktopAuthoritativeClaim;
    workspaceId: string | null;
  }): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  getCapabilities(): Promise<DesktopIpcResult<EnvironmentCapabilities>>;
  read<T = Record<string, unknown>>(input: {
    context: DesktopAuthoritativeClaim;
    resource: string;
    workspaceId?: string;
    payload?: Readonly<Record<string, unknown>>;
  }): Promise<DesktopIpcResult<T>>;
  command<T = Record<string, unknown>>(input: {
    context: DesktopAuthoritativeClaim;
    commandId: string;
    workspaceId: string;
    scope?: "workspace" | "account";
    command: Readonly<Record<string, unknown>>;
  }): Promise<DesktopIpcResult<T>>;
  getPrefs(): Promise<DesktopIpcResult<DesktopUiPrefs>>;
  setPrefs(patch: Partial<DesktopUiPrefs>): Promise<DesktopIpcResult<DesktopUiPrefs>>;
  openExternal(url: string): Promise<DesktopIpcResult<{ opened: boolean }>>;
  onStateChanged(listener: (snapshot: DesktopAuthStateSnapshot) => void): () => void;
}

export function createDesktopPreloadApi(ipcRenderer: ElectronPreloadBindings["ipcRenderer"]): CommonSwarmDesktopBridge {
  const api: CommonSwarmDesktopBridge = {
    getAuthState: () => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.AUTH_GET_STATE) as Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>,
    beginOAuthSignIn: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH, input) as Promise<DesktopIpcResult<{ started: boolean; callbackMode: string }>>,
    switchAccount: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.AUTH_SWITCH_ACCOUNT, input) as Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>,
    signOut: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT, input) as Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>,
    signOutAll: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT_ALL, input) as Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>,
    setActiveWorkspace: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, input) as Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>,
    getCapabilities: () =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.TRANSPORT_CAPABILITIES) as Promise<DesktopIpcResult<EnvironmentCapabilities>>,
    read: <T = Record<string, unknown>>(input: {
      context: DesktopAuthoritativeClaim;
      resource: string;
      workspaceId?: string;
      payload?: Readonly<Record<string, unknown>>;
    }) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.TRANSPORT_READ, input) as Promise<DesktopIpcResult<T>>,
    command: <T = Record<string, unknown>>(input: {
      context: DesktopAuthoritativeClaim;
      commandId: string;
      workspaceId: string;
      scope?: "workspace" | "account";
      command: Readonly<Record<string, unknown>>;
    }) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.TRANSPORT_COMMAND, input) as Promise<DesktopIpcResult<T>>,
    getPrefs: () => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PREFS_GET) as Promise<DesktopIpcResult<DesktopUiPrefs>>,
    setPrefs: (patch) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PREFS_SET, patch) as Promise<DesktopIpcResult<DesktopUiPrefs>>,
    openExternal: (url) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.SHELL_OPEN_EXTERNAL, { url }) as Promise<DesktopIpcResult<{ opened: boolean }>>,
    onStateChanged: (listener) => {
      const wrapped = (_event: unknown, data: unknown) => {
        listener(data as DesktopAuthStateSnapshot);
      };
      ipcRenderer.on(DESKTOP_EVENT_CHANNELS.STATE_CHANGED, wrapped);
      return () => ipcRenderer.removeListener(DESKTOP_EVENT_CHANNELS.STATE_CHANGED, wrapped);
    },
  };
  return Object.freeze(api);
}

export function exposeDesktopPreloadBridge(electron: ElectronPreloadBindings): void {
  electron.contextBridge.exposeInMainWorld("commonswarmDesktop", createDesktopPreloadApi(electron.ipcRenderer));
}

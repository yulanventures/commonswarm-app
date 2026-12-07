/**
 * Minimal structural type shim matching `expo-network` for verbatim mirrored
 * `apps/mobile/src/connection/network-state.ts` without adding a native package dependency.
 */
export type NetworkStateType =
  | "NONE"
  | "UNKNOWN"
  | "CELLULAR"
  | "WIFI"
  | "BLUETOOTH"
  | "ETHERNET"
  | "WIMAX"
  | "VPN"
  | "OTHER";

export interface NetworkState {
  readonly type?: NetworkStateType;
  readonly isConnected?: boolean;
  readonly isInternetReachable?: boolean;
}

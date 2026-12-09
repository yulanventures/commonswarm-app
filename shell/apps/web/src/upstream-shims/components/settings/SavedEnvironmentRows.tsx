export function SavedBackendListRow(_props: Record<string, unknown> = {}) { return null; }
export function LocalEnvironmentMcpUrlRow(_props: Record<string, unknown> = {}) { return null; }
export function CloudLinkRow(_props: Record<string, unknown> = {}) { return null; }
export function CloudRemoteEnvironmentRows(_props: Record<string, unknown> = {}) { return null; }
export interface ConnectDeviceApprovalControl {
  readonly open: () => void;
  readonly disabled?: boolean;
}
export function savedBackendStatus(..._args: unknown[]) { return "disconnected" as const; }

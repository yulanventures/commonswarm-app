/**
 * Deterministic Desktop app auto-update state machine for CommonSwarm Desktop.
 *
 * Adapted from the MIT-licensed desktop update state machine in the pinned upstream
 * repository (see `shell/THIRD_PARTY_NOTICES.md`). Pure, zero-dependency reducers
 * shared across main-process lifecycle transitions and unit proofs.
 */

export type DesktopUpdateStatus =
  | "disabled"
  | "idle"
  | "checking"
  | "up-to-date"
  | "available"
  | "downloading"
  | "downloaded"
  | "error";

export type DesktopUpdateErrorContext = "check" | "download" | "install" | null;

export interface DesktopUpdateRuntimeInfo {
  readonly hostArch: string;
  readonly appArch: string;
  readonly runningUnderArm64Translation: boolean;
}

export interface DesktopUpdateState {
  readonly enabled: boolean;
  readonly nativeUpdaterSupported: boolean;
  readonly canAutoInstall: boolean;
  readonly status: DesktopUpdateStatus;
  readonly currentVersion: string;
  readonly hostArch: string;
  readonly appArch: string;
  readonly runningUnderArm64Translation: boolean;
  readonly availableVersion: string | null;
  readonly downloadedVersion: string | null;
  readonly notAppliedVersion: string | null;
  readonly downloadPercent: number | null;
  readonly checkedAt: string | null;
  readonly message: string | null;
  readonly errorContext: DesktopUpdateErrorContext;
  readonly canRetry: boolean;
  readonly releaseTag: string | null;
  readonly releaseUrl: string;
  readonly downloadUrl: string;
  readonly assetName: string | null;
  readonly zipAssetName: string | null;
}

export interface DesktopUpdateActionResult {
  readonly accepted: boolean;
  readonly completed: boolean;
  readonly state: DesktopUpdateState;
}

export interface DesktopUpdateOfferMetadata {
  readonly version: string;
  readonly releaseTag: string | null;
  readonly releaseUrl: string;
  readonly downloadUrl: string;
  readonly assetName: string | null;
  readonly zipAssetName: string | null;
  readonly canAutoInstall: boolean;
  readonly message?: string | null;
}

export interface DesktopUpdateInstallRecord {
  readonly fromVersion: string;
  readonly targetVersion: string;
}

export function createInitialDesktopUpdateState(options: {
  readonly currentVersion: string;
  readonly runtimeInfo: DesktopUpdateRuntimeInfo;
  readonly enabled: boolean;
  readonly nativeUpdaterSupported: boolean;
  readonly releaseUrl: string;
  readonly downloadUrl: string;
  readonly disabledReason?: string | null;
  readonly notAppliedVersion?: string | null;
}): DesktopUpdateState {
  const enabled = options.enabled;
  return Object.freeze({
    enabled,
    nativeUpdaterSupported: options.nativeUpdaterSupported,
    canAutoInstall: false,
    status: enabled ? "idle" : "disabled",
    currentVersion: options.currentVersion,
    hostArch: options.runtimeInfo.hostArch,
    appArch: options.runtimeInfo.appArch,
    runningUnderArm64Translation: options.runtimeInfo.runningUnderArm64Translation,
    availableVersion: null,
    downloadedVersion: null,
    notAppliedVersion: options.notAppliedVersion ?? null,
    downloadPercent: null,
    checkedAt: null,
    message: enabled ? null : (options.disabledReason ?? "Automatic updates are unavailable in this build."),
    errorContext: null,
    canRetry: false,
    releaseTag: null,
    releaseUrl: options.releaseUrl,
    downloadUrl: options.downloadUrl,
    assetName: null,
    zipAssetName: null,
  });
}

export function reduceDesktopUpdateStateOnCheckStart(
  state: DesktopUpdateState,
  checkedAt: string,
): DesktopUpdateState {
  const hasDownloadedUpdate = state.downloadedVersion !== null;
  return Object.freeze({
    ...state,
    status: "checking",
    checkedAt,
    message: null,
    downloadPercent: hasDownloadedUpdate ? 100 : null,
    errorContext: null,
    canRetry: false,
  });
}

export function reduceDesktopUpdateStateOnCheckFailure(
  state: DesktopUpdateState,
  message: string,
  checkedAt: string,
): DesktopUpdateState {
  if (state.downloadedVersion !== null) {
    return Object.freeze({
      ...state,
      status: "downloaded",
      message: null,
      checkedAt,
      downloadPercent: 100,
      errorContext: null,
      canRetry: true,
    });
  }
  return Object.freeze({
    ...state,
    status: "error",
    message,
    checkedAt,
    downloadPercent: null,
    errorContext: "check",
    canRetry: true,
  });
}

export function reduceDesktopUpdateStateOnUpdateAvailable(
  state: DesktopUpdateState,
  offer: DesktopUpdateOfferMetadata,
  checkedAt: string,
): DesktopUpdateState {
  const isDownloadedVersion = state.downloadedVersion === offer.version;
  return Object.freeze({
    ...state,
    status: isDownloadedVersion ? "downloaded" : "available",
    availableVersion: offer.version,
    downloadedVersion: isDownloadedVersion ? offer.version : null,
    canAutoInstall: offer.canAutoInstall,
    downloadPercent: isDownloadedVersion ? 100 : null,
    checkedAt,
    message: isDownloadedVersion ? null : (offer.message ?? null),
    errorContext: null,
    canRetry: isDownloadedVersion,
    releaseTag: offer.releaseTag,
    releaseUrl: offer.releaseUrl,
    downloadUrl: offer.downloadUrl,
    assetName: offer.assetName,
    zipAssetName: offer.zipAssetName,
  });
}

export function reduceDesktopUpdateStateOnNoUpdate(
  state: DesktopUpdateState,
  checkedAt: string,
  metadata?: {
    readonly releaseTag?: string | null;
    readonly releaseUrl?: string;
    readonly downloadUrl?: string;
    readonly assetName?: string | null;
  },
): DesktopUpdateState {
  if (state.downloadedVersion !== null) {
    return Object.freeze({
      ...state,
      status: "downloaded",
      availableVersion: state.downloadedVersion,
      downloadPercent: 100,
      checkedAt,
      message: null,
      errorContext: null,
      canRetry: true,
    });
  }
  return Object.freeze({
    ...state,
    status: "up-to-date",
    availableVersion: null,
    downloadedVersion: null,
    canAutoInstall: false,
    downloadPercent: null,
    checkedAt,
    message: null,
    errorContext: null,
    canRetry: false,
    releaseTag: metadata?.releaseTag ?? state.releaseTag,
    releaseUrl: metadata?.releaseUrl ?? state.releaseUrl,
    downloadUrl: metadata?.downloadUrl ?? state.downloadUrl,
    assetName: metadata?.assetName ?? null,
    zipAssetName: null,
  });
}

export function reduceDesktopUpdateStateOnDownloadStart(
  state: DesktopUpdateState,
): DesktopUpdateState {
  return Object.freeze({
    ...state,
    status: "downloading",
    downloadPercent: 0,
    message: null,
    errorContext: null,
    canRetry: false,
  });
}

export function reduceDesktopUpdateStateOnDownloadProgress(
  state: DesktopUpdateState,
  percent: number,
): DesktopUpdateState {
  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  return Object.freeze({
    ...state,
    status: "downloading",
    downloadPercent: clamped,
    message: null,
    errorContext: null,
    canRetry: false,
  });
}

export function reduceDesktopUpdateStateOnDownloadFailure(
  state: DesktopUpdateState,
  message: string,
  options?: { readonly requiresManualDownload?: boolean },
): DesktopUpdateState {
  const requiresManualDownload = options?.requiresManualDownload === true;
  return Object.freeze({
    ...state,
    status: state.availableVersion ? "available" : "error",
    canAutoInstall: requiresManualDownload ? false : state.canAutoInstall,
    message,
    downloadPercent: null,
    errorContext: "download",
    canRetry: requiresManualDownload ? false : state.availableVersion !== null,
  });
}

export function reduceDesktopUpdateStateOnDownloadComplete(
  state: DesktopUpdateState,
  version: string,
): DesktopUpdateState {
  return Object.freeze({
    ...state,
    status: "downloaded",
    availableVersion: version,
    downloadedVersion: version,
    downloadPercent: 100,
    message: null,
    errorContext: null,
    canRetry: true,
  });
}

export function reduceDesktopUpdateStateOnDownloadLost(
  state: DesktopUpdateState,
): DesktopUpdateState {
  if (state.downloadedVersion === null) return state;
  return Object.freeze({
    ...state,
    status: "available",
    availableVersion: state.downloadedVersion,
    downloadedVersion: null,
    downloadPercent: null,
    message: null,
    errorContext: null,
    canRetry: false,
  });
}

export function reduceDesktopUpdateStateOnInstallFailure(
  state: DesktopUpdateState,
  message: string,
  options?: { readonly requiresManualDownload?: boolean },
): DesktopUpdateState {
  const requiresManualDownload = options?.requiresManualDownload === true;
  if (requiresManualDownload) {
    return Object.freeze({
      ...state,
      status: state.availableVersion ? "available" : "error",
      downloadedVersion: null,
      canAutoInstall: false,
      downloadPercent: null,
      message,
      errorContext: "install",
      canRetry: false,
    });
  }
  return Object.freeze({
    ...state,
    status: "downloaded",
    message,
    errorContext: "install",
    canRetry: true,
  });
}

export function resolveNotAppliedInstallVersion(
  record: DesktopUpdateInstallRecord,
  appVersion: string,
): string | null {
  return record.fromVersion === appVersion && record.targetVersion !== appVersion
    ? record.targetVersion
    : null;
}

export function shouldBroadcastDownloadProgress(
  currentState: DesktopUpdateState,
  nextPercent: number,
): boolean {
  const clamped = Math.max(0, Math.min(100, Math.round(nextPercent)));
  if (currentState.status !== "downloading") {
    return true;
  }
  const currentPercent = currentState.downloadPercent;
  if (currentPercent === null) {
    return true;
  }
  const previousStep = Math.floor(currentPercent / 10);
  const nextStep = Math.floor(clamped / 10);
  return nextStep !== previousStep || clamped === 100;
}

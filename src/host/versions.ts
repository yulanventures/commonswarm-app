import { CLI_BUILD_VERSION } from "../cloud/client-build.js";
import { HOST_PROTOCOL_RANGE, type HostVersions } from "./version-contract.js";

// Desktop's client-build stamp identifies the app. The broker and main process
// also need the version of the CommonSwarm package compiled into both bundles.
declare const __CS_BUNDLED_CLI_VERSION__: string;
const cli = typeof __CS_BUNDLED_CLI_VERSION__ === "string" ? __CS_BUNDLED_CLI_VERSION__ : CLI_BUILD_VERSION;

export interface HostBuild {
  readonly app?: string;
  readonly artifactSha256?: string;
  readonly pinnedCommit?: string;
  readonly providerOverlaySha256?: string;
}

function version(value: unknown): string {
  return typeof value === "string" && value.length <= 64 && /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/.test(value)
    ? value : "";
}

function digest(value: unknown): string {
  return typeof value === "string" && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(value) ? value : "";
}

export function captureHostVersions(build: HostBuild = {}): HostVersions {
  return Object.freeze({
    app: version(build.app ?? cli),
    helper: "none",
    node: process.versions.node,
    cli: version(cli),
    ...HOST_PROTOCOL_RANGE,
    engineArtifactHash: digest(build.artifactSha256),
    enginePin: digest(build.pinnedCommit),
    overlayDigest: digest(build.providerOverlaySha256),
  });
}

// The owner reply crosses another trust boundary on the way to the renderer.
// Copy only version fields. Empty strings are valid evidence of unknown values.
export function parseHostVersions(value: unknown): HostVersions | null {
  if (!value || typeof value !== "object") return null;
  const v = value as HostVersions;
  if (!Number.isSafeInteger(v.protocolMin) || !Number.isSafeInteger(v.protocolMax) ||
      (v.helper !== "none" && version(v.helper) !== v.helper) ||
      ![v.app, v.node, v.cli].every(s => version(s) === s) ||
      ![v.engineArtifactHash, v.enginePin, v.overlayDigest].every(s => digest(s) === s)) return null;
  return Object.freeze({
    app: v.app, helper: v.helper, node: v.node, cli: v.cli,
    protocolMin: v.protocolMin, protocolMax: v.protocolMax,
    engineArtifactHash: v.engineArtifactHash, enginePin: v.enginePin, overlayDigest: v.overlayDigest,
  });
}

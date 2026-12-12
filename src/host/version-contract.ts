const protocol = 2;
export const HOST_PROTOCOL_RANGE = Object.freeze({ protocolMin: protocol, protocolMax: protocol });

/** True when an engine's orchestration protocol version is inside the host's supported range. */
export function speaksHostProtocol(version: unknown): boolean {
  return typeof version === "number" && Number.isSafeInteger(version) &&
    version >= HOST_PROTOCOL_RANGE.protocolMin && version <= HOST_PROTOCOL_RANGE.protocolMax;
}

export interface HostVersions {
  readonly app: string;
  readonly helper: string;
  readonly node: string;
  readonly cli: string;
  readonly protocolMin: number;
  readonly protocolMax: number;
  readonly engineArtifactHash: string;
  readonly enginePin: string;
  readonly overlayDigest: string;
}

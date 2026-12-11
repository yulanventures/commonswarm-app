import { SHELL_OPEN_SOURCE_ATTRIBUTION } from "../../../../../packages/contracts/src/attribution.ts";

export interface ThirdPartyLicenseEntry {
  readonly name: string;
  readonly version: string;
  readonly license: string;
  readonly repository?: string;
  readonly text?: string;
}

export const thirdPartyLicenses: readonly ThirdPartyLicenseEntry[] = [
  {
    name: "CommonSwarm Upstream Attribution",
    version: SHELL_OPEN_SOURCE_ATTRIBUTION.upstreamPinnedCommit.slice(0, 12),
    license: SHELL_OPEN_SOURCE_ATTRIBUTION.upstreamLicense,
    text: SHELL_OPEN_SOURCE_ATTRIBUTION.statement,
  },
];

export default thirdPartyLicenses;

/**
 * Wrapper shim for upstream `apps/mobile/src/lib/modelOptions.ts`.
 * Re-exports the full byte-identical stock implementation via `~upstream/lib/modelOptions`
 * while preserving explicit structural types for generated orchestration modules.
 */
import type {
  ModelCapabilities,
  ModelSelection,
  RuntimeMode,
  ServerConfig,
} from "../../../../../packages/upstream-orchestration/src/generated/contracts/index.ts";

export * from "~upstream/lib/modelOptions";

export type ProviderUpdateRequired = Pick<
  ServerConfig["providers"][number],
  "driver" | "updateRequiredModels" | "versionAdvisory"
>;

export type ModelOption = {
  readonly key: string;
  readonly slug: string;
  readonly label: string;
  readonly shortName?: string;
  readonly subtitle: string;
  readonly providerKey: string;
  readonly providerLabel: string;
  readonly providerDriver: string;
  readonly supportedRuntimeModes?: ReadonlyArray<RuntimeMode>;
  readonly providerIconUrl?: string | undefined;
  readonly providerBadge?: {
    readonly displayName: string;
    readonly accentColor?: string;
    readonly showBadge: boolean;
  };
  readonly isDefault: boolean;
  readonly isLegacy: boolean;
  readonly isUnavailable?: boolean;
  readonly isHidden?: boolean;
  readonly canHide?: boolean;
  readonly capabilities: ModelCapabilities | null;
  readonly selection: ModelSelection;
  readonly providerUpdateRequired?: ProviderUpdateRequired;
  readonly providerSubProviders?: ServerConfig["providers"][number]["subProviders"];
};

export type ProviderGroup = {
  readonly providerKey: string;
  readonly providerLabel: string;
  readonly models: ReadonlyArray<ModelOption>;
  readonly updateRequired?: ProviderUpdateRequired;
  readonly subProviders?: ModelOption["providerSubProviders"];
};

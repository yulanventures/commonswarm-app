export interface ProjectProvider {
  readonly instanceId: string;
  readonly driver: string;
  readonly installed: boolean;
  readonly models?: readonly { slug: string; name: string; isCustom: boolean; isDefault?: boolean }[];
  readonly status: "ready" | "warning" | "error" | "disabled";
  readonly checkedAt: string;
  readonly authStatus: "authenticated" | "unauthenticated" | "unknown";
  readonly machine: {
    readonly customExecutable: boolean;
    readonly environmentVariables: number;
    readonly protectedVariables: number;
  };
  readonly deviceEnabled: boolean;
  readonly projectEnabled: boolean | null;
}

export interface ProjectProviderSnapshot {
  readonly providers: readonly ProjectProvider[];
  readonly workspaceRoot: string;
  readonly platform: { readonly os: "darwin" | "linux" | "windows" | "unknown"; readonly arch: "arm64" | "x64" | "other" };
  readonly serverVersion: string;
}

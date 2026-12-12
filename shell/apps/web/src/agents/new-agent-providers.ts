import {
  classifyNativeProviderReadiness,
  type NativeProviderReadinessReason,
} from "../../../../packages/contracts/src/index.ts";
import type {
  LocalProviderAuthInteractionInfo,
  LocalProviderAuthStateInfo,
  LocalProviderInstallStateInfo,
  LocalProviderSummaryInfo,
} from "./desktop-onboarding.ts";

const PROVIDERS = [
  ["codex", "Codex"],
  ["claudeAgent", "Claude Code"],
  ["antigravity", "Antigravity"],
  ["grok", "Grok"],
  ["muse", "Muse"],
] as const;

export const NATIVE_ENGINE_PROVIDERS = new Set<string>(PROVIDERS.map(([id]) => id));

export function newAgentProviderView(
  canList: boolean,
  { loading, error, providers }: {
    loading: boolean;
    error: string | null;
    providers: readonly LocalProviderSummaryInfo[];
  },
) {
  if (!canList) return "fallback";
  // A later Check failure must not bypass the gate on a host that returned a catalog.
  if (providers.length) return "readiness";
  if (loading) return "checking";
  return error === null ? "readiness" : "fallback";
}

type Credentials = Extract<LocalProviderAuthInteractionInfo, { type: "credentials" }>;

type RowStatus =
  | { state: "checking" | "ready"; action: null }
  | {
      state: NativeProviderReadinessReason;
      action: "Install" | "Turn on" | "Sign in" | "Check" | null;
      failure: string | null;
    }
  | { state: "installing"; action: "Cancel"; status: string; canCancel: boolean }
  | {
      state: "signing-in";
      action: "Cancel";
      canCancel: boolean;
      url: string | null;
      pasteOnly: boolean;
      deviceCode: string | undefined;
      fields: Credentials["fields"] | undefined;
    };

export type NewAgentProviderRow = RowStatus & {
  instanceId: string;
  label: string;
  summary?: LocalProviderSummaryInfo | undefined;
  status?: string;
};

export function setupPrompt(reason: NativeProviderReadinessReason, summary?: LocalProviderSummaryInfo) {
  switch (reason) {
    case "missing": return { action: null, status: "Unavailable" } as const;
    case "disabled": return { action: "Turn on" } as const;
    case "not_installed":
      return summary?.setup.canInstall && !summary.hasCustomBinaryPath
        ? { action: "Install" } as const
        : { action: null, status: "Not installed" } as const;
    case "signed_out":
    case "sign_in_unknown":
      return { action: summary?.setup.canAuthenticate ? "Sign in" : "Check" } as const;
    case "unavailable":
    case "unhealthy":
    case "stale_check":
    case "no_model":
    case "model_unavailable":
      return { action: "Check", status: "Not working" } as const;
  }
}

function activeSetup(
  auth: LocalProviderAuthStateInfo | undefined,
  install: LocalProviderInstallStateInfo | undefined,
): RowStatus | null {
  if (install && ["downloading", "extracting", "verifying"].includes(install.phase)) {
    const percent = install.downloadedBytes !== null && install.totalBytes
      ? ` ${Math.round(100 * install.downloadedBytes / install.totalBytes)}%`
      : "";
    return {
      state: "installing", action: "Cancel", canCancel: Boolean(install.operationId),
      status: (install.message ?? install.phase) + percent,
    };
  }
  if (auth && ["starting", "waiting", "verifying"].includes(auth.phase)) {
    const interaction = auth.interaction;
    const pasteOnly = auth.instanceId === "claudeAgent" && auth.phase === "waiting" &&
      interaction?.type === "browser" && interaction.acceptsCallback;
    const url = interaction?.type === "browser" || interaction?.type === "deviceCode"
      ? interaction.url ?? auth.authorizationUrl
      : auth.authorizationUrl;
    return {
      state: "signing-in", action: "Cancel", canCancel: Boolean(auth.flowId),
      url: pasteOnly ? null : url, pasteOnly,
      deviceCode: interaction?.type === "deviceCode" ? interaction.userCode : undefined,
      fields: interaction?.type === "credentials" ? interaction.fields : undefined,
    };
  }
  return null;
}

export function newAgentProviderRows(
  summaries: readonly LocalProviderSummaryInfo[] | null,
  authById: Readonly<Record<string, LocalProviderAuthStateInfo>> = {},
  installById: Readonly<Record<string, LocalProviderInstallStateInfo>> = {},
): NewAgentProviderRow[] {
  const rows: NewAgentProviderRow[] = [];
  for (const [instanceId, label] of PROVIDERS) {
    const primary = instanceId === "codex" || instanceId === "claudeAgent";
    if (!summaries) {
      if (primary) rows.push({ instanceId, label, state: "checking", action: null, status: "Checking…" });
      continue;
    }
    const summary = summaries.find((candidate) => candidate.instanceId === instanceId);
    // Desktop enforces freshness with a new probe at launch. Still require a valid timestamp here.
    const readiness = classifyNativeProviderReadiness(summary, instanceId, undefined, Number.NEGATIVE_INFINITY);
    const auth = authById[instanceId];
    const install = installById[instanceId];
    const active = activeSetup(auth, install);
    if (!primary && (!readiness.ready || active)) continue;
    const base = { instanceId, label, summary };
    if (active && summary) {
      rows.push({ ...base, ...active });
    } else if (readiness.ready) {
      rows.push({ ...base, state: "ready", action: null });
    } else {
      const failure = auth?.phase === "failed" ? auth.message : install?.phase === "failed" ? install.message : null;
      rows.push({ ...base, state: readiness.reason, ...setupPrompt(readiness.reason, summary), failure });
    }
  }
  return rows;
}

export function readyProviderIds(rows: readonly NewAgentProviderRow[]): ReadonlySet<string> {
  return new Set(rows.filter((row) => row.state === "ready").map((row) => row.instanceId));
}

// A choice stays while its row stays ready. Otherwise only a row that has just become ready is picked,
// and the row the person just set up wins, so finishing a sign-in never leaves another provider chosen.
export function selectNewAgentProvider(
  rows: readonly NewAgentProviderRow[],
  selected: string | null,
  wasReady: ReadonlySet<string> = new Set(),
  settingUp: string | null = null,
): string | null {
  const ready = [...readyProviderIds(rows)];
  const newlyReady = ready.filter((instanceId) => !wasReady.has(instanceId));
  if (settingUp !== null && newlyReady.includes(settingUp)) return settingUp;
  if (selected !== null) return ready.includes(selected) ? selected : null;
  return newlyReady[0] ?? null;
}

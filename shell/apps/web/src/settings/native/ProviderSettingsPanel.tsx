import { cn, ScrollArea, SettingsGroup } from "../../kit/index.ts";
// Project-scoped fork of the native EnvironmentProviderSettings master/detail view.
// The host supplies one workspace-authorized device and project to this entry.
import type { ProjectProviderSnapshot } from "../../../../../packages/contracts/src/project-providers.ts";
import { useState } from "react";
import { useGT } from "gt-react";
import { PROVIDER_DISPLAY_NAMES } from "../../../../../packages/upstream-orchestration/src/generated/contracts/model.ts";
import type { ServerConfig, ServerProvider } from "../../../../../packages/upstream-orchestration/src/generated/contracts/server.ts";
import { ProjectId } from "../../../../../packages/upstream-orchestration/src/generated/contracts/baseSchemas.ts";
import { ProviderInstanceCard } from "./ProviderInstanceCard.tsx";
import { getProviderSummary } from "./providerStatus.ts";

export function ProviderSettingsPanel({ config, metadata, projectId, busy, write }: {
  config: ServerConfig;
  metadata: ProjectProviderSnapshot;
  projectId: string;
  busy: boolean;
  write(provider: string, enabled: boolean | null): void;
}) {
  const gt = useGT();
  const rows = config.providers;
  const [selected, setSelected] = useState<string | null>(null);
  const selectedRow = rows.find(row => row.instanceId === selected) ?? rows[0];
  const overrides = config.settings.projectSettingsOverrides[ProjectId.make(projectId)]?.providerInstances;
  function renderProviderInstance(row: ServerProvider, mode: "list" | "editor") {
    const name = PROVIDER_DISPLAY_NAMES[row.driver] ?? row.instanceId;
    if (mode === "list") return <ProviderInstanceCard key={row.instanceId} provider={row} displayName={name}
      projectEnabled={overrides?.[row.instanceId]?.enabled} selected={row === selectedRow} busy={busy}
      onSelect={() => setSelected(row.instanceId)} write={enabled => write(row.instanceId, enabled)} />;
    const machine = metadata.providers.find(provider => provider.instanceId === row.instanceId)?.machine;
    return (
      <section aria-label={name + " device settings"} className="space-y-3 px-4 text-sm">
        <h4 className="font-medium text-foreground">{name}</h4>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-muted-foreground">
          <dt>Device status</dt><dd>{getProviderSummary(row).headline}</dd>
          <dt>Device default</dt><dd>{row.enabled ? "Enabled" : "Disabled"}</dd>
          <dt>Installation</dt><dd>{row.installed ? "Installed" : row.status === "disabled" ? "Not checked" : "Not detected"}</dd>
          <dt>Authentication</dt><dd className="capitalize">{row.auth.status}</dd>
          {machine && <>
            <dt>Executable</dt><dd>{machine.customExecutable ? "Custom path configured" : "Device default"}</dd>
            <dt>Environment variables</dt><dd>{machine.environmentVariables}</dd>
            <dt>Protected variables</dt><dd>{machine.protectedVariables}</dd>
          </>}
        </dl>
      </section>
    );
  }
  return (
    <div className="@container/providers">
      <SettingsGroup
        divided={false}
        className={cn(
          "min-h-52",
          "overflow-hidden @min-[48rem]/providers:grid @min-[48rem]/providers:grid-cols-[17rem_minmax(0,1fr)]",
        )}
      >
        <div className="border-b border-border/60 bg-muted/10 @min-[48rem]/providers:flex @min-[48rem]/providers:min-h-0 @min-[48rem]/providers:flex-col @min-[48rem]/providers:border-r @min-[48rem]/providers:border-b-0">
          <ScrollArea
            scrollFade
            chainVerticalScroll
            className="@min-[48rem]/providers:min-h-0 @min-[48rem]/providers:flex-1"
          >
            <div aria-label="Project providers" className="divide-y divide-border/50">
              {rows.map((row) => renderProviderInstance(row, "list"))}
            </div>
          </ScrollArea>
        </div>

        <div data-provider-detail className="min-w-0 @min-[48rem]/providers:min-h-0">
          {selectedRow ? (
            <ScrollArea scrollFade chainVerticalScroll className="@min-[48rem]/providers:h-full">
              {/* Flat sections run dividers edge to edge and inset text like the list beside them. */}
              <div className="space-y-6 py-4">
                {renderProviderInstance(selectedRow, "editor")}
              </div>
            </ScrollArea>
          ) : (
            <div className="p-6 text-sm text-muted-foreground">
              {gt`No providers configured.`}
            </div>
          )}
        </div>
      </SettingsGroup>
    </div>
  );
}

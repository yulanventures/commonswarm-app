import { useMemo, useState } from "react";
import type { HostProjectSummary } from "../../../../packages/session-client/src/index.ts";
import type { ProjectProviderBridge, ProjectProviderTarget } from "../../../../packages/contracts/src/project-providers.ts";
import {
  MiddleTruncate,
  Select,
  SelectItem,
  SelectPopup,
  SelectTrigger,
  SelectValue,
} from "../kit/index.ts";
import { ProjectProviderSettings } from "./native/ProjectProviderSettings.tsx";

export interface ProjectProviderSectionProps {
  bridge: ProjectProviderBridge;
  probeHost(): Promise<{ readonly serverTime?: string }>;
  context: ProjectProviderTarget["context"];
  deviceId: string;
  deviceGeneration: number;
  deviceLabel: string;
  projects: readonly HostProjectSummary[];
}

export default function ProjectProviderSection({ bridge, probeHost, context, deviceId, deviceGeneration, deviceLabel, projects }: ProjectProviderSectionProps) {
  const [selected, setSelected] = useState("");
  const activeProject = projects.find((project) => project.projectId === selected) ?? projects[0] ?? null;
  const projectId = activeProject?.projectId;
  const { loginId, workspaceId, viewGeneration } = context;
  const target = useMemo(() => projectId ? {
    context: { loginId, workspaceId, viewGeneration }, deviceId, deviceGeneration, projectId,
  } : null, [loginId, workspaceId, viewGeneration, deviceId, deviceGeneration, projectId]);
  return (
    <section data-slot="settings-section" aria-label="Provider settings">
      <div data-slot="settings-section-head">
        <h3 data-slot="settings-heading">Providers</h3>
        <div data-slot="host-launch-field" className="min-w-48 max-w-xs">
          <Select
            value={projectId ?? ""}
            disabled={!projects.length}
            onValueChange={(next) => {
              if (typeof next === "string") setSelected(next);
            }}
          >
            <SelectTrigger size="sm" aria-label="Project or folder" data-slot="host-schedule-select">
              <SelectValue>
                {activeProject ? (
                  <MiddleTruncate value={activeProject.workspaceRoot ?? activeProject.title} />
                ) : (
                  "No projects"
                )}
              </SelectValue>
            </SelectTrigger>
            <SelectPopup>
              {projects.map((project) => (
                <SelectItem key={project.projectId} value={project.projectId}>
                  <MiddleTruncate value={project.workspaceRoot ?? project.title} />
                </SelectItem>
              ))}
            </SelectPopup>
          </Select>
        </div>
      </div>
      {target ? <ProjectProviderSettings key={JSON.stringify(target)} bridge={bridge} probeHost={probeHost} target={target} deviceLabel={deviceLabel} />
        : <p role="status">Waiting for projects on {deviceLabel}.</p>}
    </section>
  );
}

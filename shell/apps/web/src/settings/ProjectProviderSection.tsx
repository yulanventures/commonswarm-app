import { useMemo, useState } from "react";
import type { HostProjectSummary } from "../../../../packages/session-client/src/index.ts";
import type { ProjectProviderBridge, ProjectProviderTarget } from "../../../../packages/contracts/src/project-providers.ts";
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
  const projectId = projects.find(project => project.projectId === selected)?.projectId ?? projects[0]?.projectId;
  const { loginId, workspaceId, viewGeneration } = context;
  const target = useMemo(() => projectId ? {
    context: { loginId, workspaceId, viewGeneration }, deviceId, deviceGeneration, projectId,
  } : null, [loginId, workspaceId, viewGeneration, deviceId, deviceGeneration, projectId]);
  return (
    <section data-slot="settings-section" aria-label="Provider settings">
      <div data-slot="settings-section-head">
        <h3 data-slot="settings-heading">Providers</h3>
        <label data-slot="host-launch-field">
          Project / folder
          <select value={projectId ?? ""} data-slot="host-schedule-select" disabled={!projects.length}
            onChange={event => setSelected(event.target.value)}>
            {projects.map(project => <option value={project.projectId} key={project.projectId}>
              {project.workspaceRoot ?? project.title}
            </option>)}
          </select>
        </label>
      </div>
      {target ? <ProjectProviderSettings key={JSON.stringify(target)} bridge={bridge} probeHost={probeHost} target={target} deviceLabel={deviceLabel} />
        : <p role="status">Waiting for projects on {deviceLabel}.</p>}
    </section>
  );
}

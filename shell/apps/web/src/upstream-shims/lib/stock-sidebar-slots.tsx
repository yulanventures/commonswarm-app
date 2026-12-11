import { createContext, useContext, type ReactElement, type ReactNode } from "react";

export interface CommonSwarmSidebarSlots {
  /** Workspace title and search bar rendered by SidebarChromeHeader, or null when hidden. */
  readonly header: ReactNode;
  /** Sections rendered above the upstream Agents thread list (Destinations and Channels). */
  readonly prelude: ReactNode;
  /** CommonSwarm Agents heading and action controls rendered in SidebarThreadHeader. */
  readonly agentsSectionHeader: ReactNode;
  /** Active filter pill bar / empty filter feedback for the Agents section. */
  readonly agentsFilterBar?: ReactNode;
  /** Sections rendered below the upstream Agents thread list (cloud-only Agents and People). */
  readonly postlude: ReactNode;
  /** Left footer content (monochrome brand mark and connection status pill). */
  readonly footerLeft: ReactNode;
  /** Right footer controls (desktop update pill). */
  readonly footerRight?: ReactNode;
  /** Optional wrapper around the unified scroll content (NavList glide container). */
  readonly wrapScrollContent?: (inner: ReactNode) => ReactNode;
  /** True when at least one upstream thread shell is visible for the active workspace. */
  readonly hasUpstreamThreads: boolean;
  /** True when the active CommonSwarm filter excludes host-bound engine threads (e.g. MCP/External). */
  readonly hideUpstreamThreads?: boolean;
}

const CommonSwarmSidebarSlotsContext = createContext<CommonSwarmSidebarSlots | null>(null);

export function CommonSwarmSidebarSlotsProvider({
  value,
  children,
}: {
  readonly value: CommonSwarmSidebarSlots;
  readonly children: ReactNode;
}): ReactElement {
  return (
    <CommonSwarmSidebarSlotsContext.Provider value={value}>
      {children}
    </CommonSwarmSidebarSlotsContext.Provider>
  );
}

export function useCommonSwarmSidebarSlots(): CommonSwarmSidebarSlots | null {
  return useContext(CommonSwarmSidebarSlotsContext);
}

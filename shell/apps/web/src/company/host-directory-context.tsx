import { createContext, useContext, type ReactElement, type ReactNode } from "react";
import type { AgentRemovalQuestion, AgentStatusIndicator } from "../../../../packages/runtime/src/index.ts";
import type { NavMenuActionId, NavMenuItem, NavMenuPlace } from "../shell/nav-menus.ts";
import type { OwnerHostDirectorySnapshot, RemoteStockCandidate } from "./host-directory-view.ts";

export type CompanySettingsSectionId = "workspace" | "accounts" | "hosts" | "local-providers" | "control-keys" | "debug";

export interface CompanyShellDialogActions {
  readonly openNewAgent?: () => void;
  readonly openInvitePerson: () => void;
  readonly agentStatusFor: (principalId: string) => AgentStatusIndicator | null;
  readonly openThreadFor: (principalId: string) => (() => void) | null;
  readonly channelOnly: (principalId: string) => boolean;
  readonly openSettingsSection?: (section: CompanySettingsSectionId) => void;
  /** Cloud-first rename that also syncs a bound live engine thread title when present. */
  readonly renameAgent?: (principalId: string, name: string) => Promise<void>;
  /** Server-scoped agent removal that archives the exact bound placement (or unique placement) after confirmed cloud removal. */
  readonly beginAgentRemoval?: (
    principalId: string,
    targetThreadRef?: { readonly environmentId: string; readonly threadId: string } | null,
  ) => AgentRemovalQuestion;
  /** Best-effort post-removal archive hook when removal settles after an unknown-outcome roster check. */
  readonly archiveRemovedAgentThread?: (principalId: string) => Promise<void>;
  /** The engine's context menu (native on Desktop), when the shell has one. */
  readonly showMenu?: (items: readonly NavMenuItem[], place: NavMenuPlace) => Promise<NavMenuActionId | null>;
}

export interface OwnerHostDirectoryContextValue {
  readonly snapshot: OwnerHostDirectorySnapshot;
  readonly remotePresenceByHost: ReadonlyMap<string, RemoteStockCandidate["presence"]>;
  readonly refresh: () => void;
  readonly pending?: boolean;
}

const OwnerHostDirectoryContext = createContext<OwnerHostDirectoryContextValue | null>(null);
const CompanyShellActionsContext = createContext<CompanyShellDialogActions | null>(null);

export function OwnerHostDirectoryProvider({
  value,
  children,
}: {
  readonly value: OwnerHostDirectoryContextValue;
  readonly children: ReactNode;
}): ReactElement {
  return <OwnerHostDirectoryContext.Provider value={value}>{children}</OwnerHostDirectoryContext.Provider>;
}

export function useOptionalOwnerHostDirectory(): OwnerHostDirectoryContextValue | null {
  return useContext(OwnerHostDirectoryContext);
}

export function CompanyShellActionsProvider({
  value,
  children,
}: {
  readonly value: CompanyShellDialogActions;
  readonly children: ReactNode;
}): ReactElement {
  return <CompanyShellActionsContext.Provider value={value}>{children}</CompanyShellActionsContext.Provider>;
}

export function useCompanyShellActions(): CompanyShellDialogActions | null {
  return useContext(CompanyShellActionsContext);
}

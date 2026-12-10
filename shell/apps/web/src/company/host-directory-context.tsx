import { createContext, useContext, type ReactElement, type ReactNode } from "react";
import type { OwnerHostDirectorySnapshot } from "./host-directory-view.ts";

export type CompanySettingsSectionId = "workspace" | "accounts" | "hosts" | "local-providers" | "control-keys" | "debug";

export interface CompanyShellDialogActions {
  readonly openNewAgent: () => void;
  readonly openExistingAgent: () => void;
  readonly openInvitePerson: () => void;
  readonly openDirectAgent: (principalId: string) => void;
  readonly openSettingsSection?: (section: CompanySettingsSectionId) => void;
}

export interface OwnerHostDirectoryContextValue {
  readonly snapshot: OwnerHostDirectorySnapshot;
  readonly refresh: () => void;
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

import React, { createContext, useContext } from "react";
import type {
  ShellAuthProvider,
  ShellSignInPurpose,
} from "../../../../packages/contracts/src/index.ts";
import type {
  AgentStatusBeacon,
  HostDeviceDescriptor,
  OwnerWaitingMirrorItem,
  PinnedHostIdentity,
} from "../../../../packages/session-client/src/index.ts";
import type { WorkspaceControllerState } from "../../../../packages/runtime/src/index.ts";
import type {
  MobileHandoffTargetProject,
  MobileThreadHandoffOutcome,
  ThreadHandoffStage,
} from "../lib/mobile-orchestration-model.ts";
import type {
  MobileAuthStateSnapshot,
  MobileHost,
  MobileWarmResumeSummary,
} from "../mobile-host.ts";

export interface MobileHostContextValue {
  readonly host: MobileHost;
  readonly authState: MobileAuthStateSnapshot;
  readonly contextFenceKey: string;
  readonly controllerState: WorkspaceControllerState;
  readonly engineWaitingItems: readonly OwnerWaitingMirrorItem[];
  readonly beaconsByPrincipal: Readonly<Record<string, AgentStatusBeacon>>;
  readonly hostDevices: readonly HostDeviceDescriptor[];
  readonly pinnedHosts: readonly PinnedHostIdentity[];
  readonly knownBrainTopics: readonly string[];
  readonly waitingBadgeCount: number;
  readonly busyAuth: boolean;
  readonly authError: string | null;
  readonly clearAuthError: () => void;
  readonly lastWarmResume?: MobileWarmResumeSummary | null;
  readonly onWarmResume?: () => Promise<MobileWarmResumeSummary | null>;
  readonly onSignIn: (provider: ShellAuthProvider, purpose: ShellSignInPurpose) => Promise<void>;
  readonly onSwitchAccount: (loginId: string) => Promise<void>;
  readonly onSelectWorkspace: (workspaceId: string) => Promise<void>;
  readonly onSignOut: (loginId?: string) => Promise<void>;
  readonly onSignOutAll: () => Promise<void>;
  readonly onOpenWorkspaceSwitcher: () => void;
  readonly onOpenExternalUrl: (url: string) => Promise<void>;
  readonly onLoadHandoffTargetProjects: (opts: {
    readonly targetDeviceId: string;
    readonly targetDeviceGeneration: number;
  }) => Promise<readonly MobileHandoffTargetProject[]>;
  readonly onRequestThreadHandoff: (opts: {
    readonly sourceDeviceId: string;
    readonly sourceThreadId: string;
    readonly targetDeviceId: string;
    readonly targetDeviceGeneration: number;
    readonly targetProjectId: string;
    readonly handoffId: string;
    readonly onStage?: (stage: ThreadHandoffStage) => void;
  }) => Promise<MobileThreadHandoffOutcome>;
  readonly onJumpToBrainTopic: (topic: string, fileId?: string | null) => void;
  readonly onJumpToConversation: (conversationId: string) => void;
}

const MobileHostContext = createContext<MobileHostContextValue | null>(null);

export const MobileHostProvider = MobileHostContext.Provider;

export function useMobileHost(): MobileHostContextValue {
  const ctx = useContext(MobileHostContext);
  if (!ctx) {
    throw new Error("useMobileHost must be used inside MobileHostProvider");
  }
  return ctx;
}

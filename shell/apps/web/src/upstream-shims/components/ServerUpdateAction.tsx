import { thrownErrorMessage } from "@stock/client-runtime/errors";
import { managedUpdatesDenial } from "@stock/client-runtime/contract-labels";
import {
  AuthEnvironmentMaintainScope,
  type AuthSessionState,
  type DesktopUpdateChannel,
  type EnvironmentId,
  type ServerInstallation,
  type ServerSelfUpdateCapability,
  sessionGrantsScope,
} from "@stock/contracts";
import {
  serverUpdateFailureText,
  serverUpdateStateAtom,
  type ServerUpdateStage,
  type ServerUpdateState,
} from "@stock/client-runtime/state/server";
import { settlePromise } from "@stock/client-runtime/state/runtime";
import { crossesReleaseTrack } from "@stock/shared/cliRelease";
import type { AsyncResult } from "effect/reactivity";
import { CircleArrowUpIcon } from "lucide-react";
import { type ComponentProps, useRef, useState } from "react";
import { msg, T, useGT, useMessages } from "gt-react";

import { useCopyToClipboard } from "~/hooks/useCopyToClipboard";
import { m, type MessageResolver } from "../i18n/messages";
import {
  canUpdateFleetHost,
  executeFleetHostUpdate,
  parseStrictCliSemver,
} from "../lib/fleet-host-update";
import { appAtomRegistry } from "~/rpc/atomRegistry";
import { useServerConfigs } from "~/state/entities";
import { useManagedPolicy } from "~/state/managedPolicy";
import { environmentPresentations } from "~/state/presentation";
import { serverEnvironment } from "~/state/server";
import { ManagedControl } from "./ManagedPolicy";
import { Button } from "./ui/button";
import { SharedTooltipTrigger } from "./ui/shared-tooltip";
import { toastManager } from "./ui/toast";

const UPDATE_STAGE_LABELS: Record<ServerUpdateStage, string> = {
  downloading: msg("Updating host..."),
  installing: msg("Updating host..."),
  resuming: msg("Restarting host..."),
};
const pendingUpdateEnvironmentIds = new Set<EnvironmentId>();

export function serverUpdateStageLabel(
  stage: ServerUpdateStage,
  resolve: MessageResolver = m,
): string {
  return resolve(UPDATE_STAGE_LABELS[stage]);
}

function readUpdatesDenial(environmentId: EnvironmentId): string | undefined {
  return managedUpdatesDenial(
    appAtomRegistry.get(environmentPresentations.serverConfigsAtom).get(environmentId)
      ?.managedPolicy,
    m,
  );
}

function refusedCrossing(
  target: {
    readonly selfUpdate: ServerSelfUpdateCapability | null;
    readonly targetVersion: string;
    readonly channel?: DesktopUpdateChannel | undefined;
  },
  serverVersion: string | undefined,
): boolean {
  return (
    target.channel === undefined &&
    target.selfUpdate !== null &&
    serverVersion !== undefined &&
    crossesReleaseTrack(serverVersion, target.targetVersion)
  );
}

function CrossTrackNote() {
  return (
    <span className="text-muted-foreground text-xs">
      <T>Only the stable release channel is available.</T>
    </span>
  );
}

function updateFailureMessage(error: unknown): string {
  return thrownErrorMessage(error, m) ?? m(msg("Host update failed."));
}

function manualCliUpdateCommand(targetVersion: string): string {
  const valid = parseStrictCliSemver(targetVersion);
  return valid ? `cswarm update --version ${valid}` : "cswarm update";
}

export interface ServerUpdateTarget {
  readonly environmentId: EnvironmentId;
  readonly serverLabel: string;
  readonly selfUpdate: ServerSelfUpdateCapability | null;
  readonly installation?: ServerInstallation | undefined;
  readonly desktopAppUpdate?: boolean;
  readonly targetVersion: string;
  readonly channel?: DesktopUpdateChannel;
  readonly targetDatabaseMigration?: number;
  readonly trackOnly?: boolean;
}

type UpdateButtonProps = Pick<ComponentProps<typeof Button>, "variant" | "size" | "className"> & {
  readonly label?: string;
  readonly appearance?: "button" | "icon";
};

export type ServerUpdateOutcome =
  | { readonly status: "updated" | "skipped" }
  | { readonly status: "failed"; readonly message: string };

/**
 * Engine `environment:maintain` remains strictly denied on CommonSwarm; this helper preserves
 * the upstream signature while fleet host updates authorize via CommonSwarm owner control keys.
 */
export function canUpdateServer(
  result: AsyncResult.AsyncResult<AuthSessionState, unknown>,
): boolean {
  if (result._tag !== "Success" || !result.value.authenticated) return false;
  return sessionGrantsScope(result.value, AuthEnvironmentMaintainScope);
}

/**
 * Invokes CommonSwarm's owner-signed `host.update` control command over Relay E2EE v2.
 * Never calls the denied engine `server.updateServer` RPC.
 */
export function useServerUpdate() {
  return async (
    target: ServerUpdateTarget,
    { quiet = false }: { readonly quiet?: boolean } = {},
  ): Promise<ServerUpdateOutcome> => {
    const { environmentId, serverLabel, targetVersion } = target;
    const denial = readUpdatesDenial(environmentId);
    if (denial !== undefined) {
      if (!quiet) {
        toastManager.add({
          type: "error",
          title: m(msg`${{ serverLabel }} not updated`),
          description: denial,
        });
      }
      return { status: "failed", message: denial };
    }
    if (!canUpdateFleetHost(environmentId) || pendingUpdateEnvironmentIds.has(environmentId)) {
      return { status: "skipped" };
    }
    const validVersion = parseStrictCliSemver(targetVersion);
    if (!validVersion) {
      const message = m(msg("Target version must be an exact x.y.z release version."));
      if (!quiet) {
        toastManager.add({
          type: "error",
          title: m(msg`${{ serverLabel }} update failed`),
          description: message,
        });
      }
      return { status: "failed", message };
    }

    const fromVersion =
      appAtomRegistry.get(serverEnvironment.configValueAtom(environmentId))?.environment
        .serverVersion ?? validVersion;
    const stateAtom = serverUpdateStateAtom(environmentId);
    pendingUpdateEnvironmentIds.add(environmentId);
    appAtomRegistry.set(stateAtom, {
      status: "running",
      stage: "downloading",
      fromVersion,
      targetVersion: validVersion,
    });
    try {
      const ack = await executeFleetHostUpdate(environmentId, validVersion);
      if (ack.restartScheduled) {
        appAtomRegistry.set(stateAtom, {
          status: "running",
          stage: "resuming",
          fromVersion: ack.fromVersion || fromVersion,
          targetVersion: ack.targetVersion,
        });
      }
      appAtomRegistry.set(stateAtom, { status: "idle" });
      if (!quiet) {
        toastManager.add({
          type: "success",
          title: m(msg`${{ serverLabel }} updated`),
          description: ack.restartScheduled
            ? m(msg`Updated to commonswarm@${{ version: ack.targetVersion }} and restarting host.`)
            : m(msg`Updated to commonswarm@${{ version: ack.targetVersion }}.`),
        });
      }
      return { status: "updated" };
    } catch (error) {
      const message = updateFailureMessage(error);
      appAtomRegistry.set(stateAtom, {
        status: "failed",
        stage: "downloading",
        fromVersion,
        targetVersion: validVersion,
        message,
      });
      if (!quiet) {
        toastManager.add({
          type: "error",
          title: m(msg`${{ serverLabel }} update failed`),
          description: message,
        });
      }
      return { status: "failed", message };
    } finally {
      pendingUpdateEnvironmentIds.delete(environmentId);
    }
  };
}

export function ServerUpdatesAction({
  targets,
  label,
  variant = "outline",
  size = "xs",
  className,
}: UpdateButtonProps & {
  readonly targets: ReadonlyArray<ServerUpdateTarget>;
}) {
  const gt = useGT();
  const messages = useMessages();
  const update = useServerUpdate();
  const serverConfigs = useServerConfigs();
  const pending = useRef(false);
  const [isPending, setIsPending] = useState(false);
  const eligible = targets.filter(
    (target) =>
      target.selfUpdate === "boot-service" &&
      canUpdateFleetHost(target.environmentId) &&
      managedUpdatesDenial(serverConfigs.get(target.environmentId)?.managedPolicy, messages) ===
        undefined &&
      !refusedCrossing(target, serverConfigs.get(target.environmentId)?.environment.serverVersion),
  );
  const handleUpdate = async () => {
    if (pending.current) return;
    pending.current = true;
    setIsPending(true);
    await settlePromise(async () => {
      const available = eligible.filter(
        (target) => !pendingUpdateEnvironmentIds.has(target.environmentId),
      );
      await Promise.all(available.map((target) => update(target)));
    });
    pending.current = false;
    setIsPending(false);
  };
  return (
    <Button
      size={size}
      variant={variant}
      className={className}
      disabled={isPending || eligible.length === 0}
      onClick={() => void handleUpdate()}
    >
      {label ?? gt`Update all`}
    </Button>
  );
}

export function ServerUpdateProgress({
  state,
}: {
  readonly state: Exclude<ServerUpdateState, { status: "idle" }>;
}) {
  const messages = useMessages();
  if (state.status === "failed") {
    return (
      <div className="mt-1 flex min-w-0 items-center gap-2 text-xs text-destructive" role="alert">
        <span className="size-1.5 shrink-0 rounded-full bg-destructive" aria-hidden="true" />
        <SharedTooltipTrigger
          render={
            <span className="min-w-0 truncate">{serverUpdateFailureText(state, messages)}</span>
          }
          label={serverUpdateFailureText(state, messages)}
        />
      </div>
    );
  }
  return (
    <div className="mt-1 flex items-center gap-2 text-xs font-medium text-foreground">
      <span className="size-1.5 shrink-0 rounded-full bg-foreground" aria-hidden="true" />
      <span>{serverUpdateStageLabel(state.stage, messages)}</span>
    </div>
  );
}

export function ServerUpdateAction({
  environmentId,
  serverLabel,
  selfUpdate,
  desktopAppUpdate = false,
  targetVersion,
  channel,
  label,
  variant = "outline",
  size = "xs",
  className,
  appearance = "button",
}: ServerUpdateTarget & UpdateButtonProps) {
  const gt = useGT();
  const messages = useMessages();
  const serverVersion = useServerConfigs().get(environmentId)?.environment.serverVersion;
  const canUpdate = selfUpdate === "boot-service" && canUpdateFleetHost(environmentId);
  const updatesDenial = managedUpdatesDenial(useManagedPolicy(environmentId), messages);
  const update = useServerUpdate();
  const { copyToClipboard } = useCopyToClipboard<{ command: string }>({
    target: {
      target: "update command",
      unavailableMessage: msg("Clipboard API is unavailable while copying update command."),
      failureMessage: msg("Failed to copy update command to the clipboard."),
    },
    onCopy: ({ command }) => {
      toastManager.add({
        type: "success",
        title: gt`Update command copied`,
        description: gt`Run \`${{ command }}\` on ${{ serverLabel }}, then restart cswarm with your usual options.`,
      });
    },
    onError: (error) => {
      toastManager.add({
        type: "error",
        title: gt`Could not copy update command`,
        description: error.message,
      });
    },
  });

  const handleUpdate = async () => {
    if (!canUpdate || pendingUpdateEnvironmentIds.has(environmentId)) {
      return;
    }
    await update({
      environmentId,
      serverLabel,
      selfUpdate,
      desktopAppUpdate,
      targetVersion,
    });
  };

  if (updatesDenial !== undefined) {
    return appearance === "icon" ? (
      <ManagedControl reason={updatesDenial}>
        <Button size="icon-xs" variant="ghost-muted" aria-label={updatesDenial} disabled>
          <CircleArrowUpIcon className="size-3.5" />
        </Button>
      </ManagedControl>
    ) : (
      <span className="text-muted-foreground text-xs">{updatesDenial}</span>
    );
  }

  if (selfUpdate === "desktop-managed" && !desktopAppUpdate) {
    return (
      <span className="text-muted-foreground text-xs">
        <T>Update the desktop app on that machine to update this host.</T>
      </span>
    );
  }

  if (refusedCrossing({ selfUpdate, targetVersion, channel }, serverVersion)) {
    return <CrossTrackNote />;
  }

  const manualCommand = selfUpdate === null ? manualCliUpdateCommand(targetVersion) : null;
  const actionLabel =
    manualCommand !== null
      ? gt`Copy update command`
      : (label ?? gt({ context: "verb, updates the server" })`Update`);
  const onClick =
    manualCommand !== null
      ? () => copyToClipboard(manualCommand, { command: manualCommand })
      : () => void handleUpdate();

  if (appearance === "icon") {
    return (
      <SharedTooltipTrigger
        render={
          <Button
            size="icon-xs"
            variant="ghost-muted"
            className={className}
            aria-label={gt`${{ action: actionLabel }} for ${{ serverLabel }}`}
            disabled={manualCommand === null && !canUpdate}
            onClick={onClick}
          />
        }
        label={actionLabel}
      >
        <CircleArrowUpIcon className="size-3.5" />
      </SharedTooltipTrigger>
    );
  }

  return (
    <Button
      size={size}
      variant={variant}
      className={className}
      disabled={manualCommand === null && !canUpdate}
      onClick={onClick}
    >
      {actionLabel}
    </Button>
  );
}

export function OutdatedServerUpdateAction({
  environmentId,
  serverLabel,
  fromVersion,
  targetVersion,
  label,
}: {
  readonly environmentId: EnvironmentId;
  readonly serverLabel: string;
  readonly fromVersion: string | undefined;
  readonly targetVersion: string;
  readonly switchedOn: boolean;
  readonly label?: string;
}) {
  const gt = useGT();
  const update = useServerUpdate();
  const canUpdate = canUpdateFleetHost(environmentId);
  const handleUpdate = async () => {
    if (!canUpdate || pendingUpdateEnvironmentIds.has(environmentId)) return;
    await update({
      environmentId,
      serverLabel,
      selfUpdate: "boot-service",
      targetVersion,
    });
  };
  if (fromVersion !== undefined && crossesReleaseTrack(fromVersion, targetVersion)) {
    return <CrossTrackNote />;
  }
  return (
    <Button size="xs" variant="outline" disabled={!canUpdate} onClick={() => void handleUpdate()}>
      {label ?? gt({ context: "verb, updates the server" })`Update`}
    </Button>
  );
}

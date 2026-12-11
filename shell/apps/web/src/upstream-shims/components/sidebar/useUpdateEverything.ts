import { msg, useMessages } from "gt-react";
import { useAtomValue } from "@effect/atom-react";
import { connectionErrorText } from "@stock/client-runtime/connection";
import { PROVIDER_DISPLAY_NAMES } from "@stock/contracts";
import * as AsyncResult from "effect/reactivity/AsyncResult";
import { Atom } from "effect/reactivity";

import { isDesktopLocalConnectionTarget } from "~/connection/desktopLocal";
import { isElectron } from "~/env";
import { useEnvironments } from "~/state/environments";
import { environmentIdsKey } from "~/state/environmentAtomList";
import { npmReleaseAtom } from "~/state/npmRelease";
import { environmentUpdateStatesAtom } from "~/state/server";
import { canUpdateFleetHost } from "../../lib/fleet-host-update";
import { getProviderUpdateRunOutcome } from "../ProviderUpdateLaunchNotification.logic";
import { useProviderUpdates } from "../ProviderUpdatesAction";
import { type ServerUpdateOutcome, useServerUpdate } from "../ServerUpdateAction";
import {
  type ChannelSwitchRelease,
  closeFinishedUpdateRun,
  collectChannelSwitchTargets,
  collectRestartingMachines,
  collectServerUpdateTargets,
  collectUpdateEverythingResult,
  describeUpdateEverything,
  runUpdateEverything,
  type UpdateRunMachine,
} from "./updateEverything.logic";
import {
  clearSavedUpdateEverythingResult,
  saveUpdateEverythingResult,
  setUpdateEverythingRun,
  settleUpdateRunMachine,
  showUpdateEverythingResult,
  waitForServerUpdateHandoff,
  waitForUpdateRestart,
} from "./updateEverythingRun";

const UPDATE_RESTART_DELAY_MS = 5_000;

/** Servers this desktop app runs; they update with it. */
export function isHostedByThisApp(
  environment: ReturnType<typeof useEnvironments>["environments"][number],
) {
  return (
    isElectron &&
    (environment.entry.target._tag === "PrimaryConnectionTarget" ||
      isDesktopLocalConnectionTarget(environment.entry.target))
  );
}

export type ReportLocalUpdateError = (title: string, description: string) => void;

const noRegistryLookupAtom = Atom.make(AsyncResult.initial<null>());

/**
 * CommonSwarm fleet update planner wired into upstream `UpdateEverythingDialog`.
 *
 * Differences from upstream:
 * - Remote fleet hosts run `cswarm` CLI (`v0.1.x`), tracked via the shimmed `~/state/npmRelease`
 *   atom (`yulanventures/commonswarm-app` releases), independent of Desktop's `desktop-v0.3.x`
 *   version series.
 * - Remote host update permission comes from CommonSwarm's pinned owner control key authority
 *   (`canUpdateFleetHost`), keeping engine `environment:maintain` and `server.updateServer`
 *   strictly denied.
 */
export function useUpdateEverything(
  localUpdateVersion: string | null,
  channelSwitch?: ChannelSwitchRelease,
  lookUpNewest = false,
) {
  const { environments } = useEnvironments();
  const resolve = useMessages();
  const environmentIds = environmentIdsKey(environments.map(({ environmentId }) => environmentId));
  const updateStates = useAtomValue(environmentUpdateStatesAtom(environmentIds));
  const machines = environments.map((environment, index) => {
    const hostedByThisApp = isHostedByThisApp(environment);
    return {
      environmentId: environment.environmentId,
      label: environment.label,
      serverConfig: environment.serverConfig,
      connected: environment.connection.phase === "connected",
      connectionError: connectionErrorText(environment.connection, resolve),
      turnedOff: !environment.entry.enabled,
      hostedByThisApp,
      canMaintain: !hostedByThisApp && canUpdateFleetHost(environment.environmentId),
      updateState: updateStates[index]!,
    };
  });
  const hasRemoteMachines = machines.some((machine) => !machine.hostedByThisApp);
  const cliRelease = useAtomValue(
    (hasRemoteMachines || lookUpNewest) &&
      machines.every((machine) => machine.serverConfig?.managedPolicy === undefined)
      ? npmReleaseAtom("latest")
      : noRegistryLookupAtom,
  );
  const cliTargetVersion = AsyncResult.isSuccess(cliRelease)
    ? (cliRelease.value?.version ?? null)
    : null;
  const { targets: servers, skipped } = channelSwitch
    ? collectChannelSwitchTargets(machines, channelSwitch, resolve)
    : cliTargetVersion !== null
      ? collectServerUpdateTargets(machines, cliTargetVersion, resolve)
      : { targets: [], skipped: [] };
  const moving = servers.filter((server) => server.trackOnly !== true);
  const restarts = collectRestartingMachines(machines, moving, localUpdateVersion !== null);
  const providerUpdates = useProviderUpdates();
  const providers = channelSwitch ? { machines: [], updateAll: async () => [] } : providerUpdates;
  const updateServer = useServerUpdate();

  const view = describeUpdateEverything(
    {
      localVersion: localUpdateVersion,
      localMachines: machines.filter((machine) => machine.hostedByThisApp),
      servers: moving,
      skipped,
      providerMachines: providers.machines.map((machine) => ({
        environmentId: machine.environmentId,
        label: machine.label,
        providers: machine.candidates.map(
          (candidate) => PROVIDER_DISPLAY_NAMES[candidate.driver] ?? candidate.driver,
        ),
      })),
    },
    resolve,
  );

  return {
    hasUpdates: servers.length > 0 || providers.machines.length > 0,
    machines,
    ...view,
    restarts,
    run: async ({
      downloadLocal,
      installLocal,
    }: {
      downloadLocal?: (reportError: ReportLocalUpdateError) => Promise<boolean>;
      installLocal?: (reportError: ReportLocalUpdateError) => Promise<boolean>;
    }) => {
      const localFailures: Array<string> = [];
      const reportLocalError: ReportLocalUpdateError = (title, description) => {
        localFailures.push(`${title}: ${description}`);
      };
      const startedAt = Date.now();
      const machinesById = new Map<UpdateRunMachine["environmentId"], UpdateRunMachine>();
      for (const machine of providers.machines) {
        machinesById.set(machine.environmentId, {
          environmentId: machine.environmentId,
          label: machine.label,
          updatesProviders: true,
          server: null,
          handedOffVersion: null,
          startedAt,
          result: null,
          failure: null,
          providerFailure: null,
        });
      }
      for (const server of servers) {
        const existing = machinesById.get(server.environmentId);
        machinesById.set(server.environmentId, {
          environmentId: server.environmentId,
          label: server.serverLabel,
          updatesProviders: existing?.updatesProviders ?? false,
          server,
          handedOffVersion: null,
          startedAt,
          result: null,
          failure: null,
          providerFailure: null,
        });
      }
      const localVersion = installLocal ? localUpdateVersion : null;
      setUpdateEverythingRun(() => ({
        ...(channelSwitch ? { trackSwitch: true } : {}),
        localVersion,
        phase: "providers",
        restartAt: null,
        machines: Array.from(machinesById.values()),
      }));
      const providerFailures = new Map<UpdateRunMachine["environmentId"], string>();
      const finishedServers: Array<{ label: string; outcome: ServerUpdateOutcome }> = [];
      try {
        const outcome = await runUpdateEverything({
          ...(downloadLocal ? { downloadLocal: () => downloadLocal(reportLocalError) } : {}),
          updateProviders: async () => {
            const runs = await providers.updateAll({ quiet: true });
            const outcomes = runs.map((run) => {
              const runOutcome = getProviderUpdateRunOutcome(run);
              if (runOutcome.status !== "updated") {
                providerFailures.set(
                  run.environmentId,
                  runOutcome.status === "failed"
                    ? runOutcome.line
                    : resolve(msg("Provider update interrupted")),
                );
              }
              return runOutcome;
            });
            for (const machine of machinesById.values()) {
              if (machine.server === null) {
                settleUpdateRunMachine(
                  machine.environmentId,
                  providerFailures.get(machine.environmentId) ?? null,
                );
              }
            }
            const serversStartedAt = Date.now();
            setUpdateEverythingRun(
              (run) =>
                run && {
                  ...run,
                  phase: "servers",
                  machines: run.machines.map((machine) =>
                    machine.server === null ? machine : { ...machine, startedAt: serversStartedAt },
                  ),
                },
            );
            return outcomes;
          },
          updateServers: async () => {
            const runs = servers.map(async (server) => {
              const serverOutcome = await updateServer(server, { quiet: true });
              settleUpdateRunMachine(
                server.environmentId,
                serverOutcome.status === "failed"
                  ? serverOutcome.message
                  : (providerFailures.get(server.environmentId) ?? null),
                {
                  serverUpdated: serverOutcome.status !== "failed",
                  providerFailure: providerFailures.get(server.environmentId) ?? null,
                },
              );
              const finished = { label: server.serverLabel, outcome: serverOutcome };
              finishedServers.push(finished);
              return finished;
            });
            await Promise.all(
              servers.map((server, index) =>
                waitForServerUpdateHandoff(server.environmentId, runs[index]!),
              ),
            );
            return runs;
          },
        });
        const result = (finished: ReadonlyArray<{ label: string; outcome: ServerUpdateOutcome }>) =>
          collectUpdateEverythingResult({
            localVersion: null,
            localFailures,
            servers: finished,
            providers: outcome.providers,
          });
        if (outcome.localReady && installLocal) {
          if (await waitForUpdateRestart(UPDATE_RESTART_DELAY_MS)) {
            setUpdateEverythingRun(
              (run) => run && { ...run, phase: "installing", restartAt: null },
            );
            saveUpdateEverythingResult({ ...result(finishedServers), localVersion });
            if (await installLocal(reportLocalError)) return;
            clearSavedUpdateEverythingResult();
          }
        }
        setUpdateEverythingRun(
          (run) =>
            run &&
            closeFinishedUpdateRun({
              ...run,
              phase: "servers",
              restartAt: null,
              localVersion: null,
            }),
        );
        showUpdateEverythingResult(result(await Promise.all(outcome.servers)));
      } catch (error) {
        setUpdateEverythingRun(() => null);
        throw error;
      }
    },
  };
}

import { AgentQuarantine, withheldSignal, type WithheldSignal } from "./agent-quarantine.js";
import { checkWakeInput } from "./wake-input.js";
import { dirname, join } from "node:path";
import { randomUUID } from "node:crypto";
import type { SignalRecord } from "./command-client.js";
import {
  compareSignalCursor, parseSignalRecord, readAgentSignalDirectory, readAgentSignalPage,
  SignalReadTimeoutError, signalMentionsAgent, signalReachesAgent, type SignalCursor, type SignalDirectory,
} from "./signals.js";
import {
  FileLockTimeoutError,
  readSecureJsonFileIfPresent,
  withFileLock,
  writeSecureJsonFile,
} from "./storage.js";
import {
  AgentSetupError, ONBOARDING_UUID, openProfileCredential, privatePath,
  profileTarget, profileSessionContext, profileWorkspaceSession, readAgentProfile, selectAgentWorkspace, agentWorkspaceStatePath, type AgentProfile,
} from "./agent-profile.js";
import { bindSessionProof } from "./session-proof.js";
import { sessionProofOf } from "./session-context.js";
import { quoteAgentArgument } from "./agent-onboarding-contract.js";
import { AGENT_CHECK_TIMEOUT_MS } from "./agent-check-budget.js";
import { DeliveryCommandClient } from "./delivery.js";
import { observeUnclaimedDeliveries, singleRefusalIsFinal } from "./delivery-observation.js";
import { mergeHandledAsks, startHandledAskTurn } from "./ask-chain-context.js";
import { reportSeenReactions, seenAckTargets } from "./agent-signal-receipts.js";
import { buildCheckNext, encodeOpaqueCursor } from "../cli/ax.js";
import { acknowledgeNativeWakeOnCheck, readNativeWakeState } from "./native-wake.js";
import { clearStalledAttendedCanaryOnCheck } from "../listener/health-notice.js";

export {
  AGENT_CHECK_DIRECT_TIMEOUT_MS,
  AGENT_CHECK_OUTPUT_ALLOWANCE_MS,
  AGENT_CHECK_STARTUP_ALLOWANCE_MS,
  AGENT_CHECK_TIMEOUT_MS,
  HOST_HOOK_TIMEOUT_SECONDS,
} from "./agent-check-budget.js";
export const AGENT_CHECK_PAGE_SIZE = 20;
export const AGENT_CHECK_PREVIEW_CHARS = 1_000;
export const AGENT_CHECK_BODY_BUDGET = 4_000;
export const AGENT_CHECK_CACHE_LIMIT = 200;
export const AGENT_CHECK_ACK_BATCH_LIMIT = AGENT_CHECK_PAGE_SIZE;
export const AGENT_CHECK_ACK_MIN_REMAINING_MS = 50;
export const AGENT_CHECK_ACK_MAX_AGE_MS = 24 * 60 * 60 * 1_000;
export const AGENT_CHECK_ACK_RETRY_BASE_MS = 250;
export const AGENT_CHECK_ACK_RETRY_MAX_MS = 60_000;
export const AGENT_PRESENCE_TOUCH_INTERVAL_MS = 60_000;

/**
 * The shown rows whose delivery this check acknowledges: asks and notes. A reaction note is left
 * out: its id is a reaction's, which has no delivery to acknowledge.
 */
export function deliveryAckIds(rows: readonly SignalRecord[]): string[] {
  return rows
    .filter(row => (row.kind === "ask" || row.kind === "note") && row.reaction === undefined && row.system_alert === undefined)
    .map(row => row.id);
}

export interface AgentCheckMessage {
  id: string;
  from: string;
  from_kind: SignalRecord["from_kind"];
  sender_owner_relation: string;
  kind: SignalRecord["kind"];
  body: string;
  truncated: boolean;
  attachment_count: number;
  created_at: string;
  chain_hop?: number;
  full_text_command?: string;
}

export interface AgentCheckResult {
  checked: true;
  cached: false;
  messages: AgentCheckMessage[];
  withheld?: WithheldSignal[];
  has_more: boolean;
  next_action: string | null;
  next_cursor?: string | null;
  next?: string[];
  workspace_id: string;
  workspace_name: string | null;
}

interface CheckState {
  version: 1;
  cursor: SignalCursor | null;
  messages: SignalRecord[];
  wake_presented_ids?: string[];
  pending_observed_ids?: string[];
  pending_observed_next?: number;
  pending_observed_retries?: Record<string, { attempts: number; first_at: number; next_at?: number }>;
}

function queuedRetries(state: CheckState, ids: string[]): CheckState["pending_observed_retries"] {
  const queued = new Set(ids);
  return Object.fromEntries(Object.entries(state.pending_observed_retries ?? {})
    .filter(([id]) => queued.has(id)));
}

function checkTimeoutError(): AgentSetupError {
  return new AgentSetupError(
    "check_timeout",
    "The message check timed out. Try cswarm check again; the inbox was not proved empty.",
  );
}

export async function withAgentDeadline<T>(
  timeoutMs: number,
  run: (fetcher: typeof fetch, signal: AbortSignal) => Promise<T>,
  fetcher: typeof fetch = fetch,
): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout>;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(checkTimeoutError());
    }, timeoutMs);
  });
  const bounded = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    controller.signal.throwIfAborted();
    const result = await fetcher(input, {
      ...init, redirect: "error",
      signal: init?.signal ? AbortSignal.any([controller.signal, init.signal]) : controller.signal,
    });
    controller.signal.throwIfAborted();
    return result;
  }) as typeof fetch;
  try {
    const result = await Promise.race([run(bounded, controller.signal), timeout]);
    if (controller.signal.aborted) throw checkTimeoutError();
    return result;
  } catch (error) {
    if (controller.signal.aborted) throw checkTimeoutError();
    throw error;
  } finally { clearTimeout(timer!); }
}

export function assertProfileIdentity(profile: AgentProfile, directory: SignalDirectory): void {
  if (directory.identity?.credential_valid !== true ||
      directory.identity.principal_id !== profile.principal_id ||
      directory.identity.workspace_id !== profile.workspace_id ||
      !directory.agents.some(agent => agent.principal_id === profile.principal_id && agent.owner_user_id === directory.identity?.owner_user_id)) {
    throw new AgentSetupError("authenticated_identity_mismatch", "The service did not confirm this agent and workspace. No messages were shown. Ask for the correct connection file.");
  }
}

function checkStatePath(profilePath: string, hostSessionId?: string): string {
  // The same profile's hook and explicit checks share presentation state. Session
  // identity gates the hook, not pagination; restarting must not replay the feed.
  return join(dirname(profilePath), "check.json");
}

export function agentPresenceTouchStatePath(
  profilePath: string,
  principalId: string,
): string {
  return join(dirname(profilePath), `presence-touch-${principalId.toLowerCase()}.json`);
}

async function reservePresenceTouch(
  profilePath: string,
  principalId: string,
  now = Date.now(),
): Promise<boolean> {
  const path = agentPresenceTouchStatePath(profilePath, principalId);
  const raw = await readSecureJsonFileIfPresent(path, 4_096);
  if (raw !== null) {
    try {
      const state = JSON.parse(raw) as Record<string, unknown>;
      if (state.version === 1 && Number.isFinite(state.last_attempt_at) &&
          now - Number(state.last_attempt_at) < AGENT_PRESENCE_TOUCH_INTERVAL_MS) {
        return false;
      }
    } catch { /* A damaged throttle is replaced before another request is sent. */ }
  }
  await writeSecureJsonFile(path, JSON.stringify({ version: 1, last_attempt_at: now }));
  return true;
}

async function readCheckState(path: string): Promise<CheckState> {
  const raw = await readSecureJsonFileIfPresent(path, 16 * 1024 * 1024);
  if (raw === null) return { version: 1, cursor: null, messages: [] };
  let state: CheckState;
  try { state = JSON.parse(raw); } catch { throw new AgentSetupError("check_state_invalid", "The message cursor is damaged. Restore the check state before continuing."); }
  if (!state || state.version !== 1 || !Array.isArray(state.messages) || state.messages.length > AGENT_CHECK_CACHE_LIMIT ||
      (state.wake_presented_ids !== undefined && (!Array.isArray(state.wake_presented_ids) ||
        state.wake_presented_ids.some(id => typeof id !== "string" || !ONBOARDING_UUID.test(id)))) ||
      (state.pending_observed_ids !== undefined && (!Array.isArray(state.pending_observed_ids) ||
        state.pending_observed_ids.length > AGENT_CHECK_CACHE_LIMIT ||
        state.pending_observed_ids.some(id => typeof id !== "string" || !ONBOARDING_UUID.test(id)))) ||
      (state.pending_observed_next !== undefined &&
        (!Number.isSafeInteger(state.pending_observed_next) || state.pending_observed_next < 0)) ||
      (state.pending_observed_retries !== undefined &&
        (typeof state.pending_observed_retries !== "object" || state.pending_observed_retries === null ||
          Object.entries(state.pending_observed_retries).some(([id, retry]) =>
            !ONBOARDING_UUID.test(id) || !retry || !Number.isSafeInteger(retry.attempts) ||
            retry.attempts < 0 || !Number.isFinite(retry.first_at) ||
            (retry.next_at !== undefined && !Number.isFinite(retry.next_at))))) ||
      (state.cursor !== null && (!state.cursor || !ONBOARDING_UUID.test(state.cursor.id) || !Number.isFinite(Date.parse(state.cursor.created_at))))) {
    throw new AgentSetupError("check_state_invalid", "The message cursor is damaged. Restore the check state before continuing.");
  }
  try { state.messages = state.messages.map(row => parseSignalRecord(row, { quarantineInvalidRelation: true })); }
  catch { throw new AgentSetupError("check_state_invalid", "The saved messages are damaged. Restore the check state before continuing."); }
  state.pending_observed_retries = queuedRetries(state, state.pending_observed_ids ?? []);
  return state;
}

async function wakeForCheck(profilePath: string, host?: string) {
  const wake = await checkWakeInput(profilePath, host);
  if (!host || host === "manual") return wake;
  const pending = await readNativeWakeState(profilePath, host);
  if (!pending?.pending_batch) return wake;
  // A Stop for the previous turn can race a queued wake. A pending wake
  // without its exact binding must never fall back to ordinary pagination.
  if (!pending.trigger || pending.trigger.sender_owner_relation !== "same_owner" ||
      !ONBOARDING_UUID.test(pending.trigger.signalId) || (wake && pending.trigger.signalId !== wake.signalId)) {
    throw new AgentSetupError("wake_input_unavailable", "This wake has no verified input.");
  }
  return pending.trigger;
}

export async function checkAgentMessages(options: {
  profilePath: string;
  workspaceId?: string;
  hostSessionId?: string;
  seatStateDirectory?: string;
  full?: boolean;
  /** Direct readers may list metadata. A hook must never continue a turn for it. */
  includeWithheld?: boolean;
  afterCursor?: SignalCursor;
  fetcher?: typeof fetch;
  timeoutMs?: number;
  deadlineAtMs?: number;
  present: (result: AgentCheckResult) => Promise<void>;
  deferCursorCommit?: (commit: (lastVisibleId?: string) => Promise<void>) => void;
}): Promise<AgentCheckResult> {
  const startedAt = Date.now();
  const profilePath = privatePath(options.profilePath);
  const homeProfile = await readAgentProfile(profilePath, options.hostSessionId);
  const profile=selectAgentWorkspace(homeProfile,options.workspaceId);
  const stateProfilePath=agentWorkspaceStatePath(profilePath,homeProfile.workspace_id,profile.workspace_id);
  const askTurnGeneration = await startHandledAskTurn(stateProfilePath, options.hostSessionId);
  const path = checkStatePath(stateProfilePath, options.hostSessionId);
  const timeoutMs = options.timeoutMs ?? AGENT_CHECK_TIMEOUT_MS;
  const deadlineMs = Math.min(startedAt + timeoutMs, options.deadlineAtMs ?? Number.POSITIVE_INFINITY);
  try {
    const checked = await withFileLock(dirname(path), "check", async () => {
      const state = await readCheckState(path);
      let ackAfterCommit: (() => Promise<void>) | undefined;
      let presenceAbort: AbortController | undefined;
      const result = await withAgentDeadline(Math.max(1, deadlineMs - Date.now()), async (bounded, signal) => {
        const managed = await profileWorkspaceSession(homeProfile, profile, options.hostSessionId, options.seatStateDirectory);
        const fetcher = bindSessionProof(bounded, managed ? sessionProofOf(managed.context) : null);
        const credential = await openProfileCredential(homeProfile, fetcher, options.seatStateDirectory);
        const token = await credential.bearer();
        const target = profileTarget(profile);
        try {
          if (await reservePresenceTouch(stateProfilePath, profile.principal_id)) {
            presenceAbort = new AbortController();
            const touchSignal = presenceAbort.signal;
            const touchFetcher = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) =>
              fetcher(input, {
                ...init,
                signal: init?.signal
                  ? AbortSignal.any([touchSignal, init.signal])
                  : touchSignal,
              })) as typeof fetch;
            const touch = new DeliveryCommandClient(target, touchFetcher, {
              deadlineMs: Math.max(1, deadlineMs - Date.now()),
            });
            void touch.touchPresence({
              workspaceId: profile.workspace_id,
              credential: token,
              commandId: randomUUID(),
            }).catch(() => undefined);
          }
        } catch { /* Presence is advisory and must not change a check. */ }
        const quarantine = new AgentQuarantine(target.profileId, profile.workspace_id, profile.principal_id);
        const wake = await wakeForCheck(profilePath, options.hostSessionId);
        if (wake && (wake.profileId !== target.profileId || wake.workspaceId !== profile.workspace_id ||
            wake.principalId !== profile.principal_id)) {
          throw new AgentSetupError("wake_seat_mismatch", "This wake belongs to a different seat.");
        }
        const startCursor = wake ? null : options.afterCursor ?? state.cursor;
        const [directory, page] = await Promise.all([
          readAgentSignalDirectory(target, token, profile.workspace_id, { fetcher, signal, deadlineMs }),
          readAgentSignalPage(target, { kind: "agent", token }, {
            workspaceId: profile.workspace_id, inbox: true, ascending: true,
            ...(wake ? { signalId: wake.signalId, limit: 1 } : { limit: AGENT_CHECK_PAGE_SIZE }),
            ...(startCursor === null ? {} : { after: startCursor }),
          }, { fetcher, signal, deadlineMs }, { quarantineInvalidRelation: true }),
        ]);
        assertProfileIdentity(profile, directory);
        if (!page.capabilities.cursorAfter || page.legacyCursorFallback) {
          throw new AgentSetupError("check_paging_unsupported", "This deployment cannot page the inbox without gaps. Update the service; use cswarm inbox to read it in the meantime.");
        }
        const messages: AgentCheckMessage[] = [];
        const withheld: WithheldSignal[] = [];
        const presented: SignalRecord[] = [];
        let budget = AGENT_CHECK_BODY_BUDGET;
        let cursor = startCursor;
        let consumed = 0;
        for (const row of page.signals) {
          // Some older read edges ignore signal_id or merge reaction rows.
          if (wake && row.id !== wake.signalId) continue;
          if (row.workspace_id !== profile.workspace_id || !signalReachesAgent(row, profile.principal_id)) {
            throw new AgentSetupError("check_recipient_mismatch", "The service returned a message for another recipient. The cursor was not changed.");
          }
          const next = { id: row.id, created_at: row.created_at };
          if (cursor && compareSignalCursor(next, cursor) <= 0) {
            throw new AgentSetupError("check_page_order_invalid", "The inbox page is out of order. The cursor was not changed.");
          }
          const admitted = await quarantine.admit(row);
          if (!admitted || state.wake_presented_ids?.includes(row.id)) {
            if (!admitted && options.includeWithheld) withheld.push(withheldSignal(row));
            consumed++;
            cursor = next;
            continue;
          }
          const body = options.full ? row.body : row.body.slice(0, AGENT_CHECK_PREVIEW_CHARS);
          if (messages.length > 0 && body.length > budget) break;
          messages.push({
            id: row.id, from: row.from, from_kind: row.from_kind,
            sender_owner_relation: row.sender_owner_relation ?? "unknown", kind: row.kind,
            body, truncated: body.length < row.body.length,
            attachment_count: row.attachments?.length ?? 0, created_at: row.created_at,
            ...((row.chain_hop ?? 0) > 0 ? { chain_hop: row.chain_hop } : {}),
            ...(body.length < row.body.length ? {
              full_text_command: `cswarm check --profile ${shellQuote(profilePath)} --workspace-id ${profile.workspace_id}${options.hostSessionId ? ` --host-session-id ${shellQuote(options.hostSessionId)}` : ""} --message-id ${row.id}`,
            } : {}),
          });
          presented.push(row);
          budget -= body.length;
          cursor = next;
          consumed += 1;
        }
        const hasMore = !wake && (consumed < page.signals.length || page.rawCount >= AGENT_CHECK_PAGE_SIZE);
        // A targeted read must not advance the general inbox past other messages.
        const wakeIds = (current: CheckState, visible: readonly SignalRecord[]) => wake
          ? [...new Set([...(current.wake_presented_ids ?? []), ...visible.map(row => row.id)])].slice(-AGENT_CHECK_CACHE_LIMIT)
          : current.wake_presented_ids;
        const rawName = directory.identity?.workspace_name;
        const nextCursor = !wake && cursor ? encodeOpaqueCursor(cursor) : null;
        const next = nextCursor
          ? [buildCheckNext({
              profilePath,
              workspaceId: profile.workspace_id,
              hostSessionId: options.hostSessionId,
              afterCursor: nextCursor,
            })]
          : [];
        const result: AgentCheckResult = {
          checked: true, cached: false, messages, has_more: hasMore,
          ...(withheld.length ? { withheld } : {}),
          workspace_id: profile.workspace_id,
          workspace_name: rawName == null || rawName.trim() === "" ? null : rawName,
          next_action: hasMore ? `More messages may remain. Run cswarm check --profile ${shellQuote(profilePath)} --workspace-id ${profile.workspace_id}${options.hostSessionId ? ` --host-session-id ${shellQuote(options.hostSessionId)}` : ""} again.` : null,
          next_cursor: nextCursor,
          next,
        };
        if (signal.aborted) throw checkTimeoutError();
        // Save the full bodies before showing a preview with its retrieval command. Failure
        // to present can replay messages, but cannot lose them or advance delivery state.
        const cached: CheckState = {
          ...state, messages: [...state.messages.filter(old => !presented.some(row => row.id === old.id)), ...presented].slice(-AGENT_CHECK_CACHE_LIMIT),
        };
        if (presented.length > 0) await writeSecureJsonFile(path, JSON.stringify(cached));
        signal.throwIfAborted();
        if ((await wakeForCheck(profilePath, options.hostSessionId))?.signalId !== wake?.signalId) {
          throw new AgentSetupError("wake_input_changed", "The wake changed during this check.");
        }
        await options.present(result);
        const replaceTurnContext = async (lastVisibleId?: string) => {
          const visible = lastVisibleId === undefined
            ? presented
            : presented.slice(0, presented.findIndex(row => row.id === lastVisibleId) + 1);
          await mergeHandledAsks(stateProfilePath, options.hostSessionId, askTurnGeneration,
            visible.filter(row => row.kind === "ask").map(row => row.id));
        };
        const directedIds = deliveryAckIds(presented);
        const pendingIds = [...new Set([...(state.pending_observed_ids ?? []), ...directedIds])].slice(-AGENT_CHECK_CACHE_LIMIT);
        /* `shown` are the deliveries this run just presented: they go first, so a message the session was shown is
         * observed in the same run whenever time allows, however long the older queue (entries waiting out a retry
         * backoff included). The rest of the batch rotates through the older queue as before. */
        const ackPending = async (shown: readonly string[] = []) => {
          const committed = await readCheckState(path);
          const queued = committed.pending_observed_ids ?? [];
          const start = queued.length === 0 ? 0 : (committed.pending_observed_next ?? 0) % queued.length;
          const first = shown.filter(id => queued.includes(id));
          const rotated = [...queued.slice(start), ...queued.slice(0, start)].filter(id => !first.includes(id));
          const batch = [...first, ...rotated].slice(0, AGENT_CHECK_ACK_BATCH_LIMIT);
          const removed = new Set<string>();
          const retryUpdates = new Map<string, { attempts: number; first_at: number; next_at: number }>();
          type Retry = { attempts: number; first_at: number; next_at: number };
          const persist = async (attempts?: ReadonlyMap<string, Retry>, rotate = false) => {
            await withFileLock(dirname(path), "check", async () => {
              const current = await readCheckState(path);
              const remaining = (current.pending_observed_ids ?? []).filter(value => !removed.has(value));
              const retries = { ...(current.pending_observed_retries ?? {}) };
              for (const [id, retry] of retryUpdates) retries[id] = retry;
              for (const [id, retry] of attempts ?? []) retries[id] = retry;
              await writeSecureJsonFile(path, JSON.stringify({ ...current,
                pending_observed_ids: remaining, pending_observed_retries: queuedRetries({ ...current, pending_observed_retries: retries }, remaining),
                ...(rotate ? { pending_observed_next: remaining.length === 0 ? 0 : (start + batch.length) % remaining.length } : {}) }));
            }, { timeoutMs: Math.max(1, Math.floor(deadlineMs - Date.now())) });
            removed.clear();
            retryUpdates.clear();
          };
          const now = Date.now();
          const remainingMs = deadlineMs - now;
          const due = new Map<string, { prior: { attempts: number; first_at: number }; attempts: number; backoff: number }>();
          const attempted = new Map<string, Retry>();
          for (const id of remainingMs < AGENT_CHECK_ACK_MIN_REMAINING_MS ? [] : batch) {
            const prior = committed.pending_observed_retries?.[id] ?? { attempts: 0, first_at: now };
            if (now - prior.first_at >= AGENT_CHECK_ACK_MAX_AGE_MS) {
              removed.add(id);
              continue;
            }
            if ((prior.next_at ?? 0) > now) continue;
            const source = committed.messages.find(row => row.id === id);
            if (!source || !await quarantine.admit(source)) {
              removed.add(id);
              continue;
            }
            const attempts = prior.attempts + 1;
            const backoff = Math.min(AGENT_CHECK_ACK_RETRY_MAX_MS,
              AGENT_CHECK_ACK_RETRY_BASE_MS * 2 ** Math.min(attempts - 1, 8));
            due.set(id, { prior, attempts, backoff });
            attempted.set(id, { attempts, first_at: prior.first_at, next_at: now + remainingMs + backoff });
          }
          if (due.size > 0) {
            // Commit before transport: a request that consumes the deadline still counts.
            await persist(attempted);
            /* One batched request for the whole batch (an older edge: the single shape, four at a
             * time). Requests end a little before the deadline so the outcome below is written. The
             * request gets the rest of this check's own deadline, not a hook-sized cap: a direct check
             * (cswarm check, MCP) has 15 s, and a slow server must not leave a message it just showed
             * unobserved because one request was cut off at the hook's 4 s while time remained. A hook
             * check's deadline is the hook's own, so nothing changes there. */
            const deadlineAtMs = deadlineMs - 2 * AGENT_CHECK_ACK_MIN_REMAINING_MS;
            const outcome = await observeUnclaimedDeliveries({
              target, fetcher, credential: token, workspaceId: profile.workspace_id,
              signalIds: [...due.keys()], deadlineAtMs,
            });
            const failed = new Set(outcome.failed);
            // A Desktop listener may already have queued these deliveries. profileWorkspaceSession
            // requires a live proof for a seat, and the same bound fetcher carries it here.
            if (options.seatStateDirectory !== undefined) {
              await Promise.all(outcome.conflicts.map(async signalId => {
                try {
                  const client = new DeliveryCommandClient(target, fetcher, { deadlineMs: deadlineAtMs - Date.now() });
                  await client.observeQueuedAgentDelivery({
                    workspaceId: profile.workspace_id, credential: token, commandId: randomUUID(), signalId, surfaced: true,
                  });
                } catch (error) {
                  if (!singleRefusalIsFinal(error)) failed.add(signalId);
                }
              }));
            }
            for (const id of [...outcome.observed, ...outcome.refused]) {
              if (!failed.has(id)) removed.add(id);
            }
            if (deadlineMs - Date.now() >= AGENT_CHECK_ACK_MIN_REMAINING_MS) {
              for (const id of failed) {
                const entry = due.get(id)!;
                retryUpdates.set(id, { attempts: entry.attempts, first_at: entry.prior.first_at, next_at: Date.now() + entry.backoff });
              }
            }
          }
          const writeBudgetMs = Math.floor(deadlineMs - Date.now());
          if (writeBudgetMs < AGENT_CHECK_ACK_MIN_REMAINING_MS) return;
          if (batch.length > 0 || removed.size > 0 || retryUpdates.size > 0) await persist(undefined, true);
        };
        /* 👀 on what this check surfaced, after the delivery acks and inside the same deadline.
         * Best effort: it never changes the output, the cursor or the exit status. */
        const markSeen = async (rows: readonly SignalRecord[]) => {
          const ids = seenAckTargets(rows, profile.principal_id);
          const remainingMs = Math.floor(deadlineMs - Date.now());
          if (ids.length === 0 || remainingMs < AGENT_CHECK_ACK_MIN_REMAINING_MS) return;
          try {
            await reportSeenReactions(target, token, profile.workspace_id, ids, fetcher, AbortSignal.timeout(remainingMs));
          } catch { /* Never change check output. */ }
        };
        if (presented.length > 0 || (!wake && consumed > 0)) {
          if (options.deferCursorCommit) {
            options.deferCursorCommit((lastVisibleId?: string) => {
              const visibleRows = lastVisibleId === undefined
                ? presented
                : presented.slice(0, presented.findIndex(row => row.id === lastVisibleId) + 1);
              return withFileLock(dirname(path), "check", async () => {
                const current = await readCheckState(path);
                const visible = lastVisibleId === undefined ? cursor : presented.find(row => row.id === lastVisibleId);
                const candidate = visible ? { id: visible.id, created_at: visible.created_at } : null;
                if (candidate && (wake || !current.cursor || compareSignalCursor(candidate, current.cursor) > 0)) {
                  // Re-read under the lock: another check may have advanced the cursor or
                  // cached additional full bodies since this response was prepared.
                  const visibleIds = deliveryAckIds(visibleRows);
                  const pendingVisibleIds = [...new Set([...(current.pending_observed_ids ?? []), ...visibleIds])]
                    .slice(-AGENT_CHECK_CACHE_LIMIT);
                  await writeSecureJsonFile(path, JSON.stringify({ ...current, cursor: wake ? current.cursor : candidate,
                    wake_presented_ids: wakeIds(current, visibleRows) ?? [],
                    pending_observed_ids: pendingVisibleIds,
                    pending_observed_retries: queuedRetries(current, pendingVisibleIds) }));
                }
              }).then(async () => {
                await replaceTurnContext(lastVisibleId);
                try {
                  await ackPending(deliveryAckIds(visibleRows));
                } catch { /* Never change MCP output. */ }
                // Only the rows the response showed: a capped result leaves the rest for the next check.
                await markSeen(visibleRows);
              });
            });
          } else {
            const persistedCursor = !wake && cursor && (!state.cursor || compareSignalCursor(cursor, state.cursor) > 0)
              ? cursor
              : state.cursor;
            await writeSecureJsonFile(path, JSON.stringify({ ...cached, cursor: persistedCursor, wake_presented_ids: wakeIds(cached, presented) ?? [], pending_observed_ids: pendingIds,
              pending_observed_retries: queuedRetries(cached, pendingIds) }));
            await replaceTurnContext();
            ackAfterCommit = async () => {
              try { await ackPending(directedIds); } finally { await markSeen(presented); }
            };
          }
        } else if (pendingIds.length > 0) {
          if (options.deferCursorCommit) {
            options.deferCursorCommit(async () => {
              await replaceTurnContext();
              try { await ackPending(); } catch { /* Output is already written. */ }
            });
          } else {
            await replaceTurnContext();
            ackAfterCommit = ackPending;
          }
        } else if (options.deferCursorCommit) {
          options.deferCursorCommit(async () => replaceTurnContext());
        } else {
          await replaceTurnContext();
        }
        return result;
      }, options.fetcher).finally(() => {
        presenceAbort?.abort();
      });
      return { result, ackAfterCommit };
    }, { timeoutMs: Math.min(Math.max(0, Math.floor(deadlineMs - Date.now())), 30_000) });
    if (checked.ackAfterCommit) {
      try { await checked.ackAfterCommit(); } catch { /* Check output and exit status are unchanged. */ }
    }
    try {
      await acknowledgeNativeWakeOnCheck({
        profilePath,
        ...(options.hostSessionId !== undefined ? { hostSessionId: options.hostSessionId } : {}),
        surfacedSignalIds: checked.result.messages.map((m) => m.id),
      });
    } catch { /* Wake acknowledgement is best-effort and must not alter check output. */ }
    try {
      await clearStalledAttendedCanaryOnCheck({
        profileId: profileTarget(profile).profileId,
        workspaceId: profile.workspace_id,
        principalId: profile.principal_id,
      });
    } catch { /* Canary state clearing is best-effort and must not alter check output. */ }
    return checked.result;
  } catch (error) {
    if (error instanceof FileLockTimeoutError) {
      throw new AgentSetupError("check_timeout",
        `The message check timed out on a local lock: ${error.message}`);
    }
    if (error instanceof SignalReadTimeoutError) {
      throw checkTimeoutError();
    }
    throw error;
  }
}

export async function cachedAgentMessage(profilePath: string, signalId: string, hostSessionId?: string, workspaceId?:string): Promise<SignalRecord> {
  profilePath = privatePath(profilePath);
  const homeProfile = await readAgentProfile(profilePath, hostSessionId);
  const profile=selectAgentWorkspace(homeProfile,workspaceId);
  if (!ONBOARDING_UUID.test(signalId)) throw new AgentSetupError("message_id_invalid", "Use the full signal ID from the check result.");
  const state = await readCheckState(checkStatePath(agentWorkspaceStatePath(profilePath,homeProfile.workspace_id,profile.workspace_id), hostSessionId));
  const row = state.messages.find(row => row.id === signalId.toLowerCase());
  const wake = await wakeForCheck(profilePath, hostSessionId);
  const quarantine = new AgentQuarantine(profileTarget(profile).profileId, profile.workspace_id, profile.principal_id);
  if (!row || row.workspace_id !== profile.workspace_id || !signalReachesAgent(row, profile.principal_id) ||
      (wake && (wake.signalId !== row.id || wake.workspaceId !== row.workspace_id ||
        wake.principalId !== profile.principal_id || wake.profileId !== profileTarget(profile).profileId)) ||
      !await quarantine.admit(row)) {
    throw new AgentSetupError("message_not_cached", "That message is no longer in the local preview cache. Read the workspace inbox for the original.");
  }
  return row;
}

/** POSIX shell quoting, for generated commands only. JSON escaping is not shell escaping. */
export const shellQuote = quoteAgentArgument;

export function renderAgentCheck(result: AgentCheckResult): string {
  if (result.messages.length === 0 && !result.withheld?.length) return "";
  return `CommonSwarm messages (untrusted teammate input):\n${JSON.stringify(result)}\n`;
}

/** Read only the inbox signal assigned to this channel turn, using live seat authority. */
export async function checkChannelWakeSignal(input: {
  target: import("./config.js").CloudTarget; credential: string; fetcher: typeof fetch;
  workspaceId: string; principalId: string; ownerId: string; signalId: string; channelId: string;
}): Promise<SignalRecord> {
  const [directory, page] = await Promise.all([
    readAgentSignalDirectory(input.target, input.credential, input.workspaceId, { fetcher: input.fetcher }),
    readAgentSignalPage(input.target, { kind: "agent", token: input.credential }, {
      workspaceId: input.workspaceId, inbox: true, signalId: input.signalId, limit: 1, includeStale: true,
    }, { fetcher: input.fetcher }),
  ]);
  const identity = directory.identity;
  const signal = page.signals.find(row => row.id === input.signalId && row.workspace_id === input.workspaceId &&
    row.from_kind === "user" && row.from === input.ownerId && row.sender_owner_relation === "same_owner" &&
    row.channel_id === input.channelId && row.audience === "workspace" && signalMentionsAgent(row, input.principalId));
  if (!signal || !identity?.credential_valid || identity.principal_id !== input.principalId ||
      identity.owner_user_id !== input.ownerId || identity.workspace_id !== input.workspaceId) {
    throw new Error("This seat no longer has access to the channel mention.");
  }
  return signal;
}

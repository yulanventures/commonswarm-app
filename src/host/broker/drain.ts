import type { EngineAdapter } from "../engine-adapter/client.js";
import { stockCommandCanRun } from "./stock-commands.js";

type Row = Record<string, unknown>;

export type EngineStateGap =
  | "run_status" | "request_status" | "node_status" | "turn_item_status" | "shell_status"
  | "projection_read_failed" | "projection_mismatch" | "duplicate_thread" | "missing_subscribed_thread"
  | "snapshot_unavailable" | "snapshot_changed" | "dispatch_changed" | "broker_closed" | "ambiguous_dispatch";

export type ReportGap = (category: EngineStateGap, status?: unknown) => void;

function statusOf(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function row(value: unknown): Row {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Missing drain evidence");
  return value as Row;
}

export function startsRun(command: Row): boolean {
  return stockCommandCanRun(command) || command.type === "prepared-run.release" ||
    command.type === "prepared-run.retry" || command.type === "thread.create" || command.type === "thread.fork";
}

export function ownerStartsWork(kind: string, payload: Row): boolean {
  switch (kind) {
    case "turn.start":
    case "turn.steer":
    case "thread.launch":
    case "thread.handoff.apply":
    case "schedule.run_now":
      return true;
    case "schedule.toggle":
    case "schedule.upsert":
      return payload.enabled === true;
    case "orchestration.dispatchCommand":
      return startsRun(payload.command && typeof payload.command === "object" && !Array.isArray(payload.command)
        ? payload.command as Row : payload);
    default:
      return false;
  }
}

const active = new Set(["preparing", "starting", "running", "waiting"]);
const settled = new Set(["completed", "interrupted", "failed", "cancelled", "rolled_back"]);
const answered = new Set(["resolved", "expired", "cancelled", "approved", "denied", "declined", "saved", "accepted", "linked", "sent", "completed", "failed"]);

// Never infer idle from a workspace beacon (unknown native statuses map to "ready"),
// a bounded viewer subscription, or an empty set of currently subscribed bindings.
export async function inspectWork(
  engine: EngineAdapter,
  locallyActive: ReadonlySet<string>,
  pendingSecrets: () => Iterable<string>,
  reportGap?: ReportGap,
  onSettled?: (threadId: string) => void,
) {
  const counts = { running_turns: 0, queued_turns: 0, pending_requests: 0, running_tools: 0, unknown: 0 };
  const requests = new Set<string>();
  function unknown(category: EngineStateGap, status?: unknown) {
    counts.unknown++;
    reportGap?.(category, status);
  }
  function request(id: unknown) {
    if (typeof id !== "string" || !id) unknown("projection_mismatch");
    else requests.add(id);
  }
  function inspect(shell: Row, projection: Row) {
    const before = counts.unknown;
    const thread = row(projection.thread);
    if (thread.id !== shell.id || !Array.isArray(projection.runs) || !Array.isArray(projection.runtimeRequests) ||
        !Array.isArray(projection.turnItems) || !Array.isArray(projection.nodes)) throw new Error("Incomplete projection");
    let running = 0, queued = 0, tools = 0;
    for (const raw of projection.runs) {
      const status = statusOf(row(raw).status);
      if (status === "queued") queued++;
      else if (active.has(status)) running++;
      else if (!settled.has(status)) unknown("run_status", status);
    }
    if (shell.status === "queued") queued ||= 1;
    else if (active.has(statusOf(shell.status))) running ||= 1;
    else if (shell.status !== "idle" && !settled.has(statusOf(shell.status))) unknown("shell_status", shell.status);
    if (shell.activeRunId != null || thread.activeRunId != null || shell.activityRunStatus != null) running ||= 1;
    counts.running_turns += running;
    counts.queued_turns += queued;
    if (shell.pendingRuntimeRequest != null) request(row(shell.pendingRuntimeRequest).id);
    for (const raw of projection.runtimeRequests) {
      const req = row(raw);
      if (req.status === "pending") request(req.id);
      else if (!answered.has(statusOf(req.status))) unknown("request_status", req.status);
    }
    if (projection.pendingApprovals !== undefined) {
      if (!Array.isArray(projection.pendingApprovals)) unknown("projection_mismatch");
      else for (const approval of projection.pendingApprovals) request(row(approval).id);
    }
    for (const raw of projection.nodes) {
      const node = row(raw);
      if (node.status === "idle" || settled.has(statusOf(node.status))) continue;
      if (node.status !== "pending" && !active.has(statusOf(node.status))) unknown("node_status", node.status);
      else if (node.kind === "tool_call") tools++;
      else if (node.kind === "approval_request" || node.kind === "user_input_request") request(node.runtimeRequestId);
      else if (!running && !queued) unknown("node_status", node.status);
    }
    let toolItems = 0;
    for (const raw of projection.turnItems) {
      const item = row(raw);
      // Request items carry their own answer state; the turn-item status can stay open after it.
      const status = item.secretStatus ?? item.linkStatus ?? item.handoffStatus ?? item.feedbackStatus ?? item.status;
      if (typeof item.type !== "string") unknown("projection_mismatch");
      else if (item.type.endsWith("_request")) {
        if (status === "pending" || status === "open" || active.has(statusOf(status))) request(item.requestId ?? item.id);
        else if (!answered.has(statusOf(status)) && !settled.has(statusOf(status))) unknown("turn_item_status", status);
      } else if (status !== "idle" && !settled.has(statusOf(status))) {
        if (status === "pending" || active.has(statusOf(status))) {
          if (["command_execution", "dynamic_tool", "mcp_tool_call", "tool_call", "web_search", "file_search"].includes(item.type)) toolItems++;
          else if (!running && !queued) unknown("turn_item_status", status);
        } else unknown("turn_item_status", status);
      }
    }
    const tasks = shell.pendingBackgroundTasks === undefined ? [] : shell.pendingBackgroundTasks;
    const children = shell.runningSubagentCount === undefined ? 0 : shell.runningSubagentCount;
    if (!Array.isArray(tasks) || typeof children !== "number" || !Number.isSafeInteger(children) || children < 0) {
      unknown("projection_mismatch");
    } else {
      counts.running_tools += Math.max(tools, toolItems, tasks.length, children);
    }
    return !running && !queued && counts.unknown === before;
  }

  // Observe a fresh, unfiltered shell even on a host without a relay ticket. Keep
  // the stream through the scan so a concurrent change invalidates an idle read.
  const settledThreads: string[] = [];
  const duplicates = new Set<string>();
  let snapshotValid = true;
  let snapshotSeen = false;
  let resolveSnapshot!: (value: unknown) => void;
  const snapshot = new Promise<unknown>(resolve => { resolveSnapshot = resolve; });
  const unavailable = () => {
    snapshotValid = false;
    unknown("snapshot_unavailable");
    resolveSnapshot(null);
  };
  let unsubscribe;
  try {
    unsubscribe = await engine.subscribeShell({
      onItem(item) {
        if (item.kind === "snapshot" && item.resolvedRepositoryIdentityRoots === undefined && !snapshotSeen) {
          snapshotSeen = true;
          resolveSnapshot(item.snapshot);
        } else if (item.kind !== "cursor" && item.kind !== "synchronized" && item.resolvedRepositoryIdentityRoots === undefined) {
          snapshotValid = false;
          unknown("snapshot_changed");
        }
      },
      onError: unavailable, onEnd: unavailable,
    }, { omitIdleSubagents: false, omitOlderSettled: false });
    // A failed observation is busy. This deadline never permits teardown.
    const timer = setTimeout(unavailable, 5000);
    const live = await snapshot.finally(() => clearTimeout(timer));
    const archived = await engine.invokeRpc("orchestration.getArchivedShellSnapshot", {});
    const threads = new Map<string, Row>();
    for (const view of [live, archived]) {
      const rows = row(view).threads;
      if (!Array.isArray(rows)) throw new Error("Missing shell");
      for (const raw of rows) {
        const thread = row(raw);
        if (typeof thread.id !== "string" || !thread.id) unknown("snapshot_unavailable");
        else if (threads.has(thread.id)) {
          duplicates.add(thread.id);
          unknown("duplicate_thread");
        } else threads.set(thread.id, thread);
      }
    }
    // A subscribed run missing from both snapshots is not evidence of completion.
    for (const id of locallyActive) if (!threads.has(id)) unknown("missing_subscribed_thread");
    // Bound concurrent reads and drop transcript bodies immediately after counting.
    const entries = threads.entries();
    await Promise.all(Array.from({ length: Math.min(4, threads.size) }, async () => {
      for (const [id, shell] of entries) {
        let projection;
        try { projection = await engine.getThreadProjection(id); }
        catch { unknown("projection_read_failed"); continue; }
        try {
          if (inspect(shell, projection) && onSettled && !duplicates.has(id)) settledThreads.push(id);
        } catch { unknown("projection_mismatch"); }
      }
    }));
  } catch {
    unavailable();
  } finally {
    try { await unsubscribe?.(); } catch { unavailable(); }
  }
  if (snapshotValid) for (const id of settledThreads) onSettled?.(id);
  for (const id of pendingSecrets()) requests.add(id);
  counts.pending_requests = requests.size;
  return counts;
}

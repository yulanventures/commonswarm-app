/** Transaction-scoped to-do adapter. Callers MUST use db.begin: events,
 * projections, receipts, audit and the optional notice commit together.
 * Access is the existing household store's credential recheck, never model input.
 * Lock order: workspace/access rows, stream, projection rows.
 */
import type postgres from 'postgres';
import { discoverLocalTargets } from '../_shared/agent-auth.ts';
import { loadHouseholdContentAccess } from './household-content-access.ts';
import type { HouseholdIdentity } from './household-objects.ts';
import type { HouseholdAccessFacts } from '../_shared/household-object-policy.d.ts';
import type { HouseholdTodoState, Todo, TodoCommand, TodoComment, TodoGate, Party, TodoNotice, TodoOutcome } from '../_shared/household-todos.d.ts';
import type { AgentWorkFacts } from '../_shared/household-todo-policy.d.ts';
import {
  WorkspaceDekRingV2,
  decryptCloudRecordTextV2,
} from '../_shared/cloud-record-v2.ts';
import {
  createCommandEdgeWrappedDekStore,
  maybePrepareCommentInsertV2,
  maybePrepareTodoWriteV2,
  resolveCommandEdgeCloudEncryptionRuntime,
  type CommandEdgeCloudEncryptionRuntime,
} from './cloud-encryption-v2.ts';

type Sql = postgres.TransactionSql<Record<string, unknown>>;
type Core = Pick<typeof import('../_shared/household-todos.d.ts'), 'decideTodo' | 'reduceTodoEvents' | 'emptyHouseholdTodoState' | 'evaluateGate'>
  & Pick<typeof import('../_shared/household-object-policy.d.ts'), 'householdAccessRefusal'>
  & Pick<typeof import('../_shared/household-todo-policy.d.ts'), 'agentWorkState' | 'TODO_IDENTITY_WRITE_HOURLY_LIMIT' | 'TODO_WORKSPACE_WRITE_HOURLY_LIMIT'>;
export type HouseholdTodoAccess = (tx: Sql, workspaceId: string, identity: HouseholdIdentity) => Promise<{ facts: HouseholdAccessFacts; now: number } | null>;
export type HouseholdTodoNoticeReceipt = { to: readonly Party[]; status: 'sent'; signal_id: string }
  | { to: readonly Party[]; status: 'not_sent'; reason: 'signal_rate_limited' | 'recipient_not_live' | 'recipient_access_refused' };
export type HouseholdTodoNoticePort = (tx: Sql, workspaceId: string, identity: HouseholdIdentity, notice: TodoNotice) => Promise<HouseholdTodoNoticeReceipt>;
export type HouseholdTodoQuery =
  | { kind: 'todo_list'; scope: 'open' | 'all'; assignee?: Party; offset?: number; limit?: number }
  | { kind: 'todo_read'; todo_id: string; comment_offset?: number }
  | { kind: 'comment_list'; target: TodoComment['target']; offset?: number; limit?: number }
  | { kind: 'todo_queue'; principal_id?: string; section?: 'working' | 'up_next' | 'not_yet' | 'requests'; offset?: number; limit?: number };
export class HouseholdTodoAccessChanged extends Error {
  constructor() { super('Household access changed during the command.'); this.name = 'HouseholdTodoAccessChanged'; }
}
const json = (tx: Sql, value: unknown) => tx.json(value as postgres.JSONValue);
const iso = (value: unknown): string => new Date(value as string).toISOString();
const nullableIso = (value: unknown): string | null => value == null ? null : iso(value);
const stamp = (value: unknown): number | null => value == null ? null : Date.parse(iso(value));
const actor = (user: unknown, principal: unknown) => ({ user_id: String(user), principal_id: principal == null ? null : String(principal) });
const party = (user: unknown, principal: unknown): Party | null => principal != null ? { kind: 'agent', id: String(principal) } : user != null ? { kind: 'user', id: String(user) } : null;
const pageBytes = (page: unknown) => new TextEncoder().encode(JSON.stringify(JSON.stringify(page))).length;
const PAGE_BUDGET = 28 * 1024;
const bounded = (value: number | undefined, fallback: number, cap: number) => value === undefined ? fallback : Number.isSafeInteger(value) && value >= 0 ? Math.min(value, cap) : 0;
const gateFromRow = (row: Record<string, unknown>): TodoGate => row.gate_kind === 'hold' ? { kind: 'hold', note: row.gate_note as string | null }
  : row.gate_kind === 'after' ? { kind: 'after', todo_id: String(row.gate_todo_id) }
    : row.gate_kind === 'at' ? { kind: 'at', at: iso(row.gate_at) } : { kind: 'none' };
function todoFromRow(r: Record<string, unknown>): Todo {
  const originPlacement = r.origin_placement === 'channel' || r.origin_placement === 'general'
    || r.origin_placement === 'dm' || r.origin_placement === 'group_dm'
    ? r.origin_placement
    : 'workspace';
  const originChannelId = originPlacement === 'channel' && r.origin_channel_id != null
    ? String(r.origin_channel_id).toLowerCase()
    : null;
  const originConversationId = (originPlacement === 'dm' || originPlacement === 'group_dm') && r.origin_conversation_id != null
    ? String(r.origin_conversation_id).toLowerCase()
    : null;
  return { workspace_id: String(r.workspace_id), todo_id: String(r.todo_id), version: Number(r.version),
    kind: r.kind === 'approval' ? 'approval' : 'task',
    title: String(r.title), notes: String(r.notes),
    state: r.state as Todo['state'], due_on: r.due_on == null ? null : r.due_on instanceof Date ? iso(r.due_on).slice(0, 10) : String(r.due_on).slice(0, 10),
    created_by: actor(r.created_by_user, r.created_by_principal), created_at: iso(r.created_at), assignee: party(r.assignee_user, r.assignee_principal),
    assigned_by: r.assigned_by_user == null ? null : actor(r.assigned_by_user, r.assigned_by_principal), assigned_at: nullableIso(r.assigned_at),
    offer: r.offer_id == null ? null : { offer_id: String(r.offer_id), to: party(r.offer_user, r.offer_principal)!, decider_user_id: String(r.offer_decider),
      start: r.offer_start as 'queue' | 'now', gate: r.offer_gate as TodoGate, by: actor(r.offer_by_user, r.offer_by_principal), at: iso(r.offered_at) },
    gate: gateFromRow(r), gate_set_by: r.gate_set_by as string | null, queue_rank: r.queue_rank == null ? null : Number(r.queue_rank),
    state_by: actor(r.state_by_user, r.state_by_principal), state_at: iso(r.state_at), comment_count: Number(r.comment_count),
    decision_status: r.decision_status === 'approved' || r.decision_status === 'declined' ? r.decision_status : null,
    decision_by_user: r.decision_by_user == null ? null : String(r.decision_by_user),
    decision_at: nullableIso(r.decision_at),
    decision_note: r.decision_note == null ? null : String(r.decision_note),
    origin_placement: originPlacement, origin_channel_id: originChannelId, origin_conversation_id: originConversationId };
}
const commentFromRow = (r: Record<string, unknown>): TodoComment => ({ comment_id: String(r.comment_id),
  target: { kind: r.target_kind, id: String(r.target_id) } as TodoComment['target'], author: actor(r.author_user, r.author_principal),
  body: String(r.body), mentions: r.mentions as Party[], created_at: iso(r.created_at) });
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') return `{${Object.entries(value).filter(([, v]) => v !== undefined).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(',')}}`;
  return JSON.stringify(value);
}
async function digestOf(command: TodoCommand): Promise<string> {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(command)))), b => b.toString(16).padStart(2, '0')).join('');
}

function redactTodoFields(todo: Todo): Todo {
  const { origin_placement: _originPlacement, origin_channel_id: _originChannelId, origin_conversation_id: _originConversationId, ...clean } = todo;
  return clean;
}
function redactTodoOutcome(outcome: TodoOutcome): TodoOutcome {
  if (outcome.status === 'committed' && 'todo_id' in outcome.value) {
    return { status: 'committed', value: redactTodoFields(outcome.value) };
  }
  if (outcome.status === 'conflict') {
    return { status: 'conflict', current: redactTodoFields(outcome.current) };
  }
  return outcome;
}

export async function checkAgentHouseholdContentAccess(
  tx: Sql,
  workspaceId: string,
  principalId: string,
  core: Pick<Core, 'householdAccessRefusal'>,
  options: { lock?: boolean } = {},
): Promise<'none' | 'read' | 'read_write'> {
  // These are durable candidate identities, never accepted as credentials.
  // The same facts/policy used for actual content decide each candidate.
  // Read-only MVCC callers pass { lock: false } inside a settled savepoint check.
  const planned = await discoverLocalTargets(tx, workspaceId, { principals: [principalId], tokens: [] });
  const tokenIds = [...new Set(planned.flatMap(r => r.token_id ? [r.token_id] : []))];
  const candidates = await tx`SELECT s.owner_user_id,s.seat_id AS connection_id,s.grant_id,h.handle,g.provider_grant_id FROM swarm.hosted_mcp_seats s
      JOIN swarm.hosted_mcp_seat_handles h ON h.seat_id=s.seat_id AND h.revoked_at IS NULL
      JOIN swarm.hosted_mcp_grants g ON g.grant_id=s.grant_id
      WHERE s.workspace_id=${workspaceId}::uuid AND s.principal_id=${principalId}::uuid
      UNION ALL SELECT DISTINCT c.owner_user_id,t.token_id AS connection_id,c.grant_id,NULL,NULL
      FROM swarm.household_content_connections c
      JOIN swarm.agent_tokens original ON original.token_id=c.connection_id AND original.run_id=c.grant_id
        AND original.principal_id=c.principal_id
      LEFT JOIN swarm.renewal_grants g ON g.renewal_grant_id=c.renewal_grant_id
        AND g.principal_id=c.principal_id AND g.run_id=c.grant_id AND g.created_by=c.owner_user_id
      JOIN swarm.agent_tokens t ON t.run_id=c.grant_id AND t.principal_id=c.principal_id
        AND (c.renewal_grant_id IS NULL AND t.token_id=c.connection_id
          OR t.renewal_grant_id=c.renewal_grant_id AND t.lineage_id=original.lineage_id)
      JOIN swarm.agent_runs r ON r.run_id=t.run_id AND r.principal_id=t.principal_id
      JOIN swarm.devices d ON d.device_id=r.device_id
      WHERE t.token_id=ANY(${tokenIds}::uuid[]) AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp() AND NOT t.surrender_only
        AND (c.renewal_grant_id IS NULL OR g.renewal_grant_id IS NOT NULL
          AND g.revoked_at IS NULL AND g.connection_expired_at IS NULL
          AND (g.connection_expires_at IS NULL OR g.connection_expires_at>clock_timestamp())
          AND ((SELECT ap.token_id FROM swarm.local_content_approval_workspaces ap WHERE ap.renewal_grant_id=g.renewal_grant_id AND ap.workspace_id=${workspaceId}::uuid) IS NULL OR (SELECT ap.token_id FROM swarm.local_content_approval_workspaces ap WHERE ap.renewal_grant_id=g.renewal_grant_id AND ap.workspace_id=${workspaceId}::uuid)=c.connection_id))
        AND swarm.admin_child_live(t.parent_admin_grant_id,${workspaceId}::uuid)
        AND swarm.admin_child_scopes_live(t.parent_admin_grant_id,t.scopes)
        AND NOT EXISTS(SELECT 1 FROM swarm.revocation_tombstones z
          WHERE z.kind='renewal_grant' AND z.target_id=t.renewal_grant_id)
        AND r.ended_at IS NULL AND d.revoked_at IS NULL
        AND NOT EXISTS(SELECT 1 FROM swarm.revocation_tombstones rt WHERE
          (rt.kind='token' AND rt.target_id=t.token_id) OR (rt.kind='principal' AND rt.target_id=t.principal_id)
          OR (rt.kind='run' AND rt.target_id=t.run_id) OR (rt.kind='device' AND rt.target_id=d.device_id)
          OR (rt.kind='membership' AND rt.target_id=c.owner_user_id)
          OR (rt.kind IN ('lineage','family') AND rt.target_id=t.lineage_id))
        AND c.workspace_id=${workspaceId}::uuid AND c.principal_id=${principalId}::uuid AND c.hosted_grant_id IS NULL`;
  let result: 'none' | 'read' | 'read_write' = 'none';
  for (const candidate of candidates) {
    if (candidate.handle) {
      // Existing hosted-read authority, never OAuth-runtime membership.
      const [role] = await tx`SELECT current_setting('role') AS value`;
      let live = false;
      await tx`SELECT set_config('role','swarm_read',true)`;
      try {
        const [row] = await tx`SELECT EXISTS(SELECT 1 FROM swarm.resolve_hosted_seat_read_authorization(
            ${candidate.grant_id}::uuid,${candidate.handle}::text,'whoami') a
            WHERE a.workspace_id=${workspaceId}::uuid AND a.principal_id=${principalId}::uuid
              AND a.owner_user_id=${candidate.owner_user_id}::uuid)
            AND commonswarm_oauth.provider_family_active(${candidate.provider_grant_id}::text) AS live`;
        live = row?.live === true;
      } finally { await tx`SELECT set_config('role',${String(role!.value)},true)`; }
      if (!live) continue;
    }
    const checked = await loadHouseholdContentAccess(tx, workspaceId, { user_id: String(candidate.owner_user_id), principal_id: principalId,
      run_id: null, connection: { connection_id: String(candidate.connection_id), grant_id: String(candidate.grant_id) } }, options);
    if (!checked || core.householdAccessRefusal(checked.facts, workspaceId, 'read', checked.now)) continue;
    if (!core.householdAccessRefusal(checked.facts, workspaceId, 'create', checked.now)
      || !core.householdAccessRefusal(checked.facts, workspaceId, 'update', checked.now)) return 'read_write';
    result = 'read';
  }
  return result;
}

export function createHouseholdTodoStore({
  core,
  access,
  notice,
  cloudEncryptionRuntime,
}: {
  core: Core;
  access: HouseholdTodoAccess;
  notice: HouseholdTodoNoticePort;
  cloudEncryptionRuntime?: CommandEdgeCloudEncryptionRuntime;
}) {
  const encryptionRuntime =
    cloudEncryptionRuntime ??
    resolveCommandEdgeCloudEncryptionRuntime((name) =>
      typeof Deno !== 'undefined' ? Deno.env.get(name) : undefined,
    );
  async function hydrateTodoRowV2(tx: Sql, workspaceId: string, row: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!encryptionRuntime.readV2Enabled || Number(row.content_encryption_version ?? 1) !== 2) return row;
    if (!encryptionRuntime.kekProvider) throw new Error('Cloud KEK provider required to decrypt v2 todo row.');
    const env = row.content_ciphertext_v2 as Record<string, unknown> | null | undefined;
    if (!env || typeof env !== 'object') return row;
    const ring = new WorkspaceDekRingV2({
      kekProvider: encryptionRuntime.kekProvider,
      store: createCommandEdgeWrappedDekStore(tx),
    });
    const rev = row.content_data_revision as string | number | bigint;
    const todoId = String(row.todo_id);
    const out: Record<string, unknown> = { ...row };
    for (const col of ['title', 'notes', 'gate_note'] as const) {
      if (Object.prototype.hasOwnProperty.call(env, col)) {
        out[col] = await decryptCloudRecordTextV2(
          ring,
          { workspace_id: workspaceId, table: 'swarm.household_todos', record_id: todoId, column: col, data_revision: rev },
          env[col],
        );
      }
    }
    return out;
  }
  async function hydrateCommentRowV2(tx: Sql, workspaceId: string, row: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!encryptionRuntime.readV2Enabled || Number(row.content_encryption_version ?? 1) !== 2) return row;
    if (!encryptionRuntime.kekProvider) throw new Error('Cloud KEK provider required to decrypt v2 comment row.');
    const env = row.content_ciphertext_v2 as Record<string, unknown> | null | undefined;
    if (!env || typeof env !== 'object' || !Object.prototype.hasOwnProperty.call(env, 'body')) return row;
    const ring = new WorkspaceDekRingV2({
      kekProvider: encryptionRuntime.kekProvider,
      store: createCommandEdgeWrappedDekStore(tx),
    });
    const body = await decryptCloudRecordTextV2(
      ring,
      {
        workspace_id: workspaceId,
        table: 'swarm.household_comments',
        record_id: String(row.comment_id),
        column: 'body',
        data_revision: row.content_data_revision as string | number | bigint,
      },
      env.body,
    );
    return { ...row, body };
  }
  async function authorize(tx: Sql, workspaceId: string, identity: HouseholdIdentity, op: 'read' | 'create' | 'update') {
    const checked = await access(tx, workspaceId, identity);
    const denied = checked ? core.householdAccessRefusal(checked.facts, workspaceId, op, checked.now) : 'workspace_access_refused';
    return { checked, denied };
  }
  async function state(tx: Sql, workspaceId: string, create: boolean): Promise<HouseholdTodoState> {
    if (create) await tx`INSERT INTO swarm.household_todo_streams(workspace_id,stream_id,last_seq) VALUES (${workspaceId}::uuid,${crypto.randomUUID()}::uuid,-1) ON CONFLICT(workspace_id) DO NOTHING`;
    const [stream] = create
      ? await tx`SELECT stream_id,last_seq FROM swarm.household_todo_streams WHERE workspace_id=${workspaceId}::uuid FOR UPDATE`
      : await tx`SELECT stream_id,last_seq FROM swarm.household_todo_streams WHERE workspace_id=${workspaceId}::uuid`;
    const current = core.emptyHouseholdTodoState(workspaceId, stream ? String(stream.stream_id) : crypto.randomUUID());
    current.last_seq = stream ? Number(stream.last_seq) : -1;
    const rows = create
      ? await tx`SELECT * FROM swarm.household_todos WHERE workspace_id=${workspaceId}::uuid ORDER BY todo_id FOR UPDATE`
      : await tx`SELECT * FROM swarm.household_todos WHERE workspace_id=${workspaceId}::uuid ORDER BY todo_id`;
    const hydratedRows = encryptionRuntime.readV2Enabled
      ? await Promise.all(rows.map((r) => hydrateTodoRowV2(tx, workspaceId, r)))
      : rows;
    current.todos = Object.fromEntries(hydratedRows.map(r => { const todo = todoFromRow(r); return [todo.todo_id, todo]; }));
    const policies = await tx`SELECT principal_id,accepts_from,set_by_user,set_at FROM swarm.household_agent_work_policies WHERE workspace_id=${workspaceId}::uuid`;
    current.policies = Object.fromEntries(policies.map(r => [String(r.principal_id), { principal_id: String(r.principal_id), accepts_from: r.accepts_from as 'owner' | 'anyone', set_by_user: String(r.set_by_user), set_at: iso(r.set_at) }]));
    return current;
  }
  async function audit(tx: Sql, workspaceId: string, identity: HouseholdIdentity, request: string, command: TodoCommand, digest: string, outcome: TodoOutcome, replayed = false) {
    await tx`INSERT INTO swarm.household_object_audit(audit_id,workspace_id,command_id,actor_user,actor_principal,occurred_at,command_kind,request_digest,outcome,reason_code)
      SELECT ${crypto.randomUUID()}::uuid,${workspaceId}::uuid,${request},${identity.user_id}::uuid,${identity.principal_id}::uuid,clock_timestamp(),${command.kind},${digest},${replayed ? 'replay' : outcome.status},${outcome.status === 'refused' ? outcome.reason : null}
      FROM swarm.workspaces WHERE workspace_id=${workspaceId}::uuid`;
  }
  async function rate(tx: Sql, key: string, limit: number) {
    const [row] = await tx`INSERT INTO swarm.rate_buckets(bucket_key,window_start,count) VALUES (${key},date_trunc('hour',statement_timestamp()),1)
      ON CONFLICT(bucket_key,window_start) DO UPDATE SET count=LEAST(swarm.rate_buckets.count+1,${limit + 1}) RETURNING count`;
    return Number(row!.count) - 1;
  }
  async function saveTodo(tx: Sql, todo: Todo, lastSeq: number) {
    const gate = todo.gate, offer = todo.offer;
    const originPlacement = todo.origin_placement === 'channel' || todo.origin_placement === 'general'
      || todo.origin_placement === 'dm' || todo.origin_placement === 'group_dm'
      ? todo.origin_placement : 'workspace';
    const originChannelId = originPlacement === 'channel' && todo.origin_channel_id ? todo.origin_channel_id.toLowerCase() : null;
    const originConversationId = (originPlacement === 'dm' || originPlacement === 'group_dm') && todo.origin_conversation_id
      ? todo.origin_conversation_id.toLowerCase() : null;
    const preparedTodoV2 = await maybePrepareTodoWriteV2(
      encryptionRuntime,
      tx,
      todo.workspace_id,
      todo.todo_id,
      todo.version,
      { title: todo.title, notes: todo.notes, gate_note: gate.kind === 'hold' ? gate.note : null },
    );
    const record = { workspace_id: todo.workspace_id, todo_id: todo.todo_id, version: todo.version,
      kind: todo.kind === 'approval' ? 'approval' : 'task',
      title: preparedTodoV2.title, notes: preparedTodoV2.notes, state: todo.state, due_on: todo.due_on,
      created_by_user: todo.created_by.user_id, created_by_principal: todo.created_by.principal_id, created_at: todo.created_at,
      assignee_user: todo.assignee?.kind === 'user' ? todo.assignee.id : null, assignee_principal: todo.assignee?.kind === 'agent' ? todo.assignee.id : null,
      assigned_by_user: todo.assigned_by?.user_id ?? null, assigned_by_principal: todo.assigned_by?.principal_id ?? null, assigned_at: todo.assigned_at,
      offer_id: offer?.offer_id ?? null, offer_user: offer?.to.kind === 'user' ? offer.to.id : null, offer_principal: offer?.to.kind === 'agent' ? offer.to.id : null,
      offer_decider: offer?.decider_user_id ?? null, offer_start: offer?.start ?? null, offer_gate: offer ? json(tx, offer.gate) : null,
      offer_by_user: offer?.by.user_id ?? null, offer_by_principal: offer?.by.principal_id ?? null, offered_at: offer?.at ?? null,
      gate_kind: gate.kind, gate_note: preparedTodoV2.gate_note, gate_todo_id: gate.kind === 'after' ? gate.todo_id : null,
      gate_at: gate.kind === 'at' ? gate.at : null, gate_set_by: todo.gate_set_by, queue_rank: todo.queue_rank,
      state_by_user: todo.state_by.user_id, state_by_principal: todo.state_by.principal_id, state_at: todo.state_at, comment_count: todo.comment_count, last_seq: lastSeq,
      decision_status: todo.decision_status ?? null, decision_by_user: todo.decision_by_user ?? null,
      decision_at: todo.decision_at ?? null, decision_note: todo.decision_note ?? null,
      origin_placement: originPlacement, origin_channel_id: originChannelId, origin_conversation_id: originConversationId,
      content_encryption_version: preparedTodoV2.content_encryption_version,
      content_data_revision: preparedTodoV2.content_data_revision,
      content_ciphertext_v2: preparedTodoV2.content_ciphertext_v2 ? json(tx, preparedTodoV2.content_ciphertext_v2) : null };
    // kind, origin_placement, origin_channel_id and origin_conversation_id are immutable creation provenance: never overwritten on UPDATE.
    const mutableKeys = Object.keys(record).filter(k =>
      k !== 'workspace_id' && k !== 'todo_id' && k !== 'kind'
      && k !== 'origin_placement' && k !== 'origin_channel_id' && k !== 'origin_conversation_id',
    ) as (keyof typeof record)[];
    await tx`INSERT INTO swarm.household_todos ${tx(record)} ON CONFLICT(workspace_id,todo_id) DO UPDATE SET ${tx(record, ...mutableKeys)}`;
  }
  async function write(tx: Sql, workspaceId: string, identity: HouseholdIdentity, requestId: string, command: TodoCommand) {
    const op = command.kind === 'todo_create' || command.kind === 'todo_comment' ? 'create' : 'update';
    const digest = await digestOf(command);
    const { denied } = await authorize(tx, workspaceId, identity, op);
    if (denied) {
      const outcome = { status: 'refused' as const, reason: denied };
      await audit(tx, workspaceId, identity, requestId, command, digest, outcome);
      return { outcome, events: [], notices: [], replayed: false };
    }
    const current = await state(tx, workspaceId, true);
    const postLock = await authorize(tx, workspaceId, identity, op);
    if (postLock.denied) {
      const outcome = { status: 'refused' as const, reason: postLock.denied };
      await audit(tx, workspaceId, identity, requestId, command, digest, outcome);
      return { outcome, events: [], notices: [], replayed: false };
    }
    const principal = identity.principal_id ?? identity.user_id;
    const [previous] = await tx`SELECT request_digest,outcome FROM swarm.household_todo_receipts WHERE workspace_id=${workspaceId}::uuid AND principal=${principal}::uuid AND command_id=${requestId}`;
    if (previous) {
      const replayed = previous.request_digest === digest;
      const stored = previous.outcome as { outcome: TodoOutcome; notices: HouseholdTodoNoticeReceipt[] };
      const outcome = redactTodoOutcome(replayed ? stored.outcome : { status: 'refused' as const, reason: 'request_id_reused' as const });
      await audit(tx, workspaceId, identity, requestId, command, digest, outcome, replayed);
      return { outcome, events: [], notices: replayed ? stored.notices : [], replayed };
    }
    const members = await tx`SELECT user_id,workspace_id,revoked_at,role FROM swarm.memberships WHERE workspace_id=${workspaceId}::uuid`;
    const agents = await tx`SELECT p.principal_id,am.workspace_id,p.owner_user_id,coalesce(p.revoked_at,am.revoked_at) AS revoked_at FROM swarm.agent_principals p JOIN swarm.agent_workspace_memberships am USING(principal_id,owner_user_id) WHERE am.workspace_id=${workspaceId}::uuid`;
    const [objects] = await tx`SELECT projection FROM swarm.household_object_streams WHERE workspace_id=${workspaceId}::uuid`;
    const projection = objects?.projection as { objects?: Record<string, { object_id: string; kind: 'list' | 'doc' | 'file' }> } | undefined;
    const identityAttempts = await rate(tx, `todo:${identity.principal_id ? 'agent' : 'user'}:${principal.toLowerCase()}`, core.TODO_IDENTITY_WRITE_HOURLY_LIMIT);
    const workspaceAttempts = await rate(tx, `todo:ws:${workspaceId.toLowerCase()}`, core.TODO_WORKSPACE_WRITE_HOURLY_LIMIT);
    let originChannelAccessible = false;
    let originConversationAccessible = false;
    if (
      command.kind === 'todo_create' &&
      command.origin_placement === 'channel' &&
      typeof command.origin_channel_id === 'string' &&
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(command.origin_channel_id)
    ) {
      const [accessRow] = await tx<{ ok: boolean }[]>`
        SELECT swarm.actor_can_access_channel(
          ${workspaceId}::uuid,
          ${command.origin_channel_id}::uuid,
          ${identity.principal_id ? 'agent' : 'user'},
          ${(identity.principal_id ?? identity.user_id)}::uuid
        ) AS ok
      `;
      originChannelAccessible = accessRow?.ok === true;
    }
    if (
      command.kind === 'todo_create' &&
      (command.origin_placement === 'dm' || command.origin_placement === 'group_dm') &&
      typeof command.origin_conversation_id === 'string' &&
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(command.origin_conversation_id)
    ) {
      const [accessRow] = await tx<{ ok: boolean }[]>`
        SELECT swarm.actor_can_access_direct_conversation(
          ${workspaceId}::uuid,
          ${command.origin_conversation_id}::uuid,
          ${command.origin_placement},
          ${identity.principal_id ? 'agent' : 'user'},
          ${(identity.principal_id ?? identity.user_id)}::uuid
        ) AS ok
      `;
      originConversationAccessible = accessRow?.ok === true;
    }
    const decision = core.decideTodo(current, command, { access: postLock.checked!.facts, now: postLock.checked!.now, command_id: requestId, request_digest: digest,
      seq: current.last_seq + 1, event_ids: Array.from({ length: 16 }, () => crypto.randomUUID()), todo_id: crypto.randomUUID(), offer_id: crypto.randomUUID(), comment_id: crypto.randomUUID(),
      members: members.map(r => ({ user_id: String(r.user_id), workspace_id: String(r.workspace_id), revoked_at: stamp(r.revoked_at), role: r.role as 'owner' | 'admin' | 'member' })),
      agents: agents.map(r => ({ principal_id: String(r.principal_id), workspace_id: String(r.workspace_id), owner_user_id: String(r.owner_user_id), revoked_at: stamp(r.revoked_at) })),
      objects: Object.values(projection?.objects ?? {}).map(o => ({ kind: o.kind, id: o.object_id })),
      origin_channel_accessible: originChannelAccessible,
      origin_conversation_accessible: originConversationAccessible,
      identity_write_attempts: identityAttempts, workspace_write_attempts: workspaceAttempts });
    if (decision.notices.length > 1) throw new RangeError('A to-do command may post at most one notice.');
    const next = core.reduceTodoEvents(current, decision.events);
    for (const event of decision.events) await tx`INSERT INTO swarm.household_todo_events(workspace_id,seq,event_id,occurred_at,event)
      VALUES (${workspaceId}::uuid,${event.seq},${event.event_id}::uuid,${new Date(event.occurred_at_server)},${json(tx, event)})`;
    for (const todo of Object.values(next.todos)) if (JSON.stringify(todo) !== JSON.stringify(current.todos[todo.todo_id])) await saveTodo(tx, todo, next.last_seq);
    const notices: HouseholdTodoNoticeReceipt[] = [];
    for (const intent of decision.notices) notices.push(await notice(tx, workspaceId, identity, intent));
    for (const comment of Object.values(next.comments)) {
      const preparedCommentV2 = await maybePrepareCommentInsertV2(
        encryptionRuntime,
        tx,
        workspaceId,
        comment.comment_id,
        { body: comment.body },
      );
      await tx`INSERT INTO swarm.household_comments(workspace_id,comment_id,target_kind,target_id,author_user,author_principal,body,mentions,notice_signal_id,seq,created_at,content_encryption_version,content_data_revision,content_ciphertext_v2)
        VALUES (${workspaceId}::uuid,${comment.comment_id}::uuid,${comment.target.kind},${comment.target.id},${comment.author.user_id}::uuid,${comment.author.principal_id}::uuid,
        ${preparedCommentV2.body},${json(tx, comment.mentions)},${notices[0]?.status === 'sent' ? notices[0].signal_id : null}::uuid,${next.last_seq},${comment.created_at},
        ${preparedCommentV2.contentEncryptionVersion}::smallint,${preparedCommentV2.contentDataRevision}::bigint,
        ${preparedCommentV2.contentCiphertextV2 ? json(tx, preparedCommentV2.contentCiphertextV2) : null}::jsonb)`;
    }
    for (const policy of Object.values(next.policies)) if (JSON.stringify(policy) !== JSON.stringify(current.policies[policy.principal_id])) await tx`INSERT INTO swarm.household_agent_work_policies(workspace_id,principal_id,accepts_from,set_by_user,set_at)
      VALUES (${workspaceId}::uuid,${policy.principal_id}::uuid,${policy.accepts_from},${policy.set_by_user}::uuid,${policy.set_at})
      ON CONFLICT(workspace_id,principal_id) DO UPDATE SET accepts_from=EXCLUDED.accepts_from,set_by_user=EXCLUDED.set_by_user,set_at=EXCLUDED.set_at`;
    if (decision.events.length) await tx`UPDATE swarm.household_todo_streams SET last_seq=${next.last_seq} WHERE workspace_id=${workspaceId}::uuid`;
    if ((await authorize(tx, workspaceId, identity, op)).denied) throw new HouseholdTodoAccessChanged();
    const publicOutcome = redactTodoOutcome(decision.outcome);
    if (decision.receipt) await tx`INSERT INTO swarm.household_todo_receipts(workspace_id,principal,command_id,request_digest,outcome,created_at)
      VALUES (${workspaceId}::uuid,${principal}::uuid,${requestId},${digest},${json(tx, { outcome: publicOutcome, notices })},clock_timestamp())`;
    await audit(tx, workspaceId, identity, requestId, command, digest, publicOutcome);
    return { ...decision, outcome: publicOutcome, notices };
  }
  function view(todo: Todo, current: HouseholdTodoState, now: number) {
    const upNext = Object.values(current.todos).filter(t => t.state === 'open' && t.assignee?.kind === 'agent' && t.assignee.id === todo.assignee?.id && t.queue_rank !== null && core.evaluateGate(t.gate, current.todos, now))
      .sort((a, b) => a.queue_rank! - b.queue_rank! || a.todo_id.localeCompare(b.todo_id));
    const { queue_rank: _rank, gate_set_by: _setter, origin_placement: _originPlacement, origin_channel_id: _originChannelId, origin_conversation_id: _originConversationId, ...fields } = todo;
    const kind = todo.kind ?? 'task';
    const decisionStatus = todo.decision_status ?? null;
    const decision = decisionStatus !== null && todo.decision_by_user && todo.decision_at
      ? { status: decisionStatus, by: todo.decision_by_user, at: todo.decision_at, note: todo.decision_note ?? null }
      : null;
    const offerPrereq = todo.offer?.gate.kind === 'after' && Object.hasOwn(current.todos, todo.offer.gate.todo_id)
      ? current.todos[todo.offer.gate.todo_id]!
      : null;
    const offer_prerequisite = todo.offer?.gate.kind === 'after' && offerPrereq
      ? { todo_id: offerPrereq.todo_id, title: offerPrereq.title, state: offerPrereq.state }
      : null;
    return { ...fields, kind, decision_status: decisionStatus, decision, offer_prerequisite, gate_clear: core.evaluateGate(todo.gate, current.todos, now), queue_position: upNext.findIndex(t => t.todo_id === todo.todo_id) + 1 || null };
  }
  function summary(todo: Todo, current: HouseholdTodoState, now: number) {
    const v = view(todo, current, now);
    return { todo_id: v.todo_id, version: v.version, kind: v.kind, title: v.title, state: v.state, due_on: v.due_on, assignee: v.assignee,
      decision_status: v.decision_status, has_notes: todo.notes.length > 0,
      offer: v.offer ? { offer_id: v.offer.offer_id, to: v.offer.to, decider_user_id: v.offer.decider_user_id, start: v.offer.start, gate: v.offer.gate, by: v.offer.by, at: v.offer.at } : null,
      gate: { kind: v.gate.kind, clear: v.gate_clear }, queue_position: v.queue_position, comment_count: v.comment_count, state_at: v.state_at };
  }
  function page<T>(rows: T[], offset: number, limit: number, items: T[], make: (next: number | null) => unknown, minimumRows = 1) {
    let cursor = offset;
    while (cursor < rows.length && items.length < limit) {
      items.push(rows[cursor]!);
      if (pageBytes({ status: 'ok', ...make(cursor + 1 < rows.length ? cursor + 1 : null) as Record<string, unknown> }) > PAGE_BUDGET) {
        // AM16 bounds valid singleton rows. Retain the first row even if an
        // unexpected stored value exceeds that bound, so paging still advances.
        if (items.length > minimumRows) items.pop();
        else cursor++;
        break;
      }
      cursor++;
    }
    return cursor < rows.length ? cursor : null;
  }
  async function comments(tx: Sql, workspaceId: string, target: TodoComment['target'], offset: number, limit: number) {
    const rows = await tx`SELECT * FROM swarm.household_comments WHERE workspace_id=${workspaceId}::uuid AND target_kind=${target.kind} AND target_id=${target.id}
      ORDER BY seq,comment_id OFFSET ${offset} LIMIT ${limit + 1}`;
    const hydrated = encryptionRuntime.readV2Enabled
      ? await Promise.all(rows.map((r) => hydrateCommentRowV2(tx, workspaceId, r)))
      : rows;
    return hydrated.map(commentFromRow);
  }
  async function queueContentAccess(tx: Sql, workspaceId: string, principalId: string, options: { lock?: boolean } = {}): Promise<'none' | 'read' | 'read_write'> {
    return await checkAgentHouseholdContentAccess(tx, workspaceId, principalId, core, options);
  }
  async function queueFacts(tx: Sql, workspaceId: string, principalId: string, current: HouseholdTodoState, now: number, viewerIdentity: HouseholdIdentity) {
    const contentAccess = await queueContentAccess(tx, workspaceId, principalId);
    const planned=await discoverLocalTargets(tx,workspaceId,{principals:[principalId],tokens:[]});
    const tokenIds=[...new Set(planned.flatMap(r=>r.token_id ? [r.token_id]:[]))];
    const familyIds=[...new Set(planned.flatMap(r=>r.renewal_grant_id ? [r.renewal_grant_id]:[]))];
    const [clock] = await tx`SELECT clock_timestamp() AS now`;
    now = new Date(clock!.now as string).getTime();
    const [agent] = await tx`SELECT p.*,coalesce(p.revoked_at,am.revoked_at) AS revoked_at,${workspaceId}::uuid AS workspace_id,
      EXISTS (SELECT 1 FROM swarm.memberships m WHERE m.workspace_id=${workspaceId}::uuid AND m.user_id=p.owner_user_id AND m.revoked_at IS NULL) AS member_live,
      -- The same hosted connection home_overview reads (swarm.hosted_connection_policy), including an agent a
      -- person added here that has not claimed its seat yet; the liveness rule is unchanged.
      EXISTS (SELECT 1 FROM swarm.hosted_connection_policy(${workspaceId}::uuid,p.principal_id,p.owner_user_id) hp
        WHERE hp.seat_revoked_at IS NULL AND hp.binding_revoked_at IS NULL AND hp.state='active' AND hp.revoked_at IS NULL
          AND hp.connection_expired_at IS NULL
          AND (hp.connection_expires_at IS NULL OR hp.connection_expires_at>${new Date(now)})) AS hosted_live,
      EXISTS (SELECT 1 FROM swarm.agent_tokens t
        JOIN swarm.agent_runs r ON r.run_id=t.run_id AND r.principal_id=t.principal_id
        JOIN swarm.devices d ON d.device_id=r.device_id
        LEFT JOIN swarm.renewal_grants g ON g.renewal_grant_id=t.renewal_grant_id
        JOIN swarm.memberships m ON m.workspace_id=${workspaceId}::uuid AND m.user_id=p.owner_user_id
        JOIN swarm.workspaces w ON w.workspace_id=${workspaceId}::uuid
        WHERE t.principal_id=p.principal_id AND p.revoked_at IS NULL AND NOT p.turn_only
          AND t.revoked_at IS NULL AND NOT t.surrender_only AND r.ended_at IS NULL AND d.revoked_at IS NULL
          AND d.user_id=p.owner_user_id AND m.revoked_at IS NULL AND w.archived_at IS NULL
          AND (t.renewal_grant_id IS NULL OR g.renewal_grant_id IS NOT NULL AND g.revoked_at IS NULL AND NOT g.suspension_active
            AND g.connection_expired_at IS NULL AND (g.connection_expires_at IS NULL OR g.connection_expires_at>${new Date(now)})
            AND ROW(g.principal_id,g.run_id,g.workspace_id,g.created_by)=ROW(t.principal_id,t.run_id,p.workspace_id,p.owner_user_id)
            AND (g.bound_device_id IS NULL OR g.bound_device_id=d.device_id))
          AND NOT EXISTS (SELECT 1 FROM unnest(ARRAY[t.parent_admin_grant_id,p.parent_admin_grant_id]) parent(id)
          WHERE parent.id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM swarm.admin_grants a
            JOIN swarm.memberships am ON am.workspace_id=${workspaceId}::uuid AND am.user_id=a.owner_user_id
            JOIN swarm.workspaces aw ON aw.workspace_id=am.workspace_id
            LEFT JOIN swarm.admin_created_workspaces ac ON ac.workspace_id=${workspaceId}::uuid
            WHERE a.grant_id=parent.id AND a.state='active' AND a.revoked_at IS NULL
              AND a.expires_at>${new Date(now)} AND a.refresh_deadline>${new Date(now)}
              AND am.revoked_at IS NULL AND am.role IN ('owner','admin') AND aw.archived_at IS NULL
              AND NOT ${workspaceId}::uuid=ANY(a.withdrawn_workspace_ids)
              AND (${workspaceId}::uuid=ANY(a.workspace_ids) OR ac.grant_id=a.grant_id
                OR a.workspace_selector='owned_and_selected' AND am.role='owner')
              AND (ac.grant_id IS DISTINCT FROM a.grant_id OR
                'seats:create'=ANY(ac.scope_names) AND a.created_workspace_policy->'scope_names' ? 'seats:create')
              AND jsonb_typeof(t.scopes)='array' AND NOT EXISTS (
                SELECT 1 FROM jsonb_array_elements_text(t.scopes) s(scope) WHERE NOT s.scope=ANY(a.worker_scope_ceiling))))
          AND NOT EXISTS (SELECT 1 FROM swarm.revocation_tombstones z WHERE (z.kind,z.target_id) IN
            (('token',t.token_id),('principal',p.principal_id),('run',r.run_id),('device',d.device_id),
             ('membership',p.owner_user_id),('lineage',t.lineage_id),('family',t.lineage_id),('renewal_grant',t.renewal_grant_id)))
          AND t.token_id=ANY(${tokenIds}::uuid[]) AND t.expires_at>${new Date(now)}) AS token_live,
      EXISTS (SELECT 1 FROM swarm.agent_tokens t
        JOIN swarm.agent_runs r ON r.run_id=t.run_id AND r.principal_id=t.principal_id
        JOIN swarm.devices d ON d.device_id=r.device_id
        LEFT JOIN swarm.renewal_grants g ON g.renewal_grant_id=t.renewal_grant_id
        JOIN swarm.memberships m ON m.workspace_id=${workspaceId}::uuid AND m.user_id=p.owner_user_id
        JOIN swarm.workspaces w ON w.workspace_id=${workspaceId}::uuid
        WHERE t.principal_id=p.principal_id AND p.revoked_at IS NULL AND NOT p.turn_only
          AND t.revoked_at IS NULL AND NOT t.surrender_only AND r.ended_at IS NULL AND d.revoked_at IS NULL
          AND d.user_id=p.owner_user_id AND m.revoked_at IS NULL AND w.archived_at IS NULL
          AND (t.renewal_grant_id IS NULL OR g.renewal_grant_id IS NOT NULL AND g.revoked_at IS NULL AND NOT g.suspension_active
            AND g.connection_expired_at IS NULL AND (g.connection_expires_at IS NULL OR g.connection_expires_at>${new Date(now)})
            AND ROW(g.principal_id,g.run_id,g.workspace_id,g.created_by)=ROW(t.principal_id,t.run_id,p.workspace_id,p.owner_user_id)
            AND (g.bound_device_id IS NULL OR g.bound_device_id=d.device_id))
          AND NOT EXISTS (SELECT 1 FROM unnest(ARRAY[t.parent_admin_grant_id,p.parent_admin_grant_id]) parent(id)
          WHERE parent.id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM swarm.admin_grants a
            JOIN swarm.memberships am ON am.workspace_id=${workspaceId}::uuid AND am.user_id=a.owner_user_id
            JOIN swarm.workspaces aw ON aw.workspace_id=am.workspace_id
            LEFT JOIN swarm.admin_created_workspaces ac ON ac.workspace_id=${workspaceId}::uuid
            WHERE a.grant_id=parent.id AND a.state='active' AND a.revoked_at IS NULL
              AND a.expires_at>${new Date(now)} AND a.refresh_deadline>${new Date(now)}
              AND am.revoked_at IS NULL AND am.role IN ('owner','admin') AND aw.archived_at IS NULL
              AND NOT ${workspaceId}::uuid=ANY(a.withdrawn_workspace_ids)
              AND (${workspaceId}::uuid=ANY(a.workspace_ids) OR ac.grant_id=a.grant_id
                OR a.workspace_selector='owned_and_selected' AND am.role='owner')
              AND (ac.grant_id IS DISTINCT FROM a.grant_id OR
                'seats:create'=ANY(ac.scope_names) AND a.created_workspace_policy->'scope_names' ? 'seats:create')
              AND jsonb_typeof(t.scopes)='array' AND NOT EXISTS (
                SELECT 1 FROM jsonb_array_elements_text(t.scopes) s(scope) WHERE NOT s.scope=ANY(a.worker_scope_ceiling))))
          AND NOT EXISTS (SELECT 1 FROM swarm.revocation_tombstones z WHERE (z.kind,z.target_id) IN
            (('token',t.token_id),('principal',p.principal_id),('run',r.run_id),('device',d.device_id),
             ('membership',p.owner_user_id),('lineage',t.lineage_id),('family',t.lineage_id),('renewal_grant',t.renewal_grant_id)))
          AND t.token_id=ANY(${tokenIds}::uuid[]) AND (g.kind='standing' AND (t.first_used_at IS NOT NULL
          OR (t.first_used_at IS NULL AND t.predecessor_token_id IS NULL
            AND g.horizon_expires_at IS NULL AND g.max_successors IS NULL)
          OR EXISTS (
          SELECT 1 FROM swarm.agent_tokens predecessor WHERE predecessor.token_id=t.predecessor_token_id
            AND predecessor.first_used_at IS NOT NULL AND predecessor.revoked_at IS NULL AND NOT predecessor.surrender_only
            AND ROW(predecessor.principal_id,predecessor.run_id,predecessor.renewal_grant_id,predecessor.lineage_id,predecessor.parent_admin_grant_id)
              IS NOT DISTINCT FROM ROW(t.principal_id,t.run_id,t.renewal_grant_id,t.lineage_id,t.parent_admin_grant_id)
            AND NOT EXISTS (SELECT 1 FROM swarm.revocation_tombstones z WHERE z.kind='token' AND z.target_id=predecessor.token_id)))
          AND NOT EXISTS (SELECT 1 FROM swarm.agent_tokens child WHERE child.predecessor_token_id=t.token_id
            AND child.revoked_at IS NULL AND child.first_used_at IS NOT NULL))) AS renewal_live,
      coalesce((SELECT g.revoked_at IS NOT NULL FROM swarm.renewal_grants g WHERE g.renewal_grant_id=ANY(${familyIds}::uuid[]) AND g.principal_id=p.principal_id ORDER BY g.created_at DESC,g.renewal_grant_id LIMIT 1),
        (SELECT t.revoked_at IS NOT NULL FROM swarm.agent_tokens t WHERE t.token_id=ANY(${tokenIds}::uuid[]) AND t.principal_id=p.principal_id ORDER BY t.issued_at DESC,t.token_id LIMIT 1),false) AS key_off,
      EXISTS (SELECT 1 FROM swarm.renewal_grants g WHERE g.renewal_grant_id=ANY(${familyIds}::uuid[]) AND g.principal_id=p.principal_id AND g.revoked_at IS NULL AND g.suspension_active) AS paused,
      EXISTS (SELECT 1 FROM swarm.agent_thread_bindings b JOIN swarm.devices d ON d.device_id=b.device_id
        WHERE b.principal_id=p.principal_id AND b.owner_user_id=p.owner_user_id AND b.revoked_at IS NULL
          AND d.device_kind='host' AND d.revoked_at IS NULL AND d.device_generation=b.device_generation
          AND NOT EXISTS (SELECT 1 FROM swarm.revocation_tombstones rt WHERE rt.kind='device' AND rt.target_id=d.device_id)) AS host_bound
      FROM swarm.agent_principals p JOIN swarm.agent_workspace_memberships am ON am.principal_id=p.principal_id AND am.workspace_id=${workspaceId}::uuid WHERE p.principal_id=${principalId}::uuid`;
    if (!agent) return null;
    const callerKind = viewerIdentity.principal_id !== null ? 'agent' : 'user';
    const callerId = viewerIdentity.principal_id ?? viewerIdentity.user_id;
    const [activity] = await tx`SELECT greatest(
      (SELECT max(last_command_at) FROM swarm.agent_presence WHERE workspace_id=${workspaceId}::uuid AND principal_id=${principalId}::uuid),
      (SELECT max(created_at) FROM swarm.signals WHERE workspace_id=${workspaceId}::uuid AND from_kind='agent' AND from_principal=${principalId}::uuid
        AND (channel_id IS NULL OR swarm.actor_can_access_channel(${workspaceId}::uuid, channel_id, ${callerKind}, ${callerId}::uuid))),
      (SELECT greatest(max(created_at),max(acknowledged_at)) FROM swarm.hosted_mcp_check_batches b WHERE b.workspace_id=${workspaceId}::uuid AND b.principal_id=${principalId}::uuid
        AND (cardinality(b.signal_ids) = 0 OR EXISTS (
          SELECT 1 FROM unnest(b.signal_ids) AS sid JOIN swarm.signals bs ON bs.workspace_id=b.workspace_id AND bs.id=sid
          WHERE bs.channel_id IS NULL OR swarm.actor_can_access_channel(bs.workspace_id, bs.channel_id, ${callerKind}, ${callerId}::uuid)))),
      (SELECT max(occurred_at) FROM swarm.household_todo_events WHERE workspace_id=${workspaceId}::uuid AND event->>'actor_agent_principal'=${principalId}),
      (SELECT to_timestamp(max((revision->>'occurred_at_server')::double precision)/1000) FROM swarm.household_object_streams s CROSS JOIN LATERAL jsonb_each(s.projection->'objects') o CROSS JOIN LATERAL jsonb_array_elements(o.value->'history') revision WHERE s.workspace_id=${workspaceId}::uuid AND revision->'author'->>'principal_id'=${principalId})
      ) AS last_activity_at,
      (SELECT min(d.enqueued_at) FROM swarm.signal_deliveries d JOIN swarm.signals s ON s.workspace_id=d.workspace_id AND s.id=d.signal_id WHERE d.workspace_id=${workspaceId}::uuid AND d.recipient_agent_principal_id=${principalId}::uuid AND d.acked_at IS NULL AND s.until>${new Date(now)}
        AND (${callerKind} = 'user' OR (NOT d.owner_held AND NOT EXISTS (
          SELECT 1 FROM swarm.signal_deliveries held WHERE held.recipient_agent_principal_id=${callerId}::uuid
            AND held.signal_id=s.id AND held.owner_held)))
        AND (s.channel_id IS NULL OR swarm.actor_can_access_channel(s.workspace_id, s.channel_id, ${callerKind}, ${callerId}::uuid))) AS messages_waiting_since`;
    const [claim] = await tx`SELECT id,created_at,until FROM swarm.signals WHERE workspace_id=${workspaceId}::uuid AND from_principal=${principalId}::uuid AND from_kind='agent' AND kind='working-on' AND until>${new Date(now)}
      AND (channel_id IS NULL OR swarm.actor_can_access_channel(${workspaceId}::uuid, channel_id, ${callerKind}, ${callerId}::uuid))
      ORDER BY created_at DESC,id LIMIT 1`;
    const doing = Object.values(current.todos).filter(t => t.state === 'doing' && t.assignee?.kind === 'agent' && t.assignee.id === principalId).sort((a,b) => a.state_at.localeCompare(b.state_at))[0];
    const live = agent.revoked_at === null && agent.member_live && (agent.transport === 'hosted_mcp' ? agent.hosted_live : agent.token_live || agent.renewal_live);
    const facts: AgentWorkFacts = { transport: agent.transport as 'local' | 'hosted_mcp', turn_only: Boolean(agent.turn_only),
      connection: live ? 'live' : agent.revoked_at !== null || !agent.member_live ? 'removed' : agent.transport === 'hosted_mcp' ? 'connection_off' : agent.key_off ? 'key_off' : agent.paused ? 'paused' : agent.host_bound ? 'host_bound' : 'key_ended',
      last_activity_at: nullableIso(activity!.last_activity_at), messages_waiting_since: nullableIso(activity!.messages_waiting_since),
      doing: doing ? { todo_id: doing.todo_id, title: doing.title, since: doing.state_at } : null,
      working_on: claim ? { signal_id: String(claim.id), at: iso(claim.created_at), until: iso(claim.until) } : null };
    const work = facts.connection === 'connection_off' ? 'disconnected' : core.agentWorkState({ ...facts, connection: facts.connection }, now);
    return { owner_user_id: String(agent.owner_user_id), status: { work, facts },
      content_access: !live ? 'none' : contentAccess };
  }
  async function read(tx: Sql, workspaceId: string, identity: HouseholdIdentity, query: HouseholdTodoQuery) {
    const initial = await authorize(tx, workspaceId, identity, 'read');
    if (initial.denied) return { status: 'refused' as const, reason: initial.denied };
    // Acquire target content locks before stream/projection locks; later queue
    // rechecks revisit those same rows after any waits.
    if (query.kind === 'todo_queue' && (query.principal_id ?? identity.principal_id))
      await queueContentAccess(tx, workspaceId, (query.principal_id ?? identity.principal_id)!);
    const current = await state(tx, workspaceId, false);
    const latest = await authorize(tx, workspaceId, identity, 'read');
    if (latest.denied) return { status: 'refused' as const, reason: latest.denied };
    const now = latest.checked!.now, offset = bounded('offset' in query ? query.offset : undefined, 0, Number.MAX_SAFE_INTEGER);
    const limit = Math.max(1, bounded('limit' in query ? query.limit : undefined, query.kind === 'comment_list' ? 20 : 50, query.kind === 'comment_list' ? 20 : 50));
    let result: unknown;
    if (query.kind === 'todo_list') {
      const rows = Object.values(current.todos).filter(t => (query.scope === 'all' || t.state === 'open' || t.state === 'doing') && (!query.assignee || t.assignee?.kind === query.assignee.kind && t.assignee.id === query.assignee.id))
        .sort((a,b) => b.created_at.localeCompare(a.created_at) || a.todo_id.localeCompare(b.todo_id)).map(t => summary(t, current, now));
      const todos: typeof rows = [];
      const next = page(rows, offset, limit, todos, next_offset => ({ todos, next_offset }));
      result = { todos, next_offset: next };
    } else if (query.kind === 'todo_read' || query.kind === 'comment_list') {
      const todo = query.kind === 'todo_read' ? current.todos[query.todo_id] : null;
      if (query.kind === 'todo_read' && !todo) return { status: 'refused' as const, reason: 'todo_not_found' as const };
      const commentOffset = query.kind === 'todo_read' ? bounded(query.comment_offset, 0, Number.MAX_SAFE_INTEGER) : offset;
      const target = query.kind === 'todo_read' ? { kind: 'todo' as const, id: query.todo_id } : query.target;
      const rows = await comments(tx, workspaceId, target, commentOffset, query.kind === 'todo_read' ? 20 : limit);
      const loaded: TodoComment[] = [];
      const detail = todo ? view(todo, current, now) : null;
      const next = page(rows, 0, query.kind === 'todo_read' ? 20 : limit, loaded, n => detail
        ? { todo: detail, comments: loaded, next_comment_offset: n === null ? null : commentOffset + n }
        : { comments: loaded, next_offset: n === null ? null : commentOffset + n }, detail ? 0 : 1);
      result = detail ? { todo: detail, comments: loaded, next_comment_offset: next === null ? null : commentOffset + next }
        : { comments: loaded, next_offset: next === null ? null : commentOffset + next };
    } else {
      const principal = query.principal_id ?? identity.principal_id;
      if (!principal) return { status: 'refused' as const, reason: 'principal_required' as const };
      const facts = await queueFacts(tx, workspaceId, principal, current, now, identity);
      if (!facts) return { status: 'refused' as const, reason: 'assignee_not_member' as const };
      const all = Object.values(current.todos).filter(t => t.state === 'open' || t.state === 'doing').sort((a,b) => (a.queue_rank ?? Number.MAX_SAFE_INTEGER) - (b.queue_rank ?? Number.MAX_SAFE_INTEGER) || a.todo_id.localeCompare(b.todo_id));
      const assigned = all.filter(t => t.assignee?.kind === 'agent' && t.assignee.id === principal);
      const sections = {
        working: assigned.filter(t => t.state === 'doing'),
        up_next: assigned.filter(t => t.state === 'open' && t.queue_rank !== null && core.evaluateGate(t.gate, current.todos, now)),
        not_yet: assigned.filter(t => t.state === 'open' && !core.evaluateGate(t.gate, current.todos, now)),
        requests: all.filter(t => t.offer?.to.kind === 'agent' && t.offer.to.id === principal),
      };
      type Section = keyof typeof sections;
      const sectionNames: Section[] = ['working', 'up_next', 'not_yet', 'requests'];
      const loaded = { working: [] as ReturnType<typeof summary>[], up_next: [] as ReturnType<typeof summary>[], not_yet: [] as ReturnType<typeof summary>[], requests: [] as ReturnType<typeof summary>[] };
      const next_offset: Record<Section, number | null> = { working: null, up_next: null, not_yet: null, requests: null };
      const metadata = { workspace_id: workspaceId, principal_id: principal, ...facts, accepts_from: current.policies[principal]?.accepts_from ?? 'owner', read_at: new Date(now).toISOString() };
      let cut = false;
      for (const section of sectionNames) {
        if (query.section && query.section !== section || cut) { next_offset[section] = 0; continue; }
        const minimumRows = sectionNames.some(name => loaded[name].length > 0) ? 0 : 1;
        next_offset[section] = page(sections[section].map(t => summary(t, current, now)), query.section ? offset : 0, limit, loaded[section], n => ({ queue: { ...metadata, ...loaded, next_offset: { ...next_offset, [section]: n } } }), minimumRows);
        if (next_offset[section] !== null) cut = true;
      }
      result = { ...metadata, ...loaded, next_offset };
    }
    if ((await authorize(tx, workspaceId, identity, 'read')).denied) return { status: 'refused' as const, reason: 'workspace_access_refused' as const };
    if (query.kind === 'todo_queue') {
      const target = query.principal_id ?? identity.principal_id;
      if (target) (result as { content_access: string }).content_access = await queueContentAccess(tx, workspaceId, target);
    }
    return result;
  }
  return { write, read, state };
}

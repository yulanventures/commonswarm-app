/**
 * Savepoint-atomic `create_and_bind_agent_thread` command helpers.
 *
 * Combines `create_agent_principal` and `bind_agent_thread` in one human-only
 * edge transaction so seat creation and initial thread binding commit or roll
 * back together with zero orphaned principal or idempotency receipt.
 *
 * Security and idempotency invariants:
 * - Strictly human-only (refuses agent tokens, join credentials, hosted seat
 *   capabilities, and unauthenticated callers with 403 forbidden).
 * - Strict `exactKeys` validation on the command payload, UUID validation on
 *   workspace/binding/device ids, `H0_REQUEST_ID_RE` validation on both
 *   `command_id` and `bind_command_id`, and `bind_command_id !== command_id`.
 * - `idempotencyCommand` covers the full original `create_and_bind_agent_thread`
 *   command (all create fields + `bind_command_id` + all bind fields +
 *   `workspace_id`). Replaying `command_id` with any modified bind parameter or
 *   different command kind fails closed with 409 `command_id_conflict` and never
 *   executes `bind_agent_thread`.
 * - On fresh success, the committed `binding` object is persisted into the
 *   `swarm.idempotency_keys` receipt inside the same savepoint so exact retries
 *   replay `{ ok: true, principal_id, binding }` without re-mutating bindings.
 * - Any failure during `bind_agent_thread` throws `AtomicBindRefused`, rolling
 *   back the entire savepoint so no orphaned agent principal or receipt survives.
 */
import { H0_REQUEST_ID_RE } from "../../../src/h0/verbs.ts";

export const CREATE_AND_BIND_AGENT_THREAD_KIND = "create_and_bind_agent_thread" as const;

const COMMAND_ID_RE = H0_REQUEST_ID_RE;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/;
const WAKE_THREAD_MODES = ["inbox", "new_thread"] as const;
const INBOUND_POLICIES = ["owner_only", "workspace_untrusted"] as const;

type WakeThreadMode = (typeof WAKE_THREAD_MODES)[number];
type InboundPolicy = (typeof INBOUND_POLICIES)[number];

export interface AtomicCreateAndBindSpec {
  readonly commandId: string;
  readonly bindCommandId: string;
  readonly workspaceId: string;
  readonly createCommand: {
    readonly kind: "create_agent_principal";
    readonly name: string;
    readonly model?: string;
    readonly allow_duplicate_name?: boolean;
  };
  readonly bindCommand: {
    readonly kind: "bind_agent_thread";
    readonly binding_id: string;
    readonly device_id: string;
    readonly device_generation: number;
    readonly engine_env_id: string;
    readonly engine_project_id: string;
    readonly engine_thread_id?: string | null;
    readonly wake_thread_mode: WakeThreadMode;
    readonly inbound_policy: InboundPolicy;
  };
  readonly idempotencyCommand: {
    readonly kind: typeof CREATE_AND_BIND_AGENT_THREAD_KIND;
    readonly workspace_id: string;
    readonly name: string;
    readonly model?: string;
    readonly allow_duplicate_name?: boolean;
    readonly bind_command_id: string;
    readonly binding_id: string;
    readonly device_id: string;
    readonly device_generation: number;
    readonly engine_env_id: string;
    readonly engine_project_id: string;
    readonly engine_thread_id: string | null;
    readonly wake_thread_mode: WakeThreadMode;
    readonly inbound_policy: InboundPolicy;
  };
}

export type ParseAtomicCreateAndBindResult =
  | { readonly ok: true; readonly spec: AtomicCreateAndBindSpec }
  | { readonly ok: false; readonly status: 400; readonly body: { error: "invalid_request" } };

export interface AtomicCommandHttpResult {
  status: number;
  headers?: Record<string, string>;
  body: Record<string, unknown>;
  replayed?: boolean;
}

export interface AtomicBindEnvelope {
  command_id: string;
  client_version: unknown;
  client_build?: unknown;
  command: Record<string, unknown>;
  [key: string]: unknown;
}

export class AtomicBindRefused extends Error {
  constructor(readonly refusal: AtomicCommandHttpResult) {
    super("atomic_bind_refused");
  }
}

function asPlainRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function exactKeys(
  value: Record<string, unknown>,
  expected: readonly string[],
): boolean {
  const actual = Object.keys(value).sort();
  const keys = [...expected].sort();
  return actual.length === keys.length &&
    actual.every((key, index) => key === keys[index]);
}

function boundedText(value: unknown, maxLength: number): value is string {
  return (
    typeof value === "string" &&
    value.length >= 1 &&
    value.length <= maxLength &&
    value.trim().length > 0 &&
    !CONTROL_RE.test(value)
  );
}

function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

/**
 * Strictly human-only gate for `create_and_bind_agent_thread`.
 * Rejects agent tokens, join credentials, hosted seat capabilities, and
 * unauthenticated callers.
 */
export function authorizeAtomicCreateAndBindHuman(input: {
  readonly verifiedHuman: unknown | null;
  readonly agentTokenHash: Uint8Array | null;
  readonly joinCredentialHash: Uint8Array | null;
  readonly hostedSeatCapability: unknown | null;
}): boolean {
  return (
    input.verifiedHuman !== null &&
    input.agentTokenHash === null &&
    input.joinCredentialHash === null &&
    input.hostedSeatCapability === null
  );
}

/**
 * Strictly validates and normalizes a `create_and_bind_agent_thread` request.
 * Enforces exact keys, UUID formats, `COMMAND_ID_RE`, `bind_command_id !== command_id`,
 * workspace stream routing, and all create/bind parameter constraints.
 */
export function parseAtomicCreateAndBindRequest(
  body: Record<string, unknown>,
): ParseAtomicCreateAndBindResult {
  const invalid: ParseAtomicCreateAndBindResult = {
    ok: false,
    status: 400,
    body: { error: "invalid_request" },
  };

  const commandId = typeof body.command_id === "string" && COMMAND_ID_RE.test(body.command_id)
    ? body.command_id
    : null;
  const workspaceId = typeof body.workspace_id === "string" && UUID_RE.test(body.workspace_id)
    ? body.workspace_id.toLowerCase()
    : null;
  const stream = asPlainRecord(body.stream);
  const rawCmd = asPlainRecord(body.command);
  if (
    commandId === null ||
    workspaceId === null ||
    stream === null ||
    !exactKeys(stream, ["kind"]) ||
    stream.kind !== "workspace" ||
    rawCmd === null ||
    rawCmd.kind !== CREATE_AND_BIND_AGENT_THREAD_KIND
  ) {
    return invalid;
  }

  const hasModel = Object.hasOwn(rawCmd, "model");
  const hasAllowDuplicate = Object.hasOwn(rawCmd, "allow_duplicate_name");
  const hasEngineThreadId = Object.hasOwn(rawCmd, "engine_thread_id");
  const optionalKeys = [
    ...(hasModel ? ["model"] : []),
    ...(hasAllowDuplicate ? ["allow_duplicate_name"] : []),
    ...(hasEngineThreadId ? ["engine_thread_id"] : []),
  ];
  if (
    !exactKeys(rawCmd, [
      "kind",
      "name",
      "bind_command_id",
      "binding_id",
      "device_id",
      "device_generation",
      "engine_env_id",
      "engine_project_id",
      "wake_thread_mode",
      "inbound_policy",
      ...optionalKeys,
    ])
  ) {
    return invalid;
  }

  const bindCommandId =
    typeof rawCmd.bind_command_id === "string" && COMMAND_ID_RE.test(rawCmd.bind_command_id)
      ? rawCmd.bind_command_id
      : null;
  if (bindCommandId === null || bindCommandId === commandId) {
    return invalid;
  }

  const bindingId = typeof rawCmd.binding_id === "string" && UUID_RE.test(rawCmd.binding_id)
    ? rawCmd.binding_id.toLowerCase()
    : null;
  const deviceId = typeof rawCmd.device_id === "string" && UUID_RE.test(rawCmd.device_id)
    ? rawCmd.device_id.toLowerCase()
    : null;
  if (bindingId === null || deviceId === null) {
    return invalid;
  }

  if (
    !boundedText(rawCmd.name, 80) ||
    (hasModel && !boundedText(rawCmd.model, 120)) ||
    (hasAllowDuplicate && typeof rawCmd.allow_duplicate_name !== "boolean") ||
    !isPositiveSafeInt(rawCmd.device_generation) ||
    !boundedText(rawCmd.engine_env_id, 128) ||
    !boundedText(rawCmd.engine_project_id, 128) ||
    typeof rawCmd.wake_thread_mode !== "string" ||
    !(WAKE_THREAD_MODES as readonly string[]).includes(rawCmd.wake_thread_mode) ||
    typeof rawCmd.inbound_policy !== "string" ||
    !(INBOUND_POLICIES as readonly string[]).includes(rawCmd.inbound_policy)
  ) {
    return invalid;
  }

  const wakeThreadMode = rawCmd.wake_thread_mode as WakeThreadMode;
  const inboundPolicy = rawCmd.inbound_policy as InboundPolicy;
  const rawEngineThreadId = hasEngineThreadId ? rawCmd.engine_thread_id : undefined;
  const engineThreadValid = wakeThreadMode === "new_thread"
    ? rawEngineThreadId === undefined || rawEngineThreadId === null
    : boundedText(rawEngineThreadId, 128);
  if (!engineThreadValid) {
    return invalid;
  }
  const normalizedEngineThreadId = wakeThreadMode === "inbox"
    ? (rawEngineThreadId as string)
    : null;

  const model = hasModel ? (rawCmd.model as string) : undefined;
  const allowDuplicateName = hasAllowDuplicate
    ? (rawCmd.allow_duplicate_name as boolean)
    : undefined;

  return {
    ok: true,
    spec: {
      commandId,
      bindCommandId,
      workspaceId,
      createCommand: {
        kind: "create_agent_principal",
        name: rawCmd.name,
        ...(model !== undefined ? { model } : {}),
        ...(allowDuplicateName !== undefined ? { allow_duplicate_name: allowDuplicateName } : {}),
      },
      bindCommand: {
        kind: "bind_agent_thread",
        binding_id: bindingId,
        device_id: deviceId,
        device_generation: rawCmd.device_generation,
        engine_env_id: rawCmd.engine_env_id,
        engine_project_id: rawCmd.engine_project_id,
        ...(wakeThreadMode === "inbox"
          ? { engine_thread_id: normalizedEngineThreadId }
          : {}),
        wake_thread_mode: wakeThreadMode,
        inbound_policy: inboundPolicy,
      },
      idempotencyCommand: {
        kind: CREATE_AND_BIND_AGENT_THREAD_KIND,
        workspace_id: workspaceId,
        name: rawCmd.name,
        ...(model !== undefined ? { model } : {}),
        ...(allowDuplicateName !== undefined ? { allow_duplicate_name: allowDuplicateName } : {}),
        bind_command_id: bindCommandId,
        binding_id: bindingId,
        device_id: deviceId,
        device_generation: rawCmd.device_generation,
        engine_env_id: rawCmd.engine_env_id,
        engine_project_id: rawCmd.engine_project_id,
        engine_thread_id: normalizedEngineThreadId,
        wake_thread_mode: wakeThreadMode,
        inbound_policy: inboundPolicy,
      },
    },
  };
}

/**
 * Executes `create_agent_principal` + `bind_agent_thread` atomically inside a
 * single savepoint:
 * - On exact idempotent replay (`seatResult.replayed === true`), returns the
 *   stored `{ principal_id, binding }` receipt without re-invoking bind.
 * - On conflict (`409 command_id_conflict`) or seat rejection, returns directly
 *   without invoking bind.
 * - On fresh seat creation, invokes `bind_agent_thread` with an account-scoped
 *   envelope (no `workspace_id`, no `stream`, preserving `client_version`).
 * - If bind fails for any reason, throws `AtomicBindRefused` so PostgreSQL
 *   rolls back the entire savepoint (zero orphaned principal or receipt).
 * - If bind succeeds, persists `binding` into the idempotency receipt inside
 *   the same savepoint before returning `200`.
 */
export async function executeAtomicCreateAndBind<TSql, TAuth>(params: {
  readonly spec: AtomicCreateAndBindSpec;
  readonly clientVersion: unknown;
  readonly clientBuild?: unknown;
  readonly runInSavepoint: (fn: (sp: TSql) => Promise<AtomicCommandHttpResult>) => Promise<AtomicCommandHttpResult>;
  readonly executeSeat: (sp: TSql) => Promise<AtomicCommandHttpResult>;
  readonly getAuth: () => TAuth | null;
  readonly getHash: () => string | null;
  readonly executeBind: (
    sp: TSql,
    envelope: AtomicBindEnvelope,
    auth: TAuth,
  ) => Promise<AtomicCommandHttpResult>;
  readonly persistBindingReceipt: (
    sp: TSql,
    input: {
      readonly auth: TAuth;
      readonly commandId: string;
      readonly requestHash: string;
      readonly binding: Record<string, unknown>;
    },
  ) => Promise<number>;
  readonly onBindRefusedAudit?: (
    refusal: AtomicCommandHttpResult,
    auth: TAuth | null,
    hash: string | null,
  ) => Promise<void>;
}): Promise<AtomicCommandHttpResult> {
  const {
    spec,
    clientVersion,
    clientBuild,
    runInSavepoint,
    executeSeat,
    getAuth,
    getHash,
    executeBind,
    persistBindingReceipt,
    onBindRefusedAudit,
  } = params;

  try {
    return await runInSavepoint(async (sp) => {
      const seatResult = await executeSeat(sp);
      const seatBody = asPlainRecord(seatResult.body);
      if (seatResult.status !== 200 || seatBody?.ok !== true) {
        return seatResult;
      }

      const principalId =
        typeof seatBody.principal_id === "string" && UUID_RE.test(seatBody.principal_id)
          ? seatBody.principal_id.toLowerCase()
          : null;
      if (principalId === null) {
        throw new AtomicBindRefused({ status: 500, body: { error: "internal_error" } });
      }

      // Exact idempotent retry: return the stored receipt without re-invoking bind.
      if (seatResult.replayed === true) {
        const storedBinding = asPlainRecord(seatBody.binding);
        if (storedBinding === null) {
          return { status: 409, body: { error: "command_id_conflict" } };
        }
        return seatResult;
      }

      const auth = getAuth();
      const hash = getHash();
      if (auth === null || hash === null) {
        throw new AtomicBindRefused({ status: 500, body: { error: "internal_error" } });
      }

      // Account-scoped envelope matching `handleHostControlPlaneCommand`:
      // no `workspace_id` and no `stream`, carrying `client_version`.
      const bindEnvelope: AtomicBindEnvelope = {
        command_id: spec.bindCommandId,
        client_version: clientVersion,
        ...(clientBuild !== undefined ? { client_build: clientBuild } : {}),
        command: {
          ...spec.bindCommand,
          principal_id: principalId,
          primary_workspace_id: spec.workspaceId,
        },
      };
      const bindResult = await executeBind(sp, bindEnvelope, auth);
      const binding = bindResult.status === 200 ? asPlainRecord(bindResult.body.binding) : null;
      if (bindResult.status !== 200 || binding === null) {
        throw new AtomicBindRefused(
          bindResult.status === 200
            ? { status: 500, body: { error: "internal_error" } }
            : bindResult,
        );
      }

      const updatedRows = await persistBindingReceipt(sp, {
        auth,
        commandId: spec.commandId,
        requestHash: hash,
        binding,
      });
      if (updatedRows !== 1) {
        throw new Error("atomic agent bind lost its idempotency receipt");
      }

      return {
        status: 200,
        body: {
          ...seatResult.body,
          binding,
        },
      };
    });
  } catch (error) {
    if (error instanceof AtomicBindRefused) {
      if (onBindRefusedAudit && error.refusal.status < 500) {
        await onBindRefusedAudit(error.refusal, getAuth(), getHash());
      }
      return error.refusal;
    }
    throw error;
  }
}

/**
 * Dark opt-in cloud content encryption writer hooks for the `command` Edge Function
 * (`commonswarm-cloud-record-v2`).
 *
 * Security invariants:
 * - Strictly dark by default (`SWARM_CLOUD_ENCRYPTION_V2_WRITE !== "1"` keeps all live
 *   production writes on v1 with zero extra queries and zero regressions).
 * - Even if `SWARM_CLOUD_ENCRYPTION_V2_WRITE` rolls back to off on a workspace already
 *   in `v2_ciphertext_only`, PostgreSQL's transactional `enforce_workspace_ciphertext_only_floor`
 *   trigger still rejects plaintext inserts/updates with SQLSTATE `22023`.
 * - Never sends KEK or plaintext DEK to PostgreSQL; only wrapped DEK ciphertexts and
 *   monotonic write counters are persisted in `swarm.workspace_encryption_keys`.
 * - Enforces monotonic cutover: once a workspace is in `v2_ciphertext_only`, plaintext
 *   writes are permanently refused (`plaintext_write_forbidden_after_cutover`).
 */
import type postgres from "npm:postgres@3.4.9";
import {
  CLOUD_DEK_HARD_MAX_WRITES,
  CLOUD_REDACTED_PLAINTEXT_SENTINEL,
  CloudRecordV2Error,
  WorkspaceDekRingV2,
  assertWorkspaceWriteVersionAllowed,
  computeWorkspaceBlindIndexV2,
  decryptCloudFileObjectV2,
  decryptCloudRecordTextV2,
  encryptCloudFileObjectV2,
  encryptCloudRecordTextV2,
  resolveCloudEncryptionV2ConfigFromEnv,
  type CloudFileIdentityV2,
  type CloudFileManifestV2,
  type CloudFileObjectKindV2,
  type CloudKekProvider,
  type CloudRecordEnvelopeV2,
  type WrappedWorkspaceDekStore,
  type WrappedWorkspaceDekV2,
  type WorkspaceDekStatus,
  type WorkspaceEncryptionMode,
} from "../_shared/cloud-record-v2.ts";

type Sql = postgres.TransactionSql<Record<string, unknown>>;

export type CloudContentFamily = "signals" | "memories" | "todos" | "comments" | "files";

interface WrappedDekTableRow {
  readonly workspace_id: string;
  readonly key_version: string | number;
  readonly kek_id: string;
  readonly wrap_alg: string;
  readonly wrap_nonce: string;
  readonly wrapped_dek: string;
  readonly status: string;
  readonly write_count: string | number;
}

interface WorkspaceEncryptionStateRow {
  readonly mode: WorkspaceEncryptionMode;
  readonly enabled_families: readonly string[] | null;
}

/**
 * `swarm_command`-backed `WrappedWorkspaceDekStore` operating strictly on wrapped DEK
 * ciphertexts and atomic `write_count` updates bounded below 2^30.
 */
export function createCommandEdgeWrappedDekStore(tx: Sql): WrappedWorkspaceDekStore {
  const toRecord = (row: WrappedDekTableRow): WrappedWorkspaceDekV2 => {
    if (row.wrap_alg !== "hkdf-sha384-aes-256-gcm") {
      throw new CloudRecordV2Error("invalid_envelope", "Unsupported workspace DEK wrap_alg.");
    }
    return {
      workspace_id: row.workspace_id,
      key_version: String(row.key_version),
      kek_id: row.kek_id,
      wrap_alg: "hkdf-sha384-aes-256-gcm",
      wrap_nonce: row.wrap_nonce,
      wrapped_dek: row.wrapped_dek,
      status: row.status as WorkspaceDekStatus,
      write_count: String(row.write_count),
    };
  };

  return {
    async getWrappedDek(workspaceId: string, keyVersion: bigint): Promise<WrappedWorkspaceDekV2 | null> {
      const [row] = await tx<WrappedDekTableRow[]>`
        SELECT workspace_id, key_version, kek_id, wrap_alg, wrap_nonce, wrapped_dek, status, write_count
        FROM swarm.workspace_encryption_keys
        WHERE workspace_id = ${workspaceId}::uuid
          AND key_version = ${keyVersion.toString(10)}::bigint
      `;
      return row ? toRecord(row) : null;
    },
    async getActiveWrappedDek(workspaceId: string): Promise<WrappedWorkspaceDekV2 | null> {
      const [row] = await tx<WrappedDekTableRow[]>`
        SELECT workspace_id, key_version, kek_id, wrap_alg, wrap_nonce, wrapped_dek, status, write_count
        FROM swarm.workspace_encryption_keys
        WHERE workspace_id = ${workspaceId}::uuid
          AND status = 'active'
        ORDER BY key_version DESC
        LIMIT 1
      `;
      return row ? toRecord(row) : null;
    },
    async insertWrappedDek(record: WrappedWorkspaceDekV2): Promise<void> {
      await tx`
        INSERT INTO swarm.workspace_encryption_keys (
          workspace_id, key_version, kek_id, wrap_alg, wrap_nonce, wrapped_dek, status, write_count
        )
        VALUES (
          ${record.workspace_id}::uuid,
          ${record.key_version}::bigint,
          ${record.kek_id},
          ${record.wrap_alg},
          ${record.wrap_nonce},
          ${record.wrapped_dek},
          ${record.status},
          ${record.write_count}::bigint
        )
      `;
    },
    async markDekStatus(workspaceId: string, keyVersion: bigint, status: WorkspaceDekStatus): Promise<void> {
      await tx`
        UPDATE swarm.workspace_encryption_keys
        SET status = ${status},
            rotated_at = CASE WHEN ${status} <> 'active' THEN COALESCE(rotated_at, statement_timestamp()) ELSE rotated_at END
        WHERE workspace_id = ${workspaceId}::uuid
          AND key_version = ${keyVersion.toString(10)}::bigint
      `;
    },
    async reserveWriteCount(params): Promise<bigint | null> {
      const effectiveMax =
        params.maxWritesAllowed < CLOUD_DEK_HARD_MAX_WRITES
          ? params.maxWritesAllowed
          : CLOUD_DEK_HARD_MAX_WRITES - 1n;
      const [updated] = await tx<{ write_count: string | number }[]>`
        UPDATE swarm.workspace_encryption_keys
        SET write_count = write_count + ${params.incrementBy.toString(10)}::bigint
        WHERE workspace_id = ${params.workspaceId}::uuid
          AND key_version = ${params.keyVersion.toString(10)}::bigint
          AND status = 'active'
          AND write_count + ${params.incrementBy.toString(10)}::bigint <= ${effectiveMax.toString(10)}::bigint
        RETURNING write_count
      `;
      return updated ? BigInt(updated.write_count) : null;
    },
  };
}

export interface CommandEdgeCloudEncryptionRuntime {
  readonly writeV2Enabled: boolean;
  readonly readV2Enabled: boolean;
  readonly kekProvider: CloudKekProvider | null;
}

export function resolveCommandEdgeCloudEncryptionRuntime(
  getEnv: (name: string) => string | undefined,
): CommandEdgeCloudEncryptionRuntime {
  const resolved = resolveCloudEncryptionV2ConfigFromEnv(getEnv);
  return {
    writeV2Enabled: resolved.flags.writeV2Enabled,
    readV2Enabled: resolved.flags.readV2Enabled,
    kekProvider: resolved.kekProvider,
  };
}

export async function loadWorkspaceEncryptionPolicy(
  runtime: CommandEdgeCloudEncryptionRuntime,
  tx: Sql,
  workspaceId: string,
): Promise<{ readonly mode: WorkspaceEncryptionMode; readonly enabledFamilies: ReadonlySet<string> }> {
  if (!runtime.writeV2Enabled) {
    return { mode: "v1_plaintext", enabledFamilies: new Set() };
  }
  const [row] = await tx<WorkspaceEncryptionStateRow[]>`
    SELECT mode, enabled_families
    FROM swarm.workspace_encryption_state
    WHERE workspace_id = ${workspaceId}::uuid
  `;
  if (!row) {
    return { mode: "v1_plaintext", enabledFamilies: new Set() };
  }
  return {
    mode: row.mode,
    enabledFamilies: new Set(Array.isArray(row.enabled_families) ? row.enabled_families : []),
  };
}

export interface PreparedDarkCloudRecordWriteV2 {
  readonly content_encryption_version: 2;
  readonly content_data_revision: bigint;
  readonly content_ciphertext_v2: Readonly<Record<string, CloudRecordEnvelopeV2>>;
  readonly redacted_sentinel: typeof CLOUD_REDACTED_PLAINTEXT_SENTINEL;
}

/**
 * Encrypt target columns for an opted-in workspace write when `runtime.writeV2Enabled` is true.
 * Returns `null` when dark writes are disabled AND the workspace has not cut over to
 * `v2_ciphertext_only` (preserving 100% existing v1 production write behavior).
 * Fails closed if the workspace is already in `v2_ciphertext_only` while write flags or KEK
 * are missing (never restores plaintext writes after cutover).
 */
export async function prepareDarkCloudRecordWriteV2(params: {
  readonly runtime: CommandEdgeCloudEncryptionRuntime;
  readonly tx: Sql;
  readonly workspaceId: string;
  readonly workspaceMode: WorkspaceEncryptionMode;
  readonly table: string;
  readonly recordId: string;
  readonly dataRevision: bigint;
  readonly columns: Readonly<Record<string, string>>;
}): Promise<PreparedDarkCloudRecordWriteV2 | null> {
  const wantsV2 =
    params.workspaceMode === "v2_ciphertext_only" ||
    (params.runtime.writeV2Enabled && params.workspaceMode === "v2_backfilling");

  if (!wantsV2) {
    assertWorkspaceWriteVersionAllowed(params.workspaceMode, 1, params.runtime.writeV2Enabled);
    return null;
  }

  assertWorkspaceWriteVersionAllowed(params.workspaceMode, 2, params.runtime.writeV2Enabled);
  if (!params.runtime.kekProvider) {
    throw new CloudRecordV2Error("kek_unavailable", "Cloud KEK provider required for v2 ciphertext writes.");
  }

  const ring = new WorkspaceDekRingV2({
    kekProvider: params.runtime.kekProvider,
    store: createCommandEdgeWrappedDekStore(params.tx),
  });
  const envelopes: Record<string, CloudRecordEnvelopeV2> = {};
  for (const [colName, plaintext] of Object.entries(params.columns)) {
    const enc = await encryptCloudRecordTextV2(
      ring,
      {
        workspace_id: params.workspaceId,
        table: params.table,
        record_id: params.recordId,
        column: colName,
        data_revision: params.dataRevision,
      },
      plaintext,
    );
    envelopes[colName] = enc.envelope;
  }
  return {
    content_encryption_version: 2,
    content_data_revision: params.dataRevision,
    content_ciphertext_v2: envelopes,
    redacted_sentinel: CLOUD_REDACTED_PLAINTEXT_SENTINEL,
  };
}

async function maybeEncryptFamilyWrite(params: {
  readonly runtime: CommandEdgeCloudEncryptionRuntime;
  readonly tx: Sql;
  readonly workspaceId: string;
  readonly family: CloudContentFamily;
  readonly table: string;
  readonly recordId: string;
  readonly dataRevision: bigint;
  readonly columns: Readonly<Record<string, string>>;
}): Promise<PreparedDarkCloudRecordWriteV2 | null> {
  if (!params.runtime.writeV2Enabled) return null;
  const policy = await loadWorkspaceEncryptionPolicy(params.runtime, params.tx, params.workspaceId);
  const familyActive =
    policy.mode === "v2_ciphertext_only" ||
    (policy.mode === "v2_backfilling" && policy.enabledFamilies.has(params.family));
  if (!familyActive) return null;
  return await prepareDarkCloudRecordWriteV2({
    runtime: params.runtime,
    tx: params.tx,
    workspaceId: params.workspaceId,
    workspaceMode: policy.mode,
    table: params.table,
    recordId: params.recordId,
    dataRevision: params.dataRevision,
    columns: params.columns,
  });
}

export async function maybePrepareSignalInsertV2(
  runtime: CommandEdgeCloudEncryptionRuntime,
  tx: Sql,
  workspaceId: string,
  signalId: string,
  input: { readonly body: string; readonly about: string | null },
): Promise<{
  readonly body: string;
  readonly about: string | null;
  readonly contentEncryptionVersion: 1 | 2;
  readonly contentDataRevision: number;
  readonly contentCiphertextV2: Readonly<Record<string, CloudRecordEnvelopeV2>> | null;
}> {
  const cols: Record<string, string> = { body: input.body };
  if (input.about !== null) cols.about = input.about;
  const prepared = await maybeEncryptFamilyWrite({
    runtime,
    tx,
    workspaceId,
    family: "signals",
    table: "swarm.signals",
    recordId: signalId,
    dataRevision: 1n,
    columns: cols,
  });
  if (!prepared) {
    return {
      body: input.body,
      about: input.about,
      contentEncryptionVersion: 1,
      contentDataRevision: 0,
      contentCiphertextV2: null,
    };
  }
  return {
    body: prepared.redacted_sentinel,
    about: null,
    contentEncryptionVersion: 2,
    contentDataRevision: Number(prepared.content_data_revision),
    contentCiphertextV2: prepared.content_ciphertext_v2,
  };
}

export async function maybePrepareMemoryWriteV2(
  runtime: CommandEdgeCloudEncryptionRuntime,
  tx: Sql,
  workspaceId: string,
  memoryId: string,
  revision: number,
  input: { readonly statement: string; readonly evidence: unknown },
): Promise<{
  readonly statement: string;
  readonly evidence: unknown;
  readonly contentEncryptionVersion: 1 | 2;
  readonly contentDataRevision: number;
  readonly contentCiphertextV2: Readonly<Record<string, CloudRecordEnvelopeV2>> | null;
  readonly versionCiphertextV2: Readonly<Record<string, CloudRecordEnvelopeV2>> | null;
}> {
  const cols = {
    statement: input.statement,
    evidence: JSON.stringify(input.evidence),
  };
  const preparedMem = await maybeEncryptFamilyWrite({
    runtime,
    tx,
    workspaceId,
    family: "memories",
    table: "swarm.memories",
    recordId: memoryId,
    dataRevision: BigInt(revision),
    columns: cols,
  });
  if (!preparedMem) {
    return {
      statement: input.statement,
      evidence: input.evidence,
      contentEncryptionVersion: 1,
      contentDataRevision: 0,
      contentCiphertextV2: null,
      versionCiphertextV2: null,
    };
  }
  const preparedVer = await maybeEncryptFamilyWrite({
    runtime,
    tx,
    workspaceId,
    family: "memories",
    table: "swarm.memory_versions",
    recordId: memoryId,
    dataRevision: BigInt(revision),
    columns: cols,
  });
  return {
    statement: preparedMem.redacted_sentinel,
    evidence: [],
    contentEncryptionVersion: 2,
    contentDataRevision: revision,
    contentCiphertextV2: preparedMem.content_ciphertext_v2,
    versionCiphertextV2: preparedVer?.content_ciphertext_v2 ?? null,
  };
}

export async function maybePrepareTodoWriteV2(
  runtime: CommandEdgeCloudEncryptionRuntime,
  tx: Sql,
  workspaceId: string,
  todoId: string,
  version: number,
  input: { readonly title: string; readonly notes: string; readonly gate_note: string | null },
): Promise<{
  readonly title: string;
  readonly notes: string;
  readonly gate_note: string | null;
  readonly content_encryption_version: 1 | 2;
  readonly content_data_revision: number;
  readonly content_ciphertext_v2: Readonly<Record<string, CloudRecordEnvelopeV2>> | null;
}> {
  const cols: Record<string, string> = {
    title: input.title,
    notes: input.notes,
  };
  if (input.gate_note !== null) cols.gate_note = input.gate_note;
  const prepared = await maybeEncryptFamilyWrite({
    runtime,
    tx,
    workspaceId,
    family: "todos",
    table: "swarm.household_todos",
    recordId: todoId,
    dataRevision: BigInt(version),
    columns: cols,
  });
  if (!prepared) {
    return {
      title: input.title,
      notes: input.notes,
      gate_note: input.gate_note,
      content_encryption_version: 1,
      content_data_revision: 0,
      content_ciphertext_v2: null,
    };
  }
  return {
    title: prepared.redacted_sentinel,
    notes: "",
    gate_note: null,
    content_encryption_version: 2,
    content_data_revision: version,
    content_ciphertext_v2: prepared.content_ciphertext_v2,
  };
}

export async function maybePrepareCommentInsertV2(
  runtime: CommandEdgeCloudEncryptionRuntime,
  tx: Sql,
  workspaceId: string,
  commentId: string,
  input: { readonly body: string },
): Promise<{
  readonly body: string;
  readonly contentEncryptionVersion: 1 | 2;
  readonly contentDataRevision: number;
  readonly contentCiphertextV2: Readonly<Record<string, CloudRecordEnvelopeV2>> | null;
}> {
  const prepared = await maybeEncryptFamilyWrite({
    runtime,
    tx,
    workspaceId,
    family: "comments",
    table: "swarm.household_comments",
    recordId: commentId,
    dataRevision: 1n,
    columns: { body: input.body },
  });
  if (!prepared) {
    return {
      body: input.body,
      contentEncryptionVersion: 1,
      contentDataRevision: 0,
      contentCiphertextV2: null,
    };
  }
  return {
    body: prepared.redacted_sentinel,
    contentEncryptionVersion: 2,
    contentDataRevision: 1,
    contentCiphertextV2: prepared.content_ciphertext_v2,
  };
}

export async function maybePrepareFileCreateV2(
  runtime: CommandEdgeCloudEncryptionRuntime,
  tx: Sql,
  workspaceId: string,
  fileId: string,
  input: { readonly name: string; readonly computeBlindIndex?: boolean },
): Promise<{
  readonly name: string;
  readonly nameBlindIndexV2: string | null;
  readonly contentEncryptionVersion: 1 | 2;
  readonly contentDataRevision: number;
  readonly contentCiphertextV2: Readonly<Record<string, CloudRecordEnvelopeV2>> | null;
}> {
  const prepared = await maybeEncryptFamilyWrite({
    runtime,
    tx,
    workspaceId,
    family: "files",
    table: "swarm.files",
    recordId: fileId,
    dataRevision: 1n,
    columns: { name: input.name },
  });
  if (!prepared) {
    return {
      name: input.name,
      nameBlindIndexV2: null,
      contentEncryptionVersion: 1,
      contentDataRevision: 0,
      contentCiphertextV2: null,
    };
  }
  let blindIndexHex: string | null = null;
  if (input.computeBlindIndex && runtime.kekProvider) {
    const kv = BigInt(prepared.content_ciphertext_v2.name!.key_version);
    const ring = new WorkspaceDekRingV2({
      kekProvider: runtime.kekProvider,
      store: createCommandEdgeWrappedDekStore(tx),
    });
    const bi = await computeWorkspaceBlindIndexV2(ring, {
      workspaceId,
      keyVersion: kv,
      scope: "files.name",
      normalizedValue: input.name.toLowerCase(),
    });
    blindIndexHex = bi.index_hex;
  }
  return {
    name: `enc-v2-${fileId}`,
    nameBlindIndexV2: blindIndexHex,
    contentEncryptionVersion: 2,
    contentDataRevision: 1,
    contentCiphertextV2: prepared.content_ciphertext_v2,
  };
}

export async function isFamilyV2WriteActive(
  runtime: CommandEdgeCloudEncryptionRuntime,
  tx: Sql,
  workspaceId: string,
  family: CloudContentFamily,
): Promise<boolean> {
  if (!runtime.writeV2Enabled) return false;
  const policy = await loadWorkspaceEncryptionPolicy(runtime, tx, workspaceId);
  return (
    policy.mode === "v2_ciphertext_only" ||
    (policy.mode === "v2_backfilling" && policy.enabledFamilies.has(family))
  );
}

export function fileV2ChunkStoragePath(
  baseStoragePath: string,
  objectKind: CloudFileObjectKindV2,
  chunkIndex: number,
): string {
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0) {
    throw new CloudRecordV2Error("invalid_field", "Chunk index must be a non-negative integer.");
  }
  if (objectKind === "original") {
    return `${baseStoragePath}.enc-v2.chunk.${chunkIndex}`;
  }
  return `${baseStoragePath}.enc-v2.${objectKind}.chunk.${chunkIndex}`;
}

export async function computeFileNameBlindIndexV2(
  runtime: CommandEdgeCloudEncryptionRuntime,
  tx: Sql,
  workspaceId: string,
  name: string,
): Promise<string | null> {
  if (!runtime.writeV2Enabled || !runtime.kekProvider) return null;
  const store = createCommandEdgeWrappedDekStore(tx);
  const active = await store.getActiveWrappedDek(workspaceId);
  if (!active) return null;
  const ring = new WorkspaceDekRingV2({
    kekProvider: runtime.kekProvider,
    store,
  });
  const bi = await computeWorkspaceBlindIndexV2(ring, {
    workspaceId,
    keyVersion: BigInt(active.key_version),
    scope: "files.name",
    normalizedValue: name.toLowerCase(),
  });
  return bi.index_hex;
}

export async function decryptFileNameForCommandV2(params: {
  readonly runtime: CommandEdgeCloudEncryptionRuntime;
  readonly tx: Sql;
  readonly workspaceId: string;
  readonly fileId: string;
  readonly dataRevision: bigint | number | string;
  readonly contentCiphertextV2: Record<string, unknown> | null;
  readonly onUnwrapDek?: (workspaceId: string, keyVersion: bigint) => void;
}): Promise<string> {
  if (!params.runtime.kekProvider) {
    throw new CloudRecordV2Error("kek_unavailable", "Cloud KEK provider required to decrypt v2 filename.");
  }
  const envelope = params.contentCiphertextV2?.name;
  if (!envelope) {
    throw new CloudRecordV2Error("invalid_envelope", "Encrypted v2 file row is missing name envelope.");
  }
  const ring = new WorkspaceDekRingV2({
    kekProvider: params.runtime.kekProvider,
    store: createCommandEdgeWrappedDekStore(params.tx),
    onUnwrapDek: params.onUnwrapDek,
  });
  return await decryptCloudRecordTextV2(
    ring,
    {
      workspace_id: params.workspaceId,
      table: "swarm.files",
      record_id: params.fileId,
      column: "name",
      data_revision: params.dataRevision,
    },
    envelope,
  );
}

export async function decryptFileDerivativeObjectForCommandV2(params: {
  readonly runtime: CommandEdgeCloudEncryptionRuntime;
  readonly tx: Sql;
  readonly identity: CloudFileIdentityV2;
  readonly manifest: CloudFileManifestV2;
  readonly encryptedChunks: readonly Uint8Array[];
  readonly onUnwrapDek?: (workspaceId: string, keyVersion: bigint) => void;
}): Promise<{ readonly plaintextBytes: Uint8Array<ArrayBuffer>; readonly filename?: string }> {
  if (!params.runtime.readV2Enabled) {
    throw new CloudRecordV2Error("invalid_field", "Cloud v2 file decryption reads are disabled.");
  }
  if (!params.runtime.kekProvider) {
    throw new CloudRecordV2Error("kek_unavailable", "Cloud KEK provider required to decrypt v2 file object.");
  }
  const ring = new WorkspaceDekRingV2({
    kekProvider: params.runtime.kekProvider,
    store: createCommandEdgeWrappedDekStore(params.tx),
    onUnwrapDek: params.onUnwrapDek,
  });
  return await decryptCloudFileObjectV2(
    ring,
    params.identity,
    params.manifest,
    params.encryptedChunks,
  );
}

/**
 * Encrypt file bytes (original upload) and optional derivative preview / extracted text
 * under random per-object 256-bit file DEKs wrapped in the workspace DEK, returning the
 * authenticated manifests ready to persist on `swarm.file_versions`.
 */
export async function encryptFileDerivativeObjectV2(params: {
  readonly runtime: CommandEdgeCloudEncryptionRuntime;
  readonly tx: Sql;
  readonly identity: CloudFileIdentityV2;
  readonly plaintextBytes: Uint8Array;
  readonly filename?: string;
  readonly chunkSize?: number;
}): Promise<{
  readonly manifest: CloudFileManifestV2;
  readonly encryptedChunks: readonly Uint8Array<ArrayBuffer>[];
}> {
  if (!params.runtime.writeV2Enabled) {
    throw new CloudRecordV2Error("invalid_field", "Cloud v2 file encryption writes are dark.");
  }
  if (!params.runtime.kekProvider) {
    throw new CloudRecordV2Error("kek_unavailable", "Cloud KEK provider required for v2 file encryption.");
  }
  const ring = new WorkspaceDekRingV2({
    kekProvider: params.runtime.kekProvider,
    store: createCommandEdgeWrappedDekStore(params.tx),
  });
  const res = await encryptCloudFileObjectV2(ring, params.identity, params.plaintextBytes, {
    filename: params.filename,
    chunkSize: params.chunkSize,
  });
  return { manifest: res.manifest, encryptedChunks: res.encryptedChunks };
}

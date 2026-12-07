/**
 * Dark opt-in version-aware reader hooks for the `read` Edge Function
 * (`commonswarm-cloud-record-v2`).
 *
 * Security invariants:
 * - Strictly dark by default (`SWARM_CLOUD_ENCRYPTION_V2_READ !== "1"` performs zero extra
 *   queries and returns authorized rows unmodified).
 * - Fetches v2 envelopes ONLY via `swarm_read.workspace_encryption_v2_envelopes(...)` and
 *   wrapped workspace DEKs ONLY via `swarm_read.workspace_wrapped_dek(uuid, bigint)` (both
 *   independently re-check live workspace membership and agent binding in Postgres)
 *   STRICTLY AFTER the caller's authorized read RPC/view succeeded.
 * - Unwraps workspace DEKs exclusively inside Edge application memory via the isolated
 *   `CloudKekProvider`, never passing KEK or plaintext DEK to PostgreSQL, and zeroes DEK
 *   buffers in `finally`.
 */
import type postgres from "npm:postgres@3.4.9";
import {
  CloudRecordV2Error,
  WorkspaceDekRingV2,
  decryptCloudFileObjectV2,
  decryptCloudRecordTextV2,
  resolveCloudEncryptionV2ConfigFromEnv,
  stripPlaintextSearchAndPreviewMetadata,
  type CloudFileManifestV2,
  type CloudFileObjectKindV2,
  type CloudKekProvider,
  type WrappedWorkspaceDekStore,
  type WrappedWorkspaceDekV2,
  type WorkspaceDekStatus,
} from "../_shared/cloud-record-v2.ts";

type Sql = postgres.TransactionSql<Record<string, unknown>>;

interface WrappedDekRpcRow {
  readonly workspace_id: string;
  readonly key_version: string | number;
  readonly kek_id: string;
  readonly wrap_alg: string;
  readonly wrap_nonce: string;
  readonly wrapped_dek: string;
  readonly status: string;
}

interface EnvelopeRpcRow {
  readonly record_id: string;
  readonly content_encryption_version: number;
  readonly content_data_revision: string | number;
  readonly content_ciphertext_v2: Record<string, unknown> | null;
  readonly content_manifest_v2: CloudFileManifestV2 | null;
  readonly derived_ciphertext_v2: Record<string, unknown> | null;
}

/**
 * Read-only `WrappedWorkspaceDekStore` backed by the membership-gated
 * `swarm_read.workspace_wrapped_dek(workspace_id, key_version)` RPC.
 */
export function createReadEdgeWrappedDekStore(tx: Sql): WrappedWorkspaceDekStore {
  return {
    async getWrappedDek(workspaceId: string, keyVersion: bigint): Promise<WrappedWorkspaceDekV2 | null> {
      const [row] = await tx<WrappedDekRpcRow[]>`
        SELECT workspace_id, key_version, kek_id, wrap_alg, wrap_nonce, wrapped_dek, status
        FROM swarm_read.workspace_wrapped_dek(${workspaceId}::uuid, ${keyVersion.toString(10)}::bigint)
      `;
      if (!row) return null;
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
        write_count: "0",
      };
    },
    async getActiveWrappedDek(): Promise<WrappedWorkspaceDekV2 | null> {
      return null;
    },
    async insertWrappedDek(): Promise<void> {
      throw new CloudRecordV2Error("unauthorized", "read edge cannot insert workspace DEKs.");
    },
    async markDekStatus(): Promise<void> {
      throw new CloudRecordV2Error("unauthorized", "read edge cannot mutate workspace DEK status.");
    },
    async reserveWriteCount(): Promise<bigint | null> {
      throw new CloudRecordV2Error("unauthorized", "read edge cannot reserve DEK write counts.");
    },
  };
}

export interface ReadEdgeCloudEncryptionRuntime {
  readonly enabled: boolean;
  readonly kekProvider: CloudKekProvider | null;
}

export function resolveReadEdgeCloudEncryptionRuntime(
  getEnv: (name: string) => string | undefined,
): ReadEdgeCloudEncryptionRuntime {
  const resolved = resolveCloudEncryptionV2ConfigFromEnv(getEnv);
  return {
    enabled: resolved.flags.readV2Enabled,
    kekProvider: resolved.kekProvider,
  };
}

/**
 * Hydrate an array of already-authorized rows by loading any `content_encryption_version = 2`
 * envelopes through `swarm_read.workspace_encryption_v2_envelopes(...)` and decrypting in
 * Edge memory. Strictly no-op when `runtime.enabled` is false.
 */
export async function hydrateAuthorizedTableRowsV2<T extends Record<string, unknown>>(params: {
  readonly runtime: ReadEdgeCloudEncryptionRuntime;
  readonly tx: Sql;
  readonly workspaceId: string;
  readonly table:
    | "swarm.signals"
    | "swarm.memories"
    | "swarm.household_todos"
    | "swarm.household_comments"
    | "swarm.files";
  readonly rows: readonly T[];
  readonly idKey: string;
  readonly encryptedColumns: readonly string[];
  readonly jsonColumns?: ReadonlySet<string>;
  readonly onUnwrapDek?: (workspaceId: string, keyVersion: bigint) => void;
}): Promise<T[]> {
  if (!params.runtime.enabled || params.rows.length === 0) {
    return [...params.rows];
  }
  const ids: string[] = [];
  for (const row of params.rows) {
    const id = row[params.idKey];
    if (typeof id === "string" && id.length > 0) ids.push(id);
  }
  if (ids.length === 0) return [...params.rows];

  const envRows = await params.tx<EnvelopeRpcRow[]>`
    SELECT record_id, content_encryption_version, content_data_revision,
           content_ciphertext_v2, content_manifest_v2, derived_ciphertext_v2
    FROM swarm_read.workspace_encryption_v2_envelopes(
      ${params.workspaceId}::uuid,
      ${params.table},
      ${ids}::uuid[]
    )
  `;
  if (envRows.length === 0) return [...params.rows];

  if (!params.runtime.kekProvider) {
    throw new CloudRecordV2Error("kek_unavailable", "Encrypted v2 rows encountered without configured cloud KEK.");
  }
  const envMap = new Map<string, EnvelopeRpcRow>();
  for (const r of envRows) {
    envMap.set(r.record_id.toLowerCase(), r);
  }
  const ring = new WorkspaceDekRingV2({
    kekProvider: params.runtime.kekProvider,
    store: createReadEdgeWrappedDekStore(params.tx),
    onUnwrapDek: params.onUnwrapDek,
  });

  const out: T[] = [];
  for (const row of params.rows) {
    const rawId = row[params.idKey];
    const envRow = typeof rawId === "string" ? envMap.get(rawId.toLowerCase()) : undefined;
    if (!envRow || envRow.content_encryption_version !== 2) {
      out.push(row);
      continue;
    }
    const envelopes = envRow.content_ciphertext_v2;
    if (!envelopes || typeof envelopes !== "object" || Array.isArray(envelopes)) {
      throw new CloudRecordV2Error("invalid_envelope", "Encrypted v2 row missing content_ciphertext_v2.");
    }
    const hydrated: Record<string, unknown> = stripPlaintextSearchAndPreviewMetadata(row, "omit");
    for (const col of params.encryptedColumns) {
      if (!Object.prototype.hasOwnProperty.call(envelopes, col)) continue;
      const decryptedText = await decryptCloudRecordTextV2(
        ring,
        {
          workspace_id: params.workspaceId,
          table: params.table,
          record_id: envRow.record_id,
          column: col,
          data_revision: envRow.content_data_revision,
        },
        envelopes[col],
      );
      if (params.jsonColumns?.has(col)) {
        hydrated[col] = JSON.parse(decryptedText);
      } else {
        hydrated[col] = decryptedText;
      }
    }
    out.push(hydrated as T);
  }
  return out;
}

/**
 * Hydrate an authorized `memory_get` payload (`{ memory, versions }`) when dark v2 reads are enabled.
 */
export async function hydrateAuthorizedMemoryGetPayloadV2(params: {
  readonly runtime: ReadEdgeCloudEncryptionRuntime;
  readonly tx: Sql;
  readonly workspaceId: string;
  readonly memoryId: string;
  readonly payload: Record<string, unknown>;
}): Promise<Record<string, unknown>> {
  if (!params.runtime.enabled) return params.payload;
  const mem = params.payload.memory as Record<string, unknown> | undefined;
  if (!mem || typeof mem !== "object") return params.payload;
  const [hydratedMem] = await hydrateAuthorizedTableRowsV2({
    runtime: params.runtime,
    tx: params.tx,
    workspaceId: params.workspaceId,
    table: "swarm.memories",
    rows: [mem],
    idKey: "memory_id",
    encryptedColumns: ["statement", "evidence"],
    jsonColumns: new Set(["evidence"]),
  });
  return { ...params.payload, memory: hydratedMem ?? mem };
}

/**
 * Hydrate an authorized `memory_search` payload (`{ memories }`) and apply authorized
 * decrypt-and-search filtering in Edge memory when a search query was supplied.
 */
export async function hydrateAuthorizedMemorySearchPayloadV2(params: {
  readonly runtime: ReadEdgeCloudEncryptionRuntime;
  readonly tx: Sql;
  readonly workspaceId: string;
  readonly query: string | null;
  readonly payload: Record<string, unknown>;
}): Promise<Record<string, unknown>> {
  if (!params.runtime.enabled || !Array.isArray(params.payload.memories)) {
    return params.payload;
  }
  const hydrated = await hydrateAuthorizedTableRowsV2({
    runtime: params.runtime,
    tx: params.tx,
    workspaceId: params.workspaceId,
    table: "swarm.memories",
    rows: params.payload.memories as Array<Record<string, unknown>>,
    idKey: "memory_id",
    encryptedColumns: ["statement", "evidence"],
    jsonColumns: new Set(["evidence"]),
  });
  const needle = params.query?.trim().toLowerCase() || "";
  const filtered =
    needle.length > 0
      ? hydrated.filter((m) => {
          const subj = typeof m.subject === "string" ? m.subject.toLowerCase() : "";
          const stmt = typeof m.statement === "string" ? m.statement.toLowerCase() : "";
          return subj.includes(needle) || stmt.includes(needle);
        })
      : hydrated;
  return { ...params.payload, memories: filtered };
}

/**
 * Authorized per-object file / derivative decrypt helper for Edge read paths.
 * Fetches the `content_manifest_v2` / `derived_ciphertext_v2` through the membership-gated
 * `swarm_read.workspace_encryption_v2_envelopes` RPC strictly BEFORE unwrapping any DEK.
 */
export async function readAuthorizedEncryptedFileVersionV2(params: {
  readonly runtime: ReadEdgeCloudEncryptionRuntime;
  readonly tx: Sql;
  readonly workspaceId: string;
  readonly fileId: string;
  readonly versionId: string;
  readonly objectKind: CloudFileObjectKindV2;
  readonly encryptedChunks: readonly Uint8Array[];
  readonly onUnwrapDek?: (workspaceId: string, keyVersion: bigint) => void;
}): Promise<{ readonly plaintextBytes: Uint8Array<ArrayBuffer>; readonly filename?: string }> {
  if (!params.runtime.enabled) {
    throw new CloudRecordV2Error("invalid_field", "Cloud v2 file reader is disabled.");
  }
  const [envRow] = await params.tx<EnvelopeRpcRow[]>`
    SELECT record_id, content_encryption_version, content_data_revision,
           content_ciphertext_v2, content_manifest_v2, derived_ciphertext_v2
    FROM swarm_read.workspace_encryption_v2_envelopes(
      ${params.workspaceId}::uuid,
      'swarm.file_versions',
      ${[params.versionId]}::uuid[]
    )
  `;
  if (!envRow) {
    throw new CloudRecordV2Error("unauthorized", "Caller is not authorized or encrypted file version not found.");
  }
  if (!params.runtime.kekProvider) {
    throw new CloudRecordV2Error("kek_unavailable", "Cloud KEK provider required to decrypt file version.");
  }
  const manifest =
    params.objectKind === "original"
      ? envRow.content_manifest_v2
      : ((envRow.derived_ciphertext_v2?.[params.objectKind] as CloudFileManifestV2 | undefined) ?? null);
  if (!manifest) {
    throw new CloudRecordV2Error("invalid_envelope", `Missing encrypted v2 manifest for ${params.objectKind}.`);
  }
  const ring = new WorkspaceDekRingV2({
    kekProvider: params.runtime.kekProvider,
    store: createReadEdgeWrappedDekStore(params.tx),
    onUnwrapDek: params.onUnwrapDek,
  });
  return await decryptCloudFileObjectV2(
    ring,
    {
      workspace_id: params.workspaceId,
      file_id: params.fileId,
      version_id: params.versionId,
      object_kind: params.objectKind,
    },
    manifest,
    params.encryptedChunks,
  );
}

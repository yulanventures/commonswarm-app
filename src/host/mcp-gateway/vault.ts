/**
 * Slice D-compatible authenticated host-only credential vault for MCP Gateway OAuth
 * tokens and client secrets (Gate 11).
 *
 * Security invariants:
 * - Tokens and client secrets are stored strictly on the host with AES-256-GCM
 *   authenticated encryption and per-record HKDF-SHA256 key derivation.
 * - Every record's AAD binds to exact (version, ownerUserId, deviceId, deviceGeneration,
 *   workspaceId, connectorId, issuer, resource), preventing cross-owner, cross-workspace,
 *   or cross-connector token transplantation.
 * - File permissions are enforced at 0600 inside a 0700 host state directory.
 * - Secret redaction strips tokens, PKCE verifiers, authorization codes, and query
 *   credentials from any text emitted to transcripts, logs, or telemetry.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  McpGatewayError,
  normalizeId,
  type McpRedactedTokenSummary,
  type McpScopeBinding,
} from "./types.js";

const VAULT_SCHEMA_VERSION = 1;
const VAULT_DOMAIN = "commonswarm-mcp-vault-v1";
const VAULT_FILE_NAME = "mcp-vault.v1.json";

export interface StoredMcpOAuthCredentials {
  readonly accessToken: string;
  readonly refreshToken?: string;
  readonly tokenType: "Bearer";
  readonly expiresAtMs: number | null;
  readonly scopes: readonly string[];
  readonly clientId?: string;
  readonly clientSecret?: string;
  readonly issuer: string;
  readonly resource: string;
  readonly updatedAtMs: number;
}

interface EncryptedVaultRecord {
  readonly v: typeof VAULT_SCHEMA_VERSION;
  readonly ownerUserId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly workspaceId: string;
  readonly connectorId: string;
  readonly issuer: string;
  readonly resource: string;
  readonly saltB64u: string;
  readonly ivB64u: string;
  readonly tagB64u: string;
  readonly ciphertextB64u: string;
  readonly summary: McpRedactedTokenSummary;
}

interface VaultDiskFile {
  readonly version: typeof VAULT_SCHEMA_VERSION;
  readonly records: Record<string, EncryptedVaultRecord>;
}

function recordKey(scope: McpScopeBinding, connectorId: string): string {
  return [
    normalizeId(scope.ownerUserId),
    normalizeId(scope.deviceId),
    String(scope.deviceGeneration),
    normalizeId(scope.workspaceId),
    normalizeId(connectorId),
  ].join("|");
}

function buildRecordAad(params: {
  readonly scope: McpScopeBinding;
  readonly connectorId: string;
  readonly issuer: string;
  readonly resource: string;
}): Buffer {
  return Buffer.from(
    [
      VAULT_DOMAIN,
      String(VAULT_SCHEMA_VERSION),
      normalizeId(params.scope.ownerUserId),
      normalizeId(params.scope.deviceId),
      String(params.scope.deviceGeneration),
      normalizeId(params.scope.workspaceId),
      normalizeId(params.connectorId),
      params.issuer,
      params.resource,
    ].join("\n"),
    "utf8",
  );
}

function deriveEntryKey(masterKey: Buffer, salt: Buffer, aad: Buffer): Buffer {
  return Buffer.from(hkdfSync("sha256", masterKey, salt, aad, 32));
}

function assertNonSymlink0600(filePath: string): void {
  const st = lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new McpGatewayError("vault_auth_failed", "MCP vault path must be a regular non-symlink file.", 500);
  }
  if ((st.mode & 0o077) !== 0) {
    throw new McpGatewayError("vault_auth_failed", "MCP vault file permissions must be 0600.", 500);
  }
}

export class McpCredentialVault {
  private readonly filePath: string;
  private readonly masterKey: Buffer;
  private readonly knownSecrets = new Set<string>();
  private records: Record<string, EncryptedVaultRecord> = {};

  constructor(options: {
    readonly stateDir: string;
    readonly masterKey: Uint8Array;
  }) {
    if (options.masterKey.byteLength < 32) {
      throw new McpGatewayError("vault_auth_failed", "MCP vault master key must be at least 32 bytes.", 500);
    }
    this.masterKey = Buffer.from(options.masterKey);
    if (!existsSync(options.stateDir)) {
      mkdirSync(options.stateDir, { recursive: true, mode: 0o700 });
    }
    const dirStat = lstatSync(options.stateDir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory() || (dirStat.mode & 0o077) !== 0) {
      throw new McpGatewayError("vault_auth_failed", "MCP vault stateDir must be a 0700 non-symlink directory.", 500);
    }
    this.filePath = join(options.stateDir, VAULT_FILE_NAME);
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    if (!existsSync(this.filePath)) {
      this.records = {};
      return;
    }
    assertNonSymlink0600(this.filePath);
    let parsed: VaultDiskFile;
    try {
      parsed = JSON.parse(readFileSync(this.filePath, "utf8")) as VaultDiskFile;
    } catch {
      throw new McpGatewayError("vault_auth_failed", "MCP credential vault JSON is corrupted.", 500);
    }
    if (
      !parsed ||
      parsed.version !== VAULT_SCHEMA_VERSION ||
      typeof parsed.records !== "object" ||
      parsed.records === null ||
      Array.isArray(parsed.records)
    ) {
      throw new McpGatewayError("vault_auth_failed", "MCP credential vault schema is invalid.", 500);
    }
    this.records = { ...parsed.records };
  }

  private persistToDisk(): void {
    const dir = dirname(this.filePath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    const tmpPath = `${this.filePath}.tmp.${randomBytes(6).toString("hex")}`;
    const payload: VaultDiskFile = {
      version: VAULT_SCHEMA_VERSION,
      records: this.records,
    };
    writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
    chmodSync(tmpPath, 0o600);
    renameSync(tmpPath, this.filePath);
    chmodSync(this.filePath, 0o600);
  }

  putCredentials(
    scope: McpScopeBinding,
    connectorId: string,
    creds: StoredMcpOAuthCredentials,
  ): McpRedactedTokenSummary {
    const key = recordKey(scope, connectorId);
    const aad = buildRecordAad({
      scope,
      connectorId,
      issuer: creds.issuer,
      resource: creds.resource,
    });
    const salt = randomBytes(32);
    const iv = randomBytes(12);
    const entryKey = deriveEntryKey(this.masterKey, salt, aad);
    const cipher = createCipheriv("aes-256-gcm", entryKey, iv);
    cipher.setAAD(aad);
    const plaintext = Buffer.from(JSON.stringify(creds), "utf8");
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    if (creds.accessToken) this.knownSecrets.add(creds.accessToken);
    if (creds.refreshToken) this.knownSecrets.add(creds.refreshToken);
    if (creds.clientSecret) this.knownSecrets.add(creds.clientSecret);

    const summary: McpRedactedTokenSummary = Object.freeze({
      connectorId,
      authenticated: true,
      issuer: creds.issuer,
      resource: creds.resource,
      scopes: Object.freeze([...creds.scopes]),
      expiresAtMs: creds.expiresAtMs,
      hasRefreshToken: typeof creds.refreshToken === "string" && creds.refreshToken.length > 0,
    });

    this.records[key] = {
      v: VAULT_SCHEMA_VERSION,
      ownerUserId: normalizeId(scope.ownerUserId),
      deviceId: normalizeId(scope.deviceId),
      deviceGeneration: scope.deviceGeneration,
      workspaceId: normalizeId(scope.workspaceId),
      connectorId: normalizeId(connectorId),
      issuer: creds.issuer,
      resource: creds.resource,
      saltB64u: salt.toString("base64url"),
      ivB64u: iv.toString("base64url"),
      tagB64u: tag.toString("base64url"),
      ciphertextB64u: ciphertext.toString("base64url"),
      summary,
    };
    this.persistToDisk();
    return summary;
  }

  getCredentials(
    scope: McpScopeBinding,
    connectorId: string,
    expected?: { readonly issuer?: string; readonly resource?: string },
  ): StoredMcpOAuthCredentials | null {
    const key = recordKey(scope, connectorId);
    const record = this.records[key];
    if (!record) return null;
    if (expected?.issuer !== undefined && record.issuer !== expected.issuer) {
      throw new McpGatewayError("vault_auth_failed", "Vault token issuer does not match connector.", 403);
    }
    if (expected?.resource !== undefined && record.resource !== expected.resource) {
      throw new McpGatewayError("vault_auth_failed", "Vault token resource does not match connector.", 403);
    }
    const aad = buildRecordAad({
      scope,
      connectorId,
      issuer: record.issuer,
      resource: record.resource,
    });
    try {
      const salt = Buffer.from(record.saltB64u, "base64url");
      const iv = Buffer.from(record.ivB64u, "base64url");
      const tag = Buffer.from(record.tagB64u, "base64url");
      const ciphertext = Buffer.from(record.ciphertextB64u, "base64url");
      const entryKey = deriveEntryKey(this.masterKey, salt, aad);
      const decipher = createDecipheriv("aes-256-gcm", entryKey, iv);
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
      const parsed = JSON.parse(plaintext) as StoredMcpOAuthCredentials;
      if (parsed.accessToken) this.knownSecrets.add(parsed.accessToken);
      if (parsed.refreshToken) this.knownSecrets.add(parsed.refreshToken);
      if (parsed.clientSecret) this.knownSecrets.add(parsed.clientSecret);
      return parsed;
    } catch {
      throw new McpGatewayError("vault_auth_failed", "Authenticated decryption of MCP vault record failed.", 403);
    }
  }

  getSummary(scope: McpScopeBinding, connectorId: string): McpRedactedTokenSummary | null {
    const record = this.records[recordKey(scope, connectorId)];
    return record ? record.summary : null;
  }

  deleteCredentials(scope: McpScopeBinding, connectorId: string): boolean {
    const key = recordKey(scope, connectorId);
    if (!Object.prototype.hasOwnProperty.call(this.records, key)) return false;
    delete this.records[key];
    this.persistToDisk();
    return true;
  }

  /** Register an ephemeral secret (such as an OAuth code or PKCE verifier) for redaction. */
  registerEphemeralSecret(secret: string): void {
    if (secret.length >= 8) {
      this.knownSecrets.add(secret);
    }
  }

  /** Scrub all known vault secrets and URL/query/bearer tokens from arbitrary text. */
  redactText(text: string): string {
    return redactMcpSecretsFromText(text, this.knownSecrets);
  }
}

const SENSITIVE_QUERY_PARAM_RE =
  /([?&](?:code|state|access_token|refresh_token|id_token|client_secret|code_verifier|token)=)([^&#\s]+)/gi;
const BEARER_HEADER_RE = /(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi;

export function redactMcpSecretsFromText(
  text: string,
  extraSecrets?: Iterable<string>,
): string {
  let out = text
    .replace(SENSITIVE_QUERY_PARAM_RE, "$1[REDACTED]")
    .replace(BEARER_HEADER_RE, "$1[REDACTED]");
  if (extraSecrets) {
    for (const secret of extraSecrets) {
      if (secret.length >= 8 && out.includes(secret)) {
        out = out.split(secret).join("[REDACTED]");
      }
    }
  }
  return out;
}

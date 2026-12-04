/**
 * Authenticated local RPC & filesystem boundary controls for the `cswarm` local daemon
 * (security review Phase B1 Criterion #4, shell architecture specification §5.1 & §8).
 *
 * Security invariants:
 * - Owner-only daemon home (`0700`, non-symlink, uid match) and per-instance secret files
 *   (`0600`, `O_NOFOLLOW`, atomic tmp + fsync + rename).
 * - Constant-time bearer token verification on EVERY RPC (zero unauthenticated loopback fallback).
 * - Strict `Host`, `Origin`, `Sec-Fetch-Site`, and `Content-Type` enforcement so arbitrary
 *   web origins can NEVER reach any local daemon operation (zero wildcard CORS).
 * - Strict workspace-root path confinement (`realpath`) for local agent execution cwds.
 */
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { chmod, lstat, mkdir, open, realpath, rename, unlink } from "node:fs/promises";
import type { IncomingMessage } from "node:http";
import { dirname, isAbsolute, join, relative, sep } from "node:path";

export const MIN_DAEMON_TOKEN_CHARS = 32;
export const MAX_DAEMON_RPC_BODY_BYTES = 256 * 1024;
export const MAX_DAEMON_METADATA_BYTES = 64 * 1024;

const JWT_LIKE_RE = /\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b/g;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi;
const SECRET_KV_RE = /\b(refresh_token|access_token|authorization|apikey|token)\s*[:=]\s*["']?[^\s"',}]+["']?/gi;

export class DaemonSecurityError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, message: string, httpStatus = 403) {
    super(message);
    this.name = "DaemonSecurityError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export function mintDaemonToken(): string {
  return randomBytes(32).toString("base64url");
}

export function redactDaemonSecret(text: string, secret?: string | null): string {
  let out = text;
  if (secret && secret.length > 0 && out.includes(secret)) {
    out = out.replaceAll(secret, "[REDACTED]");
  }
  out = out
    .replace(BEARER_RE, "Bearer [REDACTED]")
    .replace(JWT_LIKE_RE, "[REDACTED-JWT]")
    .replace(SECRET_KV_RE, "$1=[REDACTED]");
  return out.slice(0, 300);
}

export function isPidAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid < 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

function sha256Digest(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

export function verifyBearerTokenConstantTime(
  authorizationHeader: string | string[] | undefined,
  expectedToken: string,
): boolean {
  if (typeof authorizationHeader !== "string" || expectedToken.length < MIN_DAEMON_TOKEN_CHARS) {
    return false;
  }
  const match = /^Bearer\s+([A-Za-z0-9._~+/=-]+)$/.exec(authorizationHeader.trim());
  if (!match) return false;
  const provided = match[1]!;
  // Constant-time digest comparison avoids leaking length or prefix timing.
  const digestEqual = timingSafeEqual(sha256Digest(provided), sha256Digest(expectedToken));
  return digestEqual && provided.length === expectedToken.length;
}

export function validateAllowedOrigins(origins: readonly string[] | undefined): ReadonlySet<string> {
  const out = new Set<string>();
  if (!origins) return out;
  for (const raw of origins) {
    if (typeof raw !== "string" || raw.trim() !== raw || raw.length === 0 || raw === "*" || raw === "null") {
      throw new DaemonSecurityError("invalid_allowed_origin", `Invalid allowed daemon origin: ${String(raw)}.`, 400);
    }
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      throw new DaemonSecurityError("invalid_allowed_origin", `Malformed allowed daemon origin: ${raw}.`, 400);
    }
    if (parsed.username || parsed.password || parsed.pathname !== "/" && parsed.pathname !== "" || parsed.search || parsed.hash) {
      throw new DaemonSecurityError("invalid_allowed_origin", `Allowed daemon origin must be a bare origin: ${raw}.`, 400);
    }
    if (parsed.protocol === "app:") {
      if (parsed.host !== "commonswarm.desktop") {
        throw new DaemonSecurityError("invalid_allowed_origin", `Unsupported app:// origin: ${raw}.`, 400);
      }
      out.add(`app://${parsed.host}`);
      continue;
    }
    if (parsed.protocol === "https:") {
      out.add(parsed.origin);
      continue;
    }
    if (parsed.protocol === "http:" && (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost")) {
      out.add(parsed.origin);
      continue;
    }
    throw new DaemonSecurityError("invalid_allowed_origin", `Allowed daemon origin must be https://, app://commonswarm.desktop, or loopback http://: ${raw}.`, 400);
  }
  return out;
}

export function validateLocalHttpRequestSecurity(options: {
  readonly req: IncomingMessage;
  readonly expectedHost: string | null;
  readonly allowedOrigins: ReadonlySet<string>;
  readonly expectedToken: string;
}): { readonly origin: string | null } {
  const { req, expectedHost, allowedOrigins, expectedToken } = options;

  if (req.method !== "POST") {
    throw new DaemonSecurityError("method_not_allowed", "Local daemon RPC requires POST.", 405);
  }

  const rawPath = (req.url ?? "").split("?", 1)[0];
  if (rawPath !== "/rpc") {
    throw new DaemonSecurityError("not_found", "Unknown local daemon endpoint.", 404);
  }

  if (expectedHost !== null) {
    const hostHeader = typeof req.headers.host === "string" ? req.headers.host.trim().toLowerCase() : "";
    if (hostHeader !== expectedHost.toLowerCase()) {
      throw new DaemonSecurityError("invalid_host", "Request Host header does not match loopback daemon bind address.", 403);
    }
  }

  const secFetchSite = typeof req.headers["sec-fetch-site"] === "string"
    ? req.headers["sec-fetch-site"].trim().toLowerCase()
    : "";
  if (secFetchSite && secFetchSite !== "none" && secFetchSite !== "same-origin") {
    throw new DaemonSecurityError("cross_site_forbidden", "Cross-site requests to the local daemon are forbidden.", 403);
  }

  const originHeader = req.headers.origin;
  let validatedOrigin: string | null = null;
  if (originHeader !== undefined) {
    if (typeof originHeader !== "string") {
      throw new DaemonSecurityError("forbidden_origin", "Invalid Origin header.", 403);
    }
    const trimmed = originHeader.trim();
    if (trimmed.length === 0 || trimmed === "null" || trimmed === "*" || !allowedOrigins.has(trimmed)) {
      throw new DaemonSecurityError("forbidden_origin", "Origin is not authorized to access local daemon RPC.", 403);
    }
    validatedOrigin = trimmed;
  }

  const contentType = typeof req.headers["content-type"] === "string"
    ? req.headers["content-type"].split(";", 1)[0]!.trim().toLowerCase()
    : "";
  if (contentType !== "application/json") {
    throw new DaemonSecurityError("unsupported_media_type", "Local daemon RPC requires Content-Type: application/json.", 415);
  }

  if (!verifyBearerTokenConstantTime(req.headers.authorization, expectedToken)) {
    throw new DaemonSecurityError("unauthorized", "Valid per-instance Bearer token is required.", 401);
  }

  return { origin: validatedOrigin };
}

export async function assertOwnedNonSymlinkDir(dirPath: string, label: string): Promise<string> {
  if (!isAbsolute(dirPath) || /[\x00-\x1f\x7f]/.test(dirPath)) {
    throw new DaemonSecurityError("invalid_daemon_home", `${label} must be an absolute path without control characters.`, 400);
  }
  const info = await lstat(dirPath).catch(() => null);
  if (!info || !info.isDirectory() || info.isSymbolicLink()) {
    throw new DaemonSecurityError("invalid_daemon_home", `${label} must be an existing non-symlink directory.`, 403);
  }
  if (process.getuid && info.uid !== process.getuid()) {
    throw new DaemonSecurityError("untrusted_owner", `${label} must be owned by the current user.`, 403);
  }
  if (process.platform !== "win32" && (info.mode & 0o077) !== 0) {
    throw new DaemonSecurityError("insecure_permissions", `${label} must be owner-only (0700).`, 403);
  }
  return realpath(dirPath);
}

export async function ensureDaemonHome(homeDir: string): Promise<string> {
  if (!isAbsolute(homeDir) || /[\x00-\x1f\x7f]/.test(homeDir)) {
    throw new DaemonSecurityError("invalid_daemon_home", "Daemon home must be an absolute path without control characters.", 400);
  }
  const existing = await lstat(homeDir).catch(() => null);
  if (!existing) {
    await mkdir(homeDir, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") {
      await chmod(homeDir, 0o700);
    }
  }
  return assertOwnedNonSymlinkDir(homeDir, "daemonHome");
}

export async function writeAtomicOwnerFile(filePath: string, content: string, mode = 0o600): Promise<void> {
  const dir = dirname(filePath);
  await assertOwnedNonSymlinkDir(dir, "daemon file directory");
  const tmpPath = join(dir, `.tmp.${process.pid}.${randomUUID()}`);
  const flags =
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    fsConstants.O_WRONLY |
    (fsConstants.O_NOFOLLOW ?? 0);
  let handle;
  try {
    handle = await open(tmpPath, flags, mode);
    await handle.writeFile(content, "utf8");
    await handle.sync();
    await handle.close();
    handle = undefined;
    if (process.platform !== "win32") {
      await chmod(tmpPath, mode);
    }
    await rename(tmpPath, filePath);
  } catch (error) {
    if (handle) {
      await handle.close().catch(() => {});
    }
    await unlink(tmpPath).catch(() => {});
    throw error;
  }
}

export async function readOwnedSecretFile(
  filePath: string,
  maxBytes: number,
  label: string,
): Promise<string> {
  if (!isAbsolute(filePath) || /[\x00-\x1f\x7f]/.test(filePath)) {
    throw new DaemonSecurityError("invalid_secret_path", `${label} must be an absolute path without control characters.`, 403);
  }
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let handle;
  try {
    handle = await open(filePath, flags);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ELOOP") {
      throw new DaemonSecurityError("symlink_refused", `${label} must not be a symlink.`, 403);
    }
    throw new DaemonSecurityError("secret_file_unreadable", `${label} could not be opened.`, 403);
  }
  try {
    const st = await handle.stat();
    if (!st.isFile()) {
      throw new DaemonSecurityError("invalid_secret_file", `${label} must be a regular file.`, 403);
    }
    if (process.getuid && st.uid !== process.getuid()) {
      throw new DaemonSecurityError("untrusted_owner", `${label} must be owned by the current user.`, 403);
    }
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      throw new DaemonSecurityError("insecure_permissions", `${label} must have owner-only permissions (0600).`, 403);
    }
    if (st.size > maxBytes) {
      throw new DaemonSecurityError("secret_file_too_large", `${label} exceeds maximum byte budget.`, 403);
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const { bytesRead } = await handle.read(buf, offset, st.size - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    return buf.subarray(0, offset).toString("utf8");
  } finally {
    await handle.close().catch(() => {});
  }
}

export function isPathConfinedInside(canonicalChild: string, canonicalParent: string): boolean {
  const rel = relative(canonicalParent, canonicalChild);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

export async function confinePathInsideRoots(
  candidatePath: string,
  canonicalRoots: readonly string[],
): Promise<string> {
  if (!isAbsolute(candidatePath) || /[\x00-\x1f\x7f]/.test(candidatePath)) {
    throw new DaemonSecurityError("cwd_not_allowed", "Working directory must be an absolute path.", 403);
  }
  if (canonicalRoots.length === 0) {
    throw new DaemonSecurityError("no_workspace_roots", "No registered workspace roots are configured on this daemon.", 403);
  }
  const resolved = await realpath(candidatePath).catch(() => null);
  if (!resolved) {
    throw new DaemonSecurityError("cwd_not_found", "Working directory does not exist.", 400);
  }
  const st = await lstat(resolved).catch(() => null);
  if (!st || !st.isDirectory()) {
    throw new DaemonSecurityError("cwd_not_directory", "Working directory must be a directory.", 400);
  }
  for (const root of canonicalRoots) {
    if (isPathConfinedInside(resolved, root)) {
      return resolved;
    }
  }
  throw new DaemonSecurityError(
    "cwd_outside_workspace_root",
    `Working directory is outside registered workspace roots (${sep}).`,
    403,
  );
}

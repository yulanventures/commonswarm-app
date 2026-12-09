/**
 * Host computer label helpers shared by the CLI host and the Desktop embedded host, so both name a
 * machine the same way and the two enrollments of one Mac are told apart at the source.
 */
import { execFileSync } from "node:child_process";
import { hostname } from "node:os";

export type HostLabelSource = "auto" | "user";

const GENERIC_HOST_LABELS = new Set([
  "",
  "this mac",
  "local host",
  "localhost",
  "mac",
  "mac.lan",
  "mac.local",
]);

const MAX_HOST_LABEL_LENGTH = 80;
const CLI_LABEL_SUFFIX = " (CLI)";

let cachedMacComputerName: string | null | undefined;

/** Sanitize a host computer label: strip control chars, collapse whitespace, cap at 80 chars. */
export function sanitizeHostLabel(
  raw: string | null | undefined,
  options?: { readonly stripDomainSuffix?: boolean },
): string {
  if (typeof raw !== "string") return "";
  let cleaned = raw
    .replace(/[\u0000-\u001f\u007f-\u009f]/gu, " ")
    .replace(/\s+/gu, " ")
    .trim();
  if (options?.stripDomainSuffix) {
    cleaned = cleaned.replace(/\.(?:local|lan|localdomain|home\.arpa)$/iu, "").trim();
  }
  return cleaned.slice(0, MAX_HOST_LABEL_LENGTH).trim();
}

export function isGenericHostLabel(label: string | null | undefined): boolean {
  const normalized = sanitizeHostLabel(label, { stripDomainSuffix: true }).toLowerCase();
  return GENERIC_HOST_LABELS.has(normalized);
}

function readSystemMacComputerName(): string | null {
  if (cachedMacComputerName !== undefined) {
    return cachedMacComputerName;
  }
  try {
    const out = execFileSync("/usr/sbin/scutil", ["--get", "ComputerName"], {
      encoding: "utf8",
      timeout: 1_000,
      stdio: ["ignore", "pipe", "ignore"],
    });
    const sanitized = sanitizeHostLabel(out);
    cachedMacComputerName = sanitized.length > 0 ? sanitized : null;
  } catch {
    cachedMacComputerName = null;
  }
  return cachedMacComputerName;
}

export interface ComputerNameOptions {
  readonly platform?: NodeJS.Platform;
  readonly readMacComputerName?: () => string | null;
  readonly getHostname?: () => string;
}

/**
 * Resolve a distinct, human-friendly default computer name (macOS ComputerName -> sanitized
 * hostname -> "This Mac" fallback) so two Macs on the same account do not collide.
 */
export function readDefaultComputerName(options?: ComputerNameOptions): string {
  const platform = options?.platform ?? process.platform;
  if (platform === "darwin") {
    const macName = sanitizeHostLabel(
      options?.readMacComputerName ? options.readMacComputerName() : readSystemMacComputerName(),
    );
    if (macName && !isGenericHostLabel(macName)) {
      return macName;
    }
  }
  let rawHost = "";
  try {
    rawHost = options?.getHostname ? options.getHostname() : hostname();
  } catch {
    rawHost = "";
  }
  const hostLabel = sanitizeHostLabel(rawHost, { stripDomainSuffix: true });
  if (hostLabel && !isGenericHostLabel(hostLabel)) {
    return hostLabel;
  }
  return "This Mac";
}

/** Default CLI host label: the same computer name Desktop uses, with ` (CLI)` appended within 80 chars. */
export function defaultCliHostLabel(options?: ComputerNameOptions): string {
  const base = readDefaultComputerName(options).slice(0, MAX_HOST_LABEL_LENGTH - CLI_LABEL_SUFFIX.length).trim();
  return `${base || "Host"}${CLI_LABEL_SUFFIX}`;
}

/**
 * Decide where a saved label came from when the enrollment predates `label_source`. A label is
 * auto when it is a placeholder, equals this machine's sanitized host name (with or without the
 * domain suffix), or duplicates another active host of the same owner. Anything else was chosen by
 * a person and is kept.
 */
export function classifyLegacyHostLabelSource(input: {
  readonly label: string | null | undefined;
  readonly hostName?: string | null;
  readonly otherActiveLabels?: readonly string[];
}): HostLabelSource {
  const label = sanitizeHostLabel(input.label);
  if (!label || isGenericHostLabel(label)) return "auto";
  const lowered = label.toLowerCase();
  const hostFull = sanitizeHostLabel(input.hostName).toLowerCase();
  const hostShort = sanitizeHostLabel(input.hostName, { stripDomainSuffix: true }).toLowerCase();
  const labelShort = sanitizeHostLabel(label, { stripDomainSuffix: true }).toLowerCase();
  if (hostFull && (lowered === hostFull || lowered === hostShort || labelShort === hostShort)) return "auto";
  if ((input.otherActiveLabels ?? []).some((other) => sanitizeHostLabel(other).toLowerCase() === lowered)) {
    return "auto";
  }
  return "user";
}

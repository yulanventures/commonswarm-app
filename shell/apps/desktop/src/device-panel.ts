/**
 * Hardened Device Simulator / Emulator Panel manager for CommonSwarm Desktop (Slice 4d).
 *
 * Security invariants:
 * - ZERO shell interpolation (`execFile` with `shell: false` ONLY, fixed allowlisted binaries
 *   and argv templates, explicit timeouts and output byte caps).
 * - Strict identifier and argument validation: `deviceId` cannot begin with `-` (prevents
 *   CLI flag injection), `openUrl` is validated via `validatePreviewTargetUrl` AND stripped of
 *   all shell metacharacters before passing to `simctl openurl` or `adb shell am start`.
 * - Owner-initiated local Desktop authority gate: every mutating command requires either an
 *   explicit local owner Desktop gesture (`initiator: "local_owner"`) OR live authenticated
 *   broker binding authorization (`verifyLiveBrokerAuthority`) for remote-triggered actions.
 * - Bounded screenshot capture (`<= 8 MiB`, verified PNG header, app-owned `0700` temp file
 *   unlinked in `finally`).
 * - Automatic session detachment on account switch, workspace switch, sign-out, thread close,
 *   or host destroy.
 */
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import { validatePreviewTargetUrl, type PreviewTabScope } from "./preview-panel.ts";

const execFileAsync = promisify(execFile);

export type SimulatorPlatform = "ios" | "android";
export type SimulatorActionInitiator = "local_owner" | "remote_broker";

export interface SimulatorDeviceSummary {
  readonly deviceId: string;
  readonly platform: SimulatorPlatform;
  readonly name: string;
  readonly state: "booted" | "shutdown" | "unavailable";
  readonly runtime: string | null;
}

export interface AttachedDeviceSession {
  readonly sessionId: string;
  readonly threadId: string;
  readonly deviceId: string;
  readonly platform: SimulatorPlatform;
  readonly name: string;
  readonly attachedAtMs: number;
}

export interface DeviceCommandExecResult {
  readonly stdout: string;
  readonly stderr: string;
}

export type DeviceCommandRunner = (
  binary: "xcrun" | "adb",
  args: readonly string[],
  options: { readonly timeoutMs: number; readonly maxBufferBytes: number },
) => Promise<DeviceCommandExecResult>;

export class DevicePanelSecurityError extends Error {
  readonly code:
    | "invalid_device_id"
    | "invalid_platform"
    | "invalid_url"
    | "unauthorized_initiator"
    | "broker_authority_denied"
    | "platform_unsupported"
    | "command_failed"
    | "invalid_screenshot"
    | "scope_mismatch";

  constructor(code: DevicePanelSecurityError["code"], message: string) {
    super(message);
    this.name = "DevicePanelSecurityError";
    this.code = code;
  }
}

const SAFE_DEVICE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SHELL_META_RE = /[;&|$`'"\\<>\r\n\t ]/;
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const MAX_SCREENSHOT_BYTES = 8 * 1024 * 1024;
const DEFAULT_CMD_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_BUFFER_BYTES = 4 * 1024 * 1024;

export function assertValidSimulatorDeviceId(raw: unknown): string {
  if (typeof raw !== "string" || !SAFE_DEVICE_ID_RE.test(raw.trim())) {
    throw new DevicePanelSecurityError(
      "invalid_device_id",
      "Device identifier must be an alphanumeric simulator/emulator ID without leading dashes.",
    );
  }
  return raw.trim();
}

export function assertValidSimulatorPlatform(raw: unknown): SimulatorPlatform {
  if (raw !== "ios" && raw !== "android") {
    throw new DevicePanelSecurityError("invalid_platform", 'Platform must be "ios" or "android".');
  }
  return raw;
}

export function assertSafeDeviceOpenUrl(rawUrl: string): string {
  let validated: ReturnType<typeof validatePreviewTargetUrl>;
  try {
    validated = validatePreviewTargetUrl(rawUrl);
  } catch (err) {
    throw new DevicePanelSecurityError(
      "invalid_url",
      err instanceof Error ? err.message : "Disallowed device preview URL.",
    );
  }
  if (SHELL_META_RE.test(validated.url)) {
    throw new DevicePanelSecurityError(
      "invalid_url",
      "Device URL contains forbidden shell metacharacters.",
    );
  }
  return validated.url;
}

function defaultExecFileRunner(
  binary: "xcrun" | "adb",
  args: readonly string[],
  options: { readonly timeoutMs: number; readonly maxBufferBytes: number },
): Promise<DeviceCommandExecResult> {
  return execFileAsync(binary, [...args], {
    shell: false,
    timeout: options.timeoutMs,
    maxBuffer: options.maxBufferBytes,
    windowsHide: true,
    encoding: "utf8",
  }).then((res) => ({
    stdout: String(res.stdout ?? ""),
    stderr: String(res.stderr ?? ""),
  }));
}

export function parseSimctlDevicesJson(rawJson: string): readonly SimulatorDeviceSummary[] {
  const parsed = JSON.parse(rawJson) as {
    readonly devices?: Record<string, ReadonlyArray<{
      readonly udid?: unknown;
      readonly name?: unknown;
      readonly state?: unknown;
      readonly isAvailable?: unknown;
    }>>;
  };
  const devicesByRuntime = parsed?.devices;
  if (!devicesByRuntime || typeof devicesByRuntime !== "object") return [];
  const out: SimulatorDeviceSummary[] = [];
  for (const [runtime, entries] of Object.entries(devicesByRuntime)) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      if (entry?.isAvailable === false) continue;
      if (typeof entry?.udid !== "string" || !SAFE_DEVICE_ID_RE.test(entry.udid)) continue;
      const rawState = String(entry.state ?? "").toLowerCase();
      const state: SimulatorDeviceSummary["state"] =
        rawState === "booted" ? "booted" : rawState === "shutdown" ? "shutdown" : "unavailable";
      out.push(
        Object.freeze({
          deviceId: entry.udid,
          platform: "ios",
          name: typeof entry.name === "string" && entry.name.trim() ? entry.name.trim().slice(0, 120) : entry.udid,
          state,
          runtime: runtime.replace(/^com\.apple\.CoreSimulator\.SimRuntime\./, ""),
        }),
      );
    }
  }
  return Object.freeze(out);
}

export function parseAdbDevicesOutput(rawText: string): readonly SimulatorDeviceSummary[] {
  const out: SimulatorDeviceSummary[] = [];
  for (const line of rawText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("List of devices") || trimmed.startsWith("*")) continue;
    const parts = trimmed.split(/\s+/);
    const serial = parts[0] ?? "";
    const rawState = parts[1] ?? "";
    if (!SAFE_DEVICE_ID_RE.test(serial)) continue;
    const modelPart = parts.find((p) => p.startsWith("model:"));
    const name = modelPart ? modelPart.slice("model:".length).replaceAll("_", " ") : serial;
    out.push(
      Object.freeze({
        deviceId: serial,
        platform: "android",
        name: name.slice(0, 120),
        state: rawState === "device" ? "booted" : "unavailable",
        runtime: "Android",
      }),
    );
  }
  return Object.freeze(out);
}

function sameScope(a: PreviewTabScope, b: PreviewTabScope): boolean {
  return a.loginId === b.loginId && a.workspaceId === b.workspaceId && a.viewGeneration === b.viewGeneration;
}

interface InternalDeviceSession extends AttachedDeviceSession {
  readonly scope: PreviewTabScope;
}

export interface DesktopDeviceManagerOptions {
  readonly dataDir: string;
  readonly platform?: NodeJS.Platform;
  readonly runner?: DeviceCommandRunner;
  readonly verifyLiveBrokerAuthority?: (input: {
    readonly scope: PreviewTabScope;
    readonly threadId: string;
  }) => Promise<boolean> | boolean;
  readonly nowMs?: () => number;
}

/**
 * Main-process local iOS Simulator / Android Emulator manager.
 * All external process invocations use fixed allowlisted `execFile` templates (`shell: false`).
 */
export class DesktopDeviceManager {
  private readonly dataDir: string;
  private readonly hostPlatform: NodeJS.Platform;
  private readonly runner: DeviceCommandRunner;
  private readonly verifyLiveBrokerAuthority: DesktopDeviceManagerOptions["verifyLiveBrokerAuthority"] | null;
  private readonly nowMs: () => number;
  private readonly sessions = new Map<string, InternalDeviceSession>();

  constructor(options: DesktopDeviceManagerOptions) {
    this.dataDir = options.dataDir;
    this.hostPlatform = options.platform ?? process.platform;
    this.runner = options.runner ?? defaultExecFileRunner;
    this.verifyLiveBrokerAuthority = options.verifyLiveBrokerAuthority ?? null;
    this.nowMs = options.nowMs ?? (() => Date.now());
  }

  private async assertExecutionAuthority(input: {
    readonly scope: PreviewTabScope;
    readonly threadId?: string;
    readonly initiator: SimulatorActionInitiator;
  }): Promise<void> {
    if (input.initiator === "local_owner") {
      return;
    }
    if (input.initiator === "remote_broker") {
      if (!this.verifyLiveBrokerAuthority || !input.threadId) {
        throw new DevicePanelSecurityError(
          "broker_authority_denied",
          "Remote simulator execution requires live authenticated broker thread authority.",
        );
      }
      const allowed = Boolean(
        await this.verifyLiveBrokerAuthority({ scope: input.scope, threadId: input.threadId }),
      );
      if (!allowed) {
        throw new DevicePanelSecurityError(
          "broker_authority_denied",
          "Live broker authority denied simulator command execution.",
        );
      }
      return;
    }
    throw new DevicePanelSecurityError(
      "unauthorized_initiator",
      "Simulator action initiator is not authorized.",
    );
  }

  listAttachedSessions(scope: PreviewTabScope, threadId?: string): readonly AttachedDeviceSession[] {
    const out: AttachedDeviceSession[] = [];
    for (const session of this.sessions.values()) {
      if (!sameScope(session.scope, scope)) continue;
      if (threadId && session.threadId !== threadId) continue;
      out.push(
        Object.freeze({
          sessionId: session.sessionId,
          threadId: session.threadId,
          deviceId: session.deviceId,
          platform: session.platform,
          name: session.name,
          attachedAtMs: session.attachedAtMs,
        }),
      );
    }
    return Object.freeze(out);
  }

  async listDevices(input: {
    readonly scope: PreviewTabScope;
    readonly threadId?: string;
    readonly initiator: SimulatorActionInitiator;
  }): Promise<{
    readonly devices: readonly SimulatorDeviceSummary[];
    readonly sessions: readonly AttachedDeviceSession[];
  }> {
    await this.assertExecutionAuthority(input);
    const devices: SimulatorDeviceSummary[] = [];

    if (this.hostPlatform === "darwin") {
      try {
        const res = await this.runner("xcrun", ["simctl", "list", "devices", "available", "--json"], {
          timeoutMs: DEFAULT_CMD_TIMEOUT_MS,
          maxBufferBytes: DEFAULT_MAX_BUFFER_BYTES,
        });
        devices.push(...parseSimctlDevicesJson(res.stdout));
      } catch {
        // Xcode / simctl not installed or unavailable on this Mac.
      }
    }

    try {
      const res = await this.runner("adb", ["devices", "-l"], {
        timeoutMs: DEFAULT_CMD_TIMEOUT_MS,
        maxBufferBytes: DEFAULT_MAX_BUFFER_BYTES,
      });
      devices.push(...parseAdbDevicesOutput(res.stdout));
    } catch {
      // Android SDK / adb not installed or unavailable.
    }

    return {
      devices: Object.freeze(devices),
      sessions: this.listAttachedSessions(input.scope, input.threadId),
    };
  }

  async openDevice(input: {
    readonly scope: PreviewTabScope;
    readonly threadId: string;
    readonly deviceId: string;
    readonly platform: SimulatorPlatform;
    readonly name?: string;
    readonly initiator: SimulatorActionInitiator;
  }): Promise<AttachedDeviceSession> {
    await this.assertExecutionAuthority(input);
    const deviceId = assertValidSimulatorDeviceId(input.deviceId);
    const platform = assertValidSimulatorPlatform(input.platform);

    if (platform === "ios") {
      if (this.hostPlatform !== "darwin") {
        throw new DevicePanelSecurityError("platform_unsupported", "iOS Simulators require macOS.");
      }
      try {
        await this.runner("xcrun", ["simctl", "boot", deviceId], {
          timeoutMs: DEFAULT_CMD_TIMEOUT_MS,
          maxBufferBytes: DEFAULT_MAX_BUFFER_BYTES,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        // simctl boot exits non-zero when the simulator is already booted.
        if (!/Unable to boot device in current state:\s*Booted/i.test(msg)) {
          throw new DevicePanelSecurityError("command_failed", `Failed to boot iOS Simulator: ${msg}`);
        }
      }
    }

    const sessionId = `dev_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const session: InternalDeviceSession = Object.freeze({
      sessionId,
      threadId: input.threadId,
      deviceId,
      platform,
      name: (input.name?.trim() || deviceId).slice(0, 120),
      attachedAtMs: this.nowMs(),
      scope: Object.freeze({ ...input.scope }),
    });
    this.sessions.set(sessionId, session);
    return Object.freeze({
      sessionId: session.sessionId,
      threadId: session.threadId,
      deviceId: session.deviceId,
      platform: session.platform,
      name: session.name,
      attachedAtMs: session.attachedAtMs,
    });
  }

  async openUrlOnDevice(input: {
    readonly scope: PreviewTabScope;
    readonly threadId: string;
    readonly deviceId: string;
    readonly platform: SimulatorPlatform;
    readonly url: string;
    readonly initiator: SimulatorActionInitiator;
  }): Promise<{ readonly opened: true; readonly url: string }> {
    await this.assertExecutionAuthority(input);
    const deviceId = assertValidSimulatorDeviceId(input.deviceId);
    const platform = assertValidSimulatorPlatform(input.platform);
    const safeUrl = assertSafeDeviceOpenUrl(input.url);

    if (platform === "ios") {
      if (this.hostPlatform !== "darwin") {
        throw new DevicePanelSecurityError("platform_unsupported", "iOS Simulators require macOS.");
      }
      await this.runner("xcrun", ["simctl", "openurl", deviceId, safeUrl], {
        timeoutMs: DEFAULT_CMD_TIMEOUT_MS,
        maxBufferBytes: DEFAULT_MAX_BUFFER_BYTES,
      });
    } else {
      await this.runner(
        "adb",
        ["-s", deviceId, "shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", safeUrl],
        {
          timeoutMs: DEFAULT_CMD_TIMEOUT_MS,
          maxBufferBytes: DEFAULT_MAX_BUFFER_BYTES,
        },
      );
    }

    return { opened: true, url: safeUrl };
  }

  async captureScreenshot(input: {
    readonly scope: PreviewTabScope;
    readonly threadId: string;
    readonly deviceId: string;
    readonly platform: SimulatorPlatform;
    readonly initiator: SimulatorActionInitiator;
  }): Promise<{ readonly mimeType: "image/png"; readonly dataUrl: string; readonly byteLength: number }> {
    await this.assertExecutionAuthority(input);
    const deviceId = assertValidSimulatorDeviceId(input.deviceId);
    const platform = assertValidSimulatorPlatform(input.platform);

    if (platform !== "ios") {
      throw new DevicePanelSecurityError(
        "platform_unsupported",
        "Direct screenshot capture currently supports iOS Simulators on macOS.",
      );
    }
    if (this.hostPlatform !== "darwin") {
      throw new DevicePanelSecurityError("platform_unsupported", "iOS Simulators require macOS.");
    }

    const tmpDir = join(this.dataDir, "device-tmp");
    if (existsSync(tmpDir)) {
      const dirStat = lstatSync(tmpDir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        throw new DevicePanelSecurityError("invalid_screenshot", "Temporary device directory is not a safe directory.");
      }
    } else {
      mkdirSync(tmpDir, { recursive: true, mode: 0o700 });
    }
    try {
      chmodSync(tmpDir, 0o700);
    } catch {
      // Best-effort on non-POSIX filesystems.
    }
    const outPath = join(tmpDir, `shot-${randomUUID()}.png`);
    try {
      await this.runner("xcrun", ["simctl", "io", deviceId, "screenshot", "--type=png", outPath], {
        timeoutMs: DEFAULT_CMD_TIMEOUT_MS,
        maxBufferBytes: DEFAULT_MAX_BUFFER_BYTES,
      });
      if (!existsSync(outPath)) {
        throw new DevicePanelSecurityError("invalid_screenshot", "Simulator did not produce a PNG screenshot.");
      }
      const outStat = lstatSync(outPath);
      if (outStat.isSymbolicLink() || !outStat.isFile()) {
        throw new DevicePanelSecurityError("invalid_screenshot", "Simulator screenshot path must be a regular file.");
      }
      const bytes = readFileSync(outPath);
      if (bytes.byteLength < PNG_MAGIC.byteLength || bytes.byteLength > MAX_SCREENSHOT_BYTES) {
        throw new DevicePanelSecurityError("invalid_screenshot", "Simulator screenshot size is out of bounds.");
      }
      if (!bytes.subarray(0, PNG_MAGIC.byteLength).equals(PNG_MAGIC)) {
        throw new DevicePanelSecurityError("invalid_screenshot", "Simulator screenshot is not a valid PNG.");
      }
      return {
        mimeType: "image/png",
        dataUrl: `data:image/png;base64,${bytes.toString("base64")}`,
        byteLength: bytes.byteLength,
      };
    } finally {
      try {
        if (existsSync(outPath)) unlinkSync(outPath);
      } catch {
        // Ignore cleanup race.
      }
    }
  }

  async closeDeviceSession(input: {
    readonly scope: PreviewTabScope;
    readonly threadId: string;
    readonly sessionId?: string;
    readonly deviceId?: string;
    readonly platform?: SimulatorPlatform;
    readonly shutdown?: boolean;
    readonly initiator: SimulatorActionInitiator;
  }): Promise<{ readonly closed: boolean; readonly shutdownExecuted: boolean }> {
    await this.assertExecutionAuthority(input);
    let targetSession: InternalDeviceSession | null = null;
    if (input.sessionId) {
      const found = this.sessions.get(input.sessionId) ?? null;
      if (found && !sameScope(found.scope, input.scope)) {
        throw new DevicePanelSecurityError("scope_mismatch", "Device session does not belong to the active context.");
      }
      targetSession = found;
    } else if (input.deviceId) {
      const normalizedId = assertValidSimulatorDeviceId(input.deviceId);
      for (const s of this.sessions.values()) {
        if (sameScope(s.scope, input.scope) && s.threadId === input.threadId && s.deviceId === normalizedId) {
          targetSession = s;
          break;
        }
      }
    }

    if (targetSession) {
      this.sessions.delete(targetSession.sessionId);
    }

    let shutdownExecuted = false;
    if (input.shutdown === true) {
      const deviceId = assertValidSimulatorDeviceId(input.deviceId ?? targetSession?.deviceId);
      const platform = assertValidSimulatorPlatform(input.platform ?? targetSession?.platform);
      if (platform === "ios") {
        if (this.hostPlatform !== "darwin") {
          throw new DevicePanelSecurityError("platform_unsupported", "iOS Simulators require macOS.");
        }
        await this.runner("xcrun", ["simctl", "shutdown", deviceId], {
          timeoutMs: DEFAULT_CMD_TIMEOUT_MS,
          maxBufferBytes: DEFAULT_MAX_BUFFER_BYTES,
        });
      } else {
        await this.runner("adb", ["-s", deviceId, "emu", "kill"], {
          timeoutMs: DEFAULT_CMD_TIMEOUT_MS,
          maxBufferBytes: DEFAULT_MAX_BUFFER_BYTES,
        });
      }
      shutdownExecuted = true;
    }

    return { closed: Boolean(targetSession) || shutdownExecuted, shutdownExecuted };
  }

  teardownThread(threadId: string): number {
    let removed = 0;
    for (const [id, session] of this.sessions.entries()) {
      if (session.threadId === threadId) {
        this.sessions.delete(id);
        removed += 1;
      }
    }
    return removed;
  }

  teardownAll(): number {
    const count = this.sessions.size;
    this.sessions.clear();
    return count;
  }
}

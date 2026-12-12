import { constants, type Stats } from "node:fs";
import * as fs from "node:fs/promises";
import { join, resolve } from "node:path";
import type { ReportGap } from "../broker/drain.js";

const gapTokenPattern = /^[a-z][a-z_-]{0,39}$/;
const gapKeyLimit = 128;

// Keep this set across broker restarts under the same host supervisor. Only
// normalized status tokens reach either the set or the existing log writer,
// and an engine that invents statuses cannot grow either past the limit.
export function createEngineStateGapReporter(writer: Pick<HostLogWriter, "record">): ReportGap {
  const seen = new Set<string>();
  return (category, status) => {
    const code = typeof status === "string" && gapTokenPattern.test(status) ? status : "other";
    const key = category + ":" + code;
    if (seen.has(key) || seen.size >= gapKeyLimit) return;
    seen.add(key);
    writer.record({ component: "broker", event: "engine_state_gap." + category, code });
  };
}

const components = new Set(["host", "bridge", "broker", "engine", "helper"]);
const namePattern = /^[a-z][a-z0-9_.]{0,63}$/;
// Ids are UUIDs and the device generation is a number. A token, nonce or other
// secret never fits either shape, so none can be logged under an id key.
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const idPatterns = new Map<string, RegExp>([
  ...["correlationId", "runId", "wakeId", "signalId", "threadId", "bindingId"].map(key => [key, uuidPattern] as const),
  ["deviceGeneration", /^[0-9]{1,19}$/],
]);
const countKeys = new Set(["lines", "bytes", "dropped", "exitCode"]);
const fields = new Set(["component", "event", "code", "ids", "counts"]);

interface HostLogRecord {
  component: "host" | "bridge" | "broker" | "engine" | "helper";
  event: string;
  code?: string;
  ids?: Record<string, string>;
  counts?: Record<string, number>;
}

// Construct a fresh object exclusively from checked primitives. Never serialize
// caller objects, even nested ones (in particular, never invoke their toJSON).
function encode(record: HostLogRecord, now: number): string | null {
  const { component, event, code } = record;
  if (!components.has(component) || typeof event !== "string" || !namePattern.test(event)) return null;
  let rejected = Object.keys(record).filter(key => !fields.has(key)).length;
  const line: HostLogRecord & { ts: string } = { ts: new Date(now).toISOString(), component, event };
  if (code !== undefined) {
    const pattern = component === "broker" && event.startsWith("engine_state_gap.") ? gapTokenPattern : namePattern;
    if (typeof code === "string" && pattern.test(code)) line.code = code;
    else rejected++;
  }
  for (const field of ["ids", "counts"] as const) {
    const values = record[field];
    if (values === undefined) continue;
    if (!values || typeof values !== "object" || Array.isArray(values)) {
      rejected++;
      continue;
    }
    for (const [key, value] of Object.entries(values)) {
      if (field === "ids" && typeof value === "string" && idPatterns.get(key)?.test(value)) {
        (line.ids ??= {})[key] = value;
      } else if (field === "counts" && countKeys.has(key) && typeof value === "number" &&
                 Number.isSafeInteger(value) && value >= 0) {
        (line.counts ??= {})[key] = value;
      } else {
        rejected++;
      }
    }
  }
  if (rejected) {
    const counts = line.counts ??= {};
    counts.dropped = Math.min(Number.MAX_SAFE_INTEGER, (counts.dropped ?? 0) + rejected);
  }
  return JSON.stringify(line) + "\n";
}

type LogFs = Pick<typeof fs, "mkdir" | "lstat" | "open" | "rename" | "unlink">;

interface HostLogOptions {
  dir: string;
  stream: "host" | "engine";
  maxFileBytes?: number;
  maxFiles?: number;
  maxAgeMs?: number;
  nowMs?: () => number;
  fs?: Partial<LogFs>;
  scheduleRetry?: (retry: () => void, delayMs: number) => () => void;
}

export interface HostLogWriter {
  readonly dropped: number;
  record(record: HostLogRecord): void;
  close(): Promise<void>;
}

class UnsafeLogPath extends Error {}

function checkFile(stat: Stats): void {
  if (!stat.isFile() || stat.nlink !== 1 || (process.getuid && stat.uid !== process.getuid())) {
    throw new UnsafeLogPath();
  }
}

function scheduleRetry(retry: () => void, delayMs: number) {
  const timer = setTimeout(retry, delayMs);
  timer.unref();
  return () => clearTimeout(timer);
}

export function createHostLogWriter(options: HostLogOptions): HostLogWriter {
  const io: LogFs = { ...fs, ...options.fs };
  const dir = resolve(options.dir);
  const { stream, nowMs = Date.now, maxAgeMs = 7 * 24 * 60 * 60 * 1000 } = options;
  const maxFiles = Math.min(4, Math.max(1, Math.floor(options.maxFiles ?? 4)));
  const maxBytes = Math.min(5 * 1024 * 1024, options.maxFileBytes ?? Infinity);
  // Enumerate only our four names. In particular, never glob the state directory.
  const paths = ["", ".1", ".2", ".3"].map(suffix => join(dir, stream + suffix + ".log"));
  let refused = (stream !== "host" && stream !== "engine") || !Number.isInteger(maxFiles) || !(maxBytes > 0);

  async function inspect(path: string) {
    try {
      return await io.lstat(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      return null;
    }
  }

  async function secureDirectory() {
    let stat = await inspect(dir);
    if (!stat) {
      await io.mkdir(dir, { recursive: true, mode: 0o700 });
      stat = await io.lstat(dir);
    }
    if (!stat.isDirectory() || (process.getuid && stat.uid !== process.getuid())) throw new UnsafeLogPath();
    if (process.platform !== "win32" && (stat.mode & 0o7777) !== 0o700) {
      const handle = await io.open(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try {
        await handle.chmod(0o700);
      } finally {
        await handle.close();
      }
    }
  }

  async function prune(rotate: boolean) {
    // Validate all destinations before making any changes, even the oldest slot.
    await secureDirectory();
    const files = await Promise.all(paths.map(inspect));
    for (const file of files) if (file) checkFile(file);
    const cutoff = nowMs() - maxAgeMs;
    for (let i = paths.length - 1; i >= 0; i--) {
      const file = files[i];
      if (!file) continue;
      const dest = rotate ? i + 1 : i;
      if (dest >= maxFiles || file.size > maxBytes || (dest > 0 && file.mtimeMs < cutoff)) {
        await io.unlink(paths[i]);
      } else if (rotate) {
        await io.rename(paths[i], paths[dest]);
      }
    }
  }

  const queue: string[] = [];
  let queuedBytes = 0;
  let dropped = 0;
  let pendingDrops = 0;
  let closing = false;
  let running: Promise<void> | undefined;
  let cancelRetry: (() => void) | undefined;
  let retryMs = 1000;

  function drop(n: number) {
    dropped += n;
    pendingDrops += n;
  }

  async function drain() {
    await prune(false);
    while (queue.length || pendingDrops) {
      const handle = await io.open(paths[0],
        constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW, 0o600).catch(error => {
        // O_NOFOLLOW refuses a symlink planted after the checks above.
        const code = (error as NodeJS.ErrnoException).code;
        throw code === "ELOOP" || code === "EMLINK" ? new UnsafeLogPath() : error;
      });
      let rotate = false;
      try {
        const stat = await handle.stat();
        checkFile(stat);
        if (process.platform !== "win32" && (stat.mode & 0o7777) !== 0o600) await handle.chmod(0o600);
        let size = stat.size;
        while (queue.length || pendingDrops) {
          const report = queue.length ? 0 : pendingDrops;
          const line = queue[0] ?? encode({
            component: "host", event: "log.dropped", counts: { dropped: report },
          }, nowMs())!;
          // All encoded characters are ASCII. A tiny custom file limit may
          // exclude even a drop report, in which case keep only the counter.
          if (line.length > maxBytes) {
            pendingDrops = 0;
            break;
          }
          if (size + line.length > maxBytes) {
            rotate = true;
            break;
          }
          try {
            await handle.writeFile(line);
          } catch (error) {
            // A short write followed by ENOSPC must not poison the next line.
            await handle.truncate(size).catch(() => undefined);
            throw error;
          }
          size += line.length;
          if (report) pendingDrops -= report;
          else {
            queue.shift();
            queuedBytes -= line.length;
          }
        }
      } finally {
        await handle.close();
      }
      if (rotate) await prune(true);
    }
    retryMs = 1000;
  }

  function start() {
    if (running || refused || cancelRetry) return;
    running = drain().catch(error => {
      drop(queue.length);
      queue.length = queuedBytes = 0;
      refused = error instanceof UnsafeLogPath;
      if (!closing && !refused) {
        cancelRetry = (options.scheduleRetry ?? scheduleRetry)(() => {
          cancelRetry = undefined;
          start();
        }, retryMs);
        retryMs = Math.min(60_000, retryMs * 2);
      }
    }).finally(() => {
      running = undefined;
      if (!closing && (queue.length || pendingDrops)) start();
    });
  }

  start();
  return {
    get dropped() { return dropped; },
    record(record) {
      try {
        if (closing || refused || cancelRetry || queue.length >= 1000) return drop(1);
        const line = encode(record, nowMs());
        if (!line || line.length > maxBytes || queuedBytes + line.length > 1024 * 1024) {
          drop(1);
        } else {
          queue.push(line);
          queuedBytes += line.length;
        }
        start();
      } catch {
        drop(1);
      }
    },
    async close() {
      closing = true;
      cancelRetry?.();
      cancelRetry = undefined;
      await running;
      if (queue.length || pendingDrops) {
        start();
        await running;
      }
    },
  };
}

/** Count line starts so even a multi-megabyte unterminated line costs one bit
 * of state across chunks and reporting intervals. Never retain chunk data. */
export function createEngineStderrSink(
  writer: Pick<HostLogWriter, "record">,
  { nowMs = Date.now }: { nowMs?: () => number } = {},
) {
  let lines = 0;
  let bytes = 0;
  let atLineStart = true;
  let stopped = false;
  let lastFlush = nowMs();
  function flush() {
    if (!bytes) return;
    writer.record({ component: "engine", event: "engine.stderr", counts: { lines, bytes } });
    lines = bytes = 0;
    lastFlush = nowMs();
  }
  const timer = setInterval(flush, 10_000);
  timer.unref();
  function sink(chunk: Buffer) {
    if (stopped || !chunk.length) return;
    bytes += chunk.length;
    for (let offset = 0; offset < chunk.length;) {
      if (atLineStart) lines++;
      const end = chunk.indexOf(10, offset);
      atLineStart = end >= 0;
      if (!atLineStart) break;
      offset = end + 1;
    }
    if (nowMs() - lastFlush >= 10_000) flush();
  }
  sink.stop = () => {
    stopped = true;
    clearInterval(timer);
    flush();
  };
  return sink;
}

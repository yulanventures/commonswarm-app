/**
 * Bounded request timeouts for Cloud auth and transport HTTP calls.
 *
 * Without a hard deadline, a stalled fetch (for example a half-open socket after laptop sleep)
 * can hold ShellAccountManager's cross-tab exclusive Web Locks indefinitely and freeze all API
 * traffic in the app. `runWithTimeout` aborts the underlying fetch signal, keeps the deadline
 * active across body parsing (`response.json()` / `response.text()`), settles immediately on
 * timeout or caller cancellation (ignoring late results and swallowing late rejections), and
 * always clears timers and outer-signal listeners on settlement.
 */

export const DEFAULT_AUTH_TIMEOUT_MS = 15_000;
export const DEFAULT_TRANSPORT_TIMEOUT_MS = 20_000;

export class CloudRequestTimeoutError extends Error {
  readonly timeoutMs: number;

  constructor(timeoutMs: number, message = `Cloud request timed out after ${timeoutMs}ms.`) {
    super(message);
    this.name = "CloudRequestTimeoutError";
    this.timeoutMs = timeoutMs;
  }
}

function abortReasonOf(signal: AbortSignal): unknown {
  return signal.reason !== undefined
    ? signal.reason
    : new DOMException("The operation was aborted.", "AbortError");
}

export function runWithTimeout<T>(
  timeoutMs: number,
  outerSignal: AbortSignal | undefined,
  fn: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  if (outerSignal?.aborted) {
    return Promise.reject(abortReasonOf(outerSignal));
  }

  const controller = new AbortController();
  const bounded = Number.isFinite(timeoutMs) && timeoutMs > 0;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let settled = false;

  return new Promise<T>((resolve, reject) => {
    const cleanup = () => {
      if (timer !== null) {
        globalThis.clearTimeout(timer);
        timer = null;
      }
      if (outerSignal) {
        outerSignal.removeEventListener("abort", onOuterAbort);
      }
    };

    const finish = (cb: () => void) => {
      if (settled) return;
      settled = true;
      cleanup();
      cb();
    };

    const onOuterAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      const reason = abortReasonOf(outerSignal!);
      controller.abort(reason);
      reject(reason);
    };

    if (outerSignal) {
      outerSignal.addEventListener("abort", onOuterAbort, { once: true });
    }

    if (bounded) {
      timer = globalThis.setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        const err = new CloudRequestTimeoutError(timeoutMs);
        controller.abort(err);
        reject(err);
      }, timeoutMs);
    }

    try {
      fn(controller.signal).then(
        (value) => finish(() => resolve(value)),
        (error) => finish(() => reject(error)),
      );
    } catch (error) {
      finish(() => reject(error));
    }
  });
}

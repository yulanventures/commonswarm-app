import type { AttachmentMediaResult } from "../../../../packages/runtime/src/index.ts";
import type { SignalAttachmentRecord } from "../../../../packages/contracts/src/index.ts";

export type PreviewAttachmentRequest = SignalAttachmentRecord & {
  readonly purpose?: "preview" | "download";
  readonly forceFresh?: boolean;
};

export type LoadAttachmentPreviewFn = (
  attachment: PreviewAttachmentRequest,
  signal?: AbortSignal,
) => Promise<AttachmentMediaResult>;

export const DEFAULT_MAX_CONCURRENT_ATTACHMENT_PREVIEWS = 4;

interface Waiter {
  readonly resolve: (value: AttachmentMediaResult) => void;
  readonly reject: (reason: unknown) => void;
  readonly signal?: AbortSignal;
  readonly onAbort?: () => void;
}

interface Flight {
  readonly key: string;
  readonly loader: LoadAttachmentPreviewFn;
  readonly request: PreviewAttachmentRequest;
  readonly deduplicate: boolean;
  readonly controller: AbortController;
  readonly waiters: Set<Waiter>;
  started: boolean;
  settled: boolean;
}

export interface AttachmentPreviewScheduler {
  load(
    loader: LoadAttachmentPreviewFn,
    request: PreviewAttachmentRequest,
    signal?: AbortSignal,
  ): Promise<AttachmentMediaResult>;
  readonly stats: () => { readonly active: number; readonly queued: number };
}

function abortError(): Error {
  const err = new Error("Attachment preview load aborted.");
  err.name = "AbortError";
  return err;
}

export function createAttachmentPreviewScheduler(
  maxConcurrent = DEFAULT_MAX_CONCURRENT_ATTACHMENT_PREVIEWS,
): AttachmentPreviewScheduler {
  const limit = Math.max(1, Math.floor(maxConcurrent));
  let active = 0;
  const queue: Flight[] = [];
  const inFlightByLoader = new WeakMap<LoadAttachmentPreviewFn, Map<string, Flight>>();

  const loaderMap = (loader: LoadAttachmentPreviewFn): Map<string, Flight> => {
    let map = inFlightByLoader.get(loader);
    if (!map) {
      map = new Map<string, Flight>();
      inFlightByLoader.set(loader, map);
    }
    return map;
  };

  const cleanupFlightRegistration = (flight: Flight) => {
    if (!flight.deduplicate) return;
    const map = inFlightByLoader.get(flight.loader);
    if (map?.get(flight.key) === flight) {
      map.delete(flight.key);
    }
  };

  const detachWaiter = (flight: Flight, waiter: Waiter) => {
    if (waiter.signal && waiter.onAbort) {
      waiter.signal.removeEventListener("abort", waiter.onAbort);
    }
    flight.waiters.delete(waiter);
  };

  const pump = () => {
    while (active < limit && queue.length > 0) {
      const flight = queue.shift()!;
      if (flight.settled || flight.waiters.size === 0) {
        cleanupFlightRegistration(flight);
        continue;
      }
      flight.started = true;
      active += 1;
      void Promise.resolve()
        .then(() => flight.loader(flight.request, flight.controller.signal))
        .then(
          (media) => {
            flight.settled = true;
            cleanupFlightRegistration(flight);
            for (const waiter of [...flight.waiters]) {
              detachWaiter(flight, waiter);
              waiter.resolve(media);
            }
          },
          (err) => {
            flight.settled = true;
            cleanupFlightRegistration(flight);
            for (const waiter of [...flight.waiters]) {
              detachWaiter(flight, waiter);
              waiter.reject(err);
            }
          },
        )
        .finally(() => {
          active = Math.max(0, active - 1);
          pump();
        });
    }
  };

  const attachWaiter = (flight: Flight, signal?: AbortSignal): Promise<AttachmentMediaResult> => {
    if (signal?.aborted) {
      return Promise.reject(abortError());
    }
    return new Promise<AttachmentMediaResult>((resolve, reject) => {
      const waiter: Waiter = {
        resolve,
        reject,
        ...(signal ? { signal } : {}),
        onAbort: () => {
          detachWaiter(flight, waiter);
          reject(abortError());
          if (!flight.settled && flight.waiters.size === 0) {
            flight.settled = true;
            cleanupFlightRegistration(flight);
            if (!flight.started) {
              const idx = queue.indexOf(flight);
              if (idx >= 0) queue.splice(idx, 1);
            } else {
              flight.controller.abort();
            }
          }
        },
      };
      flight.waiters.add(waiter);
      if (signal && waiter.onAbort) {
        signal.addEventListener("abort", waiter.onAbort, { once: true });
      }
    });
  };

  return {
    load(loader, request, signal) {
      if (signal?.aborted) {
        return Promise.reject(abortError());
      }
      const key = `${request.fileId}:${request.versionN}`;
      const deduplicate = request.forceFresh !== true;
      if (deduplicate) {
        const existing = inFlightByLoader.get(loader)?.get(key);
        if (existing && !existing.settled) {
          return attachWaiter(existing, signal);
        }
      }
      const flight: Flight = {
        key,
        loader,
        request,
        deduplicate,
        controller: new AbortController(),
        waiters: new Set(),
        started: false,
        settled: false,
      };
      if (deduplicate) {
        loaderMap(loader).set(key, flight);
      }
      const promise = attachWaiter(flight, signal);
      queue.push(flight);
      pump();
      return promise;
    },
    stats: () => ({ active, queued: queue.length }),
  };
}

export const attachmentPreviewScheduler = createAttachmentPreviewScheduler(
  DEFAULT_MAX_CONCURRENT_ATTACHMENT_PREVIEWS,
);

export function loadBoundedAttachmentPreview(
  loader: LoadAttachmentPreviewFn,
  request: PreviewAttachmentRequest,
  signal?: AbortSignal,
): Promise<AttachmentMediaResult> {
  return attachmentPreviewScheduler.load(loader, request, signal);
}

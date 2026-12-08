import { useEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Button } from "../kit/index.ts";
import { UPDATE_NOTICE_TEXT, UPDATE_POLL_MS, buildFromUrls, createUpdateWatcher, type UpdateWatcher } from "./app-update.ts";
import {
  handleUpdateExternalLinkClick,
  resolveDesktopUpdateNotice,
} from "./app-version-updates.ts";
import { EXTERNAL_LINK_REL, EXTERNAL_LINK_TARGET } from "./external-link.ts";
import { useAppUpdates } from "./AppUpdatesContext.tsx";

const DESKTOP_DISMISS_PREFIX = "commonswarm:shell:v1:dismissed-desktop-update:";

function sessionStore(): Storage | null {
  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
}

function readDismissedDesktopKey(key: string): boolean {
  try {
    return sessionStore()?.getItem(`${DESKTOP_DISMISS_PREFIX}${key}`) === "1";
  } catch {
    return false;
  }
}

function writeDismissedDesktopKey(key: string): void {
  try {
    sessionStore()?.setItem(`${DESKTOP_DISMISS_PREFIX}${key}`, "1");
  } catch {
    // In-memory dismissal still applies.
  }
}

function renderToViewportLayer(node: ReactNode): ReactNode {
  if (typeof document === "undefined" || !document.body) return node;
  return createPortal(node, document.body);
}

/**
 * Combined quiet update card for Web and Desktop:
 * - On Desktop, surfaces in-app Mac app updates (available -> downloading -> ready to restart)
 *   so clicking Update updates the Mac app itself, not just a web reload.
 * - On Web (or an HTTPS-loaded tab with no pending Desktop app update), watches the served
 *   app build and offers Reload.
 */
export function UpdateNotice() {
  const { state, downloadDesktopUpdate, installDesktopUpdate } = useAppUpdates();
  const [showWebNotice, setShowWebNotice] = useState(false);
  const [dismissedDesktopKey, setDismissedDesktopKey] = useState<string | null>(null);
  const watcher = useRef<UpdateWatcher | null>(null);

  const isPackagedDesktop =
    state.runtime === "desktop" &&
    (typeof window === "undefined" || window.location.protocol === "app:");

  useEffect(() => {
    if (isPackagedDesktop) {
      setShowWebNotice(false);
      return;
    }
    const base = (import.meta.env as Record<string, string | undefined>).BASE_URL ?? "/";
    const w = createUpdateWatcher({
      base,
      // The tags as written: `getAttribute`, not the resolved `src`, so they compare with the served page.
      running: buildFromUrls(
        Array.from(document.querySelectorAll("script[src], link[href]"), (el) => el.getAttribute("src") ?? el.getAttribute("href") ?? ""),
        base,
      ),
      // The path only: the query can carry a one-time sign-in code.
      fetchPage: async () => {
        const response = await fetch(window.location.pathname, {
          cache: "no-store",
          credentials: "same-origin",
          headers: { accept: "text/html" },
        });
        return response.ok ? await response.text() : null;
      },
      storage: sessionStore(),
      onChange: setShowWebNotice,
    });
    watcher.current = w;
    let timer = 0;
    const start = () => {
      if (timer || document.visibilityState !== "visible") return;
      timer = window.setInterval(() => void w.check(), UPDATE_POLL_MS);
      void w.check();
    };
    const stop = () => {
      if (!timer) return;
      window.clearInterval(timer);
      timer = 0;
    };
    const onVisibility = () => (document.visibilityState === "visible" ? start() : stop());
    const onFocus = () => void w.check();
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("focus", onFocus);
    start();
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("focus", onFocus);
    };
  }, [isPackagedDesktop]);

  const desktopNotice = resolveDesktopUpdateNotice(state);
  const showDesktopNotice =
    desktopNotice !== null &&
    (!desktopNotice.dismissible ||
      (dismissedDesktopKey !== desktopNotice.dismissKey && !readDismissedDesktopKey(desktopNotice.dismissKey)));

  if (showDesktopNotice && desktopNotice) {
    return (
      <>
        <p className="sr-only" role="status" aria-live="polite">{desktopNotice.text}</p>
        {renderToViewportLayer(
          <aside data-slot="update-notice" data-update-runtime="desktop" aria-label={desktopNotice.text}>
            <p data-slot="update-notice-text">{desktopNotice.text}</p>
            <div data-slot="update-notice-actions">
              {desktopNotice.dismissible ? (
                <Button
                  tone="quiet"
                  size="sm"
                  onClick={() => {
                    writeDismissedDesktopKey(desktopNotice.dismissKey);
                    setDismissedDesktopKey(desktopNotice.dismissKey);
                  }}
                >
                  Not now
                </Button>
              ) : null}
              {desktopNotice.primaryAction === "download" && desktopNotice.primaryLabel ? (
                <Button tone="primary" size="sm" onClick={() => void downloadDesktopUpdate()}>
                  {desktopNotice.primaryLabel}
                </Button>
              ) : null}
              {desktopNotice.primaryAction === "install" && desktopNotice.primaryLabel ? (
                <Button tone="primary" size="sm" onClick={() => void installDesktopUpdate()}>
                  {desktopNotice.primaryLabel}
                </Button>
              ) : null}
              {desktopNotice.primaryAction === "external" && desktopNotice.primaryLabel && desktopNotice.downloadUrl ? (
                <a
                  href={desktopNotice.downloadUrl}
                  target={EXTERNAL_LINK_TARGET}
                  rel={EXTERNAL_LINK_REL}
                  data-slot="updates-download-link"
                  onClick={(event) => {
                    handleUpdateExternalLinkClick(event, desktopNotice.downloadUrl);
                  }}
                >
                  {desktopNotice.primaryLabel}
                </a>
              ) : null}
            </div>
          </aside>,
        )}
      </>
    );
  }

  return (
    <>
      {/* Always present, so the words are announced once when they appear. */}
      <p className="sr-only" role="status" aria-live="polite">{showWebNotice ? UPDATE_NOTICE_TEXT : ""}</p>
      {showWebNotice
        ? renderToViewportLayer(
            <aside data-slot="update-notice" data-update-runtime="web" aria-label={UPDATE_NOTICE_TEXT}>
              <p data-slot="update-notice-text">{UPDATE_NOTICE_TEXT}</p>
              <div data-slot="update-notice-actions">
                <Button tone="quiet" size="sm" onClick={() => watcher.current?.dismiss()}>Not now</Button>
                <Button tone="primary" size="sm" onClick={() => window.location.reload()}>Update</Button>
              </div>
            </aside>,
          )
        : null}
    </>
  );
}

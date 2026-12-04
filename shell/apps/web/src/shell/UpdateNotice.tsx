import { useEffect, useRef, useState } from "react";
import { Button } from "../kit/index.ts";
import { UPDATE_NOTICE_TEXT, UPDATE_POLL_MS, buildFromUrls, createUpdateWatcher, type UpdateWatcher } from "./app-update.ts";

function sessionStore(): Storage | null {
  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
}

/**
 * A quiet card when the server serves a different build than this tab runs. It never takes focus
 * and never reloads on its own: Update reloads, Not now holds for that build. Probes run while the
 * tab is visible: on show, on focus, and every five minutes.
 */
export function UpdateNotice() {
  const [show, setShow] = useState(false);
  const watcher = useRef<UpdateWatcher | null>(null);

  useEffect(() => {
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
      onChange: setShow,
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
  }, []);

  return (
    <>
      {/* Always present, so the words are announced once when they appear. */}
      <p className="sr-only" role="status" aria-live="polite">{show ? UPDATE_NOTICE_TEXT : ""}</p>
      {show ? (
        <aside data-slot="update-notice" aria-label={UPDATE_NOTICE_TEXT}>
          <p data-slot="update-notice-text">{UPDATE_NOTICE_TEXT}</p>
          <div data-slot="update-notice-actions">
            <Button tone="quiet" size="sm" onClick={() => watcher.current?.dismiss()}>Not now</Button>
            <Button tone="primary" size="sm" onClick={() => window.location.reload()}>Update</Button>
          </div>
        </aside>
      ) : null}
    </>
  );
}

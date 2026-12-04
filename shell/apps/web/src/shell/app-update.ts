/**
 * Notices when the server serves a different build of this app than the one running, so an open
 * tab can offer a reload. Ported from the old app's check (`site/.../LiveDashboard.astro`), with
 * its rules:
 *
 * - The probe fetches the app's own page (its base path, never the current query, which can carry
 *   a one-time sign-in code) with no cache.
 * - A failed fetch, an error status, or a page that is not this app (a sign-in wall, an error
 *   page) teaches nothing: silence, never "updated" and never "up to date".
 * - One probe at a time; a probe asked for while one is open runs once it finishes.
 * - A probe that was already out when the person dismissed the notice cannot overrule them.
 * - "Not now" holds for that served build in this tab; a different served build asks again.
 * - Words are "updated", never "new version": a rollback is a change too.
 *
 * No imports: the tests load this file directly.
 */

/** The sorted hashed assets among these URLs that come from the app's own `assets/` folder. */
export function buildFromUrls(urls: Iterable<string>, base: string): string {
  const folder = `${base.endsWith("/") ? base : `${base}/`}assets/`;
  const own = new Set<string>();
  for (const url of urls) if (url.startsWith(folder) && /\.(?:js|css)$/.test(url)) own.add(url);
  return [...own].sort().join("\n");
}

/** The build a page's markup loads; empty if none. */
export function buildAssets(html: string, base: string): string {
  return buildFromUrls(Array.from(html.matchAll(/\s(?:src|href)="([^"]+)"/g), (m) => m[1]!), base);
}

/** Whether a page is this app: its root element and at least one of its own assets. */
export function isAppPage(html: string, base: string): boolean {
  return /<div id="root">/.test(html) && buildAssets(html, base) !== "";
}

export const UPDATE_NOTICE_TEXT = "CommonSwarm was updated";
export const UPDATE_POLL_MS = 5 * 60_000;

export interface UpdateWatcherDeps {
  /** The app's base path, for example "/app/". */
  readonly base: string;
  /** The running build's assets, read from this document when it loaded. */
  readonly running: string;
  /** Fetch the app's page; resolves its text, or null when the probe learned nothing. */
  readonly fetchPage: () => Promise<string | null>;
  /** Session storage, or null when unavailable. */
  readonly storage: { getItem(key: string): string | null; setItem(key: string, value: string): void } | null;
  /** Called whenever whether the notice shows changes. */
  readonly onChange: (show: boolean) => void;
}

const dismissedKey = (served: string) => `commonswarm:shell:v1:dismissed-build:${served}`;

export interface UpdateWatcher {
  /** Probe now (or once the open probe finishes). */
  readonly check: () => Promise<void>;
  /** The person chose "Not now". */
  readonly dismiss: () => void;
  readonly showing: () => boolean;
}

export function createUpdateWatcher(deps: UpdateWatcherDeps): UpdateWatcher {
  let inFlight = false;
  let requested = false;
  let actions = 0;
  let served = "";
  // Not the empty string: "nothing dismissed" must equal no served build.
  let dismissed: string | null = null;
  let show = false;
  const set = (next: boolean) => {
    if (next === show) return;
    show = next;
    deps.onChange(next);
  };

  const check = async (): Promise<void> => {
    if (!deps.running) return;
    if (inFlight) {
      requested = true;
      return;
    }
    inFlight = true;
    const version = actions;
    let html: string | null = null;
    try {
      html = await deps.fetchPage();
    } catch {
      html = null;
    } finally {
      inFlight = false;
    }
    if (requested) {
      requested = false;
      void check();
    }
    if (version !== actions || html === null || !isAppPage(html, deps.base)) return;
    served = buildAssets(html, deps.base);
    try {
      if (deps.storage?.getItem(dismissedKey(served)) === "1") dismissed = served;
    } catch {
      // In-memory dismissal still applies.
    }
    set(served !== deps.running && served !== dismissed);
  };

  const dismiss = () => {
    actions += 1;
    dismissed = served;
    try {
      deps.storage?.setItem(dismissedKey(served), "1");
    } catch {
      // In-memory dismissal still applies.
    }
    set(false);
  };

  return { check, dismiss, showing: () => show };
}

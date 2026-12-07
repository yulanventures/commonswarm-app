import { useState, type FormEvent } from "react";
import type { ShellAuthProvider } from "../../../../packages/contracts/src/index.ts";
import { Button, TooltipProvider } from "../kit/index.ts";
import { useDesktopChrome } from "./desktop-chrome.ts";
import { GitHubMark, GoogleMark, SwarmTile } from "./marks.tsx";
import { RailVersionUpdates } from "./RailVersionUpdates.tsx";

export interface AuthScreenProps {
  readonly error: string | null;
  readonly onSignIn: (provider: ShellAuthProvider) => void;
  readonly desktopOAuthPending?: {
    readonly provider: ShellAuthProvider;
    readonly callbackMode: string;
  } | null;
  readonly onSubmitManualCallback?: (callbackUrl: string) => Promise<void>;
}

/**
 * Signed-out screen: the app's own frame, empty, with sign-in where the conversation will be.
 * The rail, navigation column and header use the same geometry tokens as the signed-in shell,
 * so signing in fills this frame instead of replacing a card.
 */
export function AuthScreen({
  error,
  onSignIn,
  desktopOAuthPending = null,
  onSubmitManualCallback,
}: AuthScreenProps) {
  const desktopChrome = useDesktopChrome();
  const [manualCallbackUrl, setManualCallbackUrl] = useState("");
  const [submittingManual, setSubmittingManual] = useState(false);

  async function handleManualSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const trimmed = manualCallbackUrl.trim();
    if (!trimmed || !onSubmitManualCallback || submittingManual) return;
    setSubmittingManual(true);
    try {
      await onSubmitManualCallback(trimmed);
      setManualCallbackUrl("");
    } catch {
      // Error surfaced via `error` prop from App.
    } finally {
      setSubmittingManual(false);
    }
  }

  return (
    <TooltipProvider>
      <div data-slot="auth-screen" className="flex h-svh min-h-0 bg-ground">
        {desktopChrome.active ? (
          <div className="hidden w-sidebar shrink-0 flex-col border-hairline border-r bg-sidebar md:flex">
            <header
              data-slot="desktop-sidebar-header"
              className="flex h-header shrink-0 items-center gap-2 border-hairline border-b pr-3"
            >
              <span className="truncate font-semibold text-ink text-sm tracking-tight">CommonSwarm</span>
            </header>
            <div className="flex min-h-0 flex-1">
              <div className="flex w-rail shrink-0 flex-col items-center justify-between border-hairline border-r pt-2.5 pb-1">
                <div aria-hidden="true">
                  <SwarmTile />
                </div>
                <RailVersionUpdates />
              </div>
              <div aria-hidden="true" className="flex min-w-0 flex-1 flex-col" />
            </div>
          </div>
        ) : (
          <>
            <div className="hidden w-rail shrink-0 flex-col items-center justify-between border-hairline border-r bg-sidebar pt-2.5 pb-1 md:flex">
              <div aria-hidden="true">
                <SwarmTile />
              </div>
              <RailVersionUpdates />
            </div>
            <div aria-hidden="true" className="hidden w-nav shrink-0 flex-col border-hairline border-r bg-sidebar md:flex">
              <div className="flex h-header items-center border-hairline border-b pl-4">
                <span className="font-semibold text-ink text-sm tracking-tight">CommonSwarm</span>
              </div>
            </div>
          </>
        )}

      <main className="flex min-w-0 flex-1 flex-col">
        <header data-slot="stage-header" className="flex h-header shrink-0 items-center gap-2.5 border-hairline border-b px-4 md:px-pad-header">
          <SwarmTile className="size-7 rounded-row md:hidden [&>svg]:size-[18px]" />
          <span className="font-semibold text-ink text-lg tracking-tight md:hidden">CommonSwarm</span>
        </header>
        <section aria-labelledby="sign-in-title" className="flex w-full flex-col gap-5 px-4 pt-6 md:max-w-[368px] md:px-pad-header">
          <h1 id="sign-in-title" className="font-semibold text-ink text-xl tracking-tighter">
            Sign in
          </h1>
          {error ? (
            <p role="alert" data-slot="auth-error" className="rounded-control border border-approval-border bg-needs-you-surface px-3 py-2.5 text-needs-you-ink text-row">
              {error}
            </p>
          ) : null}
          <div className="flex flex-col gap-2">
            <Button tone="primary" size="lg" block onClick={() => onSignIn("github")}>
              <GitHubMark />
              Continue with GitHub
            </Button>
            <Button tone="secondary" size="lg" block onClick={() => onSignIn("google")}>
              <GoogleMark />
              Continue with Google
            </Button>
          </div>
          {desktopOAuthPending ? (
            <div data-slot="desktop-oauth-pending" className="flex flex-col gap-3 border-hairline border-t pt-4">
              <p role="status" className="text-ink-muted text-row">
                Finish signing in with {desktopOAuthPending.provider === "google" ? "Google" : "GitHub"} in your browser.
              </p>
              {onSubmitManualCallback ? (
                <details className="text-row">
                  <summary className="cursor-pointer font-medium text-ink-muted hover:text-ink">
                    Paste callback URL
                  </summary>
                  <form className="mt-2.5 flex flex-col gap-2" onSubmit={(event) => void handleManualSubmit(event)}>
                    <label htmlFor="desktop-manual-callback" className="sr-only">
                      Callback URL
                    </label>
                    <input
                      id="desktop-manual-callback"
                      name="callbackUrl"
                      type="url"
                      autoComplete="off"
                      spellCheck={false}
                      value={manualCallbackUrl}
                      onChange={(event) => setManualCallbackUrl(event.target.value)}
                      placeholder="http://127.0.0.1:.../callback?code=..."
                      className="h-9 w-full rounded-control border border-hairline bg-surface px-2.5 font-mono text-ink text-xs focus-visible:outline-2 focus-visible:outline-focus"
                    />
                    <Button
                      type="submit"
                      tone="secondary"
                      size="md"
                      block
                      disabled={submittingManual || manualCallbackUrl.trim().length === 0}
                    >
                      {submittingManual ? "Completing..." : "Complete sign-in"}
                    </Button>
                  </form>
                </details>
              ) : null}
            </div>
          ) : null}
        </section>
      </main>
    </div>
    </TooltipProvider>
  );
}

/** Full-frame notice for states where the shell cannot start (framed, unconfigured). */
export function SystemNotice({ message }: { readonly message: string }) {
  const desktopChrome = useDesktopChrome();
  return (
    <div data-slot="system-notice" className="flex h-svh min-h-0 flex-col bg-ground">
      <header
        data-slot="stage-header"
        data-sidebar-collapsed={desktopChrome.active ? "true" : undefined}
        className="flex h-header shrink-0 items-center gap-2.5 border-hairline border-b px-4 md:px-pad-header"
      >
        <SwarmTile className="size-7 rounded-row [&>svg]:size-[18px]" />
        <span className="font-semibold text-ink text-sm tracking-tight">CommonSwarm</span>
      </header>
      <p role="alert" className="mx-4 mt-6 max-w-[520px] rounded-control border border-approval-border bg-needs-you-surface px-3 py-2.5 text-needs-you-ink text-row md:mx-pad-header">
        {message}
      </p>
    </div>
  );
}

export interface StageNoticeAction {
  readonly label: string;
  readonly onSelect: () => void;
}

/** A section of the app that is not available yet. Says so, instead of an empty list or an error. */
export function StageNotice({ title, action }: {
  readonly title: string;
  /** One thing the person can do about it, for example try the load again. */
  readonly action?: StageNoticeAction;
}) {
  return (
    <div data-slot="stage-notice" className="flex min-h-0 flex-1 flex-col items-start gap-3 px-3 pt-6 md:px-pad-header">
      <h3 className="font-semibold text-ink text-xl tracking-tighter">{title}</h3>
      {action ? (
        <Button tone="secondary" onClick={action.onSelect}>
          {action.label}
        </Button>
      ) : null}
    </div>
  );
}

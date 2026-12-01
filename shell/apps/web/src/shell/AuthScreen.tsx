import type { ShellAuthProvider } from "../../../../packages/contracts/src/index.ts";
import { Button } from "../kit/index.ts";
import { GitHubMark, GoogleMark, SwarmTile } from "./marks.tsx";

export interface AuthScreenProps {
  readonly error: string | null;
  readonly onSignIn: (provider: ShellAuthProvider) => void;
}

/**
 * Signed-out screen: the app's own frame, empty, with sign-in where the conversation will be.
 * The rail, navigation column and header use the same geometry tokens as the signed-in shell,
 * so signing in fills this frame instead of replacing a card.
 */
export function AuthScreen({ error, onSignIn }: AuthScreenProps) {
  return (
    <div data-slot="auth-screen" className="flex h-svh min-h-0 bg-ground">
      <div aria-hidden="true" className="hidden w-rail shrink-0 flex-col items-center border-hairline border-r bg-sidebar pt-2.5 md:flex">
        <SwarmTile />
      </div>
      <div aria-hidden="true" className="hidden w-nav shrink-0 flex-col border-hairline border-r bg-sidebar md:flex">
        <div className="flex h-header items-center border-hairline border-b pl-4">
          <span className="font-semibold text-ink text-sm tracking-tight">CommonSwarm</span>
        </div>
      </div>

      <main className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-header shrink-0 items-center gap-2.5 border-hairline border-b px-4 md:px-pad-header">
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
        </section>
      </main>
    </div>
  );
}

/** Full-frame notice for states where the shell cannot start (framed, unconfigured). */
export function SystemNotice({ message }: { readonly message: string }) {
  return (
    <div data-slot="system-notice" className="flex h-svh min-h-0 flex-col bg-ground">
      <header className="flex h-header shrink-0 items-center gap-2.5 border-hairline border-b px-4 md:px-pad-header">
        <SwarmTile className="size-7 rounded-row [&>svg]:size-[18px]" />
        <span className="font-semibold text-ink text-sm tracking-tight">CommonSwarm</span>
      </header>
      <p role="alert" className="mx-4 mt-6 max-w-[520px] rounded-control border border-approval-border bg-needs-you-surface px-3 py-2.5 text-needs-you-ink text-row md:mx-pad-header">
        {message}
      </p>
    </div>
  );
}

/** A section of the app that is not available yet. Says so, instead of an empty list or an error. */
export function StageNotice({ title, action }: {
  readonly title: string;
  /** One thing the person can do about it, for example try the load again. */
  readonly action?: { readonly label: string; readonly onSelect: () => void };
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

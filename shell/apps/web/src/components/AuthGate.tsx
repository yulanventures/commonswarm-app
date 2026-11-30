import type { ShellAuthProvider } from "../../../../packages/contracts/src/index.ts";

export interface AuthGateProps {
  readonly error: string | null;
  readonly onSignIn: (provider: ShellAuthProvider) => void;
}

export function AuthGate({ error, onSignIn }: AuthGateProps) {
  return (
    <main className="cs-auth-gate">
      <section className="cs-auth-card" aria-label="Sign in">
        <div className="cs-row">
          <strong className="cs-topbar-title">CommonSwarm</strong>
        </div>
        {error ? (
          <div className="cs-banner cs-banner-error" role="alert">
            <span>{error}</span>
          </div>
        ) : null}
        <button type="button" className="cs-btn-primary" onClick={() => onSignIn("github")}>
          Continue with GitHub
        </button>
        <button type="button" className="cs-btn" onClick={() => onSignIn("google")}>
          Continue with Google
        </button>
      </section>
    </main>
  );
}

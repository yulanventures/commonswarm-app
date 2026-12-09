import { createFileRoute, redirect } from "@tanstack/react-router";
import { useState, type FormEvent } from "react";
import { submitServerAuthCredential } from "~/environments/primary";

export const Route = createFileRoute("/pair")({
  beforeLoad: ({ context }) => {
    if (context.authGateState.status === "authenticated") throw redirect({ to: "/", replace: true });
  },
  component: LocalPair,
});

function LocalPair() {
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const credential = String(new FormData(form).get("credential") ?? "").trim();
    form.reset();
    if (!credential) return;
    setPending(true);
    setFailed(false);
    try {
      await submitServerAuthCredential(credential);
      window.location.replace("/");
    } catch {
      setFailed(true);
      setPending(false);
    }
  }

  return (
    <main className="mx-auto max-w-sm space-y-4 p-6">
      <h1 className="font-semibold">Pair with the local engine</h1>
      <form className="grid gap-3" onSubmit={(event) => void submit(event)}>
        <label htmlFor="engine-credential">Pairing token</label>
        <input id="engine-credential" name="credential" type="password" autoComplete="off" required />
        <button type="submit" disabled={pending}>Pair</button>
      </form>
      {failed && <p role="alert">The local engine did not accept the token.</p>}
    </main>
  );
}

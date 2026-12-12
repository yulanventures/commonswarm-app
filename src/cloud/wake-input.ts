import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { defaultListenerStateDirectory } from "../listener/file-store.js";
import { readSecureJsonFileIfPresent, writeSecureJsonFile } from "./storage.js";
import { AgentSetupError, ONBOARDING_UUID } from "./agent-onboarding-contract.js";

export interface WakeInput {
  profileId: string;
  workspaceId: string;
  principalId: string;
  signalId: string;
  sender_owner_relation: "same_owner";
}

// The fixed prompt cannot carry an ID. Both the profile check and the older
// project hook need the same constraint before either can produce context.
function path(host: string): string {
  return join(defaultListenerStateDirectory(), "wake-input",
    createHash("sha256").update(host).digest("hex") + ".json");
}

export async function bindWakeInput(host: string, input: WakeInput | null, profilePath?: string): Promise<void> {
  const serialized = JSON.stringify(input);
  if (profilePath) {
    // Keep the constraint alongside the profile too. A detached listener and
    // the host can have different XDG roots. An unbound profile can also be
    // used by a channel, in which case a bare check has no session proof.
    const marker = join(dirname(profilePath), "wake-input.json");
    await writeSecureJsonFile(marker, JSON.stringify(input ? { host, input } : null));
  }
  await writeSecureJsonFile(path(host), serialized);
}

export async function checkWakeInput(profilePath: string, host?: string): Promise<WakeInput | null> {
  const raw = await readSecureJsonFileIfPresent(join(dirname(profilePath), "wake-input.json"), 4096);
  const local = raw && JSON.parse(raw);
  const current = await readWakeInput(host);
  if (!local) return current;
  if (local.host !== host || !local.input || local.input.sender_owner_relation !== "same_owner" ||
      !ONBOARDING_UUID.test(local.input.signalId) || (current && current.signalId !== local.input.signalId)) {
    throw new AgentSetupError("wake_session_mismatch", "Check this wake from its bound host session.");
  }
  return local.input;
}

export async function readWakeInput(host?: string): Promise<WakeInput | null> {
  if (!host || host === "manual") return null;
  const raw = await readSecureJsonFileIfPresent(path(host), 2048);
  if (raw === null || raw === "null") return null;
  const input = JSON.parse(raw);
  if (!input || typeof input.profileId !== "string" ||
      !ONBOARDING_UUID.test(input.workspaceId) || !ONBOARDING_UUID.test(input.principalId) ||
      !ONBOARDING_UUID.test(input.signalId) || input.sender_owner_relation !== "same_owner") {
    throw new Error("Invalid wake input");
  }
  return input;
}

import type { AgentSeatRecord } from "../../../../packages/contracts/src/index.ts";
import type { SeatToggle, SeatToolsRow } from "./desktop-onboarding.ts";

export interface SeatToolsControls {
  readonly rows: readonly SeatToolsRow[];
  readonly set: (change: SeatToggle) => Promise<string | null>;
  readonly setOwnerWake?: (change: SeatToggle) => Promise<string | null>;
}

export function seatToolsForAgent(agent: AgentSeatRecord, viewerUserId: string | null, tools?: SeatToolsControls) {
  if (!tools || agent.ownerUserId !== viewerUserId || agent.transport !== "local") return null;
  const row = tools.rows.find(r => r.principalId === agent.principalId);
  if (!row) return null;
  const setWake = tools.setOwnerWake;
  return {
    checked: row.enabled,
    wake: typeof row.wake === "boolean" && setWake ? {
      checked: row.wake,
      change: (enabled: boolean) => setWake({ principalId: row.principalId, enabled }),
    } : null,
    change: (enabled: boolean) => tools.set({ principalId: row.principalId, enabled }),
  };
}

export function seatToolsError(code: string, wake = false): string {
  if (wake) return "Couldn't change wakes. Try again.";
  return code === "revoke_pending"
    ? "Couldn't reach CommonSwarm to revoke the key. Tools are off on this Mac; it will retry."
    : "Couldn't change CommonSwarm tools. Try again.";
}

import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { defaultListenerStateDirectory, listenerInstanceKey } from "../listener/file-store.js";
import { readSecureJsonFileIfPresent, writeSecureJsonFile } from "./storage.js";
import { ONBOARDING_UUID as UUID } from "./agent-onboarding-contract.js";
import type { DeliveryRow } from "./delivery.js";
import type { SignalRecord } from "./command-client.js";

export const OWNER_VIEW = "https://commonswarm.com/app";

export type WithheldSignal = Pick<SignalRecord, "id" | "from" | "from_kind" | "created_at"> & {
  owner_view: string;
  body?: never;
};

/** Construct a new record so attachments, reaction text and future fields stay private. */
export function withheldSignal(row: Pick<SignalRecord, "id" | "from" | "from_kind" | "created_at">): WithheldSignal {
  return {
    id: row.id, from: row.from, from_kind: row.from_kind,
    created_at: new Date(row.created_at).toISOString(), owner_view: OWNER_VIEW,
  };
}

/**
 * One private tombstone per recipient and signal, shared by all local receivers.
 * The original stays in the service inbox. No bodies, previews, credentials or
 * lease tokens here. A later read (even one with a different relation) cannot
 * turn a held ID into an automatic delivery.
 */
export class AgentQuarantine {
  private readonly directory: string;

  constructor(profileId: string, workspaceId: string, private readonly principalId: string) {
    this.directory = join(defaultListenerStateDirectory(),
      listenerInstanceKey({ profileId, workspaceId, principalId }), "quarantine");
  }

  private path(id: string): string {
    if (!UUID.test(id)) throw new Error("Invalid quarantine signal ID");
    return join(this.directory, id.toLowerCase() + ".json");
  }

  async held(id: string): Promise<boolean> {
    return await readSecureJsonFileIfPresent(this.path(id), 1024) !== null;
  }

  async allows(id: string, relation: unknown, from?: string, createdAt?: string): Promise<boolean> {
    if (await this.held(id)) return false;
    if (relation === "same_owner") return true;
    await writeSecureJsonFile(this.path(id), JSON.stringify({
      signal_id: id, sender_id: from ?? null, created_at: createdAt ?? new Date().toISOString(),
    }));
    return false;
  }

  async admit(row: Pick<SignalRecord, "id" | "sender_owner_relation" | "from" | "created_at" | "reaction">): Promise<boolean> {
    if (row.reaction && row.sender_owner_relation !== "same_owner") return false;
    return this.allows(row.id, row.sender_owner_relation, row.from, row.created_at);
  }

  async admitClaim(row: DeliveryRow): Promise<boolean> {
    // Only the outer, per-recipient relation is authoritative on claims.
    return this.admit({ ...row.signal, sender_owner_relation: row.senderOwnerRelation });
  }

  async list() {
    const items = [];
    let names: string[];
    try {
      names = await readdir(this.directory);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      names = [];
    }
    for (const name of names.sort()) {
      const id = name.slice(0, -5);
      if (!name.endsWith(".json") || !UUID.test(id)) continue;
      const raw = await readSecureJsonFileIfPresent(this.path(id), 1024);
      if (!raw) continue;
      const row = JSON.parse(raw);
      items.push({
        signal_id: id, agent_id: this.principalId,
        sender_id: typeof row.sender_id === "string" && UUID.test(row.sender_id) ? row.sender_id : null,
        created_at: new Date(row.created_at).toISOString(),
      });
    }
    return { items, owner_view: OWNER_VIEW };
  }
}

import { join } from "node:path";
import { writePrivateBridgeJsonSync, type BridgeWakeSeatConfig } from "../../../../src/host/bridge/wake-journal.js";
import type { EmbeddedHostSupervisor } from "./embedded-host.js";

export class WakeSeatsFile {
  private dir: string | null = null;
  private boot: string | null = null;
  private channel: BridgeWakeSeatConfig[] = [];
  private owner: BridgeWakeSeatConfig[] = [];

  constructor(private readonly host: Pick<EmbeddedHostSupervisor, "getWakeStateDir" | "getOwnerAuthToken" | "reloadWakeSeats">) {}

  publish(source: "channel" | "owner", dir: string, seats: Iterable<BridgeWakeSeatConfig>): void {
    if (this.host.getWakeStateDir() !== dir) return;
    const boot = this.host.getOwnerAuthToken();
    if (dir !== this.dir || boot !== this.boot) {
      this.dir = dir;
      this.boot = boot;
      this.channel = [];
      this.owner = [];
    }
    this[source] = [...seats];
    const channelIds = new Set(this.channel.map(s => s.binding_id));
    writePrivateBridgeJsonSync(join(dir, "wake-seats.json"), {
      version: 1, seats: [...this.channel, ...this.owner.filter(s => !channelIds.has(s.binding_id))],
    });
    this.host.reloadWakeSeats();
  }
}

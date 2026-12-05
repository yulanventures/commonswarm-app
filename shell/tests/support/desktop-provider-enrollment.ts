import type { HostBroker } from "../../../src/host/broker/broker.ts";
import { resolveHostStatePaths, writeHostEnrollmentFile } from "../../../src/host/cli/state.ts";

export function persistTestHostEnrollment(stateDir: string, broker: HostBroker) {
  const now = new Date().toISOString();
  writeHostEnrollmentFile(resolveHostStatePaths(stateDir), {
    version: 1, owner_user_id: broker.ownerUserId, device_id: broker.identity.deviceId,
    device_generation: broker.identity.deviceGeneration, label: "Local test host",
    cloud_url: "https://api.commonswarm.example", relay_url: null, engine_version: null, enrolled_at: now, updated_at: now,
  });
}

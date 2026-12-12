/** Redacted evidence for the background host switch and its restartable handover. */
import type { StatusTone } from "../kit/index.ts";

export const BACKGROUND_HOST_EVIDENCE_TTL_MS = 45_000;

export interface HostVersions {
  readonly app: string;
  readonly helper: string;
  readonly node: string;
  readonly cli: string;
  readonly protocolMin: number;
  readonly protocolMax: number;
  readonly engineArtifactHash: string;
  readonly enginePin: string;
  readonly overlayDigest: string;
}

export interface BackgroundHostSnapshot {
  readonly platform: {
    readonly supported: boolean;
    readonly reason: "not_macos" | "os_too_old" | "unsigned_build" | null;
  };
  readonly bundleLocation:
    "applications" | "user_applications" | "translocated" | "disk_image" | "downloads" | "other" | "unknown";
  readonly intent: { readonly enabled: boolean };
  readonly service: "enabled" | "requires_approval" | "not_registered" | "not_found" | "unknown";
  readonly auth: "ok" | "sign_in_required" | "vault_locked" | "unknown";
  readonly observation: {
    readonly observedAtMs: number;
    readonly versions: HostVersions | null;
    readonly activeTurns: number | "unknown";
    readonly unresolvedRequests: number | "unknown";
  } | null;
  readonly bundled: HostVersions;
  readonly transition: TransitionRecord | null;
  readonly removal: { readonly state: "none" | "incomplete" };
}

const versionFields = ["app", "helper", "node", "cli"] as const;
const engineFields = ["engineArtifactHash", "enginePin", "overlayDigest"] as const;
const textFields = [...versionFields, ...engineFields] as const;

function validProtocol(versions: HostVersions): boolean {
  return (
    Number.isFinite(versions.protocolMin) &&
    Number.isFinite(versions.protocolMax) &&
    versions.protocolMin <= versions.protocolMax
  );
}

function knownVersions(versions: HostVersions | null): versions is HostVersions {
  return (
    !!versions &&
    validProtocol(versions) &&
    textFields.every((key) => typeof versions[key] === "string" && versions[key].trim() !== "")
  );
}

export function classifyVersionSkew(
  running: HostVersions | null,
  bundled: HostVersions,
): "match" | "compatible" | "incompatible" {
  if (!knownVersions(running) || !knownVersions(bundled)) return "incompatible";
  if (running.protocolMax < bundled.protocolMin || bundled.protocolMax < running.protocolMin) {
    return "incompatible";
  }
  return running.protocolMin === bundled.protocolMin &&
    running.protocolMax === bundled.protocolMax &&
    textFields.every((key) => running[key] === bundled[key])
    ? "match"
    : "compatible";
}

const statuses = {
  running: ["Running", "working"],
  finishing_turn: ["Finishing current turn", "working"],
  transitioning: ["Starting", "working"],
  waiting_for_approval: ["Waiting for approval", "needs-you"],
  sign_in: ["Sign in", "needs-you"],
  update_pending: ["Update pending", "needs-you"],
  repair: ["Repair", "needs-you"],
  removal_incomplete: ["Removal incomplete", "needs-you"],
  off: ["Off", "idle"],
  not_available: ["Not available", "idle"],
} as const;

const actions = {
  move_to_applications: "Move to Applications",
  open_login_items: "Open Login Items",
  sign_in: "Sign in",
  unlock: "Unlock",
  update: "Update",
  repair: "Repair",
  retry_removal: "Retry",
} as const;

export interface BackgroundHostView {
  readonly state: keyof typeof statuses;
  readonly label: string;
  readonly tone: StatusTone;
  readonly action: { readonly kind: keyof typeof actions; readonly label: string } | null;
  readonly switch: { readonly checked: boolean; readonly disabled: boolean };
  readonly acceptsNewWork: boolean;
  readonly reason: string;
}

export function presentBackgroundHost(snapshot: BackgroundHostSnapshot, nowMs: number): BackgroundHostView {
  const { platform, bundleLocation, intent, service, auth, observation, bundled, transition } = snapshot;

  function view(
    state: BackgroundHostView["state"],
    reason: string,
    action?: keyof typeof actions,
  ): BackgroundHostView {
    const [label, tone] = statuses[state];
    const turningOff = state === "transitioning" && transition?.kind === "disable";
    return Object.freeze({
      state,
      label: turningOff ? "Turning off" : label,
      tone,
      action: action ? Object.freeze({ kind: action, label: actions[action] }) : null,
      switch: Object.freeze({
        checked: intent.enabled,
        disabled:
          state === "transitioning" ||
          state === "finishing_turn" ||
          state === "not_available" ||
          state === "removal_incomplete",
      }),
      acceptsNewWork: state === "running" || state === "update_pending",
      reason,
    });
  }

  if (!platform.supported) return view("not_available", "unsupported_platform");
  if (bundleLocation !== "applications" && bundleLocation !== "user_applications") {
    return view("not_available", "bundle_location", "move_to_applications");
  }
  if (snapshot.removal.state === "incomplete" || transition?.phase === "removal_incomplete") {
    return view("removal_incomplete", "removal_incomplete", "retry_removal");
  }
  if (transition?.phase === "fenced") return view("repair", "fenced", "repair");
  if (transition?.phase === "draining") return view("finishing_turn", "draining");
  if (transition && transition.phase !== "ready") return view("transitioning", "in_progress");

  const age = observation ? nowMs - observation.observedAtMs : NaN;
  const fresh = age >= 0 && age <= BACKGROUND_HOST_EVIDENCE_TTL_MS;
  const absent = service === "not_registered" || service === "not_found";
  if (!intent.enabled) {
    return absent && !fresh
      ? view("off", "disabled")
      : view("removal_incomplete", "absence_unproven", "retry_removal");
  }
  if (service === "requires_approval") return view("waiting_for_approval", "approval", "open_login_items");
  if (service !== "enabled") return view("repair", absent ? "service_missing" : "service_unknown", "repair");
  if (auth === "sign_in_required") return view("sign_in", "sign_in_required", "sign_in");
  if (auth === "vault_locked") return view("sign_in", "vault_locked", "unlock");
  if (auth !== "ok") return view("repair", "auth_unknown", "repair");
  if (!observation) return view("repair", "missing_host", "repair");
  if (!fresh) return view("repair", "stale_evidence", "repair");

  const { versions } = observation;
  switch (classifyVersionSkew(versions, bundled)) {
    case "incompatible":
      return view(
        "repair",
        knownVersions(versions) && knownVersions(bundled) ? "protocol_mismatch" : "versions_unknown",
        "repair",
      );
    case "compatible":
      return view("update_pending", "version_skew", "update");
    case "match":
      return view("running", "verified");
  }
}

export type TransitionPhase =
  | "draining"
  | "stopping_previous"
  | "registering"
  | "verifying"
  | "unregistering"
  | "verifying_absence"
  | "ready"
  | "fenced"
  | "removal_incomplete";

export interface TransitionRecord {
  readonly kind: "enable" | "disable" | "repair" | "update";
  readonly phase: TransitionPhase;
  readonly generation: number;
  readonly failedPhase: TransitionPhase | null;
  readonly previousStopped: boolean;
}

export type TransitionEvent = { readonly generation: number } & (
  | { readonly type: "begin"; readonly kind: TransitionRecord["kind"] }
  | { readonly type: "drain_status"; readonly busy: number | "unknown" }
  | { readonly type: "previous_stopped"; readonly verified: boolean }
  | {
      readonly type:
        | "registered"
        | "verified"
        | "unregistered"
        | "absence_proven"
        | "absence_ambiguous"
        | "fail"
        | "resume";
    }
);

interface TransitionResult {
  readonly record: TransitionRecord | null;
  readonly rejected: "busy" | "stale_generation" | "illegal_transition" | null;
}

function result(
  record: TransitionRecord | null,
  rejected: TransitionResult["rejected"] = null,
): TransitionResult {
  if (!record) return Object.freeze({ record: null, rejected });
  const { kind, phase, generation, failedPhase, previousStopped } = record;
  return Object.freeze({
    record: Object.freeze({ kind, phase, generation, failedPhase, previousStopped }),
    rejected,
  });
}

export function reduceTransition(record: TransitionRecord | null, event: TransitionEvent): TransitionResult {
  if (event.type === "begin") {
    if (record && record.phase !== "ready") return result(record, "busy");
    if (record && !(event.generation > record.generation)) return result(record, "stale_generation");
    return result({
      kind: event.kind,
      generation: event.generation,
      phase: "draining",
      failedPhase: null,
      previousStopped: false,
    });
  }
  if (!record) return result(null, "illegal_transition");
  if (event.generation !== record.generation) return result(record, "stale_generation");

  const { phase, kind, failedPhase } = record;
  const advance = (next: TransitionPhase) => result({ ...record, phase: next, failedPhase: null });
  const fence = () => result({ ...record, phase: "fenced", failedPhase: phase });

  switch (event.type) {
    case "drain_status":
      if (phase !== "draining") break;
      if (event.busy !== 0) return result(record);
      return advance(kind === "disable" ? "unregistering" : "stopping_previous");
    case "previous_stopped":
      if (phase !== "stopping_previous") break;
      if (event.verified !== true) return fence();
      return result({ ...record, phase: "registering", previousStopped: true });
    case "registered":
      if (phase === "registering") return advance("verifying");
      break;
    case "verified":
      if (phase === "verifying") return advance("ready");
      break;
    case "unregistered":
      if (phase === "unregistering") return advance("verifying_absence");
      break;
    case "absence_proven":
      if (phase === "verifying_absence") return result(null);
      break;
    case "absence_ambiguous":
      if (phase === "verifying_absence") return advance("removal_incomplete");
      break;
    case "fail":
      // A settled failure keeps its recorded phase; failing again must not overwrite it.
      if (phase === "ready" || phase === "fenced" || phase === "removal_incomplete") break;
      // Only a failed drain leaves the original host untouched.
      if (phase === "draining") return result(null);
      if (phase === "unregistering" || phase === "verifying_absence") return advance("removal_incomplete");
      return fence();
    case "resume":
      if (phase === "fenced" && failedPhase) return advance(failedPhase);
      if (phase === "removal_incomplete") return advance("unregistering");
      break;
  }
  return result(record, "illegal_transition");
}

const deferQuit = Object.freeze({
  defer: true,
  options: Object.freeze([
    Object.freeze({ kind: "keep_open", label: "Keep open" }),
    Object.freeze({ kind: "quit_when_finished", label: "Quit when finished" }),
  ] as const),
});

export function presentQuitDecision(transition: TransitionRecord | null) {
  return transition?.phase === "draining" || transition?.phase === "stopping_previous"
    ? deferQuit
    : Object.freeze({ defer: false });
}

export function presentBackgroundHostOffer(input: {
  readonly localAgentCount: number;
  readonly offer: "never_shown" | "dismissed" | "accepted";
  readonly platform: BackgroundHostSnapshot["platform"];
  readonly intentEnabled: boolean;
}) {
  if (
    !(input.localAgentCount >= 1) ||
    input.offer !== "never_shown" ||
    !input.platform.supported ||
    input.intentEnabled
  )
    return null;
  return Object.freeze({
    title: "Keep agents running when CommonSwarm is closed",
    confirmLabel: "Enable",
    dismissLabel: "Not now",
  });
}

export interface BackgroundHostVersionRow {
  readonly label: "App" | "Helper" | "Node" | "CLI" | "Protocol" | "Engine";
  readonly running: string;
  readonly bundled: string;
  readonly differs: boolean;
}

function versionText(value: string | undefined): string {
  return typeof value === "string" && /^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$/.test(value) ? value : "Unknown";
}

function protocolText(versions: HostVersions | null): string {
  return versions && validProtocol(versions) ? `${versions.protocolMin}–${versions.protocolMax}` : "Unknown";
}

function engineText(versions: HostVersions | null): string {
  if (!versions) return "Unknown";
  return engineFields
    .map((key) => {
      const value = versions[key];
      return typeof value === "string" && /^[0-9a-f]+$/i.test(value)
        ? value.slice(0, 12).toLowerCase()
        : "Unknown";
    })
    .join(" · ");
}

export function presentBackgroundHostVersions(
  snapshot: BackgroundHostSnapshot,
): readonly BackgroundHostVersionRow[] {
  const running = snapshot.observation?.versions ?? null;
  const { bundled } = snapshot;
  const labels = { app: "App", helper: "Helper", node: "Node", cli: "CLI" } as const;
  return Object.freeze([
    ...versionFields.map((key) =>
      Object.freeze({
        label: labels[key],
        running: versionText(running?.[key]),
        bundled: versionText(bundled[key]),
        differs: running?.[key] !== bundled[key],
      }),
    ),
    Object.freeze({
      label: "Protocol",
      running: protocolText(running),
      bundled: protocolText(bundled),
      differs: running?.protocolMin !== bundled.protocolMin || running?.protocolMax !== bundled.protocolMax,
    }),
    Object.freeze({
      label: "Engine",
      running: engineText(running),
      bundled: engineText(bundled),
      // A change outside the displayed prefixes still requires an update.
      differs: engineFields.some((key) => running?.[key] !== bundled[key]),
    }),
  ]);
}

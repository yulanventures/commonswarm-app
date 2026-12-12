import assert from "node:assert/strict";
import test from "node:test";
import {
  BACKGROUND_HOST_EVIDENCE_TTL_MS,
  type BackgroundHostSnapshot,
  type BackgroundHostView,
  type HostVersions,
  type TransitionEvent,
  type TransitionPhase,
  type TransitionRecord,
  classifyVersionSkew,
  presentBackgroundHost,
  presentBackgroundHostOffer,
  presentBackgroundHostVersions,
  presentQuitDecision,
  reduceTransition,
} from "../apps/web/src/company/background-host-model.ts";

const now = 100_000;
const bundled: HostVersions = {
  app: "1.2.3",
  helper: "1.2.3-beta+1",
  node: "v22.12.0",
  cli: "0.3.30",
  protocolMin: 2,
  protocolMax: 3,
  engineArtifactHash: "ABCDEF0123456789",
  enginePin: "1234567890ABCDEF",
  overlayDigest: "FEDCBA9876543210",
};
const observation = { observedAtMs: now, versions: bundled, activeTurns: 0, unresolvedRequests: 0 };
const unsigned = { supported: false, reason: "unsigned_build" } as const;
const disabled = { enabled: false };

function baseSnapshot(overrides: Partial<BackgroundHostSnapshot> = {}): BackgroundHostSnapshot {
  return {
    platform: { supported: true, reason: null },
    bundleLocation: "applications",
    intent: { enabled: true },
    service: "enabled",
    auth: "ok",
    observation,
    bundled,
    transition: null,
    removal: { state: "none" },
    ...overrides,
  };
}

function transition(phase: TransitionPhase, kind: TransitionRecord["kind"] = "enable"): TransitionRecord {
  return {
    kind,
    phase,
    generation: 7,
    failedPhase: phase === "fenced" ? "registering" : null,
    previousStopped: ["fenced", "registering", "verifying", "ready"].includes(phase),
  };
}

function assertFrozen(value: unknown) {
  if (!value || typeof value !== "object") return;
  assert.ok(Object.isFrozen(value));
  for (const child of Object.values(value)) assertFrozen(child);
}

const offer = {
  localAgentCount: 1,
  offer: "never_shown",
  platform: baseSnapshot().platform,
  intentEnabled: false,
} as const;

test("R1 presenters and reducer return deeply frozen data without freezing or mutating inputs", () => {
  const snapshot = baseSnapshot({ auth: "vault_locked" });
  const original = structuredClone(snapshot);
  const record = transition("draining");
  const event = { type: "drain_status", generation: 7, busy: 0 } as const;
  const next = reduceTransition(record, event);
  assertFrozen(next);
  assertFrozen(presentBackgroundHost(snapshot, now));
  assertFrozen(presentBackgroundHostVersions(snapshot));
  assertFrozen(presentBackgroundHostOffer(offer));
  assertFrozen(presentQuitDecision(record));
  assertFrozen(presentQuitDecision(null));
  assert.deepEqual(snapshot, original);
  assert.deepEqual(record, transition("draining"));
  assert.notEqual(next.record, record);
  for (const input of [snapshot, snapshot.observation, bundled, record, event]) {
    assert.equal(Object.isFrozen(input), false);
  }
});

test("R2 redacted snapshots need only host evidence, even with active turns and unresolved requests", () => {
  const snapshot = baseSnapshot({
    bundleLocation: "user_applications",
    observation: { ...observation, activeTurns: 3, unresolvedRequests: 2 },
    transition: transition("ready"),
  });
  assert.equal(presentBackgroundHost(snapshot, now).state, "running");
});

test("R3 only observations aged zero through 45 seconds count as fresh", () => {
  assert.equal(BACKGROUND_HOST_EVIDENCE_TTL_MS, 45_000);
  for (const age of [0, 45_000]) {
    assert.equal(presentBackgroundHost(baseSnapshot(), now + age).state, "running");
  }
  for (const age of [45_001, -1, -5_001, NaN]) {
    const view = presentBackgroundHost(baseSnapshot(), now + age);
    assert.equal(view.state, "repair");
    assert.equal(view.reason, "stale_evidence");
  }
  const missing = presentBackgroundHost(baseSnapshot({ observation: null }), now);
  assert.equal(missing.state, "repair");
  assert.equal(missing.reason, "missing_host");
});

test("R4 equality includes all versions, both protocol limits and full engine identifiers", () => {
  assert.equal(classifyVersionSkew({ ...bundled }, bundled), "match");
  for (const key of Object.keys(bundled) as (keyof HostVersions)[]) {
    const value = bundled[key];
    const changed = typeof value === "number" ? value + 1 : value + "a";
    assert.equal(classifyVersionSkew({ ...bundled, [key]: changed }, bundled), "compatible", key);
    for (const invalid of [undefined, "", " ", NaN, Infinity]) {
      const malformed = { ...bundled, [key]: invalid };
      assert.equal(classifyVersionSkew(malformed, bundled), "incompatible", key);
      assert.equal(classifyVersionSkew(bundled, malformed), "incompatible", key);
    }
  }
  assert.equal(classifyVersionSkew(null, bundled), "incompatible");
  for (const [protocolMin, protocolMax] of [
    [0, 1],
    [4, 5],
    [3, 2],
  ] as const) {
    assert.equal(classifyVersionSkew({ ...bundled, protocolMin, protocolMax }, bundled), "incompatible");
  }
});

test("R10 R5 every state has one label, a tone, at most one action and explicit work and switch policies", () => {
  const cases = {
    running: [{}, "Running", "working", null, false],
    finishing_turn: [{ transition: transition("draining") }, "Finishing current turn", "working", null, true],
    transitioning: [{ transition: transition("registering") }, "Starting", "working", null, true],
    waiting_for_approval: [
      { service: "requires_approval" },
      "Waiting for approval",
      "needs-you",
      { kind: "open_login_items", label: "Open Login Items" },
      false,
    ],
    sign_in: [
      { auth: "sign_in_required" },
      "Sign in",
      "needs-you",
      { kind: "sign_in", label: "Sign in" },
      false,
    ],
    update_pending: [
      { observation: { ...observation, versions: { ...bundled, app: "1.2.2" } } },
      "Update pending",
      "needs-you",
      { kind: "update", label: "Update" },
      false,
    ],
    repair: [{ observation: null }, "Repair", "needs-you", { kind: "repair", label: "Repair" }, false],
    removal_incomplete: [
      { removal: { state: "incomplete" } },
      "Removal incomplete",
      "needs-you",
      { kind: "retry_removal", label: "Retry" },
      true,
    ],
    off: [{ intent: disabled, service: "not_registered", observation: null }, "Off", "idle", null, false],
    not_available: [
      { bundleLocation: "translocated" },
      "Not available",
      "idle",
      { kind: "move_to_applications", label: "Move to Applications" },
      true,
    ],
  } satisfies Record<
    BackgroundHostView["state"],
    [
      Partial<BackgroundHostSnapshot>,
      string,
      BackgroundHostView["tone"],
      BackgroundHostView["action"],
      boolean,
    ]
  >;
  for (const [state, [overrides, label, tone, action, disabled]] of Object.entries(cases)) {
    const snapshot = baseSnapshot(overrides);
    const view = presentBackgroundHost(snapshot, now);
    assert.match(view.reason, /^[a-z_]+$/);
    assert.deepEqual(view, {
      state,
      label,
      tone,
      action,
      switch: { checked: snapshot.intent.enabled, disabled },
      acceptsNewWork: state === "running" || state === "update_pending",
      reason: view.reason,
    });
  }
});

test("R5 availability, removal and active transitions take priority over intent and service", () => {
  const removal = { state: "incomplete" } as const;
  const unavailable = presentBackgroundHost(
    baseSnapshot({ platform: unsigned, bundleLocation: "downloads", removal }),
    now,
  );
  assert.equal(unavailable.state, "not_available");
  assert.equal(unavailable.action, null);
  for (const bundleLocation of ["downloads", "disk_image", "other", "unknown"] as const) {
    assert.equal(
      presentBackgroundHost(baseSnapshot({ bundleLocation, removal }), now).action?.kind,
      "move_to_applications",
    );
  }
  const fenced = baseSnapshot({
    transition: transition("fenced"),
    intent: disabled,
    service: "requires_approval",
  });
  assert.equal(presentBackgroundHost({ ...fenced, removal }, now).state, "removal_incomplete");
  assert.equal(presentBackgroundHost(fenced, now).reason, "fenced");
  assert.equal(presentBackgroundHost(fenced, now).action?.kind, "repair");
  for (const phase of ["draining", "unregistering", "verifying_absence"] as const) {
    const view = presentBackgroundHost({ ...fenced, transition: transition(phase, "disable") }, now);
    assert.equal(view.label, phase === "draining" ? "Finishing current turn" : "Turning off");
    assert.deepEqual(view.switch, { checked: false, disabled: true });
    assert.equal(view.action, null);
  }
});

test("R5 off requires both an absent service and no fresh observation", () => {
  for (const service of ["not_registered", "not_found"] as const) {
    const snapshot = baseSnapshot({ intent: disabled, service, auth: "sign_in_required" });
    assert.equal(presentBackgroundHost(snapshot, now).state, "removal_incomplete");
    assert.equal(presentBackgroundHost(snapshot, now + 45_001).state, "off");
  }
  for (const service of ["enabled", "unknown", "requires_approval"] as const) {
    const snapshot = baseSnapshot({ intent: disabled, service, observation: null });
    assert.equal(presentBackgroundHost(snapshot, now).action?.kind, "retry_removal");
  }
});

test("R5 service precedes authentication, then evidence freshness precedes version skew", () => {
  const locked = baseSnapshot({ auth: "vault_locked", observation: null });
  assert.equal(
    presentBackgroundHost({ ...locked, service: "requires_approval" }, now).state,
    "waiting_for_approval",
  );
  for (const service of ["not_registered", "not_found", "unknown"] as const) {
    assert.equal(presentBackgroundHost({ ...locked, service }, now).action?.kind, "repair");
  }
  assert.deepEqual(presentBackgroundHost(locked, now).action, { kind: "unlock", label: "Unlock" });
  assert.equal(presentBackgroundHost({ ...locked, auth: "unknown" }, now).reason, "auth_unknown");
  for (const versions of [null, { ...bundled, protocolMin: 4, protocolMax: 5 }]) {
    const snapshot = baseSnapshot({ observation: { ...observation, versions } });
    assert.equal(presentBackgroundHost(snapshot, now + 45_001).reason, "stale_evidence");
    const view = presentBackgroundHost(snapshot, now);
    assert.equal(view.reason, versions ? "protocol_mismatch" : "versions_unknown");
    assert.equal(view.state, "repair");
    assert.equal(view.acceptsNewWork, false);
  }
});

function step(record: TransitionRecord | null, event: TransitionEvent, phase: TransitionPhase) {
  const next = reduceTransition(record, event);
  assert.equal(next.rejected, null);
  assert.ok(next.record);
  assert.equal(next.record.phase, phase);
  assert.equal(next.record.generation, event.generation);
  assert.notEqual(next.record, record);
  assertFrozen(next);
  return next.record;
}

test("R6 only exactly zero drains, and failure during drain leaves the previous host alone", () => {
  for (const kind of ["enable", "repair", "update", "disable"] as const) {
    const start = step(null, { type: "begin", generation: 7, kind }, "draining");
    assert.deepEqual(start, transition("draining", kind));
    for (const busy of ["unknown", 2, -1, 0.5, NaN, Infinity] as const) {
      assert.deepEqual(step(start, { type: "drain_status", generation: 7, busy }, "draining"), start);
    }
    assert.deepEqual(reduceTransition(start, { type: "fail", generation: 7 }), {
      record: null,
      rejected: null,
    });
    step(
      start,
      { type: "drain_status", generation: 7, busy: 0 },
      kind === "disable" ? "unregistering" : "stopping_previous",
    );
  }
});

test("R6 unverified stop and later failures fence, then repair resumes exactly the failed phase", () => {
  const generation = 7;
  let record = transition("stopping_previous", "update");
  record = step(record, { type: "previous_stopped", generation, verified: false }, "fenced");
  assert.equal(record.failedPhase, "stopping_previous");
  assert.equal(record.previousStopped, false);
  record = step(record, { type: "resume", generation }, "stopping_previous");
  record = step(record, { type: "previous_stopped", generation, verified: true }, "registering");
  assert.equal(record.previousStopped, true);
  for (const phase of ["registering", "verifying"] as const) {
    record = step(record, { type: "fail", generation }, "fenced");
    assert.equal(record.failedPhase, phase);
    assert.equal(record.previousStopped, true);
    record = step(record, { type: "resume", generation }, phase);
    assert.equal(record.failedPhase, null);
    assert.equal(record.previousStopped, true);
    record =
      phase === "registering"
        ? step(record, { type: "registered", generation }, "verifying")
        : step(record, { type: "verified", generation }, "ready");
  }
  assert.deepEqual(record, transition("ready", "update"));
  const restart = step(record, { type: "begin", kind: "disable", generation: 8 }, "draining");
  assert.equal(restart.previousStopped, false);
});

test("R6 failed or ambiguous removal retries unregister and requires proof of absence", () => {
  const generation = 7;
  const unregistering = transition("unregistering", "disable");
  const verifying = step(unregistering, { type: "unregistered", generation }, "verifying_absence");
  for (const incomplete of [
    step(unregistering, { type: "fail", generation }, "removal_incomplete"),
    step(verifying, { type: "fail", generation }, "removal_incomplete"),
    step(verifying, { type: "absence_ambiguous", generation }, "removal_incomplete"),
  ]) {
    const view = presentBackgroundHost(baseSnapshot({ transition: incomplete }), now);
    assert.equal(view.state, "removal_incomplete");
    assert.equal(view.action?.kind, "retry_removal");
    assert.deepEqual(step(incomplete, { type: "resume", generation }, "unregistering"), unregistering);
  }
  assert.deepEqual(reduceTransition(verifying, { type: "absence_proven", generation }), {
    record: null,
    rejected: null,
  });
});

test("R6 busy, stale and illegal events leave a frozen copy of the record unchanged", () => {
  const begin = { type: "begin", kind: "repair", generation: 8 } as const;
  const draining = transition("draining");
  const ready = transition("ready");
  const cases: [TransitionRecord | null, TransitionEvent, string][] = [
    [draining, begin, "busy"],
    [transition("fenced"), begin, "busy"],
    [transition("removal_incomplete", "disable"), begin, "busy"],
    [ready, { ...begin, generation: 7 }, "stale_generation"],
    [ready, { ...begin, generation: 6 }, "stale_generation"],
    [draining, { type: "drain_status", busy: 0, generation: 6 }, "stale_generation"],
    [draining, { type: "fail", generation: 8 }, "stale_generation"],
    [null, { type: "resume", generation: 7 }, "illegal_transition"],
    [ready, { type: "fail", generation: 7 }, "illegal_transition"],
    [draining, { type: "previous_stopped", verified: true, generation: 7 }, "illegal_transition"],
    [transition("registering"), { type: "verified", generation: 7 }, "illegal_transition"],
    [transition("fenced"), { type: "absence_proven", generation: 7 }, "illegal_transition"],
    [{ ...transition("fenced"), failedPhase: "verifying" }, { type: "fail", generation: 7 }, "illegal_transition"],
    [transition("removal_incomplete", "disable"), { type: "fail", generation: 7 }, "illegal_transition"],
  ];
  for (const [record, event, rejected] of cases) {
    const result = reduceTransition(record, event);
    assert.deepEqual(result, { record, rejected });
    assertFrozen(result);
    if (record) assert.notEqual(result.record, record);
  }
});

test("R7 only draining and stopping the previous host defer quit", () => {
  const phases = {
    draining: true,
    stopping_previous: true,
    registering: false,
    verifying: false,
    ready: false,
    unregistering: false,
    verifying_absence: false,
    fenced: false,
    removal_incomplete: false,
  } satisfies Record<TransitionPhase, boolean>;
  assert.deepEqual(presentQuitDecision(null), { defer: false });
  for (const phase of Object.keys(phases) as TransitionPhase[]) {
    assert.deepEqual(
      presentQuitDecision(transition(phase)),
      phases[phase]
        ? {
            defer: true,
            options: [
              { kind: "keep_open", label: "Keep open" },
              { kind: "quit_when_finished", label: "Quit when finished" },
            ],
          }
        : { defer: false },
    );
  }
});

test("R8 offer once after the first local agent on a supported, disabled host", () => {
  assert.deepEqual(presentBackgroundHostOffer(offer), {
    title: "Keep agents running when CommonSwarm is closed",
    confirmLabel: "Enable",
    dismissLabel: "Not now",
  });
  for (const overrides of [
    { localAgentCount: 0 },
    { platform: unsigned },
    { intentEnabled: true },
    { offer: "dismissed", localAgentCount: 2 },
    { offer: "accepted", localAgentCount: 2 },
  ] as const) {
    assert.equal(presentBackgroundHostOffer({ ...offer, ...overrides }), null);
  }
});

test("R9 version rows show bounded prefixes but compare full engine values", () => {
  const versions = { ...bundled, cli: "0.3.29", protocolMin: 1, overlayDigest: "FEDCBA987654FFFF" };
  const rows = presentBackgroundHostVersions(baseSnapshot({ observation: { ...observation, versions } }));
  const engine = "abcdef012345 · 1234567890ab · fedcba987654";
  assert.deepEqual(rows, [
    { label: "App", running: "1.2.3", bundled: "1.2.3", differs: false },
    { label: "Helper", running: "1.2.3-beta+1", bundled: "1.2.3-beta+1", differs: false },
    { label: "Node", running: "v22.12.0", bundled: "v22.12.0", differs: false },
    { label: "CLI", running: "0.3.29", bundled: "0.3.30", differs: true },
    { label: "Protocol", running: "1–3", bundled: "2–3", differs: true },
    { label: "Engine", running: engine, bundled: engine, differs: true },
  ]);
  for (const row of presentBackgroundHostVersions(baseSnapshot({ observation: null }))) {
    assert.equal(row.running, "Unknown");
    assert.equal(row.differs, true);
  }
});

test("R9 R10 no path, token, email or unrecognized field reaches any returned string", () => {
  const path = "/private/example/host";
  const token = "fake_token:123456789";
  const email = "example@example.invalid";
  const extra = { path, token, email };
  const versions = {
    ...bundled,
    ...extra,
    app: path,
    helper: token,
    node: email,
    cli: "x".repeat(65),
    protocolMin: NaN,
    engineArtifactHash: path,
    enginePin: email,
    overlayDigest: "abcdef123456" + token,
  };
  const record = { ...transition("draining"), ...extra };
  const snapshot = {
    ...baseSnapshot({ bundled: versions, observation: { ...observation, versions } }),
    ...extra,
    transition: record,
  };
  const rows = presentBackgroundHostVersions(snapshot);
  for (const row of rows) {
    assert.match(row.running, /^Unknown( · Unknown · Unknown)?$/);
    assert.equal(row.bundled, row.running);
  }
  const outputs = [
    rows,
    presentBackgroundHost(snapshot, now),
    presentQuitDecision(record),
    presentBackgroundHostOffer({ ...offer, ...extra }),
    reduceTransition(record, { type: "drain_status", generation: 7, busy: 1 }),
  ];
  for (const secret of [path, token, email, versions.cli]) {
    assert.equal(JSON.stringify(outputs).includes(secret), false);
  }
});

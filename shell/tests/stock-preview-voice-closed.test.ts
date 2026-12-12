import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  isAdmittedHostScopedStockBinding, scopedRpcInput, stockHttpRequest, type StockBinding,
} from "../../src/host/broker/stock-scope.ts";
import {
  isClosedStockVoiceSetting, STOCK_VOICE_SETTING_IDS,
} from "../apps/web/src/upstream-shims/lib/stock-voice-settings.ts";
import { STOCK_OMITTED_SETTING_IDS } from "../apps/web/src/upstream-shims/lib/stock-omitted-settings.ts";
import { localSystemVoices, pickLocalSystemVoice } from "../apps/web/src/upstream-shims/lib/stock-local-voice.ts";

// Preview goes through a separate Desktop owner port. The generic parsers below carry
// neither preview nor voice. Read aloud uses the device's own system voices.

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

function threadBinding(overrides: Partial<StockBinding> = {}): StockBinding {
  return {
    kind: "thread", ownerId: "user-owner-1", workspaceId: "ws-1", seatId: "seat-a", projectId: "project-a",
    threadId: "thread-a", engineId: "local", deviceId: "device-1", deviceGeneration: 1, bindingId: "binding-1",
    epoch: 1, runtimeCeiling: "auto", provider: "codex", allowedProviders: ["codex"], workspaceRoot: "/tmp/workspace-a",
    allowTerminal: true, canWrite: true, localOwner: true, keyId: "key-1", role: "owner",
    ...overrides,
  };
}

function hostBinding(overrides: Partial<StockBinding> = {}): StockBinding {
  return {
    kind: "host", ownerId: "user-owner-1", workspaceId: "ws-1", seatId: "", projectId: "", threadId: "",
    engineId: "local", deviceId: "device-1", deviceGeneration: 1, bindingId: "", epoch: 0, role: "owner",
    canWrite: true, localOwner: true, keyId: "key-1", allowedProviders: ["codex"],
    ...overrides,
  };
}

// Every binding, the writable keyed local owner first: none of them reaches a closed route.
const bindings: ReadonlyArray<readonly [string, StockBinding]> = [
  ["local owner thread", threadBinding()],
  ["admitted local owner host", hostBinding()],
  ["viewer", threadBinding({ role: "viewer" })],
  ["read-only", threadBinding({ canWrite: false })],
  ["relayed, not the local owner", threadBinding({ localOwner: false })],
  ["keyless", threadBinding({ keyId: undefined })],
  ["unadmitted host", hostBinding({ keyId: undefined })],
];

// Route parameters are filled in from parts, as the client would send them.
const fill = (route: string) => route
  .replace(":provider", ["open", "ai"].join(""))
  .replace(":use", "media")
  .replace("*", "ws");

const CLOSED_HTTP = [
  "GET /api/preview-stream/*", "GET /api/preview/tunnel", "GET /api/voice/cloud/keys",
  "GET /api/voice/cloud/openrouter/callback", "GET /api/voice/cloud/openrouter/models", "GET /api/voice/models",
  "GET /api/voice/status", "GET /api/voice/synthesis/:provider/models", "GET /api/voice/synthesis/audio", "GET /ws/voice",
  "POST /api/auth/websocket-ticket", "POST /api/auth/websocket-ticket/:use", "POST /api/preview-stream/upload",
  "POST /api/voice/acceleration", "POST /api/voice/cloud/:provider/key", "POST /api/voice/cloud/:provider/transcribe",
  "POST /api/voice/models/download", "POST /api/voice/models/select", "POST /api/voice/post-process",
  "POST /api/voice/synthesis/:provider/stream", "POST /api/voice/synthesis/local/models/download",
  "POST /api/voice/synthesis/math", "POST /api/voice/transcribe",
];

test("the scoped HTTP proxy refuses every preview, voice and media ticket route for every binding", () => {
  for (const [label, scope] of bindings) {
    for (const route of CLOSED_HTTP) {
      const [method, path] = fill(route).split(" ") as [string, string];
      const segments = path.slice(1).split("/");
      assert.equal(stockHttpRequest({ method, segments, headers: [] }, scope), null, `${label}: ${route}`);
      // A body never turns a closed route into a write.
      assert.equal(stockHttpRequest({ method, segments, headers: [], body: "{}" }, scope), null, `${label}: ${route} with a body`);
    }
  }
  // Not vacuous: the same local owner bindings still read their session.
  for (const scope of [threadBinding(), hostBinding()]) {
    assert.notEqual(stockHttpRequest({ method: "GET", segments: ["api", "auth", "session"], headers: [] }, scope), null);
  }
  assert.equal(isAdmittedHostScopedStockBinding(hostBinding()), true);
});

test("the general RPC parser cannot bypass the Desktop preview gate", () => {
  const calls = [
    ["preview.open", { threadId: "thread-a", url: ["https://", "example", ".com"].join("") }],
    ["preview.list", { threadId: "thread-a" }],
    ["preview.close", { threadId: "thread-a", tabId: "tab-1" }],
    ["preview.resize", { threadId: "thread-a", tabId: "tab-1", width: 800, height: 600 }],
    ["preview.adjust", { threadId: "thread-a", tabId: "tab-1" }],
    ["preview.reportStatus", { threadId: "thread-a", tabId: "tab-1" }],
    ["preview.reportProfiles", { profiles: [] }],
    ["preview.clearProfile", {}],
    ["preview.stopLocalServer", { threadId: "thread-a" }],
    ["subscribePreviewEvents", { threadId: "thread-a" }],
    ["subscribeHtmlPreviewTheme", {}],
    ["subscribeDiscoveredLocalServers", {}],
  ] as const;
  for (const [label, scope] of bindings) {
    for (const [method, payload] of calls) {
      assert.equal(scopedRpcInput(method, payload, scope, () => false), null, `${label}: ${method}`);
    }
  }
});

test("preview needs its own owner port and voice stays closed", () => {
  const bridge = source("../../src/host/broker/stock-engine-bridge.ts");
  const capabilities = bridge.slice(bridge.indexOf("private capabilities("), bridge.indexOf("private settings("));
  assert.ok(capabilities.length > 200);
  for (const name of [
    "htmlPreviewTheme", "localServerStop", "previewTunnelSetting", "voiceTranscription",
    "cloudVoiceTranscription",
  ]) {
    assert.equal(capabilities.includes(name), false, `capabilities() must not project ${name}`);
  }
  assert.match(bridge, /enableAgentBrowserAccess: this\.previewAdmitted\(r\) && r\.agentBrowserAccessEnabled, enablePreviewTunnel: false,/);
  assert.match(bridge, /this\.previewAdmitted\(r\) && scopes\.includes\("preview:operate"\)/);
  // The generic RPC socket still opens the RPC endpoint alone.
  assert.match(bridge, /input\.path !== "ws" \|\|/);
});

test("dictation stays hidden: consent always reads as off and no recording binds a grant", () => {
  const consent = source("../apps/web/src/upstream-shims/speech/voiceConsent.ts");
  assert.match(consent, /export \* from "~upstream\/speech\/voiceConsent";/);
  assert.match(consent, /export function useAudioChoice\(\)[^{]*\{\s*\/\/[^\n]*\n\s*useStockAudioChoice\(\);\s*return "off";\s*\}/);
  assert.match(consent, /export function bindAudioGrant\(_id: string\): \(\) => boolean \{\s*return \(\) => false;\s*\}/);
  // The composer offers voice input only for a saved choice or a first run, never for "off".
  const input = source("../apps/web/upstream/src/speech/useEnvironmentSpeechInput.ts").replace(/\s+/g, " ");
  assert.ok(input.includes('import { useAudioChoice } from "./voiceConsent";'));
  assert.ok(input.includes("...(hydrated && choice === null ? { offerFirstRunSetup: true } : {}),"));
  assert.ok(input.includes("const grant = choice === \"off\" ? null : choice;"));
  const session = source("../apps/web/upstream/src/speech/voiceInputSession.ts");
  assert.ok(session.includes('import { bindAudioGrant, readCleanupGrant } from "./voiceConsent";'));
});

test("the Voice page offers read aloud on system voices alone and calls no environment", () => {
  const panel = source("../apps/web/src/upstream-shims/components/settings/VoiceSettingsPanel.tsx");
  const providers = [...panel.matchAll(/<SelectItem value="([^"]+)">\{READ_ALOUD_LABELS\.(\w+)\}/g)];
  assert.deepEqual(providers.map((match) => match[1]), ["off", "system"]);
  assert.deepEqual(providers.map((match) => match[2]), ["off", "system"]);
  for (const forbidden of [
    "@stock/client-runtime", "voice-input", "usePreparedConnection", "useEnvironments", "getSpeechSynthesisModels",
    "fetch(", "~upstream/components/settings/VoiceSettingsPanel", "ReadAloudSettingsSection", "environmentId: settings",
  ]) {
    assert.equal(panel.includes(forbidden), false, `the Voice page must not use ${forbidden}`);
  }
  // A saved environment provider is turned off rather than offered.
  assert.match(panel, /const stale = settings\.provider !== "off" && settings\.provider !== "system";/);
  assert.match(panel, /provider: "off", environmentId: null, model: "", voice: ""/);
  const manifest = JSON.parse(source("../UPSTREAM_MIRROR.json")) as {
    mirrored: Record<string, string>; wrapped: Record<string, { upstreamBlob: string; why: string }>;
  };
  for (const path of ["apps/web/src/components/settings/VoiceSettingsPanel.tsx", "apps/web/src/speech/voiceConsent.ts"]) {
    assert.ok(manifest.wrapped[path]?.upstreamBlob, path);
    assert.equal(Object.hasOwn(manifest.mirrored, path), false, path);
  }
});

test("settings search and the palette list the Voice page's read aloud row alone", () => {
  assert.deepEqual([...STOCK_VOICE_SETTING_IDS], ["read-aloud"]);
  assert.equal(isClosedStockVoiceSetting({ to: "/settings/voice", id: "read-aloud" }), false);
  for (const id of ["voice-transcription-destination", "voice-microphone", "dictation-shortcut-mode", "speech-language",
    "speech-dictionary", "speech-post-processing-model", "speech-correction-word"]) {
    assert.equal(isClosedStockVoiceSetting({ to: "/settings/voice", id }), true, id);
  }
  assert.equal(isClosedStockVoiceSetting({ to: "/settings/appearance", id: "voice-microphone" }), false);
  // Every closed id is a real stock search row on the Voice page, so the filter tracks upstream.
  const search = source("../apps/web/upstream/src/components/settings/settingsSearch.ts");
  for (const id of ["read-aloud", "voice-microphone", "speech-post-processing-model"]) {
    assert.match(search, new RegExp(`id: "${id}",\\s+title: [^\\n]+\\n\\s+(?:scope: "[^"]+",\\s+)?to: "/settings/voice"`), id);
  }

  const nav = source("../apps/web/src/upstream-shims/components/settings/SettingsSidebarNav.tsx");
  assert.match(nav, /\{ to: "\/settings\/voice", title: "Voice" \}/);
  assert.match(nav, /stockPaths\.has\(item\.to\) && !isStockOmittedSetting\(item\.id\) && !isClosedStockVoiceSetting\(item\)/);
  // The Browser page's switches have no CommonSwarm route, so it stays out of the company nav.
  assert.doesNotMatch(nav, /\/settings\/browser/);
  const palette = source("../apps/web/src/upstream-shims/components/CommandPaletteSettingsItems.tsx");
  assert.match(palette, /useAvailableSettingsSearchItems\(\)\.filter\(isClosedStockVoiceSetting\)/);
  assert.match(palette, /closedVoice\.has\(item\.value\.slice\("setting:"\.length\)\)/);
});

test("every Browser settings row stays out of settings search and the palette while profile management is closed", () => {
  const search = readFileSync(new URL("../apps/web/upstream/src/components/settings/settingsSearch.ts", import.meta.url), "utf8");
  const browserIds = [...search.matchAll(/id:\s*"([^"]+)"[^{}]*?to:\s*"\/settings\/browser"/g)].map((match) => match[1]!);
  assert.ok(browserIds.length >= 10, "the upstream Browser page rows were found");
  for (const id of browserIds) assert.ok(STOCK_OMITTED_SETTING_IDS.has(id), id);
});

const voice = (voiceURI: string, lang: string, localService: boolean, isDefault = false) =>
  ({ voiceURI, name: voiceURI, lang, localService, default: isDefault });

test("read aloud lists and uses on-device voices alone, so reply text never reaches a voice vendor", () => {
  const network = voice("Google US English", "en-US", false, true);
  const samantha = voice("Samantha", "en-US", true);
  const daniel = voice("Daniel", "en-GB", true, true);
  const amelie = voice("Amelie", "fr-CA", true);
  const voices = [network, samantha, daniel, amelie];
  assert.deepEqual(localSystemVoices(voices).map((entry) => entry.voiceURI), ["Samantha", "Daniel", "Amelie"]);
  // A saved local voice wins; a saved network voice is never used, even as the browser default.
  assert.equal(pickLocalSystemVoice(voices, "Samantha", "auto"), samantha);
  assert.equal(pickLocalSystemVoice(voices, "Google US English", "auto"), daniel);
  assert.equal(pickLocalSystemVoice(voices, "Google US English", "en-US"), samantha);
  // "Default" names a voice too: one for the language, then the local default, then any local voice.
  assert.equal(pickLocalSystemVoice(voices, "", "fr-FR"), amelie);
  assert.equal(pickLocalSystemVoice(voices, "", "de-DE"), daniel);
  assert.equal(pickLocalSystemVoice([network, samantha], "", "auto"), samantha);
  assert.equal(pickLocalSystemVoice([network], "", "auto"), null);
  assert.equal(pickLocalSystemVoice([], "", "en-US"), null);
  // A voice that does not say it is local is treated as a network voice.
  assert.equal(pickLocalSystemVoice([{ ...samantha, localService: undefined as unknown as boolean }], "Samantha", "auto"), null);
});

test("system playback always names an on-device voice, and the Voice page lists only those", () => {
  const shim = source("../apps/web/src/upstream-shims/speech/readAloud.ts");
  assert.match(shim, /export \* from "~upstream\/speech\/readAloud";/);
  assert.match(shim, /const voice = pickLocalSystemVoice\(await loadedVoices\(\), saved, language\);\s+if \(!voice\) throw/);
  assert.match(shim, /utterance\.voice = voice;/);
  assert.doesNotMatch(shim, /utterance\.voice = [^;]*\?\? null/);
  assert.match(shim, /if \(settings\.provider !== "system"\) throw/);
  // Chromium lists no voices until they load, so playback waits for them rather than failing.
  assert.match(shim, /speechSynthesis\.addEventListener\("voiceschanged", done\)/);
  // The stock warmup asks an environment to load a model; here it does nothing.
  assert.match(shim, /export function warmReadAloud\(_settings: ReadAloudSettings\): void \{\}/);
  for (const forbidden of ["createEnvironmentReadAloud", "runEnvironmentSpeech", "new Audio(", "fetch("]) {
    assert.equal(shim.includes(forbidden), false, `read aloud must not use ${forbidden}`);
  }
  const panel = source("../apps/web/src/upstream-shims/components/settings/VoiceSettingsPanel.tsx");
  assert.match(panel, /setVoices\(localSystemVoices\(speechSynthesis\.getVoices\(\)\)\)/);
  assert.doesNotMatch(panel, /setVoices\(speechSynthesis\.getVoices\(\)\)/);
  const manifest = JSON.parse(source("../UPSTREAM_MIRROR.json")) as {
    mirrored: Record<string, string>; wrapped: Record<string, { upstreamBlob: string; why: string }>;
  };
  assert.ok(manifest.wrapped["apps/web/src/speech/readAloud.ts"]?.upstreamBlob);
  assert.equal(Object.hasOwn(manifest.mirrored, "apps/web/src/speech/readAloud.ts"), false);
});

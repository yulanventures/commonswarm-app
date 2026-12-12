import { useEffect, useState } from "react";
import { READ_ALOUD_LABELS, READ_ALOUD_SPEEDS, type ReadAloudSettings } from "@stock/contracts";
import { updateClientSettings, useClientSettings } from "~/hooks/useSettings";
import { readAloudController } from "~/speech/readAloud";
import { localSystemVoices } from "../../lib/stock-local-voice";
import {
  SettingsPageContainer, SettingsRow, SettingsSearchTarget, SettingsSection,
} from "~/components/settings/settingsLayout";
import { Select, SelectItem, SelectPopup, SelectTrigger, SelectValue } from "~/components/ui/select";

/**
 * The Voice page on CommonSwarm: read aloud with this device's own system voices.
 *
 * Dictation, environment speech models, hosted voice providers and transcript cleanup have no
 * CommonSwarm route: every `/api/voice/*` route and `/ws/voice` stays unavailable in the stock
 * protocol inventory, and the environment never names a voice capability. So the page offers only
 * what runs in this window, the browser's speech synthesis on an on-device voice, and no reply
 * text or audio leaves it.
 */
type Provider = "off" | "system";

const DEFAULT_VOICE = "default";
const VOICE_PREFIX = "voice:";

function systemSpeechSupported(): boolean {
  return typeof window !== "undefined" && "speechSynthesis" in window;
}

function useSystemVoices(): readonly SpeechSynthesisVoice[] {
  const [voices, setVoices] = useState<readonly SpeechSynthesisVoice[]>([]);
  // The browser loads its installed voices asynchronously.
  useEffect(() => {
    if (!systemSpeechSupported()) return;
    // Only on-device voices: a network voice sends the text it reads to its vendor.
    const refresh = () => setVoices(localSystemVoices(speechSynthesis.getVoices()));
    refresh();
    speechSynthesis.addEventListener("voiceschanged", refresh);
    return () => speechSynthesis.removeEventListener("voiceschanged", refresh);
  }, []);
  return voices;
}

export function VoiceSettingsPanel() {
  const settings = useClientSettings((value) => value.readAloud);
  const voices = useSystemVoices();
  const provider: Provider = settings.provider === "system" ? "system" : "off";
  // A provider saved by the stock page runs on an environment, which has no route here: turn it off.
  const stale = settings.provider !== "off" && settings.provider !== "system";
  useEffect(() => {
    if (!stale) return;
    readAloudController.stop();
    void updateClientSettings({ readAloud: { ...settings, provider: "off", environmentId: null, model: "", voice: "" } });
  }, [stale, settings]);
  const change = (patch: Partial<ReadAloudSettings>) => {
    readAloudController.stop();
    void updateClientSettings({ readAloud: { ...settings, ...patch } });
  };
  const voiceValue = settings.voice ? VOICE_PREFIX + settings.voice : DEFAULT_VOICE;
  const voiceName = voices.find((voice) => voice.voiceURI === settings.voice)?.name ?? "Default";

  return (
    <SettingsPageContainer>
      <SettingsSection id="read-aloud-section" title="Read aloud">
        <SettingsSearchTarget id="read-aloud">
          <SettingsRow
            title="Read aloud"
            control={
              <Select
                value={provider}
                onValueChange={(value) => {
                  if (value === "off") change({ provider: "off", environmentId: null, model: "", voice: "" });
                  else if (value === "system" && systemSpeechSupported()) {
                    change({ provider: "system", environmentId: null, model: "", voice: "" });
                  }
                }}
              >
                <SelectTrigger size="sm" aria-label="Read aloud" className="w-auto min-w-0 max-w-72">
                  <SelectValue>{READ_ALOUD_LABELS[provider]}</SelectValue>
                </SelectTrigger>
                <SelectPopup>
                  <SelectItem value="off">{READ_ALOUD_LABELS.off}</SelectItem>
                  {systemSpeechSupported() && <SelectItem value="system">{READ_ALOUD_LABELS.system}</SelectItem>}
                </SelectPopup>
              </Select>
            }
          />
        </SettingsSearchTarget>
        {provider === "system" && (
          <>
            <SettingsRow
              title="Voice"
              control={
                <Select
                  value={voiceValue}
                  onValueChange={(value) => {
                    if (value === DEFAULT_VOICE) change({ voice: "" });
                    else if (typeof value === "string" && value.startsWith(VOICE_PREFIX)) {
                      const voice = value.slice(VOICE_PREFIX.length);
                      if (voices.some((entry) => entry.voiceURI === voice)) change({ voice });
                    }
                  }}
                >
                  <SelectTrigger size="sm" aria-label="Read-aloud voice" className="w-auto min-w-0 max-w-72">
                    <SelectValue>{voiceName}</SelectValue>
                  </SelectTrigger>
                  <SelectPopup>
                    <SelectItem value={DEFAULT_VOICE}>Default</SelectItem>
                    {voices.map((voice) => (
                      <SelectItem key={voice.voiceURI} value={VOICE_PREFIX + voice.voiceURI}>{voice.name}</SelectItem>
                    ))}
                  </SelectPopup>
                </Select>
              }
            />
            <SettingsRow
              title="Speed"
              control={
                <Select
                  value={String(settings.speed)}
                  onValueChange={(value) => {
                    const speed = Number(value);
                    if (READ_ALOUD_SPEEDS.some((entry) => entry === speed)) change({ speed });
                  }}
                >
                  <SelectTrigger size="sm" aria-label="Read-aloud speed">
                    <SelectValue>{settings.speed}×</SelectValue>
                  </SelectTrigger>
                  <SelectPopup>
                    {READ_ALOUD_SPEEDS.map((speed) => (
                      <SelectItem key={speed} value={String(speed)}>{speed}×</SelectItem>
                    ))}
                  </SelectPopup>
                </Select>
              }
            />
          </>
        )}
      </SettingsSection>
    </SettingsPageContainer>
  );
}

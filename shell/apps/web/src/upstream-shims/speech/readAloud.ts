import { m } from "~/i18n/messages";
import { prepareReadAloudMath } from "./readAloudMath";
import { createReadAloudController, type SpeechPlayback, type SpokenWord } from "@stock/client-runtime/read-aloud";
import type { ReadAloudSettings } from "@stock/contracts";
import { spokenWordAt } from "@stock/shared/read-aloud";
import { pickLocalSystemVoice } from "../lib/stock-local-voice";

export * from "~upstream/speech/readAloud";

/**
 * Read aloud on CommonSwarm: the device's own speech synthesis, on an on-device voice only.
 *
 * Environment speech has no CommonSwarm route (every `/api/voice/*` route stays unavailable in the
 * stock protocol inventory, and the Voice page turns an environment provider off), so only the
 * system provider plays. Unlike the stock playback, this never hands the browser a null voice:
 * the browser could then pick a network voice, which sends the reply's text to its vendor.
 */
const VOICES_LOAD_MS = 1_500;

/** The browser's voices. Chromium lists none until `voiceschanged` first fires, so wait briefly. */
async function loadedVoices(): Promise<SpeechSynthesisVoice[]> {
  const voices = speechSynthesis.getVoices();
  if (voices.length > 0) return voices;
  await new Promise<void>((resolve) => {
    const done = () => {
      clearTimeout(timer);
      speechSynthesis.removeEventListener("voiceschanged", done);
      resolve();
    };
    const timer = setTimeout(done, VOICES_LOAD_MS);
    speechSynthesis.addEventListener("voiceschanged", done);
  });
  return speechSynthesis.getVoices();
}

async function systemPlayback(text: string, saved: string, speed: number, language: string): Promise<SpeechPlayback> {
  if (!("speechSynthesis" in window)) throw new Error("System voices are not available in this browser.");
  const voice = pickLocalSystemVoice(await loadedVoices(), saved, language);
  if (!voice) throw new Error("This device has no on-device voice to read with.");
  const utterance = new SpeechSynthesisUtterance(text);
  utterance.rate = speed;
  utterance.voice = voice;
  utterance.lang = voice.lang;
  let done: () => void = () => {};
  let reject: (error: Error) => void = () => {};
  const finished = new Promise<void>((resolve, fail) => {
    done = resolve;
    reject = fail;
  });
  utterance.onend = done;
  utterance.onerror = () => reject(new Error("The system voice could not read this response."));
  const listeners = new Set<(word: SpokenWord | null) => void>();
  utterance.onboundary = (event) => {
    if (event.name !== "word") return;
    const word = spokenWordAt(text, event.charIndex);
    for (const listener of listeners) listener(word);
  };
  let started = false;
  return {
    play: async () => {
      if (started) speechSynthesis.resume();
      else {
        started = true;
        speechSynthesis.resume();
        speechSynthesis.speak(utterance);
      }
    },
    pause: () => speechSynthesis.pause(),
    stop: () => {
      utterance.onerror = null;
      speechSynthesis.cancel();
      done();
    },
    finished,
    words: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}

/** Environment speech has no CommonSwarm route, so there is no environment model to warm. */
export function warmReadAloud(_settings: ReadAloudSettings): void {}

export const readAloudController = createReadAloudController(
  async (text, settings) => {
    if (settings.provider !== "system") throw new Error("Read aloud uses this device's system voices.");
    return systemPlayback(text, settings.voice, settings.speed, settings.language);
  },
  m,
  prepareReadAloudMath,
);

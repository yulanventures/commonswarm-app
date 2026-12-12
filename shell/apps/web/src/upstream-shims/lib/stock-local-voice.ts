/** The fields read aloud needs from a `SpeechSynthesisVoice`. */
export interface SystemVoice {
  readonly voiceURI: string;
  readonly name: string;
  readonly lang: string;
  readonly localService: boolean;
  readonly default: boolean;
}

/**
 * Voices that synthesize on this device. A network voice (Chrome's Google voices, for example)
 * sends the text it reads to its vendor, so read aloud never lists or uses one.
 */
export function localSystemVoices<T extends SystemVoice>(voices: readonly T[]): T[] {
  return voices.filter((voice) => voice.localService === true);
}

/**
 * The on-device voice that reads a reply. Read aloud always names its voice, because a null voice
 * lets the browser choose one, and that can be a network voice. The saved voice wins when it is
 * local; then a local voice for the chosen language; then the device's default; then any local
 * voice. With no local voice there is nothing to read with.
 */
export function pickLocalSystemVoice<T extends SystemVoice>(
  voices: readonly T[],
  saved: string,
  language: string,
): T | null {
  const local = localSystemVoices(voices);
  const chosen = saved ? local.find((voice) => voice.voiceURI === saved) : undefined;
  if (chosen) return chosen;
  if (language !== "auto") {
    const wanted = language.toLowerCase();
    const base = wanted.split("-")[0];
    const forLanguage =
      local.find((voice) => voice.lang.toLowerCase() === wanted) ??
      local.find((voice) => voice.lang.toLowerCase().split("-")[0] === base);
    if (forLanguage) return forLanguage;
  }
  return local.find((voice) => voice.default) ?? local[0] ?? null;
}

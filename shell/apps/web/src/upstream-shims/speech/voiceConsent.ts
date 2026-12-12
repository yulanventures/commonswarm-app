import { useAudioChoice as useStockAudioChoice } from "~upstream/speech/voiceConsent";

export * from "~upstream/speech/voiceConsent";

/**
 * Microphone consent on CommonSwarm. No dictation destination has a route here: every environment
 * voice route and `/ws/voice` stays unavailable in the stock protocol inventory, the environment
 * never names a voice capability, and Desktop ships no on-device speech helper. So the saved
 * choice always reads as off, which keeps the composer microphone and first-run setup hidden, and
 * no recording can bind a grant, so no audio is ever sent.
 */
export function useAudioChoice(): ReturnType<typeof useStockAudioChoice> {
  // Called so the hook order matches the stock hook; its value is never used.
  useStockAudioChoice();
  return "off";
}

export function bindAudioGrant(_id: string): () => boolean {
  return () => false;
}

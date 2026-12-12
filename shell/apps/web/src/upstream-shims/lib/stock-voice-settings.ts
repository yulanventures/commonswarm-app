/**
 * The Voice page on CommonSwarm holds read aloud alone. Every other voice setting (dictation,
 * microphones, speech models, dictionary, cleanup) has no CommonSwarm route, so settings search
 * and the command palette never offer it.
 */
export const STOCK_VOICE_SETTINGS_PATH = "/settings/voice";
export const STOCK_VOICE_SETTING_IDS: ReadonlySet<string> = new Set(["read-aloud"]);

export function isClosedStockVoiceSetting(item: { readonly to: string; readonly id: string }): boolean {
  return item.to === STOCK_VOICE_SETTINGS_PATH && !STOCK_VOICE_SETTING_IDS.has(item.id);
}

const snapshot = { locale: "en", formattingLocale: "en" };
export function startI18n(): void {}
export async function whenLocaleReady(): Promise<void> {}
export function getI18nSnapshot() { return snapshot; }
export function getFormattingLocale(): string { return snapshot.formattingLocale; }
export function subscribeI18n(_listener: () => void): () => void { return () => {}; }

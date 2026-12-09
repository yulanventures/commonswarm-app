import type { ContextChipAccentKind } from "~/lib/contextChipAccents";

export interface PierreIconResolution { name: string; token?: string }

export const T3_PIERRE_ICONS = { set: "none", byFileName: {} } as const;

export function basenameOfPath(pathValue: string): string {
  return pathValue.split(/[\\/]/).filter(Boolean).at(-1) ?? pathValue;
}

export function syntheticFileNameForLanguageId(languageId: string): string {
  return `file.${languageId}`;
}

export function resolvePierreIconForEntry(
  _pathValue: string, _kind: "file" | "directory", _mimeType?: string,
): PierreIconResolution | null {
  return null;
}

export function documentChipKindForFileName(_name: string): ContextChipAccentKind | undefined {
  return undefined;
}

export function ensurePierreIconSprite(): void {}

export function hasSpecificPierreIconForFileName(_name: string) { return false; }

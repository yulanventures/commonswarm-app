import {
  MAX_KEYBINDINGS_COUNT, STATIC_KEYBINDING_COMMANDS, type KeybindingRule,
} from "../../../packages/upstream-orchestration/src/generated/contracts/keybindings.ts";
import {
  compileResolvedKeybindingRule, compileResolvedKeybindingsConfig,
} from "../../../packages/upstream-orchestration/src/generated/shared/keybindings.ts";
import { stockRecord } from "../../../packages/contracts/src/stock-scope.ts";

const commands = new Set<string>(STATIC_KEYBINDING_COMMANDS);

function shortcut(raw: unknown): KeybindingRule | null {
  const input = stockRecord(raw);
  if (!input || typeof input.key !== "string" || input.key.length > 128 ||
      typeof input.command !== "string" || !commands.has(input.command) ||
      (input.when !== undefined && (typeof input.when !== "string" || input.when.length > 256))) return null;
  const rule: KeybindingRule = {
    key: input.key.trim(), command: input.command as KeybindingRule["command"],
    ...(typeof input.when === "string" && input.when.trim() ? { when: input.when.trim() } : {}),
  };
  return compileResolvedKeybindingRule(rule) ? rule : null;
}

const sameShortcut = (a: KeybindingRule, b: KeybindingRule) => a.key === b.key && a.command === b.command && a.when === b.when;

export function editStockKeybindings(current: readonly KeybindingRule[], method: string, raw: unknown) {
  const input = stockRecord(raw);
  const rule = shortcut(input);
  if (!input || !rule) return null;
  const replacing = input.replace === undefined ? rule : shortcut(input.replace);
  if (!replacing) return null;
  const next = current.filter(binding => !sameShortcut(binding, replacing) && !sameShortcut(binding, rule));
  if (method === "server.upsertKeybinding") next.push(rule);
  return next.length <= MAX_KEYBINDINGS_COUNT ? next : null;
}

export function stockKeybindingsResult(overrides: readonly KeybindingRule[]) {
  return { keybindings: compileResolvedKeybindingsConfig(overrides), keybindingsOverridesOnly: true, issues: [] };
}

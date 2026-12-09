const values = new Map<string, string>();
const listeners = new Set<() => void>();
let scope: string | undefined;
let generation = 0;

export const stockSettingsGeneration = () => generation;

export function subscribeStockSettingsReset(reset: () => void): void {
  listeners.add(reset);
}

export function setStockSettingsScope(next: string | undefined): void {
  if (next === scope) return;
  scope = next;
  generation++;
  values.clear();
  for (const reset of listeners) reset();
  window.dispatchEvent(new StorageEvent("storage", { key: null }));
}

export const stockSettingsStorage: Pick<Storage, "getItem" | "setItem" | "removeItem"> = {
  getItem: key => values.get(key) ?? null,
  setItem: (key, value) => { if (scope) values.set(key, value); },
  removeItem: key => { values.delete(key); },
};

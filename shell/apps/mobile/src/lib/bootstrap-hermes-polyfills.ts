/**
 * Must be imported FIRST (as a side-effect import) from `apps/mobile/index.ts` so it executes
 * strictly BEFORE ES-module-hoisted imports of `MobileApp`, `@pierre/diffs`, or `@noble/*`.
 *
 * Installs:
 * 1. OS-CSPRNG-backed `globalThis.crypto` (`getRandomValues`, `randomUUID`, `subtle.digest("SHA-256")`).
 * 2. Minimal `Intl.PluralRules` fallback when Hermes omits it (required by `@pierre/diffs`).
 */
import { installMobileCryptoPolyfill } from "./install-crypto-polyfill.ts";

installMobileCryptoPolyfill();

interface MinimalPluralRules {
  select(n: number): "zero" | "one" | "two" | "few" | "many" | "other";
  resolvedOptions(): {
    readonly locale: string;
    readonly type: "cardinal" | "ordinal";
    readonly minimumIntegerDigits: number;
    readonly minimumFractionDigits: number;
    readonly maximumFractionDigits: number;
    readonly pluralCategories: readonly string[];
  };
}

function installIntlPluralRulesFallback(): void {
  const g = globalThis as unknown as {
    Intl?: Record<string, unknown>;
  };
  if (!g.Intl || typeof g.Intl !== "object") {
    g.Intl = {};
  }
  if (typeof g.Intl.PluralRules === "function") {
    return;
  }

  class FallbackPluralRules implements MinimalPluralRules {
    private readonly locale: string;
    private readonly type: "cardinal" | "ordinal";

    constructor(locales?: string | readonly string[], options?: { readonly type?: "cardinal" | "ordinal" }) {
      const first = Array.isArray(locales) ? locales[0] : locales;
      this.locale = typeof first === "string" && first.trim().length > 0 ? first.trim() : "en";
      this.type = options?.type === "ordinal" ? "ordinal" : "cardinal";
    }

    select(n: number): "zero" | "one" | "two" | "few" | "many" | "other" {
      const value = Math.abs(Number(n));
      if (!Number.isFinite(value)) return "other";
      if (this.type === "ordinal") {
        const mod100 = value % 100;
        const mod10 = value % 10;
        if (mod10 === 1 && mod100 !== 11) return "one";
        if (mod10 === 2 && mod100 !== 12) return "two";
        if (mod10 === 3 && mod100 !== 13) return "few";
        return "other";
      }
      return value === 1 ? "one" : "other";
    }

    resolvedOptions() {
      return {
        locale: this.locale,
        type: this.type,
        minimumIntegerDigits: 1,
        minimumFractionDigits: 0,
        maximumFractionDigits: 3,
        pluralCategories: this.type === "ordinal" ? ["one", "two", "few", "other"] : ["one", "other"],
      };
    }

    static supportedLocalesOf(locales?: string | readonly string[]): string[] {
      if (!locales) return [];
      const list = Array.isArray(locales) ? locales : [locales];
      return list.filter((item): item is string => typeof item === "string" && item.trim().length > 0);
    }
  }

  g.Intl.PluralRules = FallbackPluralRules;
}

installIntlPluralRulesFallback();

function installCustomElementsNoop(): void {
  const g = globalThis as unknown as {
    customElements?: { get?: (name: string) => unknown; define?: (name: string, ctor: unknown) => void };
  };
  if (typeof g.customElements === "undefined") {
    const registry = new Map<string, unknown>();
    g.customElements = {
      get(name: string) {
        return registry.get(name);
      },
      define(name: string, ctor: unknown) {
        if (!registry.has(name)) {
          registry.set(name, ctor);
        }
      },
    };
  }
}

installCustomElementsNoop();

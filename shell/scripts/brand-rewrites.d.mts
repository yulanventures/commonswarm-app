export interface BrandRewriteRuleSpec {
  readonly pattern: string;
  readonly flags?: string;
  readonly to: string;
  readonly scope?: "all" | "generated" | "vite" | "stock";
}

export interface CompiledBrandRewriteRule {
  readonly re: RegExp;
  readonly to: string;
  readonly pattern: string;
  readonly scope: string;
}

export function compileBrandRewriteRules(
  rawRules: ReadonlyArray<BrandRewriteRuleSpec> | undefined,
  targetScope?: "generated" | "vite" | "stock",
): ReadonlyArray<CompiledBrandRewriteRule>;

export type FileBrandRewriteSpec =
  | { readonly from: string; readonly to: string }
  | { readonly pattern: string; readonly flags?: string; readonly to: string };

export function applyBrandRewrites(
  text: string,
  fileLabel: string,
  options?: {
    readonly fileRewrites?: ReadonlyArray<FileBrandRewriteSpec>;
    readonly patternRules?: ReadonlyArray<{ readonly re: RegExp; readonly to: string }>;
  },
): { readonly code: string; readonly changed: boolean };

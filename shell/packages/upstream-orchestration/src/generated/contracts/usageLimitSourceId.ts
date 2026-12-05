// GENERATED from byte-identical upstream mirror (packages/contracts/src/usageLimitSourceId.ts); do not hand-edit.
import * as Schema from "effect/Schema";

// Separate module avoids an import cycle between settings and usage-limit contracts.
export const UsageLimitSourceId = Schema.String.pipe(Schema.brand("UsageLimitSourceId"));
export type UsageLimitSourceId = typeof UsageLimitSourceId.Type;

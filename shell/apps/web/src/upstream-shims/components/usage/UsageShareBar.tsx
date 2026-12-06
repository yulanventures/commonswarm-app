/**
 * Strict-CSP CommonSwarm stand-in for upstream `components/usage/UsageShareBar.tsx`.
 * Preserves the exact `ShareSegment` and `UsageShareBar` API while avoiding inline JSX style
 * literals so strict web security parity rules hold without exception.
 */
import { useLocale, useMessages, type Msg } from "gt-react";
import type { ReactNode } from "react";
import { formatPercent } from "../../../../../../packages/upstream-orchestration/src/generated/shared/usageFormat.ts";

export interface ShareSegment {
  readonly label: string | Msg;
  readonly value: number;
  readonly color: string;
}

export function UsageShareBar({
  label,
  segments,
  format,
  aside,
}: {
  readonly label: string;
  readonly segments: readonly ShareSegment[];
  readonly format: (value: number) => string;
  readonly aside?: ReactNode;
}) {
  const m = useMessages();
  const locale = useLocale();
  const visible = segments.filter((segment) => segment.value > 0);
  const total = visible.reduce((sum, segment) => sum + segment.value, 0);
  if (total <= 0) return null;

  return (
    <div className="flex min-w-0 flex-col gap-2">
      <div className="flex items-baseline justify-between gap-3">
        <h3 className="text-sm font-medium text-foreground">{label}</h3>
        {aside}
      </div>
      <ul aria-label={label} className="grid gap-1.5 text-xs">
        {visible.map((segment) => {
          const name = m(segment.label);
          const pct = Math.round((segment.value / total) * 1000) / 10;
          return (
            <li key={name} className="grid gap-1">
              <div className="flex items-center justify-between gap-2">
                <span className="truncate text-muted-foreground">{name}</span>
                <span className="shrink-0 text-foreground tabular-nums">
                  {format(segment.value)} · {formatPercent(segment.value / total, undefined, locale)}
                </span>
              </div>
              <meter
                className="w-full"
                min={0}
                max={100}
                value={pct}
                aria-label={`${name} share`}
              />
            </li>
          );
        })}
      </ul>
    </div>
  );
}

import { useId, type ComponentProps, type ReactNode } from "react";
import { Input as UpstreamInput } from "~/components/ui/input";
import { cn } from "~/lib/utils";

export type InputProps = Omit<ComponentProps<typeof UpstreamInput>, "size" | "unstyled">;

/** CommonSwarm text input: upstream input primitive at the style.md input height (42px). */
export function Input({ className, ...props }: InputProps) {
  return <UpstreamInput size="default" className={className} {...props} />;
}

export interface FieldProps extends InputProps {
  readonly label: string;
  /** Shown under the field. The row is always reserved so validation never shifts the layout. */
  readonly error?: string | null;
  readonly trailing?: ReactNode;
}

/**
 * Labelled input with a reserved error row.
 * The reserved row follows the beUI input pattern (MIT, see THIRD_PARTY_NOTICES.md).
 */
export function Field({ label, error = null, trailing, id, className, ...props }: FieldProps) {
  const generatedId = useId();
  const fieldId = id ?? generatedId;
  const errorId = `${fieldId}-error`;
  return (
    <div className={cn("flex flex-col gap-1.5", className)} data-slot="field">
      <div className="flex items-center justify-between">
        <label htmlFor={fieldId} className="text-xs font-medium text-ink-secondary">
          {label}
        </label>
        {trailing}
      </div>
      <Input id={fieldId} aria-invalid={error ? true : undefined} aria-describedby={error ? errorId : undefined} {...props} />
      <p id={errorId} role={error ? "alert" : undefined} className="min-h-4 text-xs text-needs-you-ink">
        {error}
      </p>
    </div>
  );
}

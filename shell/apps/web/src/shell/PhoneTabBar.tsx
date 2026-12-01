import { BookOpenIcon, BotIcon, CircleDotIcon, MessagesSquareIcon } from "lucide-react";
import type { ShellWorkspaceSection } from "../../../../packages/contracts/src/index.ts";
import { CountBadge, cn } from "../kit/index.ts";

const TABS: ReadonlyArray<{ readonly section: ShellWorkspaceSection; readonly label: string; readonly icon: typeof BotIcon }> = [
  { section: "channels", label: "Messages", icon: MessagesSquareIcon },
  { section: "todos", label: "Waiting", icon: CircleDotIcon },
  { section: "roster", label: "Agents", icon: BotIcon },
  { section: "brain", label: "Brain", icon: BookOpenIcon },
];

/** Phone-only bottom bar (style.md phone-nav height). The drawer holds everything else. */
export function PhoneTabBar({ section, waitingCount, onSelect }: {
  readonly section: ShellWorkspaceSection;
  readonly waitingCount: number;
  readonly onSelect: (section: ShellWorkspaceSection) => void;
}) {
  return (
    <nav
      aria-label="Sections"
      data-slot="phone-tabs"
      className="grid h-phone-nav shrink-0 grid-cols-4 border-hairline border-t bg-sidebar pb-safe md:hidden"
    >
      {TABS.map(({ section: target, label, icon: Icon }) => {
        const active = section === target;
        return (
          <button
            key={target}
            type="button"
            data-active={active}
            data-cs-ring="inset"
            aria-current={active ? "page" : undefined}
            onClick={() => onSelect(target)}
            className={cn(
              "group/tab relative flex min-h-touch cursor-pointer flex-col items-center justify-center gap-1 font-medium text-2xs text-ink-muted",
              "data-[active=true]:text-ink",
            )}
          >
            <span data-slot="phone-tab-marker" aria-hidden="true" />
            <span className="relative">
              <Icon className="size-5" />
              {target === "todos" ? (
                <CountBadge
                  count={waitingCount}
                  tone="needs-you"
                  label={`${waitingCount} waiting on you`}
                  className="absolute -top-1.5 left-3"
                />
              ) : null}
            </span>
            {label}
          </button>
        );
      })}
    </nav>
  );
}

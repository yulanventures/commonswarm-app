import {
  createContext,
  use,
  useCallback,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ComponentProps,
  type ReactElement,
  type ReactNode,
} from "react";
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem } from "~/components/ui/sidebar";
import { cn } from "~/lib/utils";

/**
 * Navigation rows on the upstream sidebar menu primitives.
 *
 * One selection marker serves the whole list and glides to the active row, so switching
 * channels reads as movement rather than two fills swapping. The gliding marker follows the
 * beUI navigation pattern (MIT, see THIRD_PARTY_NOTICES.md), written here without a motion
 * library. Until the marker is measured, the active row paints its own fill.
 */
interface GlideContextValue {
  readonly setActiveRow: (element: HTMLElement | null) => void;
}

const GlideContext = createContext<GlideContextValue | null>(null);

export function NavList({ label, className, children }: {
  readonly label: string;
  readonly className?: string;
  readonly children: ReactNode;
}) {
  const listRef = useRef<HTMLElement>(null);
  const markerRef = useRef<HTMLSpanElement>(null);
  const activeRef = useRef<HTMLElement | null>(null);
  const [ready, setReady] = useState(false);

  const place = useCallback(() => {
    const list = listRef.current;
    const marker = markerRef.current;
    if (!list || !marker) return;
    const row = activeRef.current;
    if (!row || !row.isConnected) {
      marker.style.setProperty("opacity", "0");
      return;
    }
    const listBox = list.getBoundingClientRect();
    const rowBox = row.getBoundingClientRect();
    marker.style.setProperty("transform", `translate(${rowBox.left - listBox.left}px, ${rowBox.top - listBox.top}px)`);
    marker.style.setProperty("width", `${rowBox.width}px`);
    marker.style.setProperty("height", `${rowBox.height}px`);
    marker.style.setProperty("opacity", "1");
  }, []);

  const setActiveRow = useCallback(
    (element: HTMLElement | null) => {
      activeRef.current = element;
      place();
    },
    [place],
  );

  useLayoutEffect(() => {
    const list = listRef.current;
    if (!list) return;
    place();
    // The first placement must not animate from the list's corner.
    const frame = requestAnimationFrame(() => setReady(true));
    const observer = new ResizeObserver(place);
    observer.observe(list);
    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
    };
  }, [place]);

  const glideValue = useMemo<GlideContextValue>(() => ({ setActiveRow }), [setActiveRow]);

  return (
    <GlideContext value={glideValue}>
      <nav
        ref={listRef}
        aria-label={label}
        data-slot="nav-list"
        data-glide={ready ? "ready" : "pending"}
        className={cn("relative flex flex-col", className)}
      >
        <span ref={markerRef} data-slot="nav-glide" aria-hidden="true" />
        {children}
      </nav>
    </GlideContext>
  );
}

export function NavSection({ title, action, className, children }: {
  readonly title?: string;
  /** Control shown at the end of the section header, for example an add button. */
  readonly action?: ReactNode;
  readonly className?: string;
  readonly children: ReactNode;
}) {
  return (
    <section data-slot="nav-section" className={cn("flex flex-col px-2 pt-3 first:pt-2", className)}>
      {title ? (
        <header className="flex h-row-sm items-center justify-between pr-0.5 pl-2">
          <h2 className="font-medium text-ink-muted text-xs tracking-label">{title}</h2>
          {action}
        </header>
      ) : null}
      <SidebarMenu className="gap-px">{children}</SidebarMenu>
    </section>
  );
}

/** Where and how a row's menu was asked for. A keyboard menu opens under the row. */
export interface NavMenuRequest {
  readonly position: { readonly x: number; readonly y: number };
  readonly source: "mouse" | "keyboard";
  /** The row itself, for anchoring whatever answers the menu. */
  readonly anchor: HTMLElement;
}

export interface NavRowProps extends Omit<ComponentProps<typeof SidebarMenuButton>, "isActive" | "size" | "variant" | "onContextMenu"> {
  readonly active?: boolean;
  /** Unread rows carry ink weight so they stand out from read rows without a colour change. */
  readonly unread?: boolean;
  readonly leading?: ReactNode;
  readonly subtitle?: ReactNode;
  readonly trailing?: ReactNode;
  /** Optional nested sub-menu (e.g. mirrored `SidebarMenuSub`) rendered inside the same `SidebarMenuItem`. */
  readonly subItems?: ReactNode;
  /**
   * The row has a menu: a right-click, Shift+F10 or the Menu key asks for it. The browser's own
   * menu is suppressed, so a row never shows two.
   */
  readonly onMenu?: (request: NavMenuRequest) => void;
  /** Wraps the row's button, for example in a hover card trigger. It must render the element it is given. */
  readonly wrap?: (row: ReactElement) => ReactElement;
  readonly children: ReactNode;
}

export function NavRow({ active = false, unread = false, leading, subtitle, trailing, subItems, onMenu, wrap, className, children, onKeyDown, ...props }: NavRowProps) {
  const glide = use(GlideContext);
  const rowRef = useRef<HTMLButtonElement>(null);

  useLayoutEffect(() => {
    if (!glide || !active) return;
    glide.setActiveRow(rowRef.current);
    return () => glide.setActiveRow(null);
  }, [glide, active]);

  const button = (
      <SidebarMenuButton
        ref={rowRef}
        isActive={active}
        aria-current={active ? "page" : undefined}
        data-nav-row=""
        data-nav-menu={onMenu ? "" : undefined}
        data-unread={unread || undefined}
        onContextMenu={
          onMenu
            ? (event) => {
                event.preventDefault();
                event.stopPropagation();
                // Chromium reports no button for a menu asked for from the keyboard.
                onMenu({ position: { x: event.clientX, y: event.clientY }, source: event.button === -1 ? "keyboard" : "mouse", anchor: event.currentTarget });
              }
            : undefined
        }
        onKeyDown={
          onMenu
            ? (event) => {
                onKeyDown?.(event);
                if (event.defaultPrevented) return;
                // Chromium on macOS turns neither key into a `contextmenu` event.
                if (event.key !== "ContextMenu" && !(event.shiftKey && event.key === "F10")) return;
                event.preventDefault();
                const box = event.currentTarget.getBoundingClientRect();
                onMenu({ position: { x: box.left, y: box.bottom }, source: "keyboard", anchor: event.currentTarget });
              }
            : onKeyDown
        }
        className={cn(
          "relative z-1 gap-2 rounded-row px-2 font-normal text-ink-secondary text-row",
          subtitle ? "h-auto min-h-row-md py-1" : "h-row-md",
          "pointer-coarse:min-h-row-xl",
          "hover:bg-subtle hover:text-ink-strong active:bg-active",
          "data-[active=true]:bg-transparent data-[active=true]:font-medium data-[active=true]:text-ink",
          "data-[unread=true]:font-semibold data-[unread=true]:text-ink",
          className,
        )}
        {...props}
      >
        {leading ? (
          <span data-slot="nav-leading" className="flex size-[18px] shrink-0 items-center justify-center text-ink-muted">
            {leading}
          </span>
        ) : null}
        {subtitle ? (
          <span className="flex min-w-0 flex-1 flex-col leading-tight">
            <span className="truncate">{children}</span>
            {subtitle}
          </span>
        ) : (
          <span className="min-w-0 flex-1 truncate">{children}</span>
        )}
        {trailing}
      </SidebarMenuButton>
  );

  return (
    <SidebarMenuItem>
      {wrap ? wrap(button) : button}
      {subItems}
    </SidebarMenuItem>
  );
}

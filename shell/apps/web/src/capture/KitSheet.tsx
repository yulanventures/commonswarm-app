import { BotIcon, HashIcon, PlusIcon, SearchIcon, SettingsIcon } from "lucide-react";
import type { ReactNode } from "react";
import {
  AVATAR_HUES,
  Avatar,
  Button,
  type ButtonSize,
  type ButtonTone,
  CARD_TARGET_CLASS,
  Card,
  CardAction,
  CardContent,
  CardFooter,
  CardHeader,
  CardMeta,
  CardTitle,
  CountBadge,
  Field,
  Input,
  Kbd,
  NavList,
  NavRow,
  NavSection,
  SidebarProvider,
  StatusPill,
  TooltipProvider,
} from "../kit/index.ts";

const TONES: readonly ButtonTone[] = ["primary", "secondary", "ghost", "quiet", "danger"];
const SIZES: readonly ButtonSize[] = ["lg", "md", "sm", "xs"];

function Block({ title, surface = "ground", children }: { readonly title: string; readonly surface?: "ground" | "sidebar" | "raised"; readonly children: ReactNode }) {
  const fill = surface === "sidebar" ? "bg-sidebar" : surface === "raised" ? "bg-raised" : "bg-ground";
  return (
    <section className={`flex flex-col gap-4 border-hairline border-b px-pad-header py-5 ${fill}`}>
      <h2 className="font-medium text-ink-muted text-xs tracking-label">{title}</h2>
      {children}
    </section>
  );
}

/** Every kit part in every tone and size, for captures and the token audit. */
export function KitSheet() {
  return (
    <TooltipProvider>
      <SidebarProvider className="h-svh min-h-0 flex-col overflow-y-auto">
        <Block title="Button">
          {SIZES.map((size) => (
            <div key={size} className="flex flex-wrap items-center gap-2">
              {TONES.map((tone) => (
                <Button key={tone} tone={tone} size={size}>
                  {tone === "primary" ? "Approve run" : tone === "danger" ? "Revoke" : tone === "secondary" ? "Open thread" : tone === "ghost" ? "Cancel" : "Dismiss"}
                </Button>
              ))}
              <Button tone="secondary" size={size} iconOnly aria-label="Add">
                <PlusIcon />
              </Button>
              <Button tone="quiet" size={size} iconOnly aria-label="Settings">
                <SettingsIcon />
              </Button>
              <Button tone="primary" size={size} disabled>
                Approve run
              </Button>
            </div>
          ))}
        </Block>

        <Block title="Input">
          <div className="grid max-w-[720px] grid-cols-1 gap-x-4 gap-y-1 md:grid-cols-2">
            <Field label="Channel name" placeholder="launch-plan" />
            <Field label="Email" defaultValue="sam@northwind" error="Enter a full email address." />
            <Input aria-label="Search" placeholder="Search channels, people and agents" />
            <Input aria-label="Disabled" placeholder="Read only" disabled />
          </div>
        </Block>

        <Block title="Card">
          <div className="grid max-w-[980px] grid-cols-1 gap-3 md:grid-cols-3">
            <Card>
              <CardHeader>
                <CardTitle>Billing migration</CardTitle>
                <CardMeta>Builder · 4 min ago</CardMeta>
                <CardAction>
                  <StatusPill tone="working">Working</StatusPill>
                </CardAction>
              </CardHeader>
              <CardContent className="text-ink-prose">41 of 41 migrations applied on the staging copy.</CardContent>
            </Card>
            <Card tone="approval">
              <CardHeader>
                <CardTitle>Run against production</CardTitle>
                <CardMeta>Asked by Builder in launch-plan</CardMeta>
                <CardAction>
                  <StatusPill tone="needs-you">Needs you</StatusPill>
                </CardAction>
              </CardHeader>
              <CardFooter>
                <Button tone="primary" size="sm">
                  Approve
                </Button>
                <Button tone="ghost" size="sm">
                  Decline
                </Button>
              </CardFooter>
            </Card>
            <Card interactive selected>
              <CardHeader>
                <CardTitle>
                  <button type="button" className={`cursor-pointer text-left ${CARD_TARGET_CLASS}`}>
                    Northwind
                  </button>
                </CardTitle>
                <CardMeta>3 people · 3 agents</CardMeta>
              </CardHeader>
            </Card>
          </div>
        </Block>

        <Block title="Navigation" surface="sidebar">
          <NavList label="Kit navigation" className="w-nav -mx-2">
            <NavSection>
              <NavRow leading={<BotIcon className="size-4" />}>Agents</NavRow>
              <NavRow leading={<SearchIcon className="size-4" />} trailing={<CountBadge count={3} tone="needs-you" />}>
                Waiting on you
              </NavRow>
            </NavSection>
            <NavSection title="Channels">
              <NavRow active leading={<HashIcon className="size-3.5" />}>
                launch-plan
              </NavRow>
              <NavRow unread leading={<HashIcon className="size-3.5" />} trailing={<CountBadge count={12} />}>
                on-call
              </NavRow>
              <NavRow leading={<Avatar id="dm-dev" name="Dev Raman" size="xs" />}>Dev Raman</NavRow>
            </NavSection>
          </NavList>
        </Block>

        <Block title="Identity and status" surface="raised">
          <div className="flex flex-wrap items-center gap-3">
            {AVATAR_HUES.map((hue, index) => (
              <Avatar key={hue} id={`seed-${index}`} name={["Maya Okafor", "Dev Raman", "Priya Nair", "Sam Lee", "Ana Ruiz", "Kit Wu"][index]!} size="md" />
            ))}
            <Avatar id="a-builder" name="Builder" size="md" shape="tile" status="working" />
            <Avatar id="a-reviewer" name="Reviewer" size="md" shape="tile" status="needs-you" />
            <Avatar id="a-ops" name="Ops" size="md" shape="tile" status="offline" />
            <Avatar id="ws-northwind" name="Northwind" size="lg" shape="tile" />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <StatusPill tone="working">Working</StatusPill>
            <StatusPill tone="needs-you">Needs you</StatusPill>
            <StatusPill tone="idle">Idle</StatusPill>
            <StatusPill tone="brand">Mentioned</StatusPill>
            <CountBadge count={4} />
            <CountBadge count={3} tone="needs-you" />
            <CountBadge count={128} tone="brand" />
            <Kbd>⌘K</Kbd>
            <Kbd>Esc</Kbd>
          </div>
        </Block>
      </SidebarProvider>
    </TooltipProvider>
  );
}

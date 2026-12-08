import type * as React from "react";
import {
  MenuPopup as UpstreamMenuPopup,
  MenuSubPopup as UpstreamMenuSubPopup,
} from "~/components/ui/menu";
import { PopoverPopup as UpstreamPopoverPopup } from "~/components/ui/popover";
import { VIEWPORT_COLLISION_AVOIDANCE } from "./overlay-config.ts";

export { VIEWPORT_COLLISION_AVOIDANCE };

export type PopoverPopupProps = React.ComponentProps<typeof UpstreamPopoverPopup>;

export function PopoverPopup({
  collisionAvoidance = VIEWPORT_COLLISION_AVOIDANCE,
  ...props
}: PopoverPopupProps) {
  return <UpstreamPopoverPopup collisionAvoidance={collisionAvoidance} {...props} />;
}

export type MenuPopupProps = React.ComponentProps<typeof UpstreamMenuPopup>;

export function MenuPopup({
  collisionAvoidance = VIEWPORT_COLLISION_AVOIDANCE,
  ...props
}: MenuPopupProps) {
  return <UpstreamMenuPopup collisionAvoidance={collisionAvoidance} {...props} />;
}

export type MenuSubPopupProps = React.ComponentProps<typeof UpstreamMenuSubPopup> & {
  collisionAvoidance?: MenuPopupProps["collisionAvoidance"];
};

export function MenuSubPopup({
  collisionAvoidance = VIEWPORT_COLLISION_AVOIDANCE,
  ...props
}: MenuSubPopupProps) {
  return (
    <UpstreamMenuSubPopup
      {...(props as React.ComponentProps<typeof UpstreamMenuSubPopup>)}
      {...({ collisionAvoidance } as Record<string, unknown>)}
    />
  );
}

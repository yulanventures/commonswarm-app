import type { ComponentProps } from "react";

import {
  ComposerSurface as UpstreamComposerSurface,
  composerMainSurfaceClassName,
} from "~/components/chat/ComposerSurface";

function Main({ className, ...props }: ComponentProps<"div">) {
  return (
    <div
      data-chat-composer-main-surface="true"
      className={composerMainSurfaceClassName(className)}
      {...props}
    />
  );
}

export const ComposerSurface = {
  ...UpstreamComposerSurface,
  Main,
};

export { composerMainSurfaceClassName };

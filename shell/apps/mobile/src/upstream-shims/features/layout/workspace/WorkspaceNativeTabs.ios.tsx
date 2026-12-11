import type { ReactNode } from "react";

export function WorkspaceNativeTabs(props: { readonly children?: ReactNode; readonly [key: string]: unknown }) {
  return <>{props.children ?? null}</>;
}

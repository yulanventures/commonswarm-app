import React from "react";
import { Sheet, type SheetProps } from "./Sheet.tsx";

export type PaneSheetProps = SheetProps;

export function PaneSheet({ children, ...props }: PaneSheetProps) {
  return <Sheet {...props}>{children}</Sheet>;
}

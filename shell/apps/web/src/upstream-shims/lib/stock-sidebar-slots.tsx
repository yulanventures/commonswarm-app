import { Children, createContext, isValidElement, useContext, type ReactElement, type ReactNode } from "react";

import type { NavThreadSidebarSlots as CommonSwarmSidebarSlots } from "../../shell/NavColumn.tsx";

const CommonSwarmSidebarSlotsContext = createContext<CommonSwarmSidebarSlots | null>(null);

export function CommonSwarmSidebarSlotsProvider({
  value,
  children,
}: {
  readonly value: CommonSwarmSidebarSlots;
  readonly children: ReactNode;
}): ReactElement {
  return (
    <CommonSwarmSidebarSlotsContext.Provider value={value}>
      {children}
    </CommonSwarmSidebarSlotsContext.Provider>
  );
}

export function useCommonSwarmSidebarSlots(): CommonSwarmSidebarSlots | null {
  return useContext(CommonSwarmSidebarSlotsContext);
}

/** A directory placeholder and its live T3 row are the same conversation.
 * Only the ordered placement keys affect layout, never selection or presence. */
export function pendingThreadLayout(children: ReactNode) {
  const rows = Children.toArray(children).filter(isValidElement);
  return { rows, key: JSON.stringify(rows.map((row) => row.key)) };
}

/** Search is a sibling of the navigation tree. Both consume the same map. */
export const PaletteThreadDirectory = createContext<CommonSwarmSidebarSlots["threads"] | null>(null);

export function useAgentThreadDirectory() {
  const slots = useCommonSwarmSidebarSlots();
  const palette = useContext(PaletteThreadDirectory);
  return slots?.threads ?? palette;
}

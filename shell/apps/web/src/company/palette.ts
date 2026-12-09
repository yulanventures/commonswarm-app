import { useCallback, useSyncExternalStore } from "react";
import { buildPaletteItems, type PaletteGroupKind } from "../../../../packages/runtime/src/index.ts";
import { readCompanyPaletteController, useCompanyPaletteController } from "./palette-source.ts";
import type { CompanyPaletteEntry, CompanyPaletteGroup, CompanyPaletteRoute } from "./entry.tsx";

const labels: Record<PaletteGroupKind, string> = {
  channels: "Channels",
  conversations: "Direct messages",
  workspaces: "Workspaces",
  sections: "Company",
  agents: "Agents",
  files: "Files",
  todos: "To-dos",
};

const sectionRoutes = {
  channels: "/company/channels",
  roster: "/company/roster",
  brain: "/company/brain",
  files: "/company/files",
  todos: "/company/todos",
  settings: "/settings",
} as const;

export function useCompanyPaletteGroups(
  navigate: (path: CompanyPaletteRoute) => Promise<void>,
): readonly CompanyPaletteGroup[] {
  const controller = useCompanyPaletteController();
  const state = useSyncExternalStore(
    useCallback((listener) => controller ? controller.subscribe(listener) : () => {}, [controller]),
    useCallback(() => controller?.getState() ?? null, [controller]),
    () => null,
  );
  if (!controller || !state?.activeAccount || state.authRecoveryRequired) return [];

  const isCurrent = () => {
    const current = controller.getState();
    return readCompanyPaletteController() === controller &&
      !current.authRecoveryRequired &&
      current.activeAccount?.loginId === state.activeAccount?.loginId &&
      current.activeWorkspaceId === state.activeWorkspaceId;
  };
  const groups = new Map<string, CompanyPaletteEntry[]>();
  const add = (group: string, item: CompanyPaletteEntry) => {
    const rows = groups.get(group);
    if (rows) rows.push(item);
    else groups.set(group, [item]);
  };

  for (const item of buildPaletteItems(state)) {
    if (item.target.type === "section" && item.target.section === "invitations") continue;
    const target = item.target;
    const icon = target.type === "channel" ? (item.isPrivate ? "Lock" : "Hash")
      : target.type === "conversation" ? "MessageSquare"
      : target.type === "workspace" ? "Users"
      : target.type === "agent" ? "Bot"
      : target.type === "file" ? "File"
      : target.type === "todo" ? "CheckSquare"
      : target.section === "brain" ? "BookOpen"
      : "Settings";
    add(item.group, {
      value: `company:${item.id}`,
      title: item.label,
      searchTerms: item.keywords,
      ...(item.detail ? { description: item.detail } : {}),
      icon,
      run: async () => {
        if (!isCurrent()) return;
        switch (target.type) {
          case "channel":
          case "conversation": {
            await navigate(target.type === "channel" ? "/company/channels" : "/company/dms");
            if (isCurrent()) await controller.selectFeed(target.type === "channel"
              ? { kind: "channel", channelId: target.channelId }
              : { kind: "conversation", conversationId: target.conversationId });
            break;
          }
          case "workspace":
            if (target.workspaceId !== state.activeWorkspaceId) await controller.selectWorkspace(target.workspaceId);
            break;
          case "agent":
            await navigate("/company/dms");
            if (isCurrent()) await controller.openAgentDirectMessage(target.principalId);
            break;
          case "file":
            await navigate("/company/files");
            break;
          case "todo":
            if (await controller.readTodoDetail(target.todoId) && isCurrent()) await navigate("/company/todos");
            break;
          case "section":
            if (target.section !== "invitations") await navigate(sectionRoutes[target.section]);
            break;
        }
      },
    });
  }
  for (const member of state.members) {
    if (member.revokedAt !== null || member.userId === state.activeAccount.userId) continue;
    add("people", {
      value: `company:person:${member.userId}`,
      title: member.displayName,
      searchTerms: ["person", "member", "dm"],
      icon: "User",
      run: async () => {
        if (!isCurrent()) return;
        await navigate("/company/dms");
        if (isCurrent()) await controller.openUserDirectMessage(member.userId);
      },
    });
  }

  const defaultGroups = new Set(["channels", "conversations", "workspaces", "sections"]);
  return Array.from(groups, ([kind, items]) => ({
    value: `company:${kind}${defaultGroups.has(kind) ? "" : ":search"}`,
    label: kind === "people" ? "People" : labels[kind as PaletteGroupKind],
    items,
  }));
}

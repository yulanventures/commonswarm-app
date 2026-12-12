import type { PinnedAccountContext } from "../../../../packages/contracts/src/index.ts";
import {
  canManageChannelForViewer,
  channelAccessPermissions,
  channelLeadOptions,
  type WorkspaceController,
  type WorkspaceControllerState,
} from "../../../../packages/runtime/src/index.ts";

export function channelViewerRole(state: WorkspaceControllerState) {
  return state.failedReads.includes("members") ? undefined : state.members.find(
    (member) => member.userId === state.activeAccount?.userId && !member.revokedAt,
  )?.role;
}

export type ChannelAccess = ReturnType<typeof createChannelAccess>;

/** One instance per account, workspace and view generation. Share concurrent
 * header, feed and pane reads. Never reuse a completed read for a write. */
export function createChannelAccess(controller: WorkspaceController, pinned: PinnedAccountContext | null) {
  function current() {
    const state = controller.getState();
    if (!pinned?.workspaceId || !pinned.isCurrent(pinned.workspaceId) ||
        state.activeWorkspaceId !== pinned.workspaceId || state.activeAccount?.userId !== pinned.userId) {
      throw new Error("Workspace changed.");
    }
    return state;
  }

  async function load(id: string, fresh = false) {
    current();
    // The controller owns single flight, including reads from the thread menu and @.
    const members = await controller.loadChannelAccess(id, fresh);
    const state = current();
    const channel = state.channels.find((row) => row.channelId === id);
    if (!channel || !state.channelMembersLoaded[id] || state.channelMembersByChannel[id] !== members ||
        (channel.isPrivate && !members.some((row) => row.kind === "user" && row.id === pinned?.userId))) {
      throw new Error("Channel access could not be verified.");
    }
    return members;
  }

  async function validate(id: string, action: "manage" | "leave" | "read") {
    const members = await load(id, true);
    const state = current();
    const channel = state.channels.find((row) => row.channelId === id);
    if (!channel || channel.isGeneral || channel.archivedAt || (action === "leave" && !channel.isPrivate)) {
      throw new Error("This channel is no longer available.");
    }
    const canManage = canManageChannelForViewer({
      channel, viewerUserId: state.activeAccount!.userId, viewerRole: channelViewerRole(state),
      roster: state.roster, channelMembers: members,
    });
    const permissions = channelAccessPermissions({ channel, canManage });
    if (action === "manage" && permissions.isReadOnly) throw new Error("Channel access changed.");
    return { state, members, permissions };
  }

  const admit: WorkspaceController["admitChannelMembers"] = async (id, targets, mention) => {
    // Mention confirmation already checks fresh membership, roster, label and draft together.
    if (mention) {
      current();
      return controller.admitChannelMembers(id, targets, mention);
    }
    const { state, permissions } = await validate(id, "manage");
    const agents = new Set(state.roster.map((agent) => agent.principalId));
    if (targets.some((target) => target.kind === "agent"
      ? !permissions.canManageAgents || !agents.has(target.id) : !permissions.canManageHumans)) {
      return { ok: false, message: "Channel access changed." };
    }
    current();
    return controller.admitChannelMembers(id, targets);
  };
  const remove: WorkspaceController["removeChannelMember"] = async (id, target) => {
    const { members, permissions } = await validate(id, "manage");
    if (!(target.kind === "agent" ? permissions.canManageAgents : permissions.canManageHumans) ||
        !members.some((row) => row.kind === target.kind && row.id === target.id)) {
      return { ok: false, message: "Channel access changed." };
    }
    current();
    return controller.removeChannelMember(id, target);
  };
  const setLead: WorkspaceController["setChannelLead"] = async (id, lead) => {
    const { state, members } = await validate(id, "manage");
    if (lead.mode === "agent" && !channelLeadOptions(state.roster, state.members, members)
      .some((agent) => agent.admitted && agent.principalId === lead.principalId)) {
      return { ok: false, message: "Choose a current channel agent." };
    }
    current();
    return controller.setChannelLead(id, lead);
  };
  return { load, validate, admit, remove, setLead };
}

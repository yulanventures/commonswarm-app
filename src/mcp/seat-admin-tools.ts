/** Local stdio only: listed when this agent's own seat_admin_self read or workspace lead identity says admin access is on. */
import { H0_REQUEST_ID_RE } from "../h0/verbs.js";
import {
  CHANNEL_REORDER_MAX,
  channelArchiveAdminCommand,
  channelCreateAdminCommand,
  channelLeadAdminCommand,
  channelMemberAdminCommand,
  channelPolicyAdminCommand,
  channelReorderAdminCommand,
  channelUpdateAdminCommand,
  changeRoleAdminCommand,
  seatAdminCommand,
  type SeatAdminVerb,
} from "../cloud/seat-admin.js";
import type { SeatAdminCommand, WorkspaceLeadAdminCommand } from "../cloud/command-client.js";
import { CHANNEL_PURPOSE_MAX, CHANNEL_SLUG_MAX, CHANNEL_SLUG_RE, RESERVED_CHANNEL_SLUGS } from "../cloud/channels.js";
import { MCP_ARGUMENT_NAME_ECHO_MAX, requestId, schema, string, uuid } from "./tools.js";
import { WORKSPACE_NAME_MAX_LENGTH } from "../cloud/command-client.js";

const RETRY = "Retry with the same request_id and arguments if the outcome is unknown.";
const name = string(WORKSPACE_NAME_MAX_LENGTH, 1);
const uuidBody = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
const leadOrNone = { ...string(uuid.maxLength, 4, `^(?:none|${uuidBody})$`), description: "An agent principal ID, or none to clear the lead." };
const channelSlug = {
  ...string(CHANNEL_SLUG_MAX, 1, CHANNEL_SLUG_RE.source),
  not: { enum: [...RESERVED_CHANNEL_SLUGS] },
};
const channelPurpose = string(CHANNEL_PURPOSE_MAX, 1);

/** Each write tool names its verb and the one argument that carries the target. */
export const SEAT_ADMIN_WRITE_TOOLS = [
  { name: "admin_rename_workspace", verb: "rename-workspace", key: "name", description: `Rename this workspace. ${RETRY}`, property: name },
  { name: "admin_set_lead", verb: "set-lead", key: "principal_id", description: `Set or clear this workspace's lead agent. ${RETRY}`, property: leadOrNone },
  { name: "admin_add_agent", verb: "add-agent", key: "principal_id", description: `Add an agent to this workspace. ${RETRY}`, property: uuid },
  { name: "admin_remove_agent", verb: "remove-agent", key: "principal_id", description: `Remove an agent from this workspace. ${RETRY}`, property: uuid },
  { name: "admin_remove_member", verb: "remove-member", key: "user_id", description: `Remove a member from this workspace. ${RETRY}`, property: uuid },
  { name: "admin_revoke_invitation", verb: "revoke-invitation", key: "invitation_id", description: `Revoke an invitation to this workspace. ${RETRY}`, property: uuid },
  { name: "admin_rename_organization", verb: "rename-organization", key: "display_name", description: `Rename this workspace's organization. ${RETRY}`, property: name },
] as const satisfies ReadonlyArray<{ name: string; verb: SeatAdminVerb; key: string; description: string; property: object }>;

export const SEAT_ADMIN_MCP_TOOLS = [
  { name: "admin_status", description: "Show this agent's admin access: level, workspaces or organization, allowed commands and end date.", inputSchema: schema({ workspace_id: uuid }) },
  ...SEAT_ADMIN_WRITE_TOOLS.map(tool => ({ name: tool.name, description: tool.description,
    inputSchema: schema({ [tool.key]: tool.property, request_id: requestId, workspace_id: uuid }, [tool.key, "request_id"]) })),
];

/**
 * Additional zero-secret workspace/channel admin tools strictly derived from #893's shipped
 * `WORKSPACE_LEAD_ADMIN_COMMANDS` allowlist. Excludes global principal mutations
 * (`revoke_agent_principal`, `rename_agent`, `set_agent_model`), workspace archiving,
 * organization commands, credential recovery, human consent commands, and secret-returning
 * invitation creation (`invite_member`, CLI-only with `--out-invite-file`).
 */
export const WORKSPACE_LEAD_ADMIN_EXTRA_MCP_TOOLS = [
  {
    name: "admin_change_role",
    description: `Change a non-owner member's role between member and admin in this workspace. Never modifies owners. ${RETRY}`,
    inputSchema: schema({ user_id: uuid, role: { type: "string" as const, enum: ["member", "admin"] as const }, request_id: requestId, workspace_id: uuid }, ["user_id", "role", "request_id"]),
  },
  {
    name: "admin_set_channel_policy",
    description: `Set who may create channels in this workspace (members or admins). ${RETRY}`,
    inputSchema: schema({ channel_creation_policy: { type: "string" as const, enum: ["members", "admins"] as const }, request_id: requestId, workspace_id: uuid }, ["channel_creation_policy", "request_id"]),
  },
  {
    name: "admin_channel_create",
    description: `Create a new open or private channel in this workspace. ${RETRY}`,
    inputSchema: schema({ slug: channelSlug, purpose: channelPurpose, visibility: { type: "string" as const, enum: ["open", "private"] as const }, request_id: requestId, workspace_id: uuid }, ["slug", "request_id"]),
  },
  {
    name: "admin_channel_update",
    description: `Update a channel's slug or purpose (set clear_purpose: true to clear purpose). ${RETRY}`,
    inputSchema: schema({ channel_id: uuid, slug: channelSlug, purpose: channelPurpose, clear_purpose: { type: "boolean" as const }, request_id: requestId, workspace_id: uuid }, ["channel_id", "request_id"]),
  },
  {
    name: "admin_channel_archive",
    description: `Archive a channel in this workspace. ${RETRY}`,
    inputSchema: schema({ channel_id: uuid, request_id: requestId, workspace_id: uuid }, ["channel_id", "request_id"]),
  },
  {
    name: "admin_channel_unarchive",
    description: `Unarchive a channel in this workspace. ${RETRY}`,
    inputSchema: schema({ channel_id: uuid, request_id: requestId, workspace_id: uuid }, ["channel_id", "request_id"]),
  },
  {
    name: "admin_channel_reorder",
    description: `Set the workspace channel order by ordered channel IDs. ${RETRY}`,
    inputSchema: schema({ channel_ids: { type: "array" as const, items: uuid, minItems: 1, maxItems: CHANNEL_REORDER_MAX }, request_id: requestId, workspace_id: uuid }, ["channel_ids", "request_id"]),
  },
  {
    name: "admin_set_channel_lead",
    description: `Set a channel's lead mode (workspace, none, or agent with principal_id). ${RETRY}`,
    inputSchema: schema({ channel_id: uuid, lead_mode: { type: "string" as const, enum: ["workspace", "none", "agent"] as const }, principal_id: uuid, request_id: requestId, workspace_id: uuid }, ["channel_id", "lead_mode", "request_id"]),
  },
  {
    name: "admin_channel_member_add",
    description: `Add a workspace user or agent to a channel by ID. ${RETRY}`,
    inputSchema: schema({ channel_id: uuid, member_kind: { type: "string" as const, enum: ["user", "agent"] as const }, member_id: uuid, request_id: requestId, workspace_id: uuid }, ["channel_id", "member_kind", "member_id", "request_id"]),
  },
  {
    name: "admin_channel_member_remove",
    description: `Remove a workspace user or agent from a channel by ID. Never removes workspace owners. ${RETRY}`,
    inputSchema: schema({ channel_id: uuid, member_kind: { type: "string" as const, enum: ["user", "agent"] as const }, member_id: uuid, request_id: requestId, workspace_id: uuid }, ["channel_id", "member_kind", "member_id", "request_id"]),
  },
] as const;

export const WORKSPACE_LEAD_ADMIN_MCP_TOOLS = [
  ...SEAT_ADMIN_MCP_TOOLS.filter(tool => tool.name !== "admin_rename_organization"),
  ...WORKSPACE_LEAD_ADMIN_EXTRA_MCP_TOOLS,
];

export function mergeAdminMcpTools(options: { seatAdminGrantOn: boolean; workspaceLeadOn: boolean }) {
  const seen = new Set<string>();
  const combined = [];
  for (const tool of [
    ...(options.seatAdminGrantOn ? SEAT_ADMIN_MCP_TOOLS : []),
    ...(options.workspaceLeadOn ? WORKSPACE_LEAD_ADMIN_MCP_TOOLS : []),
  ]) {
    if (seen.has(tool.name)) continue;
    seen.add(tool.name);
    combined.push(tool);
  }
  return combined;
}

export function isSeatAdminTool(toolName: string): boolean {
  return SEAT_ADMIN_MCP_TOOLS.some(tool => tool.name === toolName);
}

export function isWorkspaceLeadAdminTool(toolName: string): boolean {
  return WORKSPACE_LEAD_ADMIN_MCP_TOOLS.some(tool => tool.name === toolName);
}

export function isAnyAdminTool(toolName: string): boolean {
  return isSeatAdminTool(toolName) || isWorkspaceLeadAdminTool(toolName);
}

function rejectUnknownKeys(value: Record<string, unknown>, allowed: readonly string[]): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) throw new Error(`Unknown argument: ${JSON.stringify(key.slice(0, MCP_ARGUMENT_NAME_ECHO_MAX))}.`);
  }
}

function requireRequestId(value: Record<string, unknown>): string {
  if (typeof value.request_id !== "string") throw new Error("Missing argument: request_id.");
  const id = value.request_id;
  if (!H0_REQUEST_ID_RE.test(id)) throw new Error("Invalid argument: request_id.");
  return id;
}

function requireString(value: Record<string, unknown>, key: string): string {
  if (typeof value[key] !== "string") throw new Error(`Missing argument: ${key}.`);
  return value[key] as string;
}

/** Arguments after stdioWorkspaceArguments removed workspace_id. Targets are ids only; nothing is resolved by name. */
export function seatAdminMcpCommand(toolName: string, value: Record<string, unknown>): { command: SeatAdminCommand | WorkspaceLeadAdminCommand; requestId: string } | null {
  if (toolName === "admin_status") {
    rejectUnknownKeys(value, []);
    return null;
  }
  const tool = SEAT_ADMIN_WRITE_TOOLS.find(row => row.name === toolName);
  if (tool !== undefined) {
    rejectUnknownKeys(value, [tool.key, "request_id"]);
    const targetValue = requireString(value, tool.key);
    const id = requireRequestId(value);
    try {
      return { command: seatAdminCommand(tool.verb, targetValue), requestId: id };
    } catch {
      throw new Error(`Invalid argument: ${tool.key}.`);
    }
  }
  switch (toolName) {
    case "admin_change_role": {
      rejectUnknownKeys(value, ["user_id", "role", "request_id"]);
      const userId = requireString(value, "user_id");
      const role = requireString(value, "role");
      const id = requireRequestId(value);
      return { command: changeRoleAdminCommand(userId, role), requestId: id };
    }
    case "admin_set_channel_policy": {
      rejectUnknownKeys(value, ["channel_creation_policy", "request_id"]);
      const policy = requireString(value, "channel_creation_policy");
      const id = requireRequestId(value);
      return { command: channelPolicyAdminCommand(policy), requestId: id };
    }
    case "admin_channel_create": {
      rejectUnknownKeys(value, ["slug", "purpose", "visibility", "request_id"]);
      const slug = requireString(value, "slug");
      const id = requireRequestId(value);
      if (value.purpose !== undefined && typeof value.purpose !== "string") throw new Error("Invalid argument: purpose.");
      if (value.visibility !== undefined && typeof value.visibility !== "string") throw new Error("Invalid argument: visibility.");
      return {
        command: channelCreateAdminCommand({
          slug,
          ...(value.purpose === undefined ? {} : { purpose: value.purpose }),
          ...(value.visibility === undefined ? {} : { visibility: value.visibility }),
        }),
        requestId: id,
      };
    }
    case "admin_channel_update": {
      rejectUnknownKeys(value, ["channel_id", "slug", "purpose", "clear_purpose", "request_id"]);
      const channelId = requireString(value, "channel_id");
      const id = requireRequestId(value);
      if (value.slug !== undefined && typeof value.slug !== "string") throw new Error("Invalid argument: slug.");
      if (value.purpose !== undefined && typeof value.purpose !== "string") throw new Error("Invalid argument: purpose.");
      if (value.clear_purpose !== undefined && typeof value.clear_purpose !== "boolean") throw new Error("Invalid argument: clear_purpose.");
      return {
        command: channelUpdateAdminCommand({
          channelId,
          ...(value.slug === undefined ? {} : { slug: value.slug }),
          ...(value.purpose === undefined ? {} : { purpose: value.purpose }),
          ...(value.clear_purpose === undefined ? {} : { clearPurpose: value.clear_purpose }),
        }),
        requestId: id,
      };
    }
    case "admin_channel_archive":
    case "admin_channel_unarchive": {
      rejectUnknownKeys(value, ["channel_id", "request_id"]);
      const channelId = requireString(value, "channel_id");
      const id = requireRequestId(value);
      return { command: channelArchiveAdminCommand(channelId, toolName === "admin_channel_unarchive"), requestId: id };
    }
    case "admin_channel_reorder": {
      rejectUnknownKeys(value, ["channel_ids", "request_id"]);
      if (!Array.isArray(value.channel_ids) || value.channel_ids.some(item => typeof item !== "string")) {
        throw new Error("Invalid argument: channel_ids.");
      }
      const id = requireRequestId(value);
      return { command: channelReorderAdminCommand(value.channel_ids as string[]), requestId: id };
    }
    case "admin_set_channel_lead": {
      rejectUnknownKeys(value, ["channel_id", "lead_mode", "principal_id", "request_id"]);
      const channelId = requireString(value, "channel_id");
      const leadMode = requireString(value, "lead_mode");
      const id = requireRequestId(value);
      if (value.principal_id !== undefined && typeof value.principal_id !== "string") throw new Error("Invalid argument: principal_id.");
      return {
        command: channelLeadAdminCommand({
          channelId,
          leadMode,
          ...(value.principal_id === undefined ? {} : { principalId: value.principal_id }),
        }),
        requestId: id,
      };
    }
    case "admin_channel_member_add":
    case "admin_channel_member_remove": {
      rejectUnknownKeys(value, ["channel_id", "member_kind", "member_id", "request_id"]);
      const channelId = requireString(value, "channel_id");
      const memberKind = requireString(value, "member_kind");
      const memberId = requireString(value, "member_id");
      const id = requireRequestId(value);
      return {
        command: channelMemberAdminCommand(toolName === "admin_channel_member_add" ? "add" : "remove", {
          channelId,
          memberKind,
          memberId,
        }),
        requestId: id,
      };
    }
    default:
      throw new Error(`Unknown admin tool: ${toolName}.`);
  }
}

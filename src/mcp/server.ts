import {agentWorkspaces} from '../cloud/agent-workspaces.js';
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { lstat, open, realpath } from "node:fs/promises";
import { constants } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ErrorCode, ListToolsRequestSchema, McpError } from "@modelcontextprotocol/sdk/types.js";
import { AgentSetupError, openProfileCredential, privatePath, profileWorkspaceSession, profileTarget, readAgentProfile, selectAgentWorkspace, agentWorkspaceStatePath } from "../cloud/agent-profile.js";
import { AGENT_CHECK_DIRECT_TIMEOUT_MS, checkAgentMessages, cachedAgentMessage, assertProfileIdentity } from "../cloud/agent-check.js";
import { bindSessionProof } from "../cloud/session-proof.js";
import { listSessionContexts, sessionProofOf } from "../cloud/session-context.js";
import { mentionRosterFromDirectory, readAgentRoster, readAgentSignalDirectory, readMyOpenAsks, readReplyTarget, resolveSignalRecipient } from "../cloud/signals.js";
import {
  addReplyAuthorMention, bodyMayMention, MentionResolutionError, replyAuthorMentionRefused, replyAuthorNotNotified, replyRetryCommandId, resolveMentions,
  withoutReplyAuthor, type WireMention,
} from "../protocol/mention-address.js";
import { decideReplyPlacement, type ReplyPlacement } from "../protocol/reply-placement.js";
import { GENERAL_CHANNEL_SLUG, listChannelsWithUnreadAsAgent, readChannelMessagesAsAgent } from "../cloud/channels.js";
import {
  listConversations,
  postConversationCommand,
  readConversationHistory,
  type ConversationMemberRef,
} from "../cloud/conversations.js";
import {
  openReviewCheck,
  readReviewChecks,
  ReviewCheckError,
  stampReviewCheck,
  type ReviewCheckSeat,
  type ReviewCheckVerdict,
} from "../cloud/review-checks.js";
import {
  getMemoryAsAgent, MemoryError, memorySaveProblem, memorySubject, searchMemoriesAsAgent, sendMemoryCommand,
  type MemoryKind, type MemorySaveInput,
} from "../cloud/memory.js";
import {
  MEMORY_NO_ACTIVE_SUBJECT_SHORT_MESSAGE,
  memoryConflictNextStep,
  memoryMissingConflictNextStep,
  STDIO_MCP_INSTRUCTIONS,
} from "../protocol/brain-instructions.js";
import { CommandHttpError, ThinCommandClient, type PostSignalCommand } from "../cloud/command-client.js";
import { normalizeReactionEmoji } from "../protocol/signal-reactions.js";
import { signalDuration } from "../cloud/signal-duration.js";
import {
  askChoiceArguments, STDIO_MCP_TOOLS, stdioWorkspaceArguments, MCP_TOOL_TABLE, MCP_CHANNEL_PAGE_MAX_BYTES,
  capFreshCheck, capMcpResult, dmOpenStdioCommandId, fitRows, fitStdioConversationHistory, fitStdioConversationsList,
  validateMcpArguments, validateScopedArtifactMcpArguments, validateSkillMcpArguments, withSkillTrustWarning,
} from "./tools.js";
import { mapMcpError, OutcomeStillUnknown } from "./errors.js";
import {
  brainFileName,
  brainRowsFromFiles,
  brainTopicFromFileName,
  brainVersionCounts,
  canonicalBrainTopic,
} from "../cloud/brain.js";
import { exactPutStateDir, executeExactPut, FilePutPreflightError, prepareExactPut } from "../cloud/exact-file-put.js";
import {
  FILE_CONTENT_WARNING,
  FILE_MAX_VERSION_BYTES,
  FileCommandRefused,
  FileTransportError,
  fileDownloadUrl,
  downloadFileGrantBytes,
  getObject,
  listFilesAsAgent,
  normalizeScopeProvenance,
  resolveUniqueScopedFile,
  type ArtifactReadScope,
} from "../cloud/files.js";
import { mcpFileGet } from "./file-image.js";
import { ASK_PARENT_CONTEXT_SENTENCE, defaultAskParent } from "../cloud/ask-chain-context.js";

import { validateHouseholdToolArguments, HouseholdToolInputError } from "../protocol/household-tool-registry.js";
import { HOUSEHOLD_MCP_TOOLS, createHouseholdMcpTools } from "./household-tools.js";
import { isAnyAdminTool, mergeAdminMcpTools, seatAdminMcpCommand } from "./seat-admin-tools.js";
import { readSeatAdminSelf, SeatAdminOutcomeUnknown, SeatAdminRejected, sendSeatAdminCommand } from "../cloud/seat-admin.js";
import { readSystemAlerts, resolveSystemAlertCommand } from "../cloud/system-alerts.js";
import { HouseholdObjectClient } from "../cloud/household-objects.js";
import { createHouseholdHttpTransport, callHouseholdSkills } from "../cloud/household-http.js";

export { mapMcpError } from "./errors.js";

const STDIO_TRANSPORT_HEADER = "x-cswarm-transport";

/**
 * Attaches the self-reported `x-cswarm-transport: stdio` header strictly to
 * workspace `read` and `command` requests on the configured CommonSwarm origin,
 * and enforces `redirect: "error"` on tagged requests so redirects can never
 * carry the header to another origin or off-route path. Signed storage URLs
 * and unrelated paths or origins are never tagged.
 */
export function withStdioTransportHeader(fetcher: typeof fetch, targetUrl: string): typeof fetch {
  let targetOrigin: string;
  let targetPrefix: string;
  try {
    const parsedTarget = new URL(targetUrl);
    targetOrigin = parsedTarget.origin;
    targetPrefix = parsedTarget.pathname.replace(/\/+$/, "");
  } catch {
    return fetcher;
  }
  const allowedPaths = new Set([
    `${targetPrefix}/functions/v1/read`,
    `${targetPrefix}/functions/v1/command`,
  ]);
  return (async (input: URL | RequestInfo, init?: RequestInit) => {
    const rawUrl = typeof input === "string"
      ? input
      : input instanceof URL
      ? input.href
      : input.url;
    let matches = false;
    try {
      const parsed = new URL(rawUrl);
      matches = parsed.origin === targetOrigin && allowedPaths.has(parsed.pathname);
    } catch {
      matches = false;
    }
    if (!matches) {
      return await fetcher(input, init);
    }
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    headers.set(STDIO_TRANSPORT_HEADER, "stdio");
    return await fetcher(input, { ...init, headers, redirect: "error" });
  }) as typeof fetch;
}

export interface McpServerOptions { profilePath: string; hostSessionId?: string }

function inside(path: string, root: string): boolean {
  const offset = relative(root, path);
  return offset === "" || (offset !== ".." && !offset.startsWith(`..${process.platform === "win32" ? "\\" : "/"}`) && !isAbsolute(offset));
}

/** Resolve the local path before opening it, and refuse private CLI state. */
export async function readMcpPutFile(path: string, profilePath: string, credentialFile?: string): Promise<Uint8Array> {
  try {
    const initial = await lstat(path);
    if (!initial.isFile() && !initial.isSymbolicLink()) throw new FilePutPreflightError("file_path_invalid", "The path is not a regular file.");
    const resolved = await realpath(path);
    const protectedRoots = await Promise.all([join(homedir(), ".cswarm"), join(homedir(), ".config", "cswarm"), dirname(profilePath)]
      .map(root => realpath(root).catch(() => resolve(root))));
    if (protectedRoots.some(root => inside(resolved, root)) ||
        (credentialFile !== undefined && resolved === await realpath(credentialFile).catch(() => resolve(credentialFile)))) {
      throw new FilePutPreflightError("file_path_protected", "The path is inside CommonSwarm's private state.");
    }
    const file = await open(resolved, constants.O_RDONLY | constants.O_NONBLOCK);
    try {
      const info = await file.stat();
      if (!info.isFile()) throw new FilePutPreflightError("file_path_invalid", "The path is not a regular file.");
      if (info.size > FILE_MAX_VERSION_BYTES) throw new FilePutPreflightError("file_too_large", "The file exceeds 25 MiB.");
      return await file.readFile();
    } finally { await file.close(); }
  } catch (error) {
    if (error instanceof FilePutPreflightError) throw error;
    throw new FilePutPreflightError("file_path_invalid", "The path cannot be read as a regular file.");
  }
}

/** Keep the write boundary observable: a failed write cannot advance a cursor. */
export async function sendWithDeferredCommit<T extends object>(
  message: T,
  rawSend: (message: T) => Promise<void>,
  commits: Map<string | number, () => Promise<void>>,
): Promise<void> {
  const id = "id" in message && (typeof message.id === "string" || typeof message.id === "number") ? message.id : undefined;
  try {
    await rawSend(message);
    if (id !== undefined && "result" in message) await commits.get(id)?.();
  } finally { if (id !== undefined) commits.delete(id); }
}

export async function serveMcp(options: McpServerOptions): Promise<void> {
  await connectCswarmMcp(options, new StdioServerTransport());
}

/** One account connection; each call resolves its own workspace and proof. */
export async function connectCswarmMcp(
  options: McpServerOptions & { seatStateDirectory?: string },
  transport: Transport,
): Promise<Server> {
  const profilePath = privatePath(options.profilePath);
  const profile = await readAgentProfile(profilePath, options.hostSessionId);
  /* Sends whose outcome came back unknown once. A retry with the same request_id is the right first
   * move; a second unknown for the same id (a server that keeps failing) stops with an error instead
   * of asking the agent to retry forever. Any answer clears the id. Bounded, oldest first. */
  const unknownOnce = new Set<string>();
  const unknownOutcome = (key: string): Record<string, unknown> => {
    if (unknownOnce.has(key)) { unknownOnce.delete(key); throw new OutcomeStillUnknown(); }
    unknownOnce.add(key);
    if (unknownOnce.size > 256) unknownOnce.delete(unknownOnce.values().next().value!);
    return { outcome: "unknown", retry_with_same_request_id: true };
  };
  const contexts = options.seatStateDirectory === undefined
    ? await listSessionContexts(profile.workspace_id, profile.principal_id) : [];
  if (!options.hostSessionId && contexts.some(context => context.released_at === null && sessionProofOf(context) !== null)) {
    throw new AgentSetupError("host_session_required", "This managed agent needs --host-session-id from its current host session.");
  }
  if (options.hostSessionId === "manual" || (options.hostSessionId !== undefined && !options.hostSessionId.trim())) {
    throw new AgentSetupError("host_session_invalid", "Use the current host's session ID.");
  }
  // Fail closed before advertising tools if the selected context belongs to another session.
  await profileWorkspaceSession(profile, profile, options.hostSessionId, options.seatStateDirectory);
  const commitAfterWrite = new Map<string | number, () => Promise<void>>();
  let responseCommit: Promise<void> = Promise.resolve();
  const rawSend = transport.send.bind(transport);
  transport.send = (message, sendOptions) => {
    const sent = sendWithDeferredCommit(message, value => rawSend(value, sendOptions), commitAfterWrite);
    if ("id" in message && (typeof message.id === "string" || typeof message.id === "number") && "result" in message) {
      responseCommit = sent.catch(() => undefined);
    }
    return sent;
  };
  const server = new Server({ name: "cswarm", version: "1.0.0" }, { capabilities: { tools: {} },
    instructions: STDIO_MCP_INSTRUCTIONS });
  /* Admin tools are listed only when this agent's own fresh read says it holds an active
   * seat_admin grant or active Workspace Lead status for its workspace; a failed read lists
   * nothing. Nothing is cached, so enabling, a grant/lead change or disabling shows at the next list. */
  const adminAccess = async (): Promise<{ seatAdminGrantOn: boolean; workspaceLeadOn: boolean }> => {
    try {
      const managed = await profileWorkspaceSession(profile, profile, options.hostSessionId, options.seatStateDirectory);
      const fetcher = bindSessionProof(fetch, managed ? sessionProofOf(managed.context) : null);
      const token = await (await openProfileCredential(profile, fetcher, options.seatStateDirectory)).bearer();
      const target = profileTarget(profile);
      const [seatAdminGrantOn, workspaceLeadOn] = await Promise.all([
        readSeatAdminSelf(target, token, profile.workspace_id, fetcher)
          .then(self => self.enabled && self.grants.length > 0)
          .catch(() => false),
        readAgentSignalDirectory(target, token, profile.workspace_id, fetcher)
          .then(dir => dir.identity?.is_workspace_lead === true)
          .catch(() => false),
      ]);
      return { seatAdminGrantOn, workspaceLeadOn };
    } catch {
      return { seatAdminGrantOn: false, workspaceLeadOn: false };
    }
  };
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [...STDIO_MCP_TOOLS, ...mergeAdminMcpTools(await adminAccess())] }));
  server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
    // A check response records its shown asks only after the transport accepts the response.
    // Do not let the next tool call race that durable turn context.
    await responseCommit;
    let selected:ReturnType<typeof stdioWorkspaceArguments>;
    try { selected=stdioWorkspaceArguments(request.params.arguments ?? {}); }
    catch(error) { throw new McpError(ErrorCode.InvalidParams,error instanceof Error?error.message:'Invalid arguments.'); }
    const homeProfile=profile;
    const callProfile=selectAgentWorkspace(homeProfile,selected.workspaceId);
    const stateProfilePath=agentWorkspaceStatePath(profilePath,homeProfile.workspace_id,callProfile.workspace_id);
    return await (async (profile:typeof callProfile)=>{
  const authenticated = async () => {
    const managed = await profileWorkspaceSession(homeProfile, profile, options.hostSessionId, options.seatStateDirectory);
    const fetcher = withStdioTransportHeader(
      bindSessionProof(fetch, managed ? sessionProofOf(managed.context) : null),
      profileTarget(profile).url,
    );
    const credential = await openProfileCredential(homeProfile, fetcher, options.seatStateDirectory);
    const token = await credential.bearer();
    return { fetcher, token };
  };
  const directory = async (auth?: Awaited<ReturnType<typeof authenticated>>) => {
    const { fetcher, token } = auth ?? await authenticated();
    const rows = await readAgentSignalDirectory(profileTarget(profile), token, profile.workspace_id, fetcher);
    assertProfileIdentity(profile, rows);
    return rows;
  };

    if(request.params.name==='workspaces') {
      if(Object.keys(selected.arguments).length) throw new McpError(ErrorCode.InvalidParams,'Unknown argument.');
      const managed=await profileWorkspaceSession(homeProfile, profile, options.hostSessionId, options.seatStateDirectory);
      return {content:[{type:'text',text:JSON.stringify(capMcpResult(await agentWorkspaces(homeProfile,bindSessionProof(fetch,managed?sessionProofOf(managed.context):null))))}]};
    }
    if (
      request.params.name === "file_ls" ||
      request.params.name === "brain_ls" ||
      request.params.name === "brain_get"
    ) {
      let parsed: ReturnType<typeof validateScopedArtifactMcpArguments>;
      try {
        parsed = validateScopedArtifactMcpArguments(request.params.name, selected.arguments);
      } catch (error) {
        throw new McpError(ErrorCode.InvalidParams, error instanceof Error ? error.message : "Invalid arguments.");
      }
      try {
        const auth = await authenticated();
        const target = profileTarget(profile);
        if (parsed.tool === "file_ls") {
          const rows = await listFilesAsAgent(target, auth.token, profile.workspace_id, auth.fetcher, {
            ...(parsed.scope !== "merged" ? { scope: parsed.scope } : {}),
            ...(parsed.channel !== undefined ? { channel: parsed.channel } : {}),
          });
          const visible = parsed.include_tombstoned ? rows : rows.filter((row) => row.tombstoned_at === null);
          const payload = fitRows(
            {
              workspace_id: profile.workspace_id,
              files: visible,
              sha256_note: "unverified client attestation",
              content_warning: FILE_CONTENT_WARNING,
            },
            "files",
            "More files matched. Narrow with scope or channel.",
          );
          return { content: [{ type: "text", text: JSON.stringify(capMcpResult(payload)) }] };
        }
        if (parsed.tool === "brain_ls") {
          const rows = await listFilesAsAgent(target, auth.token, profile.workspace_id, auth.fetcher, {
            ...(parsed.scope !== "merged" ? { scope: parsed.scope } : {}),
            ...(parsed.channel !== undefined ? { channel: parsed.channel } : {}),
          });
          const topics = brainRowsFromFiles(rows).map(({ topic, file }) => ({ topic, ...file }));
          const payload = fitRows(
            { workspace_id: profile.workspace_id, topics },
            "topics",
            "More Brain topics matched. Narrow with scope or channel.",
          );
          return { content: [{ type: "text", text: JSON.stringify(capMcpResult(payload)) }] };
        }
        let targetFileId: string;
        let listedRow: ReturnType<typeof brainRowsFromFiles>[number] | null = null;
        if (parsed.file_id !== undefined) {
          targetFileId = parsed.file_id;
        } else {
          const rows = await listFilesAsAgent(target, auth.token, profile.workspace_id, auth.fetcher, {
            ...(parsed.scope !== "merged" ? { scope: parsed.scope } : {}),
            ...(parsed.channel !== undefined ? { channel: parsed.channel } : {}),
          });
          const topics = brainRowsFromFiles(rows);
          const matchedFile = resolveUniqueScopedFile(
            topics.map((item) => item.file),
            brainFileName(parsed.topic!),
            {
              artifactKind: "brain",
              displaySelector: parsed.topic!,
              filter: {
                scope: parsed.scope,
                ...(parsed.channel !== undefined ? { channel: parsed.channel } : {}),
              },
            },
          );
          if (!matchedFile) {
            throw new FileCommandRefused(404, "file_not_found", "Brain topic not found.");
          }
          targetFileId = matchedFile.file_id;
          listedRow = topics.find((item) => item.file.file_id === matchedFile.file_id) ?? null;
        }
        const grant = await fileDownloadUrl(
          { target, workspaceId: profile.workspace_id, credential: auth.token, fetcher: auth.fetcher },
          { fileId: targetFileId, versionN: parsed.version_n ?? null },
        );
        const topic = listedRow?.topic ?? brainTopicFromFileName(grant.name);
        if (topic === null) {
          throw new FileCommandRefused(404, "file_not_found", "Target file is not a Brain wiki topic.");
        }
        const bytes = await downloadFileGrantBytes(target, grant, auth.fetcher);
        let content: string;
        try {
          content = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        } catch {
          throw new FileTransportError("the brain topic is not valid UTF-8 Markdown");
        }
        const provenance = grant.channel_id !== null || listedRow?.file.channel_id == null
          ? normalizeScopeProvenance(grant)
          : normalizeScopeProvenance(listedRow.file);
        const listedCounts = listedRow ? brainVersionCounts(listedRow.file) : null;
        const payload = {
          topic,
          file_id: grant.file_id,
          ...provenance,
          version_n: grant.version_n,
          version_state: grant.version_state ?? "live",
          live_version_count: Number(grant.live_version_count ?? listedCounts?.live ?? grant.version_n),
          retired_version_count: Number(grant.retired_version_count ?? listedCounts?.retired ?? 0),
          ...(listedRow?.file.committed_at !== undefined ? { updated_at: listedRow.file.committed_at } : {}),
          content,
          untrusted_content: true,
        };
        return { content: [{ type: "text", text: JSON.stringify(capMcpResult(payload)) }] };
      } catch (error) {
        return { isError: true, content: [{ type: "text", text: JSON.stringify(capMcpResult(mapMcpError(error))) }] };
      }
    }
    if(request.params.name==='skills_list' || request.params.name==='skills_read') {
      let skillArgs: ReturnType<typeof validateSkillMcpArguments>;
      try { skillArgs = validateSkillMcpArguments(request.params.name, selected.arguments); }
      catch(error) { throw new McpError(ErrorCode.InvalidParams, error instanceof Error ? error.message : 'Invalid arguments.'); }
      const auth = await authenticated();
      const result = await callHouseholdSkills({
        target: profileTarget(profile),
        workspaceId: profile.workspace_id,
        credential: auth.token,
        fetcher: auth.fetcher,
        command: request.params.name === 'skills_list'
          ? { action: 'list' }
          : { action: 'read', ...skillArgs, count_use: true },
        signal: extra.signal,
      });
      return { isError: result.status === 'refused', content: [{ type: 'text', text: JSON.stringify(capMcpResult(withSkillTrustWarning(result))) }] };
    }
    if (request.params.name === "alerts") {
      const argsObj = selected.arguments;
      for (const k of Object.keys(argsObj)) {
        if (k !== "include_resolved") throw new McpError(ErrorCode.InvalidParams, "Unknown argument.");
      }
      if (argsObj.include_resolved !== undefined && typeof argsObj.include_resolved !== "boolean") {
        throw new McpError(ErrorCode.InvalidParams, "include_resolved must be a boolean.");
      }
      const auth = await authenticated();
      const result = await readSystemAlerts(profileTarget(profile), auth.token, profile.workspace_id, {
        includeResolved: argsObj.include_resolved === true,
        fetcher: auth.fetcher,
      });
      return { content: [{ type: "text", text: JSON.stringify(capMcpResult(result)) }] };
    }
    if (request.params.name === "alert_resolve") {
      const argsObj = selected.arguments;
      for (const k of Object.keys(argsObj)) {
        if (k !== "alert_id" && k !== "note" && k !== "request_id") {
          throw new McpError(ErrorCode.InvalidParams, "Unknown argument.");
        }
      }
      if (typeof argsObj.alert_id !== "string" || typeof argsObj.note !== "string") {
        throw new McpError(ErrorCode.InvalidParams, "alert_resolve requires alert_id and note.");
      }
      let cmd: ReturnType<typeof resolveSystemAlertCommand>;
      try { cmd = resolveSystemAlertCommand(argsObj.alert_id, argsObj.note); }
      catch (error) { throw new McpError(ErrorCode.InvalidParams, error instanceof Error ? error.message : "Invalid arguments."); }
      const auth = await authenticated();
      const client = new ThinCommandClient(profileTarget(profile), auth.fetcher);
      const sent = await client.sendResolveSystemAlert({
        workspaceId: profile.workspace_id,
        command: cmd,
        credential: auth.token,
        ...(typeof argsObj.request_id === "string" ? { commandId: argsObj.request_id } : {}),
        signal: extra.signal,
      });
      return { content: [{ type: "text", text: JSON.stringify(capMcpResult(sent.response.alert)) }] };
    }
    if (
      request.params.name === "review_check_open" ||
      request.params.name === "review_check_stamp" ||
      request.params.name === "review_check_status"
    ) {
      const args = selected.arguments;
      const auth = await authenticated();
      const target = profileTarget(profile);
      try {
        if (request.params.name === "review_check_open") {
          for (const k of Object.keys(args)) {
            if (!["check_id", "subject_repo", "subject_ref", "head_sha", "required_seats", "conversation_id", "thread_root_id", "request_id"].includes(k)) {
              throw new McpError(ErrorCode.InvalidParams, `Unknown argument: ${k}`);
            }
          }
          if (
            typeof args.subject_repo !== "string" ||
            typeof args.subject_ref !== "string" ||
            typeof args.head_sha !== "string" ||
            !Array.isArray(args.required_seats) ||
            args.required_seats.length < 1 ||
            args.required_seats.length > 20
          ) {
            throw new McpError(ErrorCode.InvalidParams, "review_check_open requires subject_repo, subject_ref, head_sha, and required_seats.");
          }
          const seats: ReviewCheckSeat[] = args.required_seats.map((entry) => {
            if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
              throw new McpError(ErrorCode.InvalidParams, "Each required seat must be {kind, id}.");
            }
            const row = entry as Record<string, unknown>;
            if ((row.kind !== "user" && row.kind !== "agent") || typeof row.id !== "string") {
              throw new McpError(ErrorCode.InvalidParams, "Each required seat must have kind ('user'|'agent') and UUID id.");
            }
            return { kind: row.kind, id: row.id };
          });
          const res = await openReviewCheck(target, auth.token, profile.workspace_id, {
            checkId: typeof args.check_id === "string" ? args.check_id : null,
            repo: args.subject_repo,
            ref: args.subject_ref,
            headSha: args.head_sha,
            requiredSeats: seats,
            conversationId: typeof args.conversation_id === "string" ? args.conversation_id : null,
            threadRootId: typeof args.thread_root_id === "string" ? args.thread_root_id : null,
            ...(typeof args.request_id === "string" ? { commandId: args.request_id } : {}),
            fetcher: auth.fetcher,
            signal: extra.signal,
          });
          return { content: [{ type: "text", text: JSON.stringify(capMcpResult(res)) }] };
        }
        if (request.params.name === "review_check_stamp") {
          for (const k of Object.keys(args)) {
            if (!["check_id", "head_sha", "head_generation", "verdict", "note", "request_id"].includes(k)) {
              throw new McpError(ErrorCode.InvalidParams, `Unknown argument: ${k}`);
            }
          }
          if (
            typeof args.check_id !== "string" ||
            typeof args.head_sha !== "string" ||
            (args.verdict !== "pass" && args.verdict !== "hold")
          ) {
            throw new McpError(ErrorCode.InvalidParams, 'review_check_stamp requires check_id, head_sha, and verdict ("pass"|"hold").');
          }
          if (
            args.head_generation !== undefined &&
            (typeof args.head_generation !== "number" ||
              !Number.isSafeInteger(args.head_generation) ||
              args.head_generation < 1 ||
              args.head_generation > 2147483647)
          ) {
            throw new McpError(ErrorCode.InvalidParams, "head_generation must be a positive 32-bit integer.");
          }
          const res = await stampReviewCheck(target, auth.token, profile.workspace_id, {
            checkId: args.check_id,
            headSha: args.head_sha,
            ...(typeof args.head_generation === "number" ? { headGeneration: args.head_generation } : {}),
            verdict: args.verdict as ReviewCheckVerdict,
            note: typeof args.note === "string" ? args.note : null,
            ...(typeof args.request_id === "string" ? { commandId: args.request_id } : {}),
            fetcher: auth.fetcher,
            signal: extra.signal,
          });
          return { content: [{ type: "text", text: JSON.stringify(capMcpResult(res)) }] };
        }
        for (const k of Object.keys(args)) {
          if (!["check_id", "subject_repo", "subject_ref", "thread_root_id", "conversation_id", "limit"].includes(k)) {
            throw new McpError(ErrorCode.InvalidParams, `Unknown argument: ${k}`);
          }
        }
        const res = await readReviewChecks(target, auth.token, profile.workspace_id, {
          ...(typeof args.check_id === "string" ? { checkId: args.check_id } : {}),
          ...(typeof args.subject_repo === "string" ? { repo: args.subject_repo } : {}),
          ...(typeof args.subject_ref === "string" ? { ref: args.subject_ref } : {}),
          ...(typeof args.thread_root_id === "string" ? { threadRootId: args.thread_root_id } : {}),
          ...(typeof args.conversation_id === "string" ? { conversationId: args.conversation_id } : {}),
          ...(typeof args.limit === "number" ? { limit: args.limit } : {}),
          fetcher: auth.fetcher,
          signal: extra.signal,
        });
        return { content: [{ type: "text", text: JSON.stringify(capMcpResult(res)) }] };
      } catch (error) {
        if (error instanceof McpError) throw error;
        if (error instanceof ReviewCheckError) {
          return {
            isError: true,
            content: [{
              type: "text",
              text: JSON.stringify({
                error: error.code,
                message: error.message,
                ...(error.currentHeadSha ? { current_head_sha: error.currentHeadSha } : {}),
              }),
            }],
          };
        }
        throw error;
      }
    }
    if (
      request.params.name === "conversations" ||
      request.params.name === "conversations_list" ||
      request.params.name === "conversation_read" ||
      request.params.name === "dm" ||
      request.params.name === "thread" ||
      request.params.name === "mark_read" ||
      request.params.name === "conversation_open" ||
      request.params.name === "conversation_join" ||
      request.params.name === "conversation_leave" ||
      request.params.name === "conversation_mark_read"
    ) {
      const args = selected.arguments;
      const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
      const reqIdRe = /^[A-Za-z0-9_-]{8,72}$/;
      const auth = await authenticated();
      const target = profileTarget(profile);
      if (request.params.name === "conversations" || request.params.name === "conversations_list") {
        for (const k of Object.keys(args)) {
          if (k !== "include_archived" && k !== "limit") throw new McpError(ErrorCode.InvalidParams, `Unknown argument: ${k}`);
        }
        if (args.include_archived !== undefined && typeof args.include_archived !== "boolean") {
          throw new McpError(ErrorCode.InvalidParams, "include_archived must be a boolean.");
        }
        if (args.limit !== undefined && (!Number.isSafeInteger(args.limit) || (args.limit as number) < 1 || (args.limit as number) > 100)) {
          throw new McpError(ErrorCode.InvalidParams, "limit must be an integer between 1 and 100.");
        }
        const data = await listConversations(target, auth.token, profile.workspace_id, {
          fetcher: auth.fetcher,
          signal: extra.signal,
          includeArchived: args.include_archived === true,
        });
        const fitted = fitStdioConversationsList(
          profile.workspace_id,
          data.conversations as unknown as Record<string, unknown>[],
          typeof args.limit === "number" ? args.limit : undefined,
        );
        return { content: [{ type: "text", text: JSON.stringify(fitted) }] };
      }
      if (request.params.name === "conversation_read") {
        const allowed = new Set([
          "conversation_id", "limit", "before_created_at", "before_id",
          "after_created_at", "after_id", "include_mentions", "include_reactions",
        ]);
        for (const k of Object.keys(args)) {
          if (!allowed.has(k)) throw new McpError(ErrorCode.InvalidParams, `Unknown argument: ${k}`);
        }
        if (typeof args.conversation_id !== "string" || !uuidRe.test(args.conversation_id)) {
          throw new McpError(ErrorCode.InvalidParams, "conversation_id must be a UUID.");
        }
        const hasBefore = args.before_created_at !== undefined || args.before_id !== undefined;
        const hasAfter = args.after_created_at !== undefined || args.after_id !== undefined;
        if (hasBefore && hasAfter) {
          throw new McpError(ErrorCode.InvalidParams, "Provide before_* or after_*, not both.");
        }
        let before: { created_at: string; id: string } | undefined;
        if (hasBefore) {
          if (typeof args.before_created_at !== "string" || !Number.isFinite(Date.parse(args.before_created_at)) || typeof args.before_id !== "string" || !uuidRe.test(args.before_id)) {
            throw new McpError(ErrorCode.InvalidParams, "before_created_at and before_id must be provided together.");
          }
          before = { created_at: args.before_created_at, id: args.before_id };
        }
        let after: { created_at: string; id: string } | undefined;
        if (hasAfter) {
          if (typeof args.after_created_at !== "string" || !Number.isFinite(Date.parse(args.after_created_at)) || typeof args.after_id !== "string" || !uuidRe.test(args.after_id)) {
            throw new McpError(ErrorCode.InvalidParams, "after_created_at and after_id must be provided together.");
          }
          after = { created_at: args.after_created_at, id: args.after_id };
        }
        if (args.limit !== undefined && (!Number.isSafeInteger(args.limit) || (args.limit as number) < 1 || (args.limit as number) > 100)) {
          throw new McpError(ErrorCode.InvalidParams, "limit must be an integer between 1 and 100.");
        }
        const res = await readConversationHistory(
          target, auth.token, profile.workspace_id, args.conversation_id,
          {
            ...(before ? { before } : {}),
            ...(after ? { after } : {}),
            ...(args.limit !== undefined ? { limit: args.limit as number } : {}),
            ...(typeof args.include_mentions === "boolean" ? { includeMentions: args.include_mentions } : {}),
            ...(typeof args.include_reactions === "boolean" ? { includeReactions: args.include_reactions } : {}),
          },
          { fetcher: auth.fetcher, signal: extra.signal },
        );
        if (!res.ok) {
          return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: res.error, message: res.message }) }] };
        }
        const fitted = fitStdioConversationHistory(res.data, hasAfter ? "forward" : "backward");
        return { content: [{ type: "text", text: JSON.stringify(fitted) }] };
      }
      if (request.params.name === "dm") {
        const allowed = new Set(["members", "new_group", "body", "kind", "request_id"]);
        for (const k of Object.keys(args)) {
          if (!allowed.has(k)) throw new McpError(ErrorCode.InvalidParams, `Unknown argument: ${k}`);
        }
        if (!Array.isArray(args.members) || args.members.length < 1 || args.members.length > 8) {
          throw new McpError(ErrorCode.InvalidParams, "members must be an array of 1 to 8 {kind, id} entries.");
        }
        const members: ConversationMemberRef[] = [];
        const seen = new Set<string>();
        for (const item of args.members) {
          if (!item || typeof item !== "object" || Array.isArray(item)) {
            throw new McpError(ErrorCode.InvalidParams, "Each member must be an object with kind and id.");
          }
          const rec = item as Record<string, unknown>;
          if ((rec.kind !== "user" && rec.kind !== "agent") || typeof rec.id !== "string" || !uuidRe.test(rec.id)) {
            throw new McpError(ErrorCode.InvalidParams, "Each member must have kind ('user'|'agent') and UUID id.");
          }
          const id = rec.id.toLowerCase();
          const key = `${rec.kind}:${id}`;
          if (seen.has(key)) throw new McpError(ErrorCode.InvalidParams, "Duplicate entry in members.");
          seen.add(key);
          members.push({ kind: rec.kind, id });
        }
        if (args.new_group !== undefined && typeof args.new_group !== "boolean") {
          throw new McpError(ErrorCode.InvalidParams, "new_group must be a boolean.");
        }
        if (typeof args.request_id !== "string" || !reqIdRe.test(args.request_id)) {
          throw new McpError(ErrorCode.InvalidParams, "request_id must be 8 to 72 letters, digits, underscores, or hyphens.");
        }
        const hasBody = args.body !== undefined;
        if (hasBody) {
          if (typeof args.body !== "string" || !args.body.trim() || args.body.length > 8000) {
            throw new McpError(ErrorCode.InvalidParams, "body must be 1 to 8000 non-whitespace characters.");
          }
          if (args.kind !== undefined && args.kind !== "note" && args.kind !== "ask") {
            throw new McpError(ErrorCode.InvalidParams, "kind must be 'note' or 'ask'.");
          }
        } else if (args.kind !== undefined) {
          throw new McpError(ErrorCode.InvalidParams, "kind requires body.");
        }
        const openRes = await postConversationCommand(
          target, auth.token, profile.workspace_id,
          { kind: "conversation_open", members, ...(args.new_group === true ? { new_group: true } : {}) },
          {
            fetcher: auth.fetcher,
            signal: extra.signal,
            commandId: hasBody ? dmOpenStdioCommandId(args.request_id) : args.request_id,
          },
        );
        if (openRes.status !== 200 || !hasBody) {
          return { isError: openRes.status !== 200, content: [{ type: "text", text: JSON.stringify(capMcpResult(openRes.body)) }] };
        }
        const conv = (openRes.body.conversation ?? {}) as Record<string, unknown>;
        const convId = typeof conv.conversation_id === "string" ? conv.conversation_id : null;
        if (convId === null) {
          return { isError: true, content: [{ type: "text", text: JSON.stringify(capMcpResult(openRes.body)) }] };
        }
        const postRes = await postConversationCommand(
          target, auth.token, profile.workspace_id,
          {
            kind: "post_signal",
            signal_kind: args.kind === "ask" ? "ask" : "note",
            body: String(args.body),
            conversation_id: convId.toLowerCase(),
            to_user_id: null,
            to_agent_principal_id: null,
            about: null,
            in_reply_to: null,
          },
          { fetcher: auth.fetcher, signal: extra.signal, commandId: args.request_id },
        );
        if (postRes.status !== 200) {
          return { isError: true, content: [{ type: "text", text: JSON.stringify(capMcpResult(postRes.body)) }] };
        }
        return {
          content: [{
            type: "text",
            text: JSON.stringify(capMcpResult({
              conversation: conv,
              created: openRes.body.created === true,
              signal: postRes.body.signal ?? postRes.body,
            })),
          }],
        };
      }
      if (request.params.name === "thread") {
        const allowed = new Set(["conversation_id", "thread_root_id", "body", "kind", "mentions", "request_id"]);
        for (const k of Object.keys(args)) {
          if (!allowed.has(k)) throw new McpError(ErrorCode.InvalidParams, `Unknown argument: ${k}`);
        }
        if (typeof args.conversation_id !== "string" || !uuidRe.test(args.conversation_id)) {
          throw new McpError(ErrorCode.InvalidParams, "conversation_id must be a UUID.");
        }
        if (typeof args.thread_root_id !== "string" || !uuidRe.test(args.thread_root_id)) {
          throw new McpError(ErrorCode.InvalidParams, "thread_root_id must be a UUID.");
        }
        if (typeof args.body !== "string" || !args.body.trim() || args.body.length > 8000) {
          throw new McpError(ErrorCode.InvalidParams, "body must be 1 to 8000 non-whitespace characters.");
        }
        if (args.kind !== undefined && args.kind !== "note" && args.kind !== "ask") {
          throw new McpError(ErrorCode.InvalidParams, "kind must be 'note' or 'ask'.");
        }
        if (typeof args.request_id !== "string" || !reqIdRe.test(args.request_id)) {
          throw new McpError(ErrorCode.InvalidParams, "request_id must be 8 to 72 letters, digits, underscores, or hyphens.");
        }
        if (args.mentions !== undefined && (!Array.isArray(args.mentions) || args.mentions.length < 1 || args.mentions.some((m) => typeof m !== "string" || !m.trim()))) {
          throw new McpError(ErrorCode.InvalidParams, "mentions must be a non-empty array of names or UUIDs.");
        }
        const conversationId = args.conversation_id.toLowerCase();
        const convCheck = await readConversationHistory(
          target, auth.token, profile.workspace_id, conversationId,
          { limit: 1, includeMentions: false, includeReactions: false },
          { fetcher: auth.fetcher, signal: extra.signal },
        );
        if (!convCheck.ok) {
          return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: convCheck.error, message: convCheck.message }) }] };
        }
        const convKind = convCheck.data.conversation.kind;
        const isDirect = convKind === "dm" || convKind === "group_dm";
        const selectors = Array.isArray(args.mentions) ? (args.mentions as string[]) : [];
        let resolvedMentions: WireMention[] = [];
        if (isDirect) {
          if (selectors.length > 0) {
            return {
              isError: true,
              content: [{
                type: "text",
                text: JSON.stringify({
                  error: "conversation_mentions",
                  message: "A message in a direct message or group is for its members, so it takes no mentions.",
                }),
              }],
            };
          }
          // Keep inline @tags as plain body text for canonical DM/group-DM routing.
        } else if (selectors.length > 0 || bodyMayMention(args.body)) {
          const dir = await directory();
          try {
            resolvedMentions = resolveMentions({ body: args.body, selectors, roster: mentionRosterFromDirectory(dir) });
          } catch (error) {
            if (error instanceof MentionResolutionError) {
              throw new McpError(ErrorCode.InvalidParams, error.message);
            }
            throw error;
          }
        }
        const postRes = await postConversationCommand(
          target, auth.token, profile.workspace_id,
          {
            kind: "post_signal",
            signal_kind: args.kind === "ask" ? "ask" : "note",
            body: args.body,
            conversation_id: conversationId,
            thread_root_id: args.thread_root_id.toLowerCase(),
            to_user_id: null,
            to_agent_principal_id: null,
            about: null,
            in_reply_to: null,
            ...(resolvedMentions.length > 0 ? { mentions: resolvedMentions } : {}),
          },
          { fetcher: auth.fetcher, signal: extra.signal, commandId: args.request_id },
        );
        return { isError: postRes.status !== 200, content: [{ type: "text", text: JSON.stringify(capMcpResult(postRes.body)) }] };
      }
      if (request.params.name === "conversation_open") {
        for (const k of Object.keys(args)) {
          if (k !== "members" && k !== "new_group") throw new McpError(ErrorCode.InvalidParams, `Unknown argument: ${k}`);
        }
        if (!Array.isArray(args.members) || args.members.length < 1 || args.members.length > 9) {
          throw new McpError(ErrorCode.InvalidParams, "members must be an array of 1 to 9 {kind, id} entries.");
        }
        const members: ConversationMemberRef[] = [];
        for (const item of args.members) {
          if (!item || typeof item !== "object" || Array.isArray(item)) {
            throw new McpError(ErrorCode.InvalidParams, "Each member must be an object with kind and id.");
          }
          const rec = item as Record<string, unknown>;
          if ((rec.kind !== "user" && rec.kind !== "agent") || typeof rec.id !== "string" || !uuidRe.test(rec.id)) {
            throw new McpError(ErrorCode.InvalidParams, "Each member must have kind ('user'|'agent') and UUID id.");
          }
          members.push({ kind: rec.kind, id: rec.id.toLowerCase() });
        }
        if (args.new_group !== undefined && typeof args.new_group !== "boolean") {
          throw new McpError(ErrorCode.InvalidParams, "new_group must be a boolean.");
        }
        const res = await postConversationCommand(
          target, auth.token, profile.workspace_id,
          { kind: "conversation_open", members, ...(args.new_group === true ? { new_group: true } : {}) },
          { fetcher: auth.fetcher, signal: extra.signal },
        );
        return { isError: res.status !== 200, content: [{ type: "text", text: JSON.stringify(capMcpResult(res.body)) }] };
      }
      if (typeof args.conversation_id !== "string" || !uuidRe.test(args.conversation_id)) {
        throw new McpError(ErrorCode.InvalidParams, "conversation_id must be a UUID.");
      }
      if (request.params.name === "conversation_join" || request.params.name === "conversation_leave") {
        for (const k of Object.keys(args)) {
          if (k !== "conversation_id") throw new McpError(ErrorCode.InvalidParams, `Unknown argument: ${k}`);
        }
        const res = await postConversationCommand(
          target, auth.token, profile.workspace_id,
          { kind: request.params.name, conversation_id: args.conversation_id.toLowerCase() },
          { fetcher: auth.fetcher, signal: extra.signal },
        );
        return { isError: res.status !== 200, content: [{ type: "text", text: JSON.stringify(capMcpResult(res.body)) }] };
      }
      const isMarkReadAlias = request.params.name === "mark_read";
      for (const k of Object.keys(args)) {
        if (k !== "conversation_id" && k !== "through_signal_id" && !(isMarkReadAlias && k === "request_id")) {
          throw new McpError(ErrorCode.InvalidParams, `Unknown argument: ${k}`);
        }
      }
      if (args.through_signal_id !== undefined && (typeof args.through_signal_id !== "string" || !uuidRe.test(args.through_signal_id))) {
        throw new McpError(ErrorCode.InvalidParams, "through_signal_id must be a UUID.");
      }
      if (isMarkReadAlias && (typeof args.request_id !== "string" || !reqIdRe.test(args.request_id))) {
        throw new McpError(ErrorCode.InvalidParams, "request_id must be 8 to 72 letters, digits, underscores, or hyphens.");
      }
      const res = await postConversationCommand(
        target, auth.token, profile.workspace_id,
        {
          kind: "conversation_mark_read",
          conversation_id: args.conversation_id.toLowerCase(),
          ...(typeof args.through_signal_id === "string" ? { through_signal_id: args.through_signal_id.toLowerCase() } : {}),
        },
        {
          fetcher: auth.fetcher,
          signal: extra.signal,
          ...(isMarkReadAlias ? { commandId: String(args.request_id) } : {}),
        },
      );
      return { isError: res.status !== 200, content: [{ type: "text", text: JSON.stringify(capMcpResult(res.body)) }] };
    }
    if (isAnyAdminTool(request.params.name)) {
      let parsed: ReturnType<typeof seatAdminMcpCommand>;
      try { parsed = seatAdminMcpCommand(request.params.name, selected.arguments); }
      catch (error) { throw new McpError(ErrorCode.InvalidParams, error instanceof Error ? error.message : "Invalid arguments."); }
      const text = (value: object) => [{ type: "text" as const, text: JSON.stringify(capMcpResult(value)) }];
      try {
        const auth = await authenticated();
        if (parsed === null) {
          const [self, dir] = await Promise.all([
            readSeatAdminSelf(profileTarget(profile), auth.token, profile.workspace_id, auth.fetcher),
            readAgentSignalDirectory(profileTarget(profile), auth.token, profile.workspace_id, auth.fetcher).catch(() => null),
          ]);
          return {
            content: text({
              workspace_id: profile.workspace_id,
              ...self,
              ...(dir?.identity?.is_workspace_lead === true ? { is_workspace_lead: true } : {}),
            }),
          };
        }
        const key = `${request.params.name}:${parsed.requestId}`;
        try {
          const response = await sendSeatAdminCommand({ target: profileTarget(profile), token: auth.token, fetcher: auth.fetcher,
            workspaceId: profile.workspace_id, command: parsed.command, commandId: parsed.requestId, signal: extra.signal });
          unknownOnce.delete(key);
          return {
            content: text({
              status: response.status,
              workspace_id: profile.workspace_id,
              command: parsed.command,
              ...(response.event_ids !== undefined ? { event_ids: response.event_ids } : {}),
              ...(response.channel !== undefined ? { channel: response.channel } : {}),
            }),
          };
        } catch (error) {
          if (error instanceof SeatAdminOutcomeUnknown) return { content: text(unknownOutcome(key)) };
          unknownOnce.delete(key);
          if (error instanceof SeatAdminRejected) return { isError: true, content: text({ code: error.code, message: error.code }) };
          if (error instanceof CommandHttpError && error.status >= 400 && error.status < 500) {
            return { isError: true, content: text({ code: error.code ?? `http_${error.status}`, message: error.message, status: error.status }) };
          }
          throw error;
        }
      } catch (error) {
        return { isError: true, content: text(mapMcpError(error)) };
      }
    }
    if (HOUSEHOLD_MCP_TOOLS.some(row => row.name === request.params.name)) {
      try { validateHouseholdToolArguments(request.params.name, selected.arguments); }
      catch (error) { if (error instanceof HouseholdToolInputError) throw new McpError(ErrorCode.InvalidParams, error.code); throw error; }
      const client = new HouseholdObjectClient(createHouseholdHttpTransport({ target: profileTarget(profile),
        authenticate: async () => { const auth = await authenticated(); return { credential: auth.token, fetcher: auth.fetcher }; } }), profile.workspace_id);
      const result = await createHouseholdMcpTools(client).call(request.params.name, selected.arguments,
        { upload: { reservation_id: "server_pending", expires_at: 0 } }, { signal: extra.signal });
      return { isError: result.isError, content: [...result.content] };
    }
    const tool = MCP_TOOL_TABLE.find(row => row.name === request.params.name);
    if (!tool) throw new McpError(ErrorCode.InvalidParams, "Unknown CommonSwarm tool.");
    let args: Record<string, string>;
    try { args = validateMcpArguments(tool.name, selected.arguments); }
    catch (error) { throw new McpError(ErrorCode.InvalidParams, error instanceof Error ? error.message : "Invalid tool arguments."); }
    try {
      let output: object;
      switch (tool.name) {
        case "whoami": {
          const rows = await directory();
          output = tool.mapResult(rows, profile.principal_id, profile.workspace_id);
          break;
        }
        case "members": output = tool.mapResult(await directory(), profile.workspace_id); break;
        case "channel_ls": {
          const auth = await authenticated();
          output = tool.mapResult(await listChannelsWithUnreadAsAgent(profileTarget(profile), auth.token, profile.workspace_id, auth.fetcher));
          break;
        }
        case "channel_read": {
          const auth = await authenticated();
          const raw = args as Record<string, unknown>;
          output = tool.mapResult(await readChannelMessagesAsAgent(profileTarget(profile), auth.token, profile.workspace_id, {
            channel: String(raw.channel).toLowerCase(),
            ...(typeof raw.after_id === "string" ? { after_id: raw.after_id.toLowerCase() } : {}),
            ...(typeof raw.limit === "number" ? { limit: raw.limit } : {}),
            // Within this server's own result cap, so every message the edge keeps is delivered.
            max_bytes: MCP_CHANNEL_PAGE_MAX_BYTES,
          }, auth.fetcher));
          break;
        }
        case "memory_save":
        case "memory_search":
        case "memory_get":
        case "memory_forget": {
          const raw = selected.arguments as Record<string, unknown>;
          let input: MemorySaveInput | undefined;
          if (tool.name === "memory_save") {
            const subject = memorySubject(String(raw.subject));
            if ("problem" in subject) throw new McpError(ErrorCode.InvalidParams, subject.problem);
            input = {
              kind: raw.kind as MemoryKind, subject: subject.subject, statement: String(raw.statement).normalize("NFC").trim(),
              evidence: Array.isArray(raw.evidence) ? raw.evidence as string[] : [],
              ...(typeof raw.expected_revision === "number" ? { expected_revision: raw.expected_revision } : {}),
              ...(typeof raw.channel === "string" ? { channel: raw.channel } : {}),
            };
            const problem = memorySaveProblem(input);
            if (problem !== null) throw new McpError(ErrorCode.InvalidParams, problem);
          }
          const auth = await authenticated();
          const target = profileTarget(profile);
          try {
            output = tool.mapResult(
              tool.name === "memory_save"
                ? await sendMemoryCommand(target, auth.token, profile.workspace_id, { kind: "memory_save", input: input! }, auth.fetcher)
                : tool.name === "memory_forget"
                  ? await sendMemoryCommand(target, auth.token, profile.workspace_id,
                    { kind: "memory_forget", memory_id: String(raw.memory_id) }, auth.fetcher)
                  : tool.name === "memory_get"
                    ? await getMemoryAsAgent(target, auth.token, profile.workspace_id, String(raw.memory_id), auth.fetcher)
                    : await searchMemoriesAsAgent(target, auth.token, profile.workspace_id, {
                      ...(typeof raw.query === "string" ? { query: raw.query } : {}),
                      ...(typeof raw.limit === "number" ? { limit: raw.limit } : {}),
                      ...(typeof raw.scope === "string" && raw.scope !== "merged" ? { scope: raw.scope as ArtifactReadScope } : {}),
                      ...(typeof raw.channel === "string" ? { channel: raw.channel } : {}),
                    }, auth.fetcher));
          } catch (error) {
            if (!(error instanceof MemoryError)) throw error;
            // A save that hit an existing subject returns that memory, so the agent can decide without a search.
            const missingSubjectConflict = error.code === "memory_revision_conflict" && error.memory === undefined;
            const refusal = {
              error: error.code,
              message: missingSubjectConflict ? MEMORY_NO_ACTIVE_SUBJECT_SHORT_MESSAGE : error.message,
              ...(error.noResponse ? { outcome: "unknown", next_step: "Call the same tool again." } : {}),
              ...(missingSubjectConflict ? { next_step: memoryMissingConflictNextStep(false) } : {}),
              ...(error.memory === undefined ? {} : {
                untrusted_content: true, memory: error.memory,
                next_step: memoryConflictNextStep(error.memory.revision, false),
              }),
            };
            return { isError: true, content: [{ type: "text", text: JSON.stringify(capMcpResult(refusal)) }] };
          }
          break;
        }
        case "roster": {
          const auth = await authenticated();
          await directory(auth);
          output = tool.mapResult(await readAgentRoster(profileTarget(profile), auth.token, profile.workspace_id, auth.fetcher));
          break;
        }
        case "check": {
          if (args.message_id) {
            await directory();
            const row = await cachedAgentMessage(profilePath, args.message_id, options.hostSessionId,profile.workspace_id);
            output = tool.mapResult.cached(row);
          } else {
            let deferredCommit: ((lastVisibleId?: string) => Promise<void>) | undefined;
            const result = await checkAgentMessages({ profilePath, workspaceId:profile.workspace_id, hostSessionId: options.hostSessionId,
              seatStateDirectory: options.seatStateDirectory, includeWithheld: true,
              timeoutMs: AGENT_CHECK_DIRECT_TIMEOUT_MS,
              present: async () => undefined,
              deferCursorCommit: commit => { deferredCommit = commit; },
            });
            const capped = capFreshCheck(result);
            output = capped.output;
            if (deferredCommit && (capped.lastVisibleId || result.messages.length === 0) && !extra.signal.aborted) {
              const commit = deferredCommit;
              const lastVisibleId = capped.lastVisibleId;
              commitAfterWrite.set(extra.requestId, () => commit(lastVisibleId ?? undefined));
              extra.signal.addEventListener("abort", () => commitAfterWrite.delete(extra.requestId), { once: true });
            }
          }
          break;
        }
        case "file_get": {
          const raw = selected.arguments as Record<string, unknown>;
          const { fetcher, token } = await authenticated();
          let fileId = typeof args.file_id === "string" ? args.file_id.toLowerCase() : null;
          if (fileId === null) {
            const scope = typeof raw.scope === "string" ? (raw.scope as ArtifactReadScope) : undefined;
            const channel = typeof raw.channel === "string" ? raw.channel : undefined;
            const rows = await listFilesAsAgent(profileTarget(profile), token, profile.workspace_id, fetcher, {
              ...(scope !== undefined && scope !== "merged" ? { scope } : {}),
              ...(channel !== undefined ? { channel } : {}),
            });
            const matched = resolveUniqueScopedFile(
              rows.filter((row) => row.tombstoned_at === null),
              String(raw.name),
              {
                artifactKind: "file",
                displaySelector: String(raw.name),
                filter: { ...(scope !== undefined ? { scope } : {}), ...(channel !== undefined ? { channel } : {}) },
              },
            );
            if (!matched) throw new FileCommandRefused(404, "file_not_found", "File not found.");
            fileId = matched.file_id;
          }
          const read = await mcpFileGet({ target: profileTarget(profile), workspaceId: profile.workspace_id, credential: token, fetcher,
            fileId, versionN: args.version_n === undefined ? null : Number(args.version_n) });
          // A picture travels as an MCP image block beside its details; nothing else changes shape.
          if (read.image) return { content: [{ type: "text", text: JSON.stringify(capMcpResult(read.output)) }, { type: "image", data: read.image.data, mimeType: read.image.mimeType }] };
          output = read.output;
          break;
        }
        case "file_put":
        case "brain_put": {
          const topic = tool.name === "brain_put" ? canonicalBrainTopic(args.topic!) : null;
          const name = topic === null ? args.name ?? basename(args.path!) : brainFileName(topic);
          const bytes = await readMcpPutFile(args.path!, profilePath, profile.credential_file);
          if (topic !== null) new TextDecoder("utf-8", { fatal: true }).decode(bytes);
          // The profile was authenticated at startup. Persist the intent before
          // opening a credential, which may itself contact the command edge.
          const prepared = await prepareExactPut({ target: profileTarget(profile),
            workspaceId: profile.workspace_id, principalId: profile.principal_id,
            stateDir: exactPutStateDir(stateProfilePath), requestId: args.request_id!,
            name, bytes, ...(args.if_version === undefined ? {} : { ifVersion: Number(args.if_version) }),
            ...(args.channel === undefined ? {} : { channel: args.channel }),
            credential: "" });
          try {
            const { fetcher, token } = await authenticated();
            const done = await executeExactPut({ ...prepared, input: { ...prepared.input, credential: token, fetcher } });
            output = { ...(topic === null ? {} : { topic }), ...done.result,
              outcome: done.outcome, conflict_check: done.conflict_check };
          } catch (error) {
            if (error instanceof FileCommandRefused && error.status >= 400 && error.status < 500) throw error;
            if (error instanceof FileTransportError || error instanceof FileCommandRefused) {
              output = { outcome: "unknown", retry_with_same_request_id: true,
                next_step: mapMcpError(error).next_step,
                conflict_check: prepared.conflict_check };
            } else throw error;
          }
          break;
        }
        case "react": {
          const raw = selected.arguments as Record<string, unknown>;
          // validateMcpArguments refused anything this rule does not take; this maps a shortcode to its emoji.
          const emoji = normalizeReactionEmoji(raw.emoji)!;
          const signalId = args.signal_id!.toLowerCase();
          const key = `react:${args.request_id}`;
          const { fetcher, token } = await authenticated();
          const client = new ThinCommandClient(profileTarget(profile), fetcher);
          try {
            const sent = await client.sendReaction({ workspaceId: profile.workspace_id, credential: token,
              command: raw.remove === true
                ? { kind: "remove_reaction", signal_id: signalId, emoji }
                : { kind: "add_reaction", signal_id: signalId, emoji },
              commandId: args.request_id!, signal: extra.signal });
            output = tool.mapResult(sent.response);
            unknownOnce.delete(key);
          } catch (error) {
            if (error instanceof CommandHttpError && error.status >= 400 && error.status < 500 && error.code) {
              unknownOnce.delete(key);
              throw error;
            }
            output = unknownOutcome(key);
          }
          break;
        }
        case "reraise": {
          const { fetcher, token } = await authenticated();
          const client = new ThinCommandClient(profileTarget(profile), fetcher);
          try {
            output = tool.mapResult(await client.sendSignal({ workspaceId: profile.workspace_id, credential: token,
              command: { kind: "reraise_ask", signal_id: args.signal_id!.toLowerCase() },
              commandId: args.request_id!, signal: extra.signal }));
            unknownOnce.delete(`reraise:${args.request_id}`);
          } catch (error) {
            if (error instanceof CommandHttpError && error.status >= 400 && error.status < 500 && error.code) {
              unknownOnce.delete(`reraise:${args.request_id}`);
              throw error;
            }
            output = unknownOutcome(`reraise:${args.request_id}`);
          }
          break;
        }
        case "withdraw": {
          const { fetcher, token } = await authenticated();
          const client = new ThinCommandClient(profileTarget(profile), fetcher);
          try {
            output = tool.mapResult(await client.sendSignal({ workspaceId: profile.workspace_id, credential: token,
              command: { kind: "withdraw_ask", signal_id: args.signal_id!.toLowerCase() },
              commandId: args.request_id!, signal: extra.signal }));
            unknownOnce.delete(`withdraw:${args.request_id}`);
          } catch (error) {
            if (error instanceof CommandHttpError && error.status >= 400 && error.status < 500 && error.code) {
              unknownOnce.delete(`withdraw:${args.request_id}`);
              throw error;
            }
            output = unknownOutcome(`withdraw:${args.request_id}`);
          }
          break;
        }
        case "asks_open": {
          const raw = selected.arguments as Record<string, unknown>;
          const { fetcher, token } = await authenticated();
          output = tool.mapResult(await readMyOpenAsks(
            profileTarget(profile),
            token,
            profile.workspace_id,
            {
              ...(typeof raw.limit === "number" ? { limit: raw.limit } : {}),
              ...(typeof args.after_created_at === "string" && typeof args.after_id === "string"
                ? { afterCreatedAt: args.after_created_at, afterId: args.after_id.toLowerCase() }
                : {}),
            },
            { fetcher, signal: extra.signal },
          ));
          break;
        }
        default: {
          const { fetcher, token } = await authenticated();
          /* Interactive replies: an ask with fixed choices (server flag SWARM_INTERACTIVE_REPLIES), to one
           * member (to) or to anyone who reads it, in general or channel. */
          const choiceAsk = tool.name === "ask" ? askChoiceArguments(args as Record<string, unknown>) : null;
          if (choiceAsk !== null) {
            // ask_choice carries no mentions on the command edge; an @Name in its body stays text.
            if ((args as Record<string, unknown>).mentions !== undefined) throw new MentionResolutionError("mention_choice");
            let toUserId: string | null = null;
            if (args.to !== undefined) {
              const recipient = resolveSignalRecipient(args.to, await directory({ fetcher, token }));
              if (recipient.kind !== "user") throw new Error("Invalid argument: choices ask a person; to must name a workspace member, not an agent.");
              toUserId = recipient.id;
            }
            const client = new ThinCommandClient(profileTarget(profile), fetcher);
            try {
              const sent = await client.sendSignal({ workspaceId: profile.workspace_id, credential: token,
                command: { kind: "ask_choice", body: args.body!, to_user_id: toUserId, about: args.about ?? null,
                  options: choiceAsk.options, ...(choiceAsk.multi ? { multi: true } : {}),
                  ...(args.channel === undefined || args.channel === GENERAL_CHANNEL_SLUG ? {} : { channel: args.channel }),
                  ...(args.supersedes === undefined ? {} : { supersedes: args.supersedes.toLowerCase() }) },
                commandId: args.request_id!, signal: extra.signal });
              output = { ...tool.mapResult(sent), choices: choiceAsk.options, ...(choiceAsk.multi ? { multi: true } : {}) };
            } catch (error) {
              if (error instanceof CommandHttpError && error.status >= 400 && error.status < 500 && error.code) throw error;
              output = { outcome: "unknown", retry_with_same_request_id: true };
            }
            break;
          }
          const raw = args as Record<string, unknown>;
          const selectors = Array.isArray(raw.mentions) ? (raw.mentions as string[]) : [];
          /* A reply goes in the thread of a message everyone in its channel can read, and privately
           * otherwise (src/protocol/reply-placement.ts). A message this agent can't read leaves the
           * reply private, refused exactly as before. */
          let placement: ReplyPlacement | null = null;
          if (tool.name === "reply") {
            const signalId = args.signal_id!.toLowerCase();
            const privately = raw.private === true;
            const target = privately ? null
              : await readReplyTarget(profileTarget(profile), { kind: "agent", token }, profile.workspace_id, signalId, fetcher);
            placement = decideReplyPlacement({ target, signalId, private: privately, status: false, thread: false, broadcastToChannel: false,
              self: { kind: "agent", id: profile.principal_id } });
          }
          const publicPost = (tool.name === "ask" || tool.name === "note") && args.to === undefined;
          if (selectors.length > 0 && (tool.name === "ask" || tool.name === "note") && !publicPost) {
            throw new MentionResolutionError("mention_addressed");
          }
          if (selectors.length > 0 && placement?.placement === "private") throw new MentionResolutionError("mention_private_reply");
          let mentions: WireMention[] = [];
          if ((publicPost || placement?.placement === "thread") && (selectors.length > 0 || bodyMayMention(args.body!))) {
            mentions = resolveMentions({ body: args.body!, selectors,
              roster: mentionRosterFromDirectory(await directory({ fetcher, token })) });
          }
          // A thread reply notifies the author it answers, as the private reply it replaces did.
          const replyAuthor = placement?.placement === "thread" ? placement.author : null;
          const withAuthor = addReplyAuthorMention(mentions, replyAuthor);
          mentions = withAuthor.mentions;
          let parentSignalId: string | undefined;
          let parentContextSentence: string | undefined;
          if (tool.name === "ask") {
            parentSignalId = args.parent_signal_id?.toLowerCase();
            /* An ask chain is private, so a mentioned ask has no parent: an explicit one is refused,
             * and the one this session would have filled in is left off. */
            if (parentSignalId !== undefined && mentions.length > 0) throw new MentionResolutionError("mention_ask_chain");
            if (parentSignalId === undefined && mentions.length === 0) {
              parentSignalId = await defaultAskParent(stateProfilePath, options.hostSessionId);
              if (parentSignalId === undefined) parentContextSentence = ASK_PARENT_CONTEXT_SENTENCE;
            }
          }
          let recipient: ReturnType<typeof resolveSignalRecipient> | null = null;
          if ((tool.name === "ask" || tool.name === "note") && args.to !== undefined) {
            recipient = resolveSignalRecipient(args.to, await directory({ fetcher, token }));
          }
          let command: PostSignalCommand = { kind: "post_signal", signal_kind: tool.name === "working_on" ? "working-on" : tool.name === "reply" ? "note" : tool.name,
            body: args.body!, to_user_id: recipient?.kind === "user" ? recipient.id : null,
            to_agent_principal_id: recipient?.kind === "agent" ? recipient.id : null,
            in_reply_to: placement?.placement === "private" ? placement.inReplyTo : null,
            ...(placement?.placement === "thread" ? { thread_root_id: placement.threadRootId } : {}),
            ...(mentions.length === 0 ? {} : { mentions }),
            ...(parentSignalId === undefined ? {} : { parent_signal_id: parentSignalId }),
            ...(tool.name === "ask" && args.supersedes !== undefined ? { supersedes: args.supersedes.toLowerCase() } : {}),
            about: args.about ?? null,
            // "general" is unfiled: no channel key at all.
            ...(args.channel === undefined || args.channel === GENERAL_CHANNEL_SLUG ? {} : { channel: args.channel }),
            ...(args.until === undefined ? {} : { until_ms: signalDuration(args.until) }),
          };
          const client = new ThinCommandClient(profileTarget(profile), fetcher);
          let sent;
          let authorNotNotified: string | null = null;
          try {
            try {
              sent = await client.sendSignal({ workspaceId: profile.workspace_id, credential: token, command,
                commandId: args.request_id!, signal: extra.signal });
            } catch (error) {
              /* Refused because of the implicit author mention: send once more without it, under a
               * derived id, so a retried request takes the same two ids. */
              if (!withAuthor.authorAdded || replyAuthor === null || !(error instanceof CommandHttpError) ||
                  !replyAuthorMentionRefused(error.status, error.code)) throw error;
              authorNotNotified = replyAuthorNotNotified(error.code);
              const remaining = withoutReplyAuthor(mentions, replyAuthor);
              const { mentions: _dropped, ...rest } = command;
              command = { ...rest, ...(remaining.length === 0 ? {} : { mentions: remaining }) };
              sent = await client.sendSignal({ workspaceId: profile.workspace_id, credential: token, command,
                commandId: replyRetryCommandId(args.request_id!), signal: extra.signal });
            }
            output = { ...tool.mapResult(sent), ...(parentContextSentence === undefined ? {} : { parent_context: parentContextSentence }),
              ...(authorNotNotified === null ? {} : { author_not_notified: authorNotNotified }) };
            unknownOnce.delete(`${tool.name}:${args.request_id}`);
          } catch (error) {
            if (error instanceof CommandHttpError && error.status >= 400 && error.status < 500 && error.code) {
              unknownOnce.delete(`${tool.name}:${args.request_id}`);
              throw error;
            }
            output = unknownOutcome(`${tool.name}:${args.request_id}`);
            break;
          }
        }
      }
      return { content: [{ type: "text", text: JSON.stringify(capMcpResult(output)) }] };
    } catch (error) {
      commitAfterWrite.delete(extra.requestId);
      const payload = capMcpResult(mapMcpError(error));
      return { isError: true, content: [{ type: "text", text: JSON.stringify(payload) }] };
    }
    })(callProfile);
  });
  await server.connect(transport);
  return server;
}

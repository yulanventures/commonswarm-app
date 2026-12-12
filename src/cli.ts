#!/usr/bin/env node
import { AgentQuarantine, withheldSignal, type WithheldSignal } from "./cloud/agent-quarantine.js";
import {bindSessionProof} from './cloud/session-proof.js';
import {
  addReplyAuthorMention, bodyMayMention, replyAuthorMentionRefused, replyAuthorNotNotified, resolveMentions, withoutReplyAuthor,
  type WireMention,
} from "./protocol/mention-address.js";
import {
  decideReplyPlacement, replyFlagProblem, replyNeedsTarget, ReplyPlacementError, replyTargetAuthor, replyTargetIsPublic,
  REPLY_BROADCAST_NEEDS_THREAD, type ReplyAuthor, type ReplyPlacement,
} from "./protocol/reply-placement.js";
import {agentWorkspaces} from './cloud/agent-workspaces.js';

import { HOUSEHOLD_DEFINITION_TOOLS, HOUSEHOLD_TOOLS, HOUSEHOLD_TOOL_REGISTRY, type Schema } from "./protocol/household-tool-registry.js";
import { householdRefusalNextStep } from "./protocol/household-next-steps.js";
import { HouseholdObjectClient, type HouseholdClientResult } from "./cloud/household-objects.js";
import {
  checkedToolArguments, fileText, mentionCount, oneSource, renderTodoList, renderTodoQueue, renderTodoRead, renderTodoWrite,
  resolveTodoParty, todoBaseVersion, todoCommentBody, todoDecisionNote, todoDue, todoFailureText, todoIdArgument, todoLimit, todoNames,
  todoNextAction, todoNotes, todoOffset, todoSection, todoStart, todoTitle, TODO_STATE_VERBS,
  type TodoNames, type TodoRosterEntry, type TodoStateVerb,
} from "./cloud/todo-cli.js";
import type { Party } from "./protocol/household-todos.js";
import { callHouseholdHumanCommand, createHouseholdHttpTransport, LOCAL_HOUSEHOLD_SEAT, ServerError } from "./cloud/household-http.js";
import { decodeHouseholdTodoDecideResponse } from "./cloud/household-todos.js";
import { randomUUID } from "node:crypto";
import { NO_LISTENER_STATUS, NO_LISTENER_STATUS_SENTENCE } from "./listener/main-routing.js";
import { signalDuration } from "./cloud/signal-duration.js";
import { choiceOptions, markRecommended, parseChoiceOptionFlag, type ChoiceOption } from "./cloud/choices.js";
import { CLI_BUILD_VERSION } from "./cloud/client-build.js";
import { formatUpdateResult, runSelfUpdate } from "./cli-update.js";
import { pendingAccessAge, readPendingAccessOptional, type PendingAgentAccess } from "./cloud/pending-access.js";
import {
  AGENT_PRESENCE_LABELS,
  classifyAgentPresence,
  type AgentPresenceRow,
  type ClassifiedAgentPresence,
} from "./cloud/agent-presence.js";
import { SIGNAL_BODY_MAX, SIGNAL_ABOUT_MAX } from "./cloud/signal-limits.js";
export { SIGNAL_BODY_MAX } from "./cloud/signal-limits.js";
import { recordDispatch } from "./dispatch-trace.js";
import {
  buildCliErrorEnvelope,
  buildConversationReadNext,
  buildOnboardingErrorEnvelope,
  classifyCliError,
  ConversationReadRefusedError,
  decodeOpaqueCursor,
  encodeOpaqueCursor,
  InvalidCursorError,
  latestMessageCursor,
  scrubCliSecrets,
  summarizeWhoamiChannelsFallback,
  summarizeWhoamiConversations,
  unavailableWhoamiConversations,
  type CliErrorContext,
} from "./cli/ax.js";
import { isBlobBody, RECEIVE_MODES, RECEIVE_PROVIDERS } from "./cloud/agent-onboarding-contract.js";
import { AgentSetupError, listAgentProfiles, privatePath, readAgentProfile, readProfileCredential, openProfileCredential, profileTarget, selectAgentWorkspace, agentWorkspaceStatePath, profileSessionContext } from "./cloud/agent-profile.js";
import { readReceiveBinding, receiveStatus, WAKE_TRANSPORTS } from "./cloud/agent-receive.js";
import { verifiedLiveSessionContexts } from "./cloud/live-session-context.js";
import {
  ONBOARDING_BOOLEAN_FLAGS,
  ONBOARDING_VALUE_FLAGS,
  CHECK_FLAGS,
  CHECK_HOOK_REFUSED_FLAGS,
  CHECK_MESSAGE_REFUSED_FLAGS,
  RECEIVE_COMMON_FLAGS,
  RUN_SETUP_IMPORT_1_ACCEPTED_FLAGS,
  RUN_SETUP_VERSION_1_ACCEPTED_FLAGS,
  RUN_SETUP_GUIDE_1_ACCEPTED_FLAGS,
  RUN_RECEIVE_CONFIGURE_1_ACCEPTED_FLAGS,
  RUN_RECEIVE_CONFIRM_1_ACCEPTED_FLAGS,
  RUN_RECEIVE_SERVE_1_ACCEPTED_FLAGS,
  RUN_RESUME_SNAPSHOT_1_ACCEPTED_FLAGS,
  onboardingUsage,
  runCheckHook,
  runCheckMessage,
  runCheckMessages,
  runReceiveConfigure,
  runReceiveConfirm,
  runReceiveIdle,
  runReceiveRegisterSocket,
  runReceiveServe,
  runReceiveStatus,
  runReceiveTest,
  runResumeSnapshot,
  runSetupGuide,
  runSetupImport,
  runSetupVersion,
  writeOnboardingOutput,
} from "./onboarding-cli.js";
import {
  executeCheckCiCli,
  executeCheckOpenCli,
  executeCheckStampCli,
  executeCheckStatusCli,
} from "./cli/review-checks.js";
import { ReviewCheckError } from "./cloud/review-checks.js";
import { GithubCiError } from "./cloud/github-ci-stamps.js";
import { spawnSync } from "node:child_process";
import {
  findProfileReceiveBinding,
  formatWakeRouteLine,
  NativeWakeBridge,
  wakeSignalReader,
  resolveAuthorizedWakeBinding,
  wakeRouteForBinding,
  type NativeWakeRoute,
} from "./cloud/native-wake.js";
import type { ClaudePeerAuthProbeOptions } from "./cloud/claude-peer-auth.js";
import { CodexQueueAdapter } from "./cloud/native-wake-codex.js";
import { ClaudeSocketAdapter } from "./cloud/native-wake-claude.js";
import {
  ClaudeSettingsIoError,
  claudeSettingsIoTarget,
  readClaudeSettingsFile,
  transactClaudeSettingsFile,
  type ReadClaudeSettingsOptions,
} from "./host/claude-settings-io.js";
import { closeSync, constants as fsConstants, createReadStream, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { open, realpath, unlink } from "node:fs/promises";
import { homedir, hostname } from "node:os";
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import { createInterface } from "node:readline/promises";
import type { Command } from "./protocol/index.js";
import { FILE_VERSION_PRECONDITION_FAILED } from "./protocol/index.js";
import {
  login,
  loginProviderLabel,
  LOGIN_PROVIDERS,
  logout,
  logoutMessage,
  HumanSessionError,
  refreshedCredential,
  humanSessionFetch,
  type LoginProvider,
  type RefreshedCredential,
} from "./cloud/auth.js";
import {
  assertAgentToken,
  assertCapabilityToken,
  assertHumanCapabilityCredential,
  assertInvitationToken,
  assertWorkspaceName,
  CAPABILITY_MAX_TTL_MS,
  CAPABILITY_MIN_TTL_MS,
  CommandHttpError,
  CommandTransportError,
  newCommandId,
  ThinCommandClient,
  createAgentPrincipalCommand,
  type CommandResult,
  type ConnectCommandResult,
  type ChannelCommand,
  type PostSignalCommand,
  type ReraiseAskCommand,
  type AskChoiceCommand,
  type SignalWriteCommand,
  type PostSignalResult,
  type SignalKind,
  type SignalRecord,
  type StreamRoute,
} from "./cloud/command-client.js";
import { normalizeReactionEmoji, SIGNAL_REACTION_EMOJI_RULE } from "./protocol/signal-reactions.js";
import { classifyRosterSeatStatus, classifySeatStatus } from "./protocol/seat-status.js";
import {
  isReplyStatus,
  REPLY_STATUSES,
  type ReplyStatus,
} from "./cloud/reply-status.js";
import {
  ChannelListError,
  channelSelectorProblem,
  CHANNEL_PURPOSE_MAX,
  channelSlugProblem,
  GENERAL_CHANNEL_SLUG,
  isGeneralChannel,
  findChannelBySlug,
  CHANNEL_PAGE_MAX_BYTES,
  listChannelsWithUnreadAsAgent,
  readChannelMessagesAsAgent,
  listChannelsAsHuman,
  normalizeChannelSlug,
  renderChannelList,
  unknownChannelMessage,
  channelLeadCommand,
  resolveChannelLeadAgent,
  type ChannelLeadMode,
  type ChannelRow,
} from "./cloud/channels.js";
import {
  readSystemAlerts,
  resolveSystemAlertCommand,
} from "./cloud/system-alerts.js";
import {
  CONVERSATION_INVITE_MAX,
  CONVERSATION_MEMBER_MAX,
  channelConversationCommand,
  channelConversationCommands,
  classifyConversationMemberSelector,
  dedupeConversationMembers,
  findChannelConversation,
  listConversations,
  postConversationCommand,
  readConversationHistory,
  type ConversationMemberRef,
  type ConversationSummaryWire,
} from "./cloud/conversations.js";
import { runWaitCli, WaitCommandError } from "./cli/wait.js";
import {
  getMemoryAsAgent,
  MEMORY_KINDS,
  MEMORY_QUERY_MAX,
  MemoryError,
  memorySaveProblem,
  memorySubject,
  searchMemoriesAsAgent,
  sendMemoryCommand,
  type MemoryKind,
  type MemoryRecord,
} from "./cloud/memory.js";
import {
  CLIENT_PROTOCOL_VERSION,
  cloudTarget,
  type CloudTarget,
} from "./cloud/config.js";
import {
  allowedExtensionList,
  AmbiguousArtifactScopeError,
  attachmentStageCreate,
  contentTypeForName,
  FILE_CONTENT_WARNING,
  FILE_MAX_VERSION_BYTES,
  FileCommandRefused,
  fileDownloadUrl,
  fileRestore,
  fileTombstone,
  fileVersionCommit,
  fileVersionCreate,
  formatArtifactScopeTag,
  getObject,
  listFilesAsAgent,
  listFilesAsHuman,
  normalizeScopeProvenance,
  onceRetried,
  putObject,
  resolveUniqueScopedFile,
  FileTransportError,
  downloadFileGrantBytes,
  sha256Hex,
  writeDestination,
  type ArtifactScopeFilter,
  type FileListRow,
  type FileVersionCommitResult,
} from "./cloud/files.js";
import { parseOptionalChannelTarget } from "./protocol/channel-scope.js";
import {
  brainEndOfTaskNudge,
  brainFileName,
  brainRowsFromFiles,
  brainTopicSnapshots,
  brainVersionCounts,
  canonicalBrainTopic,
  parseBrainTopicSelector,
  type BrainTopicRow,
} from "./cloud/brain.js";
import { listBrainRowsAsAgent } from "./cloud/brain-agent.js";
import { FeedbackRefusedError, submitFeedback } from "./cloud/feedback.js";
import {
  discoverCloudTarget,
  DEFAULT_SITE_ORIGIN,
  clearCurrentTarget,
  currentTargetSummary,
  readCurrentTarget,
  resolveCloudTarget,
  writeCurrentTarget,
} from "./cloud/current-target.js";
import { seedDogfood } from "./cloud/seed.js";
import { withAgentDeadline } from "./cloud/agent-check.js";
import { SignalTransportError } from "./cloud/signals.js";
import {
  agentCredentialStore,
  credentialLineageKey,
} from "./cloud/agent-credential.js";
import {
  agentCredentialArtifact, mintedExpiry,
  parseAgentCredentialInput,
  type AgentCredentialInput,
} from "./cloud/agent-credential-input.js";
import {
  AgentCredentialSession,
  describeMintRenewal,
  RENEWAL_HORIZON_DEFAULT_MS,
  RENEWAL_HORIZON_MAX_MS,
  RENEWAL_MAX_SUCCESSORS_DEFAULT,
  RENEWAL_UPGRADE_LISTENER_ACTION,
  RenewalReauthorisationRequired,
  RenewalCredentialCheckError,
  RenewalRevoked,
  RenewalSuspended,
} from "./cloud/renewal.js";
import {
  agentSignalPendingStore,
  credentialStore, defaultCredentialStateDirectory,
  readSecureJsonFile,
  pidStartMs,
  type CredentialStore,
} from "./cloud/storage.js";
import {
  sendCapabilityWithPending,
  sendConnectWithPending,
  sendSignalWithPending,
} from "./cloud/pending-command.js";
import {
  acceptInviteLink,
  cloudAcceptOperations,
  originPin,
  type AcceptProgress,
  type AcceptSession,
  writeAcceptProgress,
} from "./cloud/accept-link.js";
import {
  cloudTarget as inviteCloudTarget,
} from "./cloud/config.js";
import {
  decodeInviteLink,
  encodeInviteLink,
  parseAcceptPositional,
  sanitizeDisplayLabel,
  type InviteLinkPayload,
} from "./cloud/invite-link.js";
import {
  capabilitySiteOrigin,
  capabilityTimestamp,
  capabilityUrl,
  CAPABILITY_ALLOWED_HOSTS,
  CAPABILITY_DISCLOSURE,
  CAPABILITY_SITE_ORIGIN,
  renderCapabilityMint,
  renderCapabilityRevoke,
} from "./cloud/capability-link.js";
import {
  archiveKnownGaps,
  clearWorkspaceDefault,
  cloudWorkspaceDirectory,
  DEFAULT_MEMBERSHIP_REVOKED,
  agentPresenceFromMembersPayload,
  renderStatus,
  renderWorkspaces,
  readWorkspaceAgentPresence,
  readWorkspaceAgentWakePath,
  resolveWorkspace,
  resolveWorkspaceSelector,
  selectWorkspace,
  updateWorkspaceDefaultAfterClose,
  WorkspaceAmbiguousNameError,
  WorkspaceCliError,
  WorkspaceResolutionError,
  WorkspaceUnavailableError,
  relativeAge,
  resolveWorkspaceMember,
  workspaceOverride,
  writeWorkspaceDefault,
  type WorkspaceDirectory,
  type WorkspaceAgentPresenceRead,
  type WorkspaceStatus,
  type WorkspaceSummary,
  type WorkspaceWarning,
} from "./cloud/workspaces.js";
import {
  describeRenewalGrant,
  readRenewalGrants,
} from "./cloud/renewal-grants.js";
import {
  ASK_WAIT_TIMEOUT_MESSAGE,
  askCreateFailureMessage,
  askReplyReadFailureMessage,
  askWaitJsonPayload,
  followStopFrame,
  formatFollowFrame,
  CONFIRMED_CREDENTIAL_LOSS_CODES,
  COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODES,
  ListenerCredentialStateMismatchError,
  isFollowCredentialFailure,
  isRestartableReadError,
  parseWaitSeconds,
  pollForSignals,
  postSignalTargets,
  readAgentSignalPage,
  readDirectedInboxSince,
  type SignalCursor,
  SINCE_OFFSET_GUIDANCE,
  readAgentRoster,
  readAgentSignalDirectory,
  readMyOpenAsks,
  readReplyTarget,
  type MyOpenAsksPage,
  mentionRosterFromDirectory,
  readSignals,
  renderSignalStatus,
  renderSignals,
  resolveRefusalToleranceMs,
  resolveSignalRecipient,
  runInboxFollow,
  settleSignalAuthorLabels,
  settleSignalStatus,
  signalReachesAgent,
  SIGNAL_READ_TIMEOUT_MS,
  SignalReadTimeoutError,
  signalReadJsonPayload,
  waitDeadlineMs,
  type SignalAuthorLabels,
  type SignalCredential,
  type SignalDirectory,
  type ResolvedSignalRecipient,
  followErrorEnvelope,
  followHttpDetails,
} from "./cloud/signals.js";
import {
  SIGNAL_ATTACHMENT_MAX,
  type SignalAttachmentRef,
  type StagedSignalAttachmentRef,
} from "./cloud/attachments.js";
import {
  acquireArrivalWatchSeatLocksReplacing,
  arrivalHostId,
  arrivalNotification,
  arrivalWatchLockHeld,
  arrivalWatchLockPath,
  legacyArrivalWatchLockPath,
  arrivalWatchLockIdentity,
  createArrivalRetryNoticePolicy,
  fileArrivalCursorStore,
  formatArrivalNotification,
  formatArrivalRetryNotice,
  holdArrivalWatchStartGate,
  notifyReplacedSentence,
  readArrivalWatchTakeover,
  ARRIVAL_RETRY_NOTICE_THRESHOLD_MS,
  EXIT_NOTIFY_ORPHANED,
  NOTIFY_FLAG,
  NOTIFY_SIGNAL_EXIT_CODES,
  notifyRefusalRestartCommand,
  notifyRestartCommand,
  notifySignalStopSentence,
  type NotifyRestartOptions,
  NotifyStdoutClosedError,
  releaseArrivalWatchSeatLocks,
  runArrivalWatch,
  writeArrivalMonitorLine,
} from "./cloud/arrival-watch.js";
import { systemStdoutConsumer } from "./stdout-consumer.js";
import { readAgentWakeLease, sendWakeLeaseCommand, startWakeLeaseRenewal, WakeLeaseLostError, WakeLeaseReadError, WakeLeaseTransientError, type AgentWakeLease } from "./cloud/wake-lease.js";
import { WAKE_LEASE_STALE_LABEL, sanitizeWakeHostLabel } from "./cloud/wake-lease-constants.js";
const LISTENER_STOP_WAIT_TIMEOUT_MS = 30_000;
import {
  IDLE_POLL_DEFAULT_MS,
  idlePollHelpSentence,
  idlePollStatusSentence,
  parseIdlePollIntervalMs,
} from "./cloud/idle-poll.js";
import {
  renderSignalReceiptReport,
  signalReceiptJsonPayload,
} from "./cloud/receipts.js";
import {
  DeliveryReceiptReadError,
  readAgentDeliveryReceipts,
} from "./cloud/delivery-receipts.js";
import { ASK_PARENT_CLI_SENTENCE, defaultAskParent } from "./cloud/ask-chain-context.js";
import { isAskChainRefusalCode, printableAskRefusalMessage } from "./cloud/ask-chain-constants.js";
import {
  DELIVERY_HANDLED_OUTCOMES,
  H0_SEAT_CLAIM_REFUSED_CODE,
  DELIVERY_SESSION_PROOF_CODES,
  H0_SEAT_LISTENER_STOP_SENTENCE,
} from "./cloud/delivery.js";
import {
  renderedBroadcastIds,
  reportRenderedBroadcasts,
} from "./cloud/agent-signal-receipts.js";
import { observeSurfacedDeliveries, surfacedDeliveryIds } from "./cloud/delivery-observation.js";
import {
  compareSemVer,
  type ProviderVersionNotice,
} from "./host/version.js";
import {
  AgentActivityEndpointTransport,
  BRAIN_DIGEST_RENDER_LIMIT,
  FileBrainDigestStore,
  FileHookSurfaceStore,
  FileListenerEffectStore,
  FilePendingMainQueue,
  HOOK_BRAIN_SESSION_MAX_RESPONSE_BYTES,
  HOOK_BRAIN_SESSION_TIMEOUT_MS,
  ListenerStartupError,
  ListenerActivityController,
  previewBrainDigestSnapshots,
  renderBrainDigestSummary,
  runListenerHookBrainSession,
  type BrainDigestMemoryCounts,
  type BrainDigestPreview,
  effectiveListenerStatus,
  uncleanListenerStatus,
  listenerPaths,
  defaultListenerStateDirectory,
  discoverListenerHookPrincipalIds,
  discoverListenerHookScopes,
  type ListenerHookScope,
  listenerSenderProvenance,
  openListenerDeliveryJournal,
  runListenerRuntime,
  runListenerSupervisor,
  spawnDetachedListener,
  stopListener,
  queryListenerControl,
  readListenerStatusIfPresent,
  checkLocalSeatWakeHealth,
  writeAttendedCanaryStatus,
  type AttendedCanaryPersistedState,
  type CheckLocalSeatWakeHealthOptions,
  waitForListenerReady,
  LISTENER_PROMPT_TIMEOUT_MS,
  ListenerRenewalUnavailableError,
  listenerRestartCommand,
  readListenerCredentialState,
  runListenerHookCheck, HOOK_CHECK_TIMEOUT_MS, hookProcessDeadlineDelayMs,
  runListenerHookStatus, messageStatusHookInput, setListenerMessageStatusOptIn,
  renderListenerAttendanceCanary,
  renderAttendedAttendanceCanary,
  runAttendedAttendanceCanary,
  runListenerAttendanceCanary,
  writeListenerCredentialState,
  LISTENER_DELIVERY_FAILING_THRESHOLD,
  LISTENER_RUNNING_STATES,
  ListenerCapabilityError,
  LISTENER_THROUGHPUT_LAPSE_RATIO,
  LISTENER_ROUTE_MODES,
  listenerRouteUsage,
  listenerRouteRefusedSentence,
  listenerDeferOverRefusedSentence,
  listenerLegacyRouteSentence,
  listenerUnattendedRefusedMessage,
  listenerAttendanceRemediesSentence,
  listenerAttendingSurfaces,
  listenerAttendingSentence,
  LISTENER_NONE_ATTENDING_SENTENCE,
  LISTENER_MAIN_HOST_LIMIT_CLAUSES,
  isLiveListenerRouteMode,
  NullListenerModel,
  emptyListenerReadHealth,
  summarizeListenerReadHealth,
  listenerWakeStatusSentence,
  LISTENER_RECONCILE_POLL_MS,
  RENEWAL_WINDOW_EXPIRY_MARGIN_MS,
  LISTENER_WAKE_MODE_PUSH,
  emptyListenerWakeStatus,
  createWakeSubscriber,
  LISTENER_DELIVERY_HOLD_RELEASE_CLAUSES,
  LISTENER_DELIVERY_HOLD_RELEASE_REMEDIES,
  type ListenerReadHealthSummary,
  type ListenerCanaryAttemptCallback,
  type ListenerPermissionMode,
  type ListenerProviderId,
  isListenerProvider,
  LISTENER_PROVIDERS,
  type ListenerDeliveryJournal,
  type ListenerSenderProvenanceContext,
  type ListenerStatus,
  type ListenerPaths,
  type ListenerRouteMode,
  type ListenerAttendanceSurface,
} from "./listener/index.js";
import { ListenerHttpClient } from "./listener/http-client.js";
import { MESSAGE_STATUS_BUDGET_MS, messageStatusOptedIn, publishMessageStatus, setMessageStatusOptIn, withinMessageStatusBudget } from "./listener/message-status.js";
import {
  inspectResume,
  renderResume,
  resumeJson,
} from "./resume.js";
import {
  SessionContextError,
  defaultSessionRootDirectory,
  holdSessionReceiverLock,
  listSessionContextFiles,
  readSessionContext,
  releaseSessionReceiverLock,
  releaseSessionReceiverLockIfHeld,
  sessionProofOf,
  type SessionContextDocument,
} from "./cloud/session-context.js";
import {
  openBoundAgentCredential,
  parseSessionMode,
  parseSessionProvider,
  readManagedSessionStatus,
  revokeAgentToken,
  runHumanSessionLifecycle,
  sessionStartCopy,
  startManagedSession,
  stopManagedSession,
} from "./cloud/session-cli.js";
import { SESSION_MODES, SESSION_PROVIDERS } from "./cloud/session-contract.js";
import { AgentSessionManager } from "./cloud/session-manager.js";
import { AgentSessionClient } from "./cloud/session-client.js";
import { classifyClaudeCanaryFailure } from "./listener/claude-canary-classify.js";

/* Literal `import("./…")` so esbuild inlines the module into the CJS artifact.
 * `createRequire(import.meta.url)` is empty under `--format=cjs` and crashed
 * 0.1.62 at load. A runtime require of a relative path is also missing from
 * the single-file bundle. The session graph walker only follows
 * `import … from`, so ACP hosts stay off that graph. */
function loadHostClaude(): Promise<typeof import("./host/claude.js")> {
  return import("./host/claude.js");
}

function loadHostCodex(): Promise<typeof import("./host/codex.js")> {
  return import("./host/codex.js");
}

function loadHostOpenCode(): Promise<typeof import("./host/opencode.js")> {
  return import("./host/opencode.js");
}

async function readPositionalBody(
  args: Arguments,
  positionalIndex: number,
): Promise<string> {
  return stripSingleTrailingNewline(args.positionals[positionalIndex]!);
}

async function readFileBody(args: Arguments): Promise<string> {
  const fromFile = args.optional("body-file")!;
  try {
    const stream = createReadStream(fromFile, { highWaterMark: 4096 });
    return await readBoundedUtf8Stream(stream, SIGNAL_BODY_MAX, {
      source: "file",
      filePath: fromFile,
      destroy: () => stream.destroy(),
    });
  } catch (error) {
    if (
      error instanceof BodyEncodingError || error instanceof BodyLengthError ||
      error instanceof BodyEmptyError || error instanceof BodyFileError ||
      error instanceof BodyStdinError
    ) {
      throw error;
    }
    const code = (() => { try { return (error as NodeJS.ErrnoException)?.code; } catch { return undefined; } })();
    if (code === "ENOENT") {
      throw new BodyFileError(
        "body_file_missing",
        `--body-file does not exist: ${fromFile}`,
      );
    }
    const detail = error instanceof Error ? error.message : "unknown read failure";
    throw new BodyFileError(
      "body_file_unreadable",
      `could not read --body-file ${fromFile}: ${detail}`,
    );
  }
}

export type ByteStream = AsyncIterable<Uint8Array | Buffer> & {
  isTTY?: boolean;
  destroy?: () => void;
};

async function readStdinBody(
  _args?: Arguments,
  _positionalIndex?: number,
  stream: ByteStream = process.stdin,
): Promise<string> {
  if (stream.isTTY) {
    throw new BodyStdinError(
      "body_stdin_tty",
      "--body-stdin requires piped input; it is never accepted from a terminal",
    );
  }
  return await readBoundedUtf8Stream(stream, SIGNAL_BODY_MAX, {
    source: "stdin",
    destroy: () => {
      if (typeof stream.destroy === "function") {
        stream.destroy();
      }
    },
  });
}

/**
 * Body source definition. Exported so user-facing usage help, conflict errors,
 * missing-source errors, flag registration, and body reading all derive from one constant set.
 */
export interface BodySource {
  readonly name: string;
  readonly kind: "positional" | "flag";
  readonly flag?: string;
  readonly boolean?: boolean;
  readonly usesStdin?: boolean;
  readonly conflictLabel: string;
  readonly missingLabel: string;
  readonly usageToken: (positionalPlaceholder: string) => string;
  readonly isPresent: (args: Arguments, positionalIndex: number) => boolean;
  readonly read: (args: Arguments, positionalIndex: number, stream?: ByteStream) => Promise<string> | string;
}

function makeFlagSource(def: {
  name: string;
  flag: string;
  boolean?: boolean;
  usesStdin?: boolean;
  missingSuffix?: string;
  read: (args: Arguments, positionalIndex: number, stream?: ByteStream) => Promise<string> | string;
}): BodySource {
  const flag = def.flag;
  const suffix = def.missingSuffix ? ` ${def.missingSuffix}` : "";
  return {
    name: def.name,
    kind: "flag",
    flag,
    boolean: def.boolean,
    usesStdin: def.usesStdin,
    conflictLabel: `--${flag}`,
    missingLabel: `--${flag}${suffix}`,
    usageToken: () => `--${flag}${suffix}`,
    isPresent: (args: Arguments) =>
      def.boolean ? args.has(flag) : args.optional(flag) !== undefined,
    read: def.read,
  };
}

export const BODY_SOURCES: readonly BodySource[] = [
  {
    name: "positional",
    kind: "positional",
    conflictLabel: "positional text",
    missingLabel: "positional text",
    usageToken: (ph: string) => `"${ph}"`,
    isPresent: (args: Arguments, positionalIndex: number) =>
      args.positionals.length > positionalIndex,
    read: readPositionalBody,
  },
  makeFlagSource({
    name: "body-file",
    flag: "body-file",
    missingSuffix: "<path>",
    read: readFileBody,
  }),
  makeFlagSource({
    name: "body-stdin",
    flag: "body-stdin",
    boolean: true,
    usesStdin: true,
    read: readStdinBody,
  }),
];

export const BODY_FLAGS: readonly string[] = BODY_SOURCES
  .filter((s): s is BodySource & { flag: string } => s.kind === "flag" && typeof s.flag === "string")
  .map((s) => s.flag);

export const BODY_BOOLEAN_FLAGS: readonly string[] = BODY_SOURCES
  .filter((s): s is BodySource & { flag: string } => s.kind === "flag" && typeof s.flag === "string" && s.boolean === true)
  .map((s) => s.flag);

/** Format an item list with an Oxford comma and "or" conjunction. */
export function formatOrList(items: readonly string[]): string {
  if (items.length === 0) return "";
  if (items.length === 1) return items[0]!;
  if (items.length === 2) return `${items[0]} or ${items[1]}`;
  return `${items.slice(0, -1).join(", ")}, or ${items[items.length - 1]}`;
}

/** Formats the body usage synopsis entry from BODY_SOURCES. */
export function formatBodyUsage(positionalPlaceholder: string): string {
  return `(${BODY_SOURCES.map((s) => s.usageToken(positionalPlaceholder)).join(" | ")})`;
}

/** Formats the body source conflict error message. */
export function formatBodySourceConflict(): string {
  return `use exactly one body source: ${formatOrList(BODY_SOURCES.map((s) => s.conflictLabel))}`;
}

/** Formats the body source missing error message. */
export function formatBodySourceMissing(
  expectedPositionals: number,
  receivedPositionals: number,
): string {
  const remedy = formatOrList(BODY_SOURCES.map((s) => s.missingLabel));
  return `too few positional arguments: expected ${expectedPositionals}, received ${receivedPositionals} (provide the message body as ${remedy})`;
}

/**
 * Every flag this build accepts, for ERROR WORDING ONLY — never for acceptance. See the throw in
 * the parser for why that distinction is load-bearing. A bare flag absent from this
 * historical set keeps its original "unknown option" wording even if another command
 * accepts that flag with a value.
 */
export const KNOWN_FLAGS = new Set([
  ...ONBOARDING_BOOLEAN_FLAGS, ...ONBOARDING_VALUE_FLAGS,
  ...BODY_FLAGS,
  "about", "agent-token-file", "agent-token-stdin", "all-devices", "allow-unattended", "anon-key", "attach", "branch", "capability-id",
  "claude-executable", "codex-executable", "confirm", "confirm-standing", "clear-pending", "clear-purpose", "cooldown", "cwd", "defer-over", "device-id", "dry-run", "effort", "email",
  "epoch", "evidence", "follow", "force", "force-file-store", "foreground", "github-api-url", "github-token-file", "github-token-stdin", "grok-executable", "head-sha",
  "broadcast-to-channel", "channel", "before", "grant-id",
  "help", "input-file", "if-version", "include-archived", "include-stale", "include-tombstoned", "invitation-id", "invitation-token-stdin", "json", "kind", "limit",
  "link-stdin", "local", "model", "name", "ndjson", "no-browser", "notify", "exit-on-arrival", "take-over", "opencode-executable", "out", "policy-file", "source", "suite",
  "permissions", "principal-id", "profile-id", "provider", "purpose", "renewal-grant-id", "repo", "reveal-anon-key", "route", "run-id", "since", "site", "slug", "state-dir",
  "parent", "supersedes", "thread",
  "poll-interval", "renewal-horizon-days", "request-id", "standing", "task-id", "to", "token-id", "ttl-ms", "turn-budget", "uid", "until", "url", "user", "version", "wait", "workspace-id", "write",
  "session-context", "host-session-id", "host-label", "allow-duplicate-name", "mode", "wake-transport", "grok-bot-agent-id", "signal-id", "receipt", "status", "org-id",
  "wake-profile", "wake-host-session-id",
  "message-status", "no-message-status", "brain-session", "no-brain-session", "choice", "expected-revision", "option", "recommended", "multi", "mention", "private",
  "workspace", "none",
  "all", "approval", "assignee", "offset", "section", "agent", "comment-offset", "notes", "notes-file", "due", "assign", "start", "base-version",
  "conversation", "mentions", "after", "after-created-at", "after-id", "timeout",
  "check-id", "subject-repo", "pr", "seat", "verdict", "note", "conversation-id", "thread-root-id",
  "daemon-home", "transport", "port", "workspace-root", "allow-origin", "allow-terminal",
  "label", "relay-url", "engine-version", "engine-url", "engine-token-file", "engine-bin", "engine-dir", "engine-home",
  "owner-attach", "desktop", "node-bin", "no-load",
  "jwks-file", "role", "broker-uid", "broker-gid", "bridge-uid", "bridge-gid", "owner-uid",
  "bridge-socket", "owner-socket", "bridge-status-file", "pf-preflight-stamp",
  "key-id", "confirm-sas", "stock-challenge", "stock-proof", "binding-id", "expected-epoch",
  "device-generation", "engine-env-id", "engine-project-id", "engine-thread-id", "inbound-policy",
  "wake-thread-mode", "wake-seats-file", "wake-state-dir",
  "project-id", "seat-profile", "settings-file", "profile-owner-uid", "cswarm-bin", "server-name", "detach", "force-replace",
  "provider-id", "binary", "anchor-root",
  "hardened", "host-identity", "client-key", "list",
  "check", "allow-downgrade",
]);

export const BOOLEAN_FLAGS = new Set([
  ...ONBOARDING_BOOLEAN_FLAGS,
  ...BODY_BOOLEAN_FLAGS,
  "stock-challenge",
  "agent-token-stdin",
  "all-devices",
  "allow-terminal",
  "allow-unattended",
  "broadcast-to-channel",
  "confirm-standing", "clear-pending", "clear-purpose",
  "detach",
  "desktop",
  "dry-run",
  "force-file-store",
  "force-replace",
  "github-token-stdin",
  "follow",
  "force",
  "foreground",
  "hardened",
  "help",
  "host-identity",
  "client-key",
  "include-archived",
  "include-stale",
  "include-tombstoned",
  "invitation-token-stdin",
  "json",
  "link-stdin",
  "list",
  "local",
  "mentions",
  "ndjson",
  "notify",
  "exit-on-arrival",
  "take-over",
  "no-browser",
  "no-load",
  "owner-attach",
  "reveal-anon-key",
  "repo",
  "standing",
  "thread",
  "user",
  "write",
  "allow-duplicate-name",
  "message-status",
  "no-message-status",
  "brain-session",
  "no-brain-session",
  "remove",
  "multi",
  "private",
  "workspace",
  "none",
  "all",
  "approval",
  "resolved",
  "escalated",
  "archived",
  "new-group",
  "check",
  "allow-downgrade",
]);

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export class Arguments {
  readonly positionals: string[] = [];
  private readonly leadingPositionals: string[] = [];
  private readonly flags = new Map<string, string[]>();
  private readonly originalOptions: Array<{ name: string; value?: string }> = [];
  readonly hadProfileOption: boolean;
  expandedProfilePath?: string;
  expandedProfileInputPath?: string;
  expandedProfileHomeWorkspace?: string;
  expandedProfileConnectionContextPath?: string;
  expandedProfileHostSessionId?: string;
  constructor(values: string[]) {
    let positionalOnly = false;
    let sawOption = false;
    for (let index = 0; index < values.length; index += 1) {
      const value = values[index]!;
      if (positionalOnly || !value.startsWith("--")) {
        this.positionals.push(value);
        if (!sawOption) this.leadingPositionals.push(value);
        continue;
      }
      if (value === "--") {
        sawOption = true;
        positionalOnly = true;
        continue;
      }
      sawOption = true;
      const name = value.slice(2);
      if (!name || name.includes("=")) {
        throw new Error(`invalid option: --${name.split("=", 1)[0]}`);
      }
      const isWaitThreadFlag = name === "thread" && this.positionals[0] === "wait";
      if ((BOOLEAN_FLAGS.has(name) && !isWaitThreadFlag) || (name === "wait" &&
          this.positionals[0] === "listen" && this.positionals[1] === "stop")) {
        this.push(name, "true");
        this.originalOptions.push({ name });
        continue;
      }
      const next = values[index + 1];
      if (next === undefined || next.startsWith("--")) {
        /* Wren, 2026-08-10. Every unknown flag reported "--X requires a value", because anything
         * outside BOOLEAN_FLAGS is assumed to take one. So a flag that DOES NOT EXIST was
         * reported as a flag used wrongly, and the user was told to fix their invocation rather
         * than that the thing they typed is not a flag.
         *
         * Found when someone on 0.1.11 tried `--reveal-anon-key`, a flag that only exists on a
         * later build: they were told it "requires a value". Same family as D-080 — the error
         * blames the reader for something that is not their doing. AGENTS.md already records the
         * other cost of this: a control written with a bare `--not-a-real-flag` died in the
         * parser and was passing for the wrong reason.
         *
         * MESSAGING ONLY. The accept path is untouched, so a value-taking flag missing from
         * KNOWN_FLAGS still works exactly as before; the worst a stale list can do is word an
         * error badly. Making the list authoritative for ACCEPTANCE would turn an omission into
         * a broken command, which is a far worse failure than a clumsy sentence. */
        if (!KNOWN_FLAGS.has(name)) {
          throw new Error(
            `unknown option --${name}; run cswarm --help to see the options this version accepts`,
          );
        }
        throw new Error(`--${name} requires a value`);
      }
      this.push(name, next);
      this.originalOptions.push({ name, value: next });
      index += 1;
    }
    this.hadProfileOption = this.flags.has("profile");
  }
  private push(name: string, value: string): void {
    this.flags.set(name, [...(this.flags.get(name) ?? []), value]);
  }

  has(name: string): boolean {
    return this.flags.has(name);
  }

  optional(name: string): string | undefined {
    const values = this.flags.get(name);
    if (!values) return undefined;
    if (values.length !== 1) throw new Error(`--${name} may only be provided once`);
    return values[0];
  }

  required(name: string): string {
    const value = this.optional(name);
    if (value === undefined) throw new Error(`--${name} is required`);
    return value;
  }

  all(name: string): string[] {
    return [...(this.flags.get(name) ?? [])];
  }

  /** Preserve the user's parsed option order before a profile adds derived flags. */
  originalOptionTokens(exclude: string): string[] {
    return this.originalOptions.flatMap(({ name, value }) => {
      if (name === exclude) return [];
      return [`--${name}`, ...(value === undefined ? [] : [NOTIFY_PATH_FLAGS.has(name) ? resolve(value) : value])];
    });
  }

  originalOptionEntries(): ReadonlyArray<Readonly<{ name: string; value?: string }>> {
    return this.originalOptions;
  }

  // Main swallowed hook-check errors only when `hook check` preceded every
  // option. Parsed `positionals` alone loses that order, so the parser records
  // this subset and error handling can use the selected entry plus parsed data.
  startsWithLeadingPositionals(...values: readonly string[]): boolean {
    return values.every((value, index) => this.leadingPositionals[index] === value);
  }

  async expandAgentProfile(
    profileMode: "refuse" | "native" | "expand",
    hostSessionId: "keep" | "drop",
    profileRefusedMessage?: string,
  ): Promise<void> {
    const path = this.optional("profile");
    if (path === undefined) return;
    if (profileMode === "refuse") {
      throw new AgentSetupError(
        "profile_command_invalid",
        profileRefusedMessage ?? `--profile is supported by: ${AGENT_PROFILE_COMMANDS.join(", ")}.`,
      );
    }
    if (profileMode === "native") return;
    const conflicts = ["agent-token-file", "agent-token-stdin", "url", "anon-key"].filter(flag => this.has(flag));
    if (conflicts.length > 0) throw new AgentSetupError("profile_flags_conflict", `Do not combine --profile with ${conflicts.map(flag => `--${flag}`).join(", ")}.`);
    const profile = await readAgentProfile(path, this.optional("host-session-id"));
    await readProfileCredential(profile);
    const selectedProfile=selectAgentWorkspace(profile,this.optional("workspace-id"));
    this.expandedProfileHomeWorkspace=profile.workspace_id;
    this.expandedProfileInputPath = path;
    this.expandedProfilePath = agentWorkspaceStatePath(path,profile.workspace_id,selectedProfile.workspace_id);
    this.expandedProfileHostSessionId = this.optional("host-session-id");
    recordResolvedAgentSeat({
      profileId: profileTarget(selectedProfile).profileId,
      workspaceId: selectedProfile.workspace_id,
      principalId: selectedProfile.principal_id,
      profilePath: path,
      ...(this.expandedProfileHostSessionId !== undefined
        ? { hostSessionId: this.expandedProfileHostSessionId }
        : {}),
    });
    if (this.has("host-session-id") && hostSessionId === "drop") {
      const selected = await profileSessionContext(selectedProfile, this.required("host-session-id"));
      const fallback=selected ?? (selectedProfile.workspace_id!==profile.workspace_id ? await profileSessionContext(profile,this.required('host-session-id')) : null);
      if(!selected && fallback) this.expandedProfileConnectionContextPath=fallback.path;
      if (selected) {
        const explicit = this.optional("session-context");
        if (explicit !== undefined && resolve(explicit) !== resolve(selected.path)) throw new AgentSetupError("profile_session_conflict", "The supplied session context does not belong to this profile's host session.");
        if (explicit === undefined) this.push("session-context", selected.path);
      }
      this.flags.delete("host-session-id");
    }
    this.flags.delete("profile");
    for (const [flag, value] of [["agent-token-file", profile.credential_file], ["url", profile.url], ["anon-key", profile.anon_key], ["workspace-id", selectedProfile.workspace_id]]) if (!this.has(flag!)) this.push(flag!, value!);
  }

  assertShape(
    allowedFlags: readonly string[],
    positionals: number,
  ): void {
    if (this.positionals.length < positionals) {
      throw new Error(
        `too few positional arguments: expected ${positionals}, received ${this.positionals.length}`,
      );
    }
    if (this.positionals.length > positionals) {
      throw new Error(
        `too many positional arguments: expected ${positionals}, received ${this.positionals.length}`,
      );
    }
    this.assertAcceptedFlags(allowedFlags);
  }

  assertAcceptedFlags(allowedFlags: readonly string[]): void {
    const allowed = new Set(allowedFlags);
    for (const name of this.flags.keys()) {
      if (!allowed.has(name)) throw new Error(`unknown option: --${name}`);
    }
  }
}

const TARGET_FLAGS = ["url", "anon-key", "force-file-store"] as const;
const ROUTE_FLAGS = ["workspace-id", "repo-mapping-id"] as const;
const CREDENTIAL_FLAGS = ["agent-token-file", "agent-token-stdin"] as const;

function requireProfileWithHostSessionId(args: Arguments): void {
  if (args.has("host-session-id") && !args.hadProfileOption) {
    throw new UsageError("--host-session-id requires --profile for this command");
  }
}

const SESSION_CONTEXT_FLAGS = ["session-context"] as const;
const NOTIFY_PATH_FLAGS = new Set(["agent-token-file", "profile", "session-context"]);
export const NOTIFY_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS, "workspace-id", ...CREDENTIAL_FLAGS, NOTIFY_FLAG, "exit-on-arrival", "take-over", "json", ...SESSION_CONTEXT_FLAGS,
] as const;

export function notifyRestartOptions(args: Arguments): NotifyRestartOptions {
  return {
    arguments: args.originalOptionTokens(NOTIFY_FLAG),
    agentTokenStdin: args.has("agent-token-stdin"),
  };
}
const TASK_FLAGS = [
  "task-id",
  "slug",
  "ttl-ms",
  "epoch",
  "to-owner",
  "grant-id",
  "branch",
  "head-sha",
  "evidence",
  "disposition",
] as const;

/**
 * An error whose remedy is the usage block. The message is still sanitized —
 * it quotes what the user typed — but the usage block is our own constant and
 * is written verbatim, because safeError() maps the C0 range (newline
 * included) to spaces and would flatten it to one truncated line.
 */
class UsageError extends Error {}

/** A local login option refusal, distinguished so shells receive usage exit 2. */
class LoginProviderError extends Error {}

/** A local reply-shape refusal with the stable code and usage exit requested by callers. */
class ReplyStatusUsageError extends Error {}

export const INBOX_LIMIT_NOTICE = "--limit may omit older matching inbox messages; remove it to read them all.";
const shellArgument = (value: string): string => `'${value.replaceAll("'", "'\\''")}'`;
// The continuation replaces --since and the follow selector. A page limit,
// output shape, and the separate notify selector do not carry into the stream.
export const INBOX_FOLLOW_STEP_DROP_FLAGS = ["limit", "json", "ndjson"] as const;
export const inboxFollowStep = (since: string, args?: Arguments): { command: string | null; refused: string | null } => {
  const flags: string[] = [];
  for (const { name, value } of args?.originalOptionEntries() ?? []) {
    if (name === "since" || name === INBOX_READ_SELECTOR_FLAGS[0] || name === INBOX_READ_SELECTOR_FLAGS[2] ||
        (INBOX_FOLLOW_STEP_DROP_FLAGS as readonly string[]).includes(name)) continue;
    if ((INBOX_FOLLOW_REFUSED_FLAGS as readonly string[]).includes(name) ||
        !(SIGNAL_READ_INBOX_ACCEPTED_FLAGS as readonly string[]).includes(name) &&
        !("flags" in AGENT_COMMANDS.inbox && AGENT_COMMANDS.inbox.flags.includes(name))) {
      return { command: null, refused: name };
    }
    flags.push(`--${name}`);
    if (value !== undefined) flags.push(shellArgument(value));
  }
  return { command: `cswarm inbox --follow --ndjson ${[...flags, "--since", shellArgument(since)].join(" ")}`, refused: null };
};
export const inboxMoreNotice = (last: SignalCursor, since: string, args?: Arguments): string => {
  const step = inboxFollowStep(since, args);
  return `More inbox messages may remain. Stopped after ${last.created_at} (id ${last.id}). ` +
    `Rerunning with the same --since re-reads from ${since}, including this timestamp; ` +
    (step.command === null
      ? `inbox --follow cannot carry --${step.refused}, so there is no equivalent follow step for this read.`
      : `to read in order, ${args?.originalOptionEntries().some(option => option.name === "agent-token-stdin") ? "pipe the same token again and " : ""}run ${step.command}.`);
};

/** Non-command guidance appended after the command table's generated synopses. */
const USAGE_GUIDANCE = `Inbox paging:
  inbox --since pages matching directed signals for an agent unless --limit is set.
  ${SINCE_OFFSET_GUIDANCE}
  ${INBOX_LIMIT_NOTICE}

Credential selection for command/dogfood:
  default                 refresh the human login from secure storage
  --agent-token-file      read the credential from an owned 0600 regular file in an owned
                          0700 directory. The path may appear in argv; the secret never does.
  --agent-token-stdin     read a mint/seed credential artifact, or a bare swm_agt_ token, from
                          stdin. WHICH FORMS ARE ACCEPTED DEPENDS ON WHAT THE SUBCOMMAND DOES
                          WITH THE CREDENTIAL. A subcommand that only reads takes either form.
                          One that persists or references the credential needs the complete
                          JSON artifact, because it needs a field a bare secret does not carry:
                            whoami        reads server-proven identity -- complete or bare form
                            resume        reads reconnect state -- complete or bare file form
                            members       reads only          -- either form
                            working-on, note, ask, reply, feed, inbox
                                          signal command/read only         -- either form
                            receipt       reads only          -- either form
                            inbox --notify persists a per-agent cursor -- needs principal_id
                            channel create, channel rename, channel archive
                                          command only, nothing persisted     -- either form
                            channel ls    reads swarm_read.channels          -- either form
                            file put, file ls, file get, file rm, file restore,
                            brain ls, brain get, brain put
                                          read and command, nothing persisted -- either form
                            object        read and command, nothing persisted -- either form
                            feedback      command only, nothing persisted     -- either form
                            command, dogfood
                                          task protocol commands              -- either form
                            listen start  persists durable state, rotates -- needs expires_at
                            listen canary posts one self-note and selects local state -- needs
                                          principal_id; it does not renew the credential
                            listen status
                                          selects the listener profile -- complete JSON or
                                          an explicit --principal-id without a credential
                            listen stop
                                          selects the listener profile -- complete JSON or
                                          an explicit --principal-id without a credential
                            hook check    reads only the selected listener's owned 0600 credential state;
                                          never accepts or prints a credential
                            hook install/uninstall
                                          edits only local Claude Code settings; no credential
                            token revoke  names what it revokes           -- needs token_id
                            workspace close is human-session-only; it never accepts an agent token

Found a bug or missing feature in cswarm itself? cswarm feedback sends it to the
deployment's operators — agents are encouraged to report friction they hit.

A channel is where a message is FILED, not who may read it. Everyone in the
workspace reads every channel, and --channel changes nothing about who sees a
signal. --channel general posts unfiled and reads only unfiled messages; the
name stays reserved for channel create and rename. Archiving a channel keeps its
history and its permalinks and refuses new messages. cswarm reply answers a message everyone in its channel can read in
its thread and notifies the author, and answers an addressed message privately
to its author. --private
answers the author privately instead; --broadcast-to-channel sends a thread reply
to the thread's channel as well. --thread is accepted and changes nothing.

@Name in a note, an ask or a thread reply mentions that member or agent and wakes
the agent; --mention <name|id> does the same. A mention goes only on a message
everyone in the channel can read, at most 8 per message. A name two people or
agents share is refused; mention one of them by id.

Signals (intention sharing) accept the same credential selection. Agent mode
never opens a browser or infers a human's saved workspace. Durations use a whole
number plus m, h, or d (for example 90m, 24h, or 7d) and are capped at 30d.
Place -- before signal text that itself begins with -- to stop option parsing.
Signal text is at most ${SIGNAL_BODY_MAX} characters and --about at most ${SIGNAL_ABOUT_MAX}; a longer body is
refused locally before any network call, so compose within the limit.

${idlePollHelpSentence()}

listen start --turn-budget bounds how long ONE claimed delivery may hold this
listener before it is handed back (default 10m). The listener never starts a
model, so this is not thinking-time for a worker. A whole number plus s, m, or h
(for example 90s, 5m, 1h), at least 30s and at most 60m. Each hold is additionally
clamped to the live credential's remaining lifetime minus 60s, after renewing it
when due. Right after a rotation the full budget is available up to the token
TTL minus 60s (about 59m on the default 1h TTL); a hold that lands just before a
rotation can be clamped to the ~5m renewal lead. After the lease ends the service either
delivers the released one again or terminates it.

listen start --route ${listenerRouteUsage()} is the only live route: the listener
claims deliveries into pending-for-main.json and never starts a model. A listener
never answers for a session; the seat's own session reads the queue. Start is accepted
when a principal-scoped hook or a running cswarm inbox --notify watcher for the same
principal is present on this host. --allow-unattended accepts a queue that may not
wake a session. --route worker, --route split, and --defer-over are refused. Run
cswarm hook check
--principal-id <uuid> to surface that agent's queued messages. A bare check works only
when the state directory holds one principal. hook check has its own ${HOOK_CHECK_TIMEOUT_MS / 1_000}s ceiling, exits 0
on every outcome, and skips network checks made within --cooldown seconds (default 30).
listen canary posts one self-addressed note, waits at most --wait seconds (default 10),
and reports accepted, claimed, queued, surfaced, and observed as separate hops.
hook install claude prints principal-scoped UserPromptSubmit JSON by default (--brain-session adds an opt-in SessionStart metadata reminder hook). --write changes
<project>/.claude/settings.local.json, which applies only to Claude Code sessions started in
that project. Inside a git repository, the local file must be ignored. --user opts in to
\${CLAUDE_CONFIG_DIR:-~/.claude}/settings.json and warns that every Claude Code session reading
that directory is affected. --repo keeps the repository-wide .claude/settings.json scope and
also requires an ignored file. Uninstall also
requires --write and uses the same scope selection.

session start acquires one execution session per agent. Interactive mode never starts an ACP model, factory, or child spawn. The default path only acquires; --foreground claims and surfaces into --host-session-id. There is no worker mode: the listener never starts a model (cswarm 0.1.61), so listen start takes no --session-context. --session-context must be an absolute owned 0600 file in an owned 0700 directory outside a repository. Shell commands that omit it are not bound. session stop returns progress until cswarm session status confirms teardown. principal create --allow-duplicate-name is off by default and is never sent as false.

Invite, legacy token accept, principal create/revoke, human token mint/revoke, link, new, and workspace close require a
stored human login. Agent self-surrender of a token uses --agent-token-file or --agent-token-stdin and never takes the secret on argv. Invite-link accept signs in when needed, then accepts and
registers one principal. Invitation links, agent credentials, and capability links
appear only in fresh success responses.

cswarm link new prints a link for ONE work item. The credential can read that
item's name and state, the repository it belongs to, who invited them, and how
long the workspace has existed. It reaches nothing else, not the member list, not
the message feed, not another work item. The link is printed once and never again,
because only its hash is stored; it lasts a day by default and at most 7 days, and
cswarm link revoke --capability-id <uuid> withdraws it sooner. Only an owner or
admin signed in as a human can create or revoke one; an agent credential never can,
and cswarm says so without contacting the server. The token rides in the link's #
fragment. The path is /see. That page is not on the site, so opening the link
returns 404. The default origin is ${CAPABILITY_SITE_ORIGIN}. --site (or
CSWARM_SITE_ORIGIN) may name only ${CAPABILITY_ALLOWED_HOSTS.map((host) => `https://${host}`).join(", ")},
or a loopback host. The link is a live credential, so it may not be aimed at
anyone else's server.
GitHub identities with the same verified email may resolve to one GoTrue user;
a second human must log in with a distinct verified email before accepting.

Successful login and invite acceptance save the current Cloud target. Override it
per command with --url/--anon-key or SWARM_CLOUD_URL/SWARM_CLOUD_ANON_KEY;
flags take precedence over environment, which takes precedence over the saved target.
Agent credentials never inherit a human's saved target. Workspace flags may also
be set with SWARM_CLOUD_WORKSPACE_ID. cswarm new starts a workspace of your own
(a name of 1 to 80 characters) and selects it; whether a deployment accepts that
is a setting on the deployment, and an invite link is the other way in.
Normal workspace selection is:
cswarm workspaces, then cswarm use <full-id|exact-name>. A sole accepted
workspace is saved automatically; ambiguous names require the full id and CommonSwarm
never guesses. The workspace-id environment variable is a power-user override,
with --workspace-id taking precedence. An invite link supplies its whole target
and cannot be combined with --url or --anon-key.
For an unrecognized origin, --link-stdin and --json hard-fail without a prompt;
use a positional link without --json when an interactive confirmation is needed.
The fixture bridge is test-only. It reads its privileged database connection only
from DATABASE_URL and writes a newly minted agent token only to the absolute
create-new path in SEED_TOKEN_OUT. --workspace-id selects an explicit fixture
workspace only for callers who already hold that full-database credential; it
grants no new authority and is not a governed product workspace-creation path.`;

/** Exported so user-facing help can be checked alongside status output. */
export function usage(): string {
  return `cswarm ${CLI_BUILD_VERSION} (protocol ${CLIENT_PROTOCOL_VERSION})

Usage:
${commandHelpLines()}

${USAGE_GUIDANCE}`;
}

async function target(args: Arguments): Promise<CloudTarget> {
  const mode = hasAgentCredential(args) ? "agent" : "human";
  try {
    return await resolveCloudTarget({
      explicitUrl: args.optional("url"),
      explicitAnonKey: args.optional("anon-key"),
      environmentalUrl: process.env.SWARM_CLOUD_URL,
      environmentalAnonKey: process.env.SWARM_CLOUD_ANON_KEY,
      mode,
    });
  } catch (error) {
    /* F-1. A cold self-serve user has no target and no way to get one: they hold no invite link,
     * "whoever runs this deployment" is themselves, and they created no Supabase project. The
     * deployment publishes its own target on the host they installed from, so ask it.
     *
     * Narrow on purpose. Only when NOTHING supplied a URL — an explicit flag, the environment, or
     * a saved target — so this can never override a choice the user made, and never redirect a
     * command that was merely missing its anon key. Agent mode is excluded because agent
     * credentials deliberately do not inherit a human's target. */
    if (
      mode !== "human" ||
      args.optional("url") !== undefined ||
      process.env.SWARM_CLOUD_URL !== undefined ||
      (await readCurrentTarget()) !== null
    ) {
      throw error;
    }
    const discovered = await discoverCloudTarget();
    /* Rethrow the ORIGINAL error, which describes the user's situation, rather than one about
     * our network. */
    if (discovered === null) throw error;
    await writeCurrentTarget(discovered);
    /* stderr, so this never contaminates --json on stdout. Announced rather than silent: the CLI
     * just chose where this machine sends its traffic, and the user is entitled to know which
     * deployment and how to change it. */
    process.stderr.write(
      `Using the CommonSwarm deployment at ${discovered.url}, discovered from ${
        process.env.CSWARM_SITE ?? DEFAULT_SITE_ORIGIN
      } and saved. Change it with cswarm target set, or point CSWARM_SITE at your own deployment.\n`,
    );
    return discovered;
  }
}

async function store(
  args: Arguments,
  cloud: CloudTarget,
): Promise<CredentialStore> {
  return await credentialStore({
    target: cloud,
    forceFile: args.has("force-file-store"),
  });
}

function integer(
  args: Arguments,
  name: string,
  options: { minimum?: number; maximum?: number } = {},
): number {
  const value = Number(args.required(name));
  const minimum = options.minimum ?? 0;
  const maximum = options.maximum ?? Number.MAX_SAFE_INTEGER;
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(`--${name} must be an integer in ${minimum}..${maximum}`);
  }
  return value;
}

function nullableUuid(args: Arguments, name: string): string | null {
  return args.optional(name) ?? null;
}

function stream(args: Arguments): StreamRoute {
  const repository = args.optional("repo-mapping-id");
  return repository
    ? { kind: "repo", repo_mapping_id: repository }
    : { kind: "workspace" };
}

async function stdinCredential(): Promise<AgentCredentialInput> {
  if (process.stdin.isTTY) {
    throw new Error(
      "--agent-token-stdin requires a piped secret; it is never accepted as a command-line argument",
    );
  }
  let value = "";
  for await (const chunk of process.stdin) {
    value += chunk.toString();
    // Mint JSON carries the token plus three UUIDs. Keep stdin bounded while
    // allowing that closed artifact instead of only the legacy bare token.
    if (value.length > 4096) {
      throw new Error("agent credential input is too large");
    }
  }
  const credential = value.trim();
  return parseAgentCredentialInput(credential, { kind: "stdin" });
}

type AgentTokenFileErrorCode =
  | "agent_token_file_missing"
  | "agent_token_file_unreadable";

/** Gives automation a stable reason when a credential file cannot be consumed. */
class AgentTokenFileError extends Error {
  readonly name = "AgentTokenFileError";

  constructor(readonly code: AgentTokenFileErrorCode, message: string) {
    super(`[${code}] ${message}`);
  }
}

function hasAgentCredential(args: Arguments): boolean {
  return CREDENTIAL_FLAGS.some((flag) => args.has(flag));
}

/** Select exactly one secret channel and keep the secret itself out of argv and env. */
async function agentCredential(
  args: Arguments,
  options: { implicitStdin?: boolean } = {},
): Promise<AgentCredentialInput> {
  const fromFile = args.optional("agent-token-file");
  const fromStdin = args.has("agent-token-stdin");
  if (fromFile !== undefined && fromStdin) {
    throw new Error(
      "use exactly one agent credential source: --agent-token-file or --agent-token-stdin",
    );
  }
  if (fromFile !== undefined) {
    let value: string | null;
    try {
      /* Reuse the listener/profile reader: owned regular file, 0600, bounded read, and an
       * owned 0700 parent directory. This flag does not create, chmod, or repair secrets. */
      value = await readSecureJsonFile(fromFile, 4096);
    } catch (error) {
      const detail = error instanceof Error ? error.message : "unknown read failure";
      throw new AgentTokenFileError(
        "agent_token_file_unreadable",
        `could not read --agent-token-file securely: ${detail}`,
      );
    }
    if (value === null) {
      throw new AgentTokenFileError(
        "agent_token_file_missing",
        `--agent-token-file does not exist: ${fromFile}`,
      );
    }
    return parseAgentCredentialInput(value.trim(), {
      kind: "file",
      path: fromFile,
    });
  }
  if (fromStdin || options.implicitStdin === true) {
    return await stdinCredential();
  }
  throw new Error(
    "provide the agent credential with --agent-token-file <path> or --agent-token-stdin",
  );
}

export type BodyFileErrorCode =
  | "body_file_missing"
  | "body_file_unreadable";

/** Gives automation a stable reason when a signal body file cannot be consumed. */
export class BodyFileError extends Error {
  readonly name = "BodyFileError";

  constructor(readonly code: BodyFileErrorCode, message: string) {
    super(`[${code}] ${message}`);
  }
}

export type BodySourceErrorCode =
  | "body_source_conflict"
  | "body_source_missing";

export class BodySourceError extends Error {
  readonly name: string = "BodySourceError";

  constructor(readonly code: BodySourceErrorCode, message: string) {
    super(`[${code}] ${message}`);
  }
}

export class BodySourceConflictError extends BodySourceError {
  override readonly name: string = "BodySourceConflictError";

  constructor(codeOrMessage: BodySourceErrorCode | string = "body_source_conflict", maybeMessage?: string) {
    const code = (maybeMessage ? codeOrMessage : "body_source_conflict") as BodySourceErrorCode;
    const message = maybeMessage ?? (codeOrMessage as string);
    super(code, message);
  }
}

export class BodySourceMissingError extends BodySourceError {
  override readonly name: string = "BodySourceMissingError";

  constructor(codeOrMessage: BodySourceErrorCode | string = "body_source_missing", maybeMessage?: string) {
    const code = (maybeMessage ? codeOrMessage : "body_source_missing") as BodySourceErrorCode;
    const message = maybeMessage ?? (codeOrMessage as string);
    super(code, message);
  }
}

export class BodyStdinConflictError extends Error {
  readonly name = "BodyStdinConflictError";
  readonly code = "body_stdin_token_stdin_conflict";

  constructor(codeOrMessage: string = "body_stdin_token_stdin_conflict", maybeMessage?: string) {
    const code = maybeMessage ? codeOrMessage : "body_stdin_token_stdin_conflict";
    const message = maybeMessage ?? codeOrMessage;
    super(`[${code}] ${message}`);
  }
}

export class BodyEmptyError extends Error {
  readonly name = "BodyEmptyError";
  readonly code = "body_empty";

  constructor(codeOrMessage: string = "body_empty", maybeMessage?: string) {
    const code = maybeMessage ? codeOrMessage : "body_empty";
    const message = maybeMessage ?? codeOrMessage;
    super(`[${code}] ${message}`);
  }
}

export type BodyStdinErrorCode =
  | "body_stdin_tty"
  | "body_stdin_unreadable";

export class BodyStdinError extends Error {
  readonly name = "BodyStdinError";

  constructor(readonly code: BodyStdinErrorCode | string, message: string) {
    super(`[${code}] ${message}`);
  }
}

export class BodyEncodingError extends Error {
  readonly name = "BodyEncodingError";
  readonly code = "body_invalid_utf8";

  constructor(codeOrMessage: string = "body_invalid_utf8", maybeMessage?: string) {
    const code = maybeMessage ? codeOrMessage : "body_invalid_utf8";
    const message = maybeMessage ?? (codeOrMessage === "body_invalid_utf8" ? "signal body is not valid UTF-8" : codeOrMessage);
    super(`[${code}] ${message}`);
  }
}
export const BodyUtf8Error = BodyEncodingError;
export type BodyUtf8Error = BodyEncodingError;

export class BodyLengthError extends Error {
  readonly name = "BodyLengthError";
  readonly code = "body_too_large";

  constructor(codeOrMessage: string = "body_too_large", maybeMessage?: string) {
    const code = maybeMessage ? codeOrMessage : "body_too_large";
    const message = maybeMessage ?? (codeOrMessage === "body_too_large" ? `signal text exceeds the maximum of ${SIGNAL_BODY_MAX} characters` : codeOrMessage);
    super(`[${code}] ${message}`);
  }
}
export const BodyOverflowError = BodyLengthError;
export type BodyOverflowError = BodyLengthError;

export const FORMAT_ADVISORY_FIELD = "format_advisory" as const;
export const FORMAT_ADVISORY_MESSAGE =
  "This message has no newlines and renders as one wall of text. Write Markdown to a file and post with --body-file next time.";

/**
 * Pure helper for post receipt advisory lines. When the body just posted would render
 * as one wall of text by isBlobBody, return a calm recommendation to use --body-file.
 * Never throws, never mutates the body.
 */
export function messageFormatAdvisory(
  body: string,
  inspector: (body: string) => boolean = isBlobBody,
): string | null {
  try {
    if (inspector(body)) {
      return FORMAT_ADVISORY_MESSAGE;
    }
  } catch {
    // Best-effort advisory: never fail the post.
  }
  return null;
}

/**
 * Strips at most one trailing newline (\n or \r\n).
 * Matches CLI behavior for text input (like shell here-docs and echo).
 * Blank lines, indentation, and internal formatting are preserved by the client
 * apart from at most one trailing newline; the server then applies its documented sanitizer.
 */
export function stripSingleTrailingNewline(text: string): string {
  if (text.endsWith("\r\n")) {
    return text.slice(0, -2);
  }
  if (text.endsWith("\n")) {
    return text.slice(0, -1);
  }
  return text;
}

export const STREAM_CHUNK_BYTE_LIMIT = 4096;

/**
 * Reads an incremental stream of bytes and decodes strictly as UTF-8.
 * Preserves leading UTF-8 BOM (U+FEFF) as a character counted toward the cap.
 * Rejects invalid UTF-8 bytes with BodyEncodingError ("body_invalid_utf8").
 * Rejects oversized chunks and stream byte accumulation exceeding the theoretical
 * maximum byte length for (maxChars + 2) characters before decoding and without
 * appending to the accumulator.
 * Incoming chunks within byte limits are decoded in slices of at most
 * STREAM_CHUNK_BYTE_LIMIT (4096 bytes), checking character length bounds before
 * appending each slice so accumulated decoded text length never exceeds (maxChars + 2)
 * UTF-16 code units, allowing for at most one trailing newline (\r\n or \n) to be stripped,
 * and aborts immediately with BodyLengthError ("body_too_large") once the bound is exceeded.
 */
export async function readBoundedUtf8Stream(
  stream: AsyncIterable<Uint8Array | Buffer>,
  maxChars: number,
  options: {
    source: "file" | "stdin";
    filePath?: string;
    destroy?: () => void;
  },
): Promise<string> {
  const safeDestroy = () => {
    try {
      options.destroy?.();
    } catch {
      // Cleanup failures must never overwrite in-flight typed errors (D-053),
      // nor fail a command whose bytes were already successfully read.
    }
  };

  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let decoded = "";
  const sourceDesc = options.source === "file"
    ? `--body-file ${options.filePath}`
    : "--body-stdin";
  const maxStreamBytes = (maxChars + 2) * 4;
  let totalBytes = 0;

  try {
    for await (const rawChunk of stream) {
      // byteLength is read once into a local to prevent lying getters from bypassing bounds.
      // Slicing uses the same validated rawByteLength bound rather than re-reading the property.
      const rawByteLength = rawChunk.byteLength;

      if (rawByteLength > maxStreamBytes || totalBytes + rawByteLength > maxStreamBytes) {
        safeDestroy();
        throw new BodyLengthError(
          "body_too_large",
          `signal text exceeds the maximum of ${maxChars} characters`,
        );
      }
      totalBytes += rawByteLength;

      const chunk = Buffer.isBuffer(rawChunk)
        ? rawChunk
        : Buffer.from(rawChunk.buffer, rawChunk.byteOffset, rawByteLength);

      for (let offset = 0; offset < rawByteLength; offset += STREAM_CHUNK_BYTE_LIMIT) {
        const slice = chunk.subarray(
          offset,
          Math.min(offset + STREAM_CHUNK_BYTE_LIMIT, rawByteLength),
        );

        let textChunk: string;
        try {
          textChunk = decoder.decode(slice, { stream: true });
        } catch {
          safeDestroy();
          throw new BodyEncodingError(
            "body_invalid_utf8",
            `could not decode ${sourceDesc} as UTF-8: signal body is not valid UTF-8`,
          );
        }

        if (decoded.length + textChunk.length > maxChars + 2) {
          safeDestroy();
          throw new BodyLengthError(
            "body_too_large",
            `signal text exceeds the maximum of ${maxChars} characters`,
          );
        }
        decoded += textChunk;
      }
    }

    let finalChunk: string;
    try {
      finalChunk = decoder.decode();
    } catch {
      safeDestroy();
      throw new BodyEncodingError(
        "body_invalid_utf8",
        `could not decode ${sourceDesc} as UTF-8: signal body is not valid UTF-8`,
      );
    }

    if (decoded.length + finalChunk.length > maxChars + 2) {
      safeDestroy();
      throw new BodyLengthError(
        "body_too_large",
        `signal text exceeds the maximum of ${maxChars} characters`,
      );
    }
    decoded += finalChunk;
  } catch (error) {
    safeDestroy();
    if (
      error instanceof BodyEncodingError ||
      error instanceof BodyLengthError ||
      error instanceof BodyFileError ||
      error instanceof BodyStdinError
    ) {
      throw error;
    }
    const detail = error instanceof Error ? error.message : "unknown stream read failure";
    if (options.source === "stdin") {
      throw new BodyStdinError(
        "body_stdin_unreadable",
        `could not read --body-stdin: ${detail}`,
      );
    }
    const errCode = (() => { try { return (error as NodeJS.ErrnoException)?.code; } catch { return undefined; } })();
    if (errCode === "ENOENT") {
      throw new BodyFileError(
        "body_file_missing",
        `--body-file does not exist: ${options.filePath}`,
      );
    }
    throw new BodyFileError(
      "body_file_unreadable",
      `could not read --body-file ${options.filePath}: ${detail}`,
    );
  } finally {
    safeDestroy();
  }

  const stripped = stripSingleTrailingNewline(decoded);
  if (stripped.length > maxChars) {
    throw new BodyLengthError(
      "body_too_large",
      `signal text is ${stripped.length} characters; the maximum is ${maxChars}`,
    );
  }

  return stripped;
}

/**
 * Read the signal body from exactly one source declared in BODY_SOURCES.
 * Sends the payload to the server unchanged apart from stripping at most one trailing newline:
 * no trimming beyond that single trailing newline, no client-side re-wrapping, no newline
 * normalisation, and no unescaping (the server then applies its documented sanitizer to stored text).
 */
export async function resolveSignalBody(
  args: Arguments,
  positionalIndex: number,
  allowedFlags: readonly string[],
): Promise<string> {
  if (args.has("agent-token-stdin")) {
    const stdinSource = BODY_SOURCES.find(
      (source) => source.usesStdin && source.isPresent(args, positionalIndex),
    );
    if (stdinSource) {
      throw new BodyStdinConflictError(
        "body_stdin_token_stdin_conflict",
        `cannot read both message body and agent credential from stdin: ${stdinSource.conflictLabel} and --agent-token-stdin cannot be combined`,
      );
    }
  }

  const activeSources = BODY_SOURCES.filter((source) =>
    source.isPresent(args, positionalIndex),
  );
  const sourceCount = activeSources.length;

  const hasFlagSource = BODY_SOURCES.some(
    (source) => source.kind === "flag" && source.isPresent(args, positionalIndex),
  );
  const expectedPositionals = hasFlagSource
    ? positionalIndex
    : positionalIndex + 1;

  if (sourceCount > 1) {
    throw new BodySourceConflictError(
      "body_source_conflict",
      formatBodySourceConflict(),
    );
  }
  if (sourceCount === 0) {
    throw new BodySourceMissingError(
      "body_source_missing",
      formatBodySourceMissing(expectedPositionals, args.positionals.length),
    );
  }

  args.assertShape(allowedFlags, expectedPositionals);

  const raw = await activeSources[0]!.read(args, positionalIndex);

  if (raw.trim().length === 0) {
    throw new BodyEmptyError(
      "body_empty",
      "signal body cannot be empty or contain only whitespace",
    );
  }

  return signalText(raw, "body");
}

export const INVITATION_CREDENTIAL_2_ACCEPTED_FLAGS = [...TARGET_FLAGS] as const;

export const INVITATION_CREDENTIAL_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "invitation-token-stdin"] as const;

async function invitationCredential(args: Arguments): Promise<string> {
  if (args.has("invitation-token-stdin")) {
    args.assertShape(INVITATION_CREDENTIAL_1_ACCEPTED_FLAGS, 1);
    if (process.stdin.isTTY) {
      throw new Error(
        "--invitation-token-stdin requires the capability to be piped on stdin",
      );
    }
    let value = "";
    for await (const chunk of process.stdin) {
      value += chunk.toString();
      if (value.length > 256) {
        throw new Error("invitation capability input is too large");
      }
    }
    const capability = value.trim();
    assertInvitationToken(capability);
    return capability;
  }
  args.assertShape(INVITATION_CREDENTIAL_2_ACCEPTED_FLAGS, 2);
  process.stderr.write(
    "Warning: positional invitation capabilities may be recorded in shell history and process listings; prefer --invitation-token-stdin.\n",
  );
  const capability = args.positionals[1]!;
  assertInvitationToken(capability);
  return capability;
}

async function stdinInviteLink(): Promise<string> {
  if (process.stdin.isTTY) {
    throw new Error("--link-stdin requires an invite link to be piped on stdin");
  }
  let value = "";
  for await (const chunk of process.stdin) {
    value += chunk.toString();
    if (value.length > 16_384) throw new Error("invite link input is too large");
  }
  const link = value.trim();
  if (!link) throw new Error("--link-stdin received an empty invite link");
  return link;
}

async function confirmationLine(prompt: string): Promise<string> {
  const reader = createInterface({
    input: process.stdin,
    output: process.stderr,
    terminal: Boolean(process.stdin.isTTY),
  });
  try {
    return await reader.question(prompt);
  } finally {
    reader.close();
  }
}

interface HumanSession extends RefreshedCredential {
  fetcher: typeof fetch;
  store: CredentialStore;
}

async function humanCredential(
  args: Arguments,
  cloud: CloudTarget,
): Promise<HumanSession> {
  const credentials = await store(args, cloud);
  const human = await refreshedCredential(cloud, credentials);
  return {
    ...human,
    store: credentials,
    fetcher: humanSessionFetch(cloud, credentials, human),
  };
}

/** Add both usable credential paths only on verbs that accept either kind. */
async function dualAuthHumanCredential(
  args: Arguments,
  cloud: CloudTarget,
): Promise<HumanSession> {
  try {
    return await humanCredential(args, cloud);
  } catch (error) {
    if (!(error instanceof HumanSessionError) || error.code === "human_session_transient") throw error;
    const personPath = error.code === "human_session_missing"
      ? "not signed in. If you are a person, run cswarm login."
      : "could not refresh your session. If you are a person, run cswarm login to sign in again.";
    throw new HumanSessionError(
      error.code,
      `${personPath} If you are an agent, pass --agent-token-file <path to the credential CommonSwarm minted for you> (or --agent-token-stdin).`,
      error.operationId, error.generation, error.phase,
    );
  }
}

function writeWorkspaceWarning(warning: WorkspaceWarning): void {
  process.stderr.write(`cswarm: ${warning.message}\n`);
  process.stderr.write(`${JSON.stringify(warning)}\n`);
}

async function workspaceId(
  args: Arguments,
  cloud: CloudTarget,
  human: HumanSession,
  options: {
    directory?: WorkspaceDirectory;
    workspaces?: readonly WorkspaceSummary[];
    warn?: (warning: WorkspaceWarning) => void;
    validateOverride?: boolean;
  } = {},
): Promise<string> {
  return await resolveWorkspace({
    explicit: args.optional("workspace-id"),
    environmental: process.env.SWARM_CLOUD_WORKSPACE_ID,
    session: human,
    store: human.store,
    directory: options.directory ?? cloudWorkspaceDirectory(cloud, human.fetcher),
    ...(options.workspaces === undefined
      ? {}
      : { workspaces: options.workspaces }),
    ...(options.validateOverride === undefined
      ? {}
      : { validateOverride: options.validateOverride }),
    warn: options.warn ?? writeWorkspaceWarning,
  });
}

function uuid(value: string | undefined, field: string): string {
  if (
    value === undefined ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
      .test(value)
  ) {
    throw new Error(`server returned a malformed ${field}`);
  }
  return value;
}

function acceptedConnect(
  label: string,
  result: { response: ConnectCommandResult["response"] },
): ConnectCommandResult["response"] {
  if (result.response.status !== "accepted") {
    throw new Error(
      `${label} was rejected: ${result.response.reason ?? "domain rejection"}`,
    );
  }
  return result.response;
}

function printJson(value: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

async function profileIdentity(
  human: HumanSession,
): Promise<{ email: string | null; workspaceId: string | null }> {
  const profile = await human.store.withLock(
    () => human.store.readProfile(),
  );
  return profile.userId === human.userId
    ? {
      email: profile.email ?? null,
      workspaceId: profile.workspaceId,
    }
    : { email: null, workspaceId: null };
}

export const RUN_WORKSPACES_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "json", "profile", "host-session-id"] as const;

async function runWorkspaces(args: Arguments): Promise<void> {
  args.assertShape(RUN_WORKSPACES_1_ACCEPTED_FLAGS, 1);
  if(args.has('profile')) {
    const profile=await readAgentProfile(args.required('profile'),args.optional('host-session-id'));
    const managed=await profileSessionContext(profile,args.optional('host-session-id'));
    const data=await agentWorkspaces(profile,bindSessionProof(fetch,managed?sessionProofOf(managed.context):null));
    if(args.has('json')) printJson(data); else for(const row of data.workspaces) process.stdout.write(`${row.workspace_id}  ${row.name}\n`);
    return;
  }
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  const directory = cloudWorkspaceDirectory(cloud, human.fetcher);
  const projects = await directory.list(human);
  const profile = await profileIdentity(human);
  const selectedWorkspaceId = projects.some(
      (project) => project.workspace_id === profile.workspaceId,
    )
    ? profile.workspaceId
    : null;
  if (args.has("json")) {
    printJson({
      identity: {
        user_id: human.userId,
        email: profile.email,
      },
      selected_workspace_id: selectedWorkspaceId,
      projects,
      known_gaps: archiveKnownGaps(),
    });
    return;
  }
  process.stdout.write(
    `${renderWorkspaces(projects, selectedWorkspaceId)}\n`,
  );
}

export const RUN_USE_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "json"] as const;

async function runUse(args: Arguments): Promise<void> {
  args.assertShape(RUN_USE_1_ACCEPTED_FLAGS, 2);
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  const directory = cloudWorkspaceDirectory(cloud, human.fetcher);
  const selected = await selectWorkspace(
    args.positionals[1]!,
    await directory.list(human),
    human.store,
    human.userId,
  );
  const message =
    `Selected workspace ${selected.name} (${selected.workspace_id}). Later commands will use it unless --workspace-id or SWARM_CLOUD_WORKSPACE_ID overrides it.`;
  if (args.has("json")) {
    printJson({
      code: "project_selected",
      message,
      project: selected,
    });
    return;
  }
  process.stdout.write(`${message}\n`);
}

export const RUN_NEW_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "name", "org-id", "json"] as const;

async function runNew(args: Arguments): Promise<void> {
  const named = args.has("name");
  if (named && args.positionals.length > 1) {
    throw new Error(
      "give the workspace name once: as a positional or as --name, not both",
    );
  }
  args.assertShape(RUN_NEW_1_ACCEPTED_FLAGS, named ? 1 : 2);
  // Validated before any credential or network work, so a typo costs one line.
  const name = (named ? args.required("name") : args.positionals[1]!).trim();
  assertWorkspaceName(name);
  const orgId = args.has("org-id") ? args.required("org-id") : undefined;
  if (orgId !== undefined && !UUID_RE.test(orgId)) throw new Error("--org-id must be a UUID");
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  // The id is ours: the workspace has no route to be addressed by until it exists,
  // so the server takes the one we propose rather than handing one back.
  const proposedId = randomUUID();
  let result: ConnectCommandResult;
  try {
    result = await new ThinCommandClient(cloud, human.fetcher).sendConnect({
      command: { kind: "create_workspace", workspace_id: proposedId, name, ...(orgId ? { org_id: orgId } : {}) },
      credential: human.accessToken,
    });
  } catch (error) {
    if (error instanceof CommandTransportError) {
      throw new CommandTransportError(
        `${error.message}; run cswarm workspaces to see whether the workspace exists before creating it again`,
      );
    }
    throw error;
  }
  const response = acceptedConnect("workspace creation", result);
  const created = uuid(response.workspace_id, "workspace_id");
  if (created !== proposedId) {
    throw new Error(
      "the server confirmed a different workspace than this command created; run cswarm workspaces before doing anything else",
    );
  }
  await writeWorkspaceDefault(human.store, human.userId, created);
  const message =
    `Created workspace ${name} (${created}). It is now your selected workspace, so later commands will use it unless --workspace-id or SWARM_CLOUD_WORKSPACE_ID overrides it.`;
  const next =
    `Next: cswarm invite --email <address> brings someone in, and cswarm working-on "<what>" tells them what you have started.`;
  if (args.has("json")) {
    printJson({
      code: "project_created",
      message: `${message} ${next}`,
      project: {
        workspace_id: created,
        name,
        stream_id: typeof response.stream_id === "string" &&
            UUID_RE.test(response.stream_id)
          ? response.stream_id
          : null,
      },
    });
    return;
  }
  process.stdout.write(`${message}\n${next}\n`);
}

export const RUN_TARGET_3_ACCEPTED_FLAGS = ["json"] as const;

export const RUN_TARGET_2_ACCEPTED_FLAGS = ["url", "anon-key", "json"] as const;

export const RUN_TARGET_1_ACCEPTED_FLAGS = ["json", "reveal-anon-key"] as const;

async function runTarget(args: Arguments): Promise<void> {
  const action = args.positionals[1] ?? "show";
  if (action === "show") {
    /* D-079: `--reveal-anon-key` is opt-in. Agent credentials never inherit a human's saved
     * target, and that refusal names --url/--anon-key — so without this flag the CLI demanded a
     * value no command returned, and an agent on a second machine satisfied it by reading
     * ~/.cswarm/credentials.d/ directly. The key is public (RLS-protected, and published in a
     * meta tag on every page of commonswarm.com), so there is no secret to withhold; the default
     * stays fingerprinted only so a 208-character JWT does not land in logs by accident. */
    args.assertShape(
      RUN_TARGET_1_ACCEPTED_FLAGS,
      args.positionals[1] === undefined ? 1 : 2,
    );
    const reveal = args.has("reveal-anon-key");
    const saved = await readCurrentTarget();
    if (args.has("json")) {
      printJson({
        current_target: saved === null ? null : currentTargetSummary(saved, reveal),
      });
      return;
    }
    if (saved === null) {
      process.stdout.write(
        "No current Cloud target is saved. Start with cswarm accept --link-stdin, or run cswarm target set --url https://api.commonswarm.com --anon-key <key> for the hosted service (the anon key is public, in the meta tags at https://commonswarm.com/start); a self-hosted deployment uses its own URL and key.\n",
      );
      return;
    }
    const summary = currentTargetSummary(saved, reveal);
    process.stdout.write(
      `Current Cloud target: ${summary.url}\nAnon key fingerprint: ${summary.anon_key_fingerprint}\n`
          + (summary.anon_key === undefined
            ? ""
            : `Anon key: ${summary.anon_key}\n`),
    );
    return;
  }
  if (action === "set") {
    args.assertShape(RUN_TARGET_2_ACCEPTED_FLAGS, 2);
    const selected = cloudTarget(
      args.required("url"),
      args.required("anon-key"),
    );
    await writeCurrentTarget(selected);
    const summary = currentTargetSummary(selected);
    if (args.has("json")) {
      printJson({
        code: "current_target_set",
        current_target: summary,
      });
      return;
    }
    process.stdout.write(
      `Current Cloud target set to ${summary.url}. Later human commands will use it unless flags or environment variables override it.\n`,
    );
    return;
  }
  if (action === "clear") {
    args.assertShape(RUN_TARGET_3_ACCEPTED_FLAGS, 2);
    const removed = await clearCurrentTarget();
    if (args.has("json")) {
      printJson({
        code: removed ? "current_target_cleared" : "current_target_absent",
        removed,
      });
      return;
    }
    process.stdout.write(
      removed
        ? "Current Cloud target cleared. Saved login profiles were not deleted.\n"
        : "No current Cloud target was saved.\n",
    );
    return;
  }
  throw new Error(`unknown target command: ${action}`);
}

export const RUN_STATUS_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "json"] as const;

async function runStatus(args: Arguments): Promise<void> {
  args.assertShape(RUN_STATUS_1_ACCEPTED_FLAGS, 1);
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  const directory = cloudWorkspaceDirectory(cloud, human.fetcher);
  const projects = await directory.list(human);
  const profile = await profileIdentity(human);
  const identityLabel = sanitizeDisplayLabel(
    profile.email ?? human.userId,
    human.userId,
  );
  if (projects.length === 0) {
    const warnings: WorkspaceWarning[] = [];
    if (
      profile.workspaceId !== null &&
      await clearWorkspaceDefault(
        human.store,
        human.userId,
        profile.workspaceId,
      )
    ) {
      warnings.push(DEFAULT_MEMBERSHIP_REVOKED);
      if (!args.has("json")) writeWorkspaceWarning(warnings[0]!);
    }
    const message =
      "You're not in any workspaces yet. Ask a colleague to send you an invitation link, then accept it with cswarm accept --link-stdin.";
    if (args.has("json")) {
      printJson({
        identity: {
          user_id: human.userId,
          email: profile.email,
          device_id: human.deviceId,
        },
        project_count: 0,
        selected_project: null,
        message,
        members: [],
        agents: [],
        tasks: [],
        warnings,
      });
      return;
    }
    process.stdout.write(
      `You: ${identityLabel} (${human.userId})\nYou're not in any workspaces yet.\nAsk a colleague to send you an invitation link, then accept it with cswarm accept --link-stdin.\n`,
    );
    return;
  }
  const warnings: WorkspaceWarning[] = [];
  const selectedWorkspaceId = await workspaceId(args, cloud, human, {
    directory,
    workspaces: projects,
    warn: (warning) => {
      warnings.push(warning);
      if (!args.has("json")) writeWorkspaceWarning(warning);
    },
  });
  const selected = projects.find(
    (project) => project.workspace_id === selectedWorkspaceId,
  );
  if (!selected) throw new WorkspaceUnavailableError();
  const [baseStatus, signalStatus, renewalGrants, presenceRead, wakePathRead] = await Promise.all([
    directory.status(human, selectedWorkspaceId),
    settleSignalStatus(
      readSignals(cloud, {
        kind: "human",
        accessToken: human.accessToken,
        userId: human.userId,
      }, {
        workspaceId: selectedWorkspaceId,
        inbox: false,
        limit: 5,
      }, human.fetcher),
      readSignals(cloud, {
        kind: "human",
        accessToken: human.accessToken,
        userId: human.userId,
      }, {
        workspaceId: selectedWorkspaceId,
        inbox: true,
        kind: "ask",
        limit: 100,
      }, human.fetcher),
    ),
    readRenewalGrants(
      cloud,
      human.accessToken,
      selectedWorkspaceId,
      human.fetcher,
    ),
    readWorkspaceAgentPresence(
      cloud,
      human.accessToken,
      selectedWorkspaceId,
      human.fetcher,
    ).catch(() => ({ available: false, rows: [] })),
    readWorkspaceAgentWakePath(
      cloud,
      human.accessToken,
      selectedWorkspaceId,
      human.fetcher,
    ).catch(() => ({ available: false, rows: [] })),
  ]);
  const grantsByPrincipal = new Map(
    renewalGrants.map((grant) => [grant.principal_id, grant]),
  );
  const presenceByPrincipal = new Map(
    presenceRead.rows.map((row) => [row.principal_id, row]),
  );
  const wakePathByPrincipal = new Map(
    wakePathRead.rows.map((row) => [row.principal_id, row]),
  );
  const now = Date.now();
  const enrichedAgents = await Promise.all(
    baseStatus.agents.map(async (agent) => {
      const grant = grantsByPrincipal.get(agent.principal_id);
      const localHealth = agent.transport === "local"
        ? await checkLocalSeatWakeHealth({
            profileId: cloud.profileId,
            workspaceId: selectedWorkspaceId,
            principalId: agent.principal_id,
            now,
          }).catch(() => null)
        : null;
      const localListenerFailure =
        localHealth !== null && localHealth.listener.effective_state === "failed"
          ? (localHealth.listener.error_code ?? "unknown")
          : null;
      const connection = agent.revoked
        ? "removed"
        : grant?.revoked_at != null
        ? "key_off"
        : grant?.suspended_at != null
        ? "paused"
        : grant?.connection_expired_at != null
        ? "key_ended"
        : "live";
      const wakePath = wakePathByPrincipal.get(agent.principal_id);
      const seatStatus = presenceRead.available || wakePathRead.available
        ? classifySeatStatus({
            transport: agent.transport,
            turnOnly: agent.turn_only,
            connection,
            revoked: agent.revoked,
            suspended: grant?.suspended_at != null,
            ...(presenceRead.available
              ? { presence: presenceByPrincipal.get(agent.principal_id) ?? null }
              : {}),
            waitingSince: wakePath?.oldest_unobserved_at ?? null,
            unseenCount: wakePath?.unseen_count ?? null,
          }, now)
        : undefined;
      return {
        ...agent,
        ...(grant !== undefined ? { renewal_grant: grant } : {}),
        ...(seatStatus !== undefined ? { seat_status: seatStatus } : {}),
        ...(localListenerFailure !== null
          ? { local_listener_failure: localListenerFailure }
          : {}),
      };
    }),
  );
  const status: WorkspaceStatus = {
    ...baseStatus,
    agents: enrichedAgents,
  };
  const statusWarnings: Array<
    WorkspaceWarning | { code: "signal_status_unavailable"; message: string }
  > = [...warnings];
  if (signalStatus.warning !== null) {
    statusWarnings.push({
      code: "signal_status_unavailable",
      message: signalStatus.warning,
    });
  }
  if (args.has("json")) {
    printJson({
      identity: {
        user_id: human.userId,
        email: profile.email,
        device_id: human.deviceId,
      },
      project_count: projects.length,
      selected_project: selected,
      members: status.members,
      agents: status.agents,
      renewal_grants: renewalGrants,
      tasks: status.tasks,
      recent_signals: signalStatus.recentSignals,
      inbox_asks_waiting: signalStatus.waitingAsks,
      warnings: statusWarnings,
      known_gaps: archiveKnownGaps(),
    });
    return;
  }
  const renderedSignalStatus = signalStatus.warning === null
    ? renderSignalStatus(
      signalStatus.recentSignals!,
      signalStatus.waitingAsks!,
      {
        authors: signalAuthorLabelsFromStatus(status, human.userId),
      },
    )
    : `Recent signals:\n${signalStatus.warning}`;
  process.stdout.write(`${renderStatus({
    userId: human.userId,
    identityLabel,
    projectCount: projects.length,
    selected,
    status,
  })}\n\n${renderedSignalStatus}\n`);
}

export const RUN_INVITE_2_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "email", "json"] as const;

export const RUN_INVITE_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "invitation-id", "json"] as const;

async function runInvite(args: Arguments): Promise<void> {
  /* `--json` is accepted and has no effect: this verb's receipt is already JSON on stdout,
   * with narration on stderr. It is allowed because refusing it was a trap — `--json` works
   * on status/feed/inbox/workspaces/listen-status, so a caller reasonably assumes it works
   * here, and `mint --json > cred.json` left an EMPTY file (shell truncation, then a failed
   * command writing nothing to stdout). See D-064. */
  /* `cswarm invite revoke` — D-069.
   *
   * An invitation is a bearer capability with a TTL of up to seven days, and until now it was
   * the ONLY capability in this product that could not be withdrawn: `principal revoke`,
   * `token revoke` and `link revoke` all exist. The reducer and the command edge have supported
   * `revoke_invitation` all along (9 references in the edge, 0 in this file) — nothing reached
   * it. So a link that was forwarded, pasted into a chat, or read over a shoulder had no remedy
   * at all.
   *
   * Client-only: no edge deploy, nothing near the D-047 freeze. */
  if (args.positionals[1] === "revoke") {
    args.assertShape(
      RUN_INVITE_1_ACCEPTED_FLAGS,
      2,
    );
    const cloud = await target(args);
    const human = await humanCredential(args, cloud);
    const workspace = await workspaceId(args, cloud, human);
    const invitationId = args.required("invitation-id");
    const revoked = (
      await sendConnectWithPending(
        new ThinCommandClient(cloud, human.fetcher),
        human,
        workspace,
        { kind: "revoke_invitation", invitation_id: invitationId },
      )
    ).response;
    if (revoked.status !== "accepted") {
      /* Report the refusal and DO NOT infer what it implies about the link. The obvious
       * wording — "anyone holding the link can still use it" — is false for the commonest
       * refusal: `invitation_not_live` means the invitation was already accepted or revoked, so
       * the link is dead and the sentence would tell an operator to panic about a spent
       * capability. Naming a consequence the refusal does not establish is exactly the
       * cause-splitting that produced three defects on the logout path (D-060). */
      throw new Error(
        `The invitation was not revoked: ${
          revoked.reason ?? "required condition not met"
        }.`,
      );
    }
    const output = {
      message:
        "Invitation revoked. The link no longer works, and anyone who already accepted it stays a member — remove them with cswarm member remove.",
      status: revoked.status,
      invitation_id: invitationId,
      command_event_ids: revoked.event_ids,
    };
    if (args.has("json")) printJson(output);
    else process.stdout.write(`${output.message}\n`);
    return;
  }
  args.assertShape(RUN_INVITE_2_ACCEPTED_FLAGS, 1);
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  const workspace = await workspaceId(args, cloud, human);
  const response = acceptedConnect(
    "invite",
    await sendConnectWithPending(
      new ThinCommandClient(cloud, human.fetcher),
      human,
      workspace,
      { kind: "invite_member", email: args.required("email") },
    ),
  );
  if (response.invitation_token === undefined) {
    throw new Error(
      "the invitation was accepted on a prior attempt, but its secret is fresh-response-only; run invite again to issue a new capability",
    );
  }
  assertInvitationToken(response.invitation_token);
  const responseWorkspaceId = uuid(response.workspace_id, "workspace_id");
  if (
    typeof response.workspace_name !== "string" ||
    typeof response.inviter_display_name !== "string"
  ) {
    throw new Error(
      "the invitation was created without its fresh display labels; run invite again to issue a complete link",
    );
  }
  const payload: InviteLinkPayload = {
    v: 1,
    url: cloud.url,
    anon_key: cloud.anonKey,
    workspace_id: responseWorkspaceId,
    invitation_token: response.invitation_token,
    workspace_name: response.workspace_name,
    inviter_display_name: response.inviter_display_name,
    ...(typeof response.inviter_user_id === "string"
      ? { inviter_user_id: response.inviter_user_id }
      : {}),
  };
  const inviteLink = encodeInviteLink(payload);
  printJson({
    message:
      "Invitation created. Share the one-time link below with its intended recipient. It can be accepted once before it expires; use a distinct verified email for a second person.",
    status: response.status,
    invitation_id: uuid(response.invitation_id, "invitation_id"),
    invite_link: inviteLink,
  });
}

export const RUN_MEMBER_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "confirm", "json"] as const;

async function runMember(args: Arguments): Promise<void> {
  args.assertShape(
    RUN_MEMBER_1_ACCEPTED_FLAGS,
    3,
  );
  if (args.positionals[1] !== "remove") {
    throw new UsageError(
      `unknown member command: ${args.positionals[1] ?? "(missing)"}`,
    );
  }
  const selector = args.positionals[2]!;
  if (args.required("confirm") !== selector) {
    throw new Error(
      "--confirm must exactly repeat the member selector; no request was sent",
    );
  }
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  const directory = cloudWorkspaceDirectory(cloud, human.fetcher);
  const workspace = await workspaceId(args, cloud, human, { directory });
  const status = await directory.status(human, workspace);
  const selected = resolveWorkspaceMember(selector, status.members);
  const response = (
    await sendConnectWithPending(
      new ThinCommandClient(cloud, human.fetcher),
      human,
      workspace,
      { kind: "remove_member", user_id: selected.user_id },
    )
  ).response;
  if (response.status !== "accepted") {
    const reason: string = response.reason ?? "";
    const recovery = reason === "landing_authority_unresolved"
      ? " Transfer this member's repository landing authority with the separate audited transfer command, then retry."
      : reason === "last_owner"
      ? " Promote another Owner before retrying."
      : "";
    throw new Error(
      `Member removal was rejected: ${
        reason || "domain rejection"
      }. No membership change was recorded.${recovery}`,
    );
  }
  const output = {
    message:
      `Removed ${selected.name} (${selected.user_id}) from this workspace. Their access to other workspaces was not changed.`,
    status: response.status,
    user_id: selected.user_id,
    command_event_ids: response.event_ids,
  };
  if (args.has("json")) {
    printJson(output);
  } else {
    process.stdout.write(`${output.message}\n`);
  }
}

export const RUN_WORKSPACE_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "confirm", "json"] as const;

async function runWorkspace(args: Arguments): Promise<void> {
  args.assertShape(RUN_WORKSPACE_1_ACCEPTED_FLAGS, 3);
  if (args.positionals[1] !== "close") {
    throw new UsageError(
      `unknown workspace command: ${args.positionals[1] ?? "(missing)"}`,
    );
  }
  const selector = args.positionals[2]!;
  if (args.required("confirm") !== selector) {
    throw new Error(
      "--confirm must exactly repeat the workspace selector; no request was sent",
    );
  }
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  const directory = cloudWorkspaceDirectory(cloud, human.fetcher);
  const projects = await directory.list(human);
  const selected = resolveWorkspaceSelector(selector, projects);
  const response = (
    await sendConnectWithPending(
      new ThinCommandClient(cloud, human.fetcher),
      human,
      selected.workspace_id,
      { kind: "archive_workspace" },
    )
  ).response;
  if (response.status !== "accepted") {
    throw new Error(
      `Workspace close was rejected: ${
        response.reason ?? "domain rejection"
      }. The workspace is still open.`,
    );
  }

  const { closedWasSelected, nextWorkspace, selectedWorkspaceId } =
    await updateWorkspaceDefaultAfterClose(
      human.store,
      human.userId,
      selected.workspace_id,
      projects,
    );
  const message = nextWorkspace
    ? `Closed workspace ${selected.name} (${selected.workspace_id}). It is hidden for everyone, and ${nextWorkspace.name} (${nextWorkspace.workspace_id}) is now selected.`
    : closedWasSelected
    ? `Closed workspace ${selected.name} (${selected.workspace_id}). It is hidden for everyone. No live workspace remains, so the selected workspace was cleared.`
    : `Closed workspace ${selected.name} (${selected.workspace_id}). It is hidden for everyone. Your selected workspace was not changed.`;
  const output = {
    message,
    status: response.status,
    workspace_id: selected.workspace_id,
    selected_workspace_id: selectedWorkspaceId,
    command_event_ids: response.event_ids,
  };
  if (args.has("json")) printJson(output);
  else process.stdout.write(`${message}\n`);
}

async function runLegacyAccept(args: Arguments): Promise<void> {
  const invitationToken = await invitationCredential(args);
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  const response = acceptedConnect(
    "accept",
    await sendConnectWithPending(
      new ThinCommandClient(cloud, human.fetcher),
      human,
      undefined,
      { kind: "accept_invitation", token: invitationToken },
    ),
  );
  const acceptedWorkspace = uuid(response.workspace_id, "workspace_id");
  await writeWorkspaceDefault(human.store, human.userId, acceptedWorkspace);
  await writeCurrentTarget(cloud);
  printJson({
    message:
      "Invitation accepted. CommonSwarm saved the workspace as your default so later commands need fewer flags.",
    status: response.status,
    workspace_id: acceptedWorkspace,
  });
}

export const ACCEPT_LINK_REFUSED_FLAGS = ["url", "anon-key"] as const;

function progressWriter(json: boolean): (progress: AcceptProgress) => void {
  return (progress) =>
    writeAcceptProgress(progress, {
      json,
      stdout: process.stdout,
      stderr: process.stderr,
    });
}

async function runLinkAccept(
  args: Arguments,
  payload: InviteLinkPayload, provider: LoginProvider,
): Promise<void> {
  if (ACCEPT_LINK_REFUSED_FLAGS.some(flag => args.has(flag))) {
    throw new Error(
      "an invite link supplies its complete Cloud target; do not combine it with --url or --anon-key",
    );
  }
  const cloud = inviteCloudTarget(payload.url, payload.anon_key);
  const json = args.has("json");
  const pinOriginOnce = originPin({
    interactive: Boolean(process.stdin.isTTY && !json && !args.has("link-stdin")),
    output: process.stderr,
    readConfirmation: process.stdin.isTTY
      ? async () => await confirmationLine("")
      : undefined,
    devAllowedOrigins: process.env.CSWARM_DEV_ALLOWED_ORIGINS,
  });
  await pinOriginOnce(cloud);
  const credentials = await store(args, cloud);
  let acceptFetch: typeof fetch | undefined;
  const operations = cloudAcceptOperations(cloud, credentials,
    (input, init) => (acceptFetch ?? fetch)(input, init));
  const emit = progressWriter(json);
  const runtime = {
    ...operations,
    pinOrigin: pinOriginOnce,
    async currentSession(
      selected: CloudTarget,
      selectedStore: CredentialStore,
    ): Promise<AcceptSession | null> {
      try {
        const refreshed = await refreshedCredential(selected, selectedStore);
        acceptFetch = humanSessionFetch(selected, selectedStore, refreshed);
        const profile = await selectedStore.readProfile();
        return {
          ...refreshed,
          email: profile.userId === refreshed.userId
            ? profile.email ?? null
            : null,
        };
      } catch (error) {
        if (error instanceof HumanSessionError &&
            (error.code === "human_session_missing" || error.code === "human_session_refresh_failed")) return null;
        throw error;
      }
    },
    async loginSession(
      selected: CloudTarget,
      selectedStore: CredentialStore,
    ): Promise<AcceptSession> {
      const result = await login({
        target: selected, provider,
        store: selectedStore,
        openBrowser: args.has("no-browser") ? async () => false : undefined,
        input: args.has("no-browser") ? process.stdin : undefined,
        output: process.stderr,
      });
      const refreshed = await refreshedCredential(selected, selectedStore);
      acceptFetch = humanSessionFetch(selected, selectedStore, refreshed);
      return { ...refreshed, email: result.email };
    },
    emit,
  };
  const result = await acceptInviteLink({
    payload,
    target: cloud,
    store: credentials,
    runtime,
    loginProviderLabel: loginProviderLabel(provider),
    ...(args.optional("name") === undefined
      ? {}
      : { explicitName: args.required("name") }),
    ...(args.has("allow-duplicate-name") ? { allowDuplicateName: true as const } : {}),
  });
  await writeCurrentTarget(cloud);
  if (json) {
    process.stdout.write(`${JSON.stringify({
      type: "result",
      status: "connected",
      workspace_id: result.workspaceId,
      principal_id: result.principalId,
      principal_name: result.principalName,
      accepted_fresh: result.acceptedFresh,
      checkpoint_short_circuit: result.checkpointShortCircuit,
    })}\n`);
  }
}
export const RUN_ACCEPT_2_ACCEPTED_FLAGS = [...TARGET_FLAGS, "no-browser", "json", "name", "allow-duplicate-name", "provider"] as const;

export const RUN_ACCEPT_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "link-stdin", "no-browser", "json", "name", "allow-duplicate-name", "provider"] as const;

async function runAccept(args: Arguments): Promise<void> {
  if (args.has("link-stdin")) {
    args.assertShape(
      RUN_ACCEPT_1_ACCEPTED_FLAGS,
      1,
    );
    const payload = decodeInviteLink(await stdinInviteLink());
    await runLinkAccept(args, payload, loginProvider(args));
    return;
  }
  if (args.has("invitation-token-stdin")) {
    await runLegacyAccept(args);
    return;
  }
  if (args.positionals.length !== 2) {
    throw new Error(
      "accept expects one https://...#invite=<payload> link, cswarm://accept/<payload>, or swm_inv_ invitation capability",
    );
  }
  const parsed = parseAcceptPositional(args.positionals[1]!);
  if (parsed.mode === "token") {
    await runLegacyAccept(args);
    return;
  }
  args.assertShape(
    RUN_ACCEPT_2_ACCEPTED_FLAGS,
    2,
  );
  process.stderr.write(
    "Warning: positional invite links may be recorded in shell history and process listings; prefer --link-stdin.\n",
  );
  await runLinkAccept(args, parsed.payload, loginProvider(args));
}

export const RUN_PRINCIPAL_2_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "principal-id", "json"] as const;
export const RUN_PRINCIPAL_3_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "principal-id", "name", "json"] as const;

export const RUN_PRINCIPAL_1_ACCEPTED_FLAGS = [
      ...TARGET_FLAGS,
      "workspace-id",
      "name",
      "json",
      "allow-duplicate-name",
    ] as const;

async function runPrincipal(args: Arguments): Promise<void> {
  const action = args.positionals[1];
  if (action === "create") {
    /* `--json` accepted, no effect — see the note on `runInvite`. D-064. */
    args.assertShape(RUN_PRINCIPAL_1_ACCEPTED_FLAGS, 2);
    const cloud = await target(args);
    const human = await humanCredential(args, cloud);
    const workspace = await workspaceId(args, cloud, human);
    const response = acceptedConnect(
      "principal create",
      await sendConnectWithPending(
        new ThinCommandClient(cloud, human.fetcher),
        human,
        workspace,
        createAgentPrincipalCommand(
          args.required("name"),
          args.has("allow-duplicate-name"),
        ),
      ),
    );
    printJson({
      message:
        /* The visibility sentence is Verity's, and it is the whole fix for the disclosure it
         * found: every member can see every agent's NAME via `cswarm members`. Concealing them
         * is not an option — addressing depends on them — so the remedy is saying so at the one
         * moment a person chooses the name. Names like `wake-replier` or `uxtest-fixture-r1`
         * disclose what someone has been working on, and eventually one will name a customer or
         * an unreleased feature. */
        "Agent identity created. It makes this machine's agent auditable inside the shared workspace. Its name is visible to everyone in the workspace, so avoid naming it after anything private.",
      status: response.status,
      principal_id: uuid(response.principal_id, "principal_id"),
    });
    return;
  }
  if (action === "revoke") {
    args.assertShape(RUN_PRINCIPAL_2_ACCEPTED_FLAGS, 2);
    const cloud = await target(args);
    const human = await humanCredential(args, cloud);
    const workspace = await workspaceId(args, cloud, human);
    const principalId = args.required("principal-id");
    const response = (
      await sendConnectWithPending(
        new ThinCommandClient(cloud, human.fetcher),
        human,
        workspace,
        { kind: "revoke_agent_principal", principal_id: principalId },
      )
    ).response;
    if (response.status !== "accepted") {
      throw new Error(
        `Agent identity revocation was refused: ${
          response.reason ?? "required condition not met"
        }. The identity and its credentials are unchanged.`,
      );
    }
    const output = {
      message:
        "Agent identity revoked. Its credentials can no longer post or renew, and collaborators will no longer see it as active.",
      status: response.status,
      principal_id: principalId,
      command_event_ids: response.event_ids,
    };
    if (args.has("json")) {
      printJson(output);
    } else {
      process.stdout.write(`${output.message}\n`);
    }
    return;
  }
  if (action === "rename") {
    args.assertShape(RUN_PRINCIPAL_3_ACCEPTED_FLAGS, 2);
    // The flags are checked before any discovery, sign-in or stored credential is touched.
    const principalId = args.required("principal-id");
    const name = args.required("name");
    const cloud = await target(args);
    const human = await humanCredential(args, cloud);
    const workspace = await workspaceId(args, cloud, human);
    const response = (
      await sendConnectWithPending(
        new ThinCommandClient(cloud, human.fetcher),
        human,
        workspace,
        { kind: "rename_agent", principal_id: principalId, name },
      )
    ).response;
    if (response.status !== "accepted") {
      const reason = String(response.reason ?? "");
      throw new Error(reason === "principal_name_taken"
        ? `Another agent in this workspace already uses the name "${name}", ignoring case. Choose another name.`
        : `The rename was refused: ${reason || "required condition not met"}. The agent keeps its name.`);
    }
    const output = {
      message: `Agent renamed to "${name}". It keeps its identity, mentions and history, and sees the new name on its next turn.`,
      status: response.status,
      principal_id: principalId,
      name,
      command_event_ids: response.event_ids,
    };
    if (args.has("json")) {
      printJson(output);
    } else {
      process.stdout.write(`${output.message}\n`);
    }
    return;
  }
  throw new Error(`unknown principal command: ${action ?? "(missing)"}`);
}

/**
 * ★ THE GRANT IS NOT CREATED FROM HERE ANY MORE, AND THIS FUNCTION IS GONE.
 *
 * It used to send a `create_renewal_grant` command before minting. THE REDUCER NEVER
 * IMPLEMENTED THAT KIND — `git grep create_renewal_grant src/protocol` returns nothing — so
 * the command was refused as `invalid_request` on every deployment that has ever existed.
 * The failure was caught and reported as advice:
 *
 *   "this deployment did not open a renewal window ... The credential below still works,
 *    but it will not renew itself — re-issue one by hand when it expires."
 *
 * That sentence was FALSE, and it was printed on every single mint. The server creates the
 * grant atomically inside the mint transaction (supabase/functions/command/index.ts, "THE
 * RENEWAL GRANT IS CREATED HERE, IN THE SAME TRANSACTION AS THE TOKEN"), precisely because
 * an earlier version had this same split and shipped root tokens with renewal_grant_id NULL.
 * So the grant existed, renewal worked, and the CLI told every operator it did not — which
 * is worse than saying nothing, because the remedy it recommends is hand-rotation.
 *
 * Measured in production on 2026-07-29, not inferred: a minted credential printed the
 * warning above, and the very next agent call renewed against a grant the server had already
 * created. Two builds of the same feature disagreeing about whose job it was is what this
 * removal ends.
 *
 * There is nothing to put in its place. "Mint one, get one, atomically" is the whole design.
 */

export const RUN_TOKEN_1_ACCEPTED_FLAGS = [
      ...TARGET_FLAGS,
      "workspace-id",
      "principal-id",
      "run-id",
      "task-id",
      "epoch",
      "ttl-ms",
      "renewal-horizon-days",
      "standing",
      "confirm-standing",
      /* `--json` accepted, no effect — see the note on `runInvite`. D-064. */
      "json",
    ] as const;

async function runToken(args: Arguments): Promise<void> {
  const action = args.positionals[1];
  if (action === "revoke") {
    await runTokenRevoke(args);
    return;
  }
  args.assertShape(
    RUN_TOKEN_1_ACCEPTED_FLAGS,
    2,
  );
  if (action !== "mint") {
    throw new Error(`unknown token command: ${action ?? "(missing)"}`);
  }
  // The default requests the existing unbounded standing contract. Legacy horizon
  // flags still request a technical timebox; they never set an owner policy date.
  const horizonDays = args.optional("renewal-horizon-days");
  const standing = args.has("standing") || horizonDays === undefined;
  if (args.has("confirm-standing") && !args.has("standing")) {
    throw new UsageError("--confirm-standing is valid only with --standing");
  }
  if (args.has("standing") && horizonDays !== undefined) {
    throw new UsageError(
      "--standing and --renewal-horizon-days conflict: a standing grant has no renewal horizon",
    );
  }
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  const workspace = await workspaceId(args, cloud, human);
  const ttl = args.optional("ttl-ms");
  const principalId = args.required("principal-id");
  const runId = args.required("run-id");
  const horizonMs = standing ? null : integer(args, "renewal-horizon-days", {
    minimum: 1,
    maximum: Math.floor(RENEWAL_HORIZON_MAX_MS / 86_400_000),
  }) * 86_400_000;
  /* No separate grant call. The server creates the renewal grant in the same transaction
     as the token, so a successful mint IS a grant. The selected horizon is part of that
     same request and is enforced by the server; standing carries no horizon. */
  const response = acceptedConnect(
    "token mint",
    await sendConnectWithPending(
      new ThinCommandClient(cloud, human.fetcher),
      human,
      workspace,
      {
        kind: "mint_agent_token",
        principal_id: principalId,
        run_id: runId,
        task_id: args.required("task-id"),
        epoch: integer(args, "epoch"),
        device_id: human.deviceId,
        renewal_kind: standing ? "standing" : "timeboxed",
        ...(horizonMs === null ? {} : { renewal_horizon_ms: horizonMs }),
        ...(ttl === undefined
          ? {}
          : {
            ttl_ms: integer(args, "ttl-ms", {
              minimum: 1,
              maximum: 2_592_000_000,
            }),
          }),
      },
    ),
  );
  if (response.agent_token === undefined) {
    throw new Error(
      "the token mint was accepted on a prior attempt, but its secret is fresh-response-only; run token mint again to issue a new credential",
    );
  }
  assertAgentToken(response.agent_token);
  const expiresAt = mintedExpiry(response);
  const mintedRunId = uuid(response.run_id, "run_id");
  const mintedTokenId = uuid(response.token_id, "token_id");
  try {
    await withAgentDeadline(10_000, async (fetcher, signal) => {
      // A lost read reply may already have committed first use. Retry that same
      // proof once; never mint another credential to resolve an unknown read.
      for (let attempt = 0; ; attempt++) {
        try {
          const directory = await readAgentSignalDirectory(cloud, response.agent_token!, workspace, { fetcher, signal });
          const identity = directory.identity;
          if (identity?.credential_valid !== true || identity.principal_id !== principalId ||
              identity.workspace_id !== workspace ||
              (identity.run_id !== undefined && identity.run_id !== mintedRunId) ||
              !directory.agents.some(agent => agent.principal_id === principalId && agent.owner_user_id === identity.owner_user_id)) {
            throw new AgentSetupError("authenticated_identity_mismatch", "The issued identity was not confirmed.");
          }
          return;
        } catch (error) {
          if (attempt !== 0 || signal.aborted ||
              !(error instanceof SignalTransportError || error instanceof SignalReadTimeoutError)) throw error;
          await new Promise(resolve => setTimeout(resolve, 250));
        }
      }
    });
  } catch (error) {
    const http = followHttpDetails(error);
    const envelope = followErrorEnvelope(error);
    let reason = "The authentication outcome is unconfirmed.";
    if (error instanceof AgentSetupError && error.code === "authenticated_identity_mismatch") {
      reason = "The service did not confirm the issued agent and workspace.";
    } else if (http?.status === 401) {
      reason = "The service refused the issued credential (HTTP 401); the cause is unconfirmed.";
    } else if (http?.status === 403) {
      reason = "The service refused permission (HTTP 403); the cause is unconfirmed.";
    } else if (error instanceof SignalTransportError || error instanceof SignalReadTimeoutError ||
        (error instanceof AgentSetupError && error.code === "check_timeout") ||
        (http !== null && (http.status === 429 || http.status >= 500) && envelope.retryable !== false)) {
      reason = "The authentication response could not be confirmed after the bounded attempt.";
    }
    throw new Error(`The credential was issued. No credential was exported; setup is incomplete. ${reason} ` +
      `Its secret is fresh-response-only; replay cannot recover it. Existing connections were kept. ` +
      `The owner can explicitly revoke this issuance with cswarm token revoke --workspace-id ${workspace} --token-id ${mintedTokenId}. ` +
      `After checking access, the owner can explicitly issue a new credential with cswarm token mint --workspace-id ${workspace} --principal-id ${principalId} --run-id <fresh-uuid> --task-id <fresh-uuid> --epoch 0.`);
  }
  process.stderr.write("Credential issued and authenticated. Installation on the recipient is unconfirmed.\n");
  process.stderr.write(
    describeMintRenewal(
      expiresAt !== null,
      Math.round((horizonMs ?? RENEWAL_HORIZON_DEFAULT_MS) / 86_400_000),
      standing ? "standing" : "timeboxed",
      response,
    ),
  );
  printJson(agentCredentialArtifact({
    principalId,
    tokenId: mintedTokenId,
    runId: mintedRunId,
    token: response.agent_token,
    expiresAt,
  }));
}

/**
 * `cswarm grant resume` — explicit recovery for an existing paused grant.
 *
 * Legacy idle pauses remain resumable. The upgraded catalog does not create
 * new idle pauses; security restrictions must be resolved before renewal.
 *
 * NO CONFIRMATION FLAG, unlike `token mint --standing --confirm-standing`. The
 * confirm on minting exists because minting CREATES authority that outlives the
 * session. Resuming creates nothing: it returns a grant to the state it was
 * already in, under a gate that already lets this caller revoke it outright, and
 * the agent's tokens stay as short as they ever were. A confirmation prompt here
 * would be ceremony on the safe direction of a switch whose dangerous direction
 * has none.
 *
 * IT IS NOT `--force`, EITHER. A revoked grant is refused by the server and no
 * flag on this side changes that.
 */
export const RUN_GRANT_1_ACCEPTED_FLAGS = [
      ...TARGET_FLAGS,
      "workspace-id",
      "renewal-grant-id",
      /* `--json` accepted, no effect — see the note on `runInvite`. D-064. */
      "json",
    ] as const;

async function runGrant(args: Arguments): Promise<void> {
  const action = args.positionals[1];
  args.assertShape(
    RUN_GRANT_1_ACCEPTED_FLAGS,
    2,
  );
  if (action !== "resume") {
    throw new UsageError(`unknown grant command: ${action ?? "(missing)"}`);
  }
  const renewalGrantId = args.required("renewal-grant-id");
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  const workspace = await workspaceId(args, cloud, human);
  const response = acceptedConnect(
    "grant resume",
    await sendConnectWithPending(
      new ThinCommandClient(cloud, human.fetcher),
      human,
      workspace,
      { kind: "resume_renewal_grant", renewal_grant_id: renewalGrantId },
    ),
  );
  const resumedAt = response.resumed_at ?? null;
  /* WHAT IS NOW TRUE, AND WHAT THE READER STILL HAS TO DO. Exit 0 here does not
     mean the agent is working: nothing has contacted the agent, and renewal only
     restarts when the agent itself next tries. Saying "resumed" and stopping
     would let a reader treat this as the whole repair. */
  process.stdout.write(
    `Grant resumed${resumedAt === null ? "" : ` at ${resumedAt}`}.\n` +
      "Renewal is allowed again. Nothing has reached the agent yet: it starts " +
      "renewing when its own cswarm process next tries, so start that process " +
      "if it is not running.\n" +
      `Confirm with: cswarm whoami --agent-token-file <path>\n`,
  );
}

/**
 * Human token revoke names a token-id. Agent self-surrender pipes the artifact via
 * --agent-token-stdin, derives (or validates) token_id from that artifact, and never
 * accepts the secret as argv or prints it back.
 */
export const RUN_TOKEN_REVOKE_2_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "token-id", "json"] as const;

export const RUN_TOKEN_REVOKE_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "token-id", ...CREDENTIAL_FLAGS, "json", ...SESSION_CONTEXT_FLAGS] as const;

async function runTokenRevoke(args: Arguments): Promise<void> {
  // Agent self-surrender accepts both --agent-token-file and the existing --agent-token-stdin.
  if (hasAgentCredential(args)) {
    args.assertShape(
      RUN_TOKEN_REVOKE_1_ACCEPTED_FLAGS,
      2,
    );
    const cloud = await target(args);
    const agent = await agentCredential(args);
    const override = workspaceOverride(
      args.optional("workspace-id"),
      process.env.SWARM_CLOUD_WORKSPACE_ID,
    );
    if (override === null) {
      throw new Error(
        "agent token revoke requires --workspace-id or SWARM_CLOUD_WORKSPACE_ID",
      );
    }
    if (agent.tokenId === null) {
      throw new Error(
        "agent credential has no token_id; use the JSON artifact from token mint, not a bare secret",
      );
    }
    const requested = args.optional("token-id");
    if (requested !== undefined && requested.toLowerCase() !== agent.tokenId) {
      throw new Error(
        "token-id does not match the credential; no request was sent",
      );
    }
    const tokenId = agent.tokenId;
    const selected = args.optional("session-context") === undefined
      ? null
      : await commandWorkspaceAndCredential(args, cloud);
    const revoked = await revokeAgentToken({
      target: cloud,
      credential: selected?.bearer ?? await currentAgentBearer(cloud, override, agent),
      workspaceId: selected?.selectedWorkspace ?? override,
      tokenId,
      ...(selected === null ? {} : { fetcher: selected.fetcher }),
      ...(selected?.sessionContext === undefined
        ? {}
        : { context: selected.sessionContext }),
    });
    const output = {
      message:
        "This credential has been surrendered. It can no longer post or renew.",
      status: revoked.status,
      token_id: tokenId,
      command_event_ids: revoked.command_event_ids,
    };
    if (args.has("json")) {
      printJson(output);
    } else {
      process.stdout.write(`${output.message}\n`);
    }
    return;
  }

  args.assertShape(
    RUN_TOKEN_REVOKE_2_ACCEPTED_FLAGS,
    2,
  );
  const cloud = await target(args);
  const human = await dualAuthHumanCredential(args, cloud);
  const workspace = await workspaceId(args, cloud, human);
  const tokenId = args.required("token-id");
  const response = (
    await sendConnectWithPending(
      new ThinCommandClient(cloud, human.fetcher),
      human,
      workspace,
      { kind: "revoke_agent_token", token_id: tokenId },
    )
  ).response;
  if (response.status !== "accepted") {
    throw new Error(
      `Token revocation was refused: ${
        response.reason ?? "required condition not met"
      }. The credential is unchanged.`,
    );
  }
  const output = {
    message:
      "Agent credential revoked. It can no longer post or renew, and its renewal lineage is closed.",
    status: response.status,
    token_id: tokenId,
    command_event_ids: response.event_ids,
  };
  if (args.has("json")) {
    printJson(output);
  } else {
    process.stdout.write(`${output.message}\n`);
  }
}

/**
 * The six leaves a link holder can read, named here so --json states the allowlist
 * rather than leaving the person sharing a credential to infer it.
 */
const CAPABILITY_DISCLOSED_FIELDS = [
  "work_item.slug",
  "work_item.lifecycle",
  "repo.full_name",
  "inviter.display_name",
  "workspace.age_days",
  "expires_at",
] as const;

export const RUN_LINK_NEW_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "task-id", "ttl-ms", "site", "json"] as const;

async function runLinkNew(args: Arguments): Promise<void> {
  args.assertShape(
    RUN_LINK_NEW_1_ACCEPTED_FLAGS,
    2,
  );
  const taskId = args.required("task-id");
  if (!UUID_RE.test(taskId)) {
    throw new Error("--task-id must be the work item's UUID");
  }
  // Resolved before the request, not after: a mistyped origin must cost a line of
  // output, never a live credential we then cannot render as a usable link.
  const site = capabilitySiteOrigin(
    args.optional("site"),
    process.env.CSWARM_SITE_ORIGIN,
  );
  // Bounded here rather than at the call site, so every local objection to the command
  // is raised before any credential work happens.
  const ttl = args.has("ttl-ms")
    ? integer(args, "ttl-ms", {
      minimum: CAPABILITY_MIN_TTL_MS,
      maximum: CAPABILITY_MAX_TTL_MS,
    })
    : undefined;
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  // §7 human-mint-only is enforced by the command function, which is the authority. This
  // raises the same rule locally so the refusal names it: the server's answer is a uniform
  // 403 shared with "not an owner" and "no such work item", and an agent credential that
  // can never mint deserves to be told so without a round trip.
  assertHumanCapabilityCredential(human.accessToken, "create");
  const workspace = await workspaceId(args, cloud, human);
  const response = acceptedConnect(
    "link new",
    await sendCapabilityWithPending(
      new ThinCommandClient(cloud, human.fetcher),
      human,
      workspace,
      {
        kind: "mint_capability_url",
        task_id: taskId,
        ...(ttl === undefined ? {} : { ttl_ms: ttl }),
      },
    ),
  );
  if (response.capability_token === undefined) {
    // A replayed mint returns the id but never the credential — the server stores only
    // a hash. Naming the id here is what keeps the unseeable link revocable rather than
    // stranding it live until its TTL runs out; an id is a handle, not a credential.
    throw new Error(
      `this link was created on a prior attempt, and its credential is shown only in a fresh response — the server keeps just a hash, so it cannot be shown again; run cswarm link new to issue another, then run cswarm link revoke --capability-id ${
        uuid(response.capability_id, "capability_id")
      } to withdraw the one you cannot see`,
    );
  }
  assertCapabilityToken(response.capability_token);
  const capabilityId = uuid(response.capability_id, "capability_id");
  const expiresAt = capabilityTimestamp(response.expires_at, "expires_at");
  // The credential enters a string here and is written out once, immediately below.
  // It is never stored, never re-read, and never interpolated into an Error.
  const url = capabilityUrl(site, response.capability_token);
  if (args.has("json")) {
    printJson({
      message:
        `Capability link created. It is shown once and is never recoverable. ${CAPABILITY_DISCLOSURE}`,
      status: response.status,
      capability_id: capabilityId,
      capability_url: url,
      expires_at: expiresAt,
      shown_once: true,
      discloses: [...CAPABILITY_DISCLOSED_FIELDS],
    });
    return;
  }
  process.stdout.write(
    `${
      renderCapabilityMint({ url, taskId, capabilityId, expiresAt })
    }\n`,
  );
}

export const RUN_LINK_REVOKE_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "capability-id", "json"] as const;

async function runLinkRevoke(args: Arguments): Promise<void> {
  args.assertShape(
    RUN_LINK_REVOKE_1_ACCEPTED_FLAGS,
    2,
  );
  const capabilityId = args.required("capability-id");
  if (!UUID_RE.test(capabilityId)) {
    throw new Error(
      "--capability-id must be the id printed when the link was created",
    );
  }
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  // Revoke is human-only for the same reason and by the same server check
  // (capability_revoke_credential_kind_forbidden); say so here rather than at the 403.
  assertHumanCapabilityCredential(human.accessToken, "revoke");
  const workspace = await workspaceId(args, cloud, human);
  const response = acceptedConnect(
    "link revoke",
    await sendCapabilityWithPending(
      new ThinCommandClient(cloud, human.fetcher),
      human,
      workspace,
      { kind: "revoke_capability_url", capability_id: capabilityId },
    ),
  );
  const revoked = uuid(response.capability_id, "capability_id");
  const revokedAt = capabilityTimestamp(response.revoked_at, "revoked_at");
  const message = renderCapabilityRevoke(revoked, revokedAt);
  if (args.has("json")) {
    printJson({
      message,
      status: response.status,
      capability_id: revoked,
      revoked_at: revokedAt,
    });
    return;
  }
  process.stdout.write(`${message}\n`);
}

function command(args: Arguments, kind: string): Command {
  const taskId = args.required("task-id");
  switch (kind) {
    case "create":
      return { kind, task_id: taskId, slug: args.required("slug") };
    case "acquire":
      return {
        kind,
        task_id: taskId,
        ttl_ms: integer(args, "ttl-ms", { minimum: 1, maximum: 14_400_000 }),
      };
    case "renew":
      return {
        kind,
        task_id: taskId,
        epoch: integer(args, "epoch"),
        ttl_ms: integer(args, "ttl-ms", { minimum: 1, maximum: 14_400_000 }),
      };
    case "handoff":
      return {
        kind,
        task_id: taskId,
        epoch: integer(args, "epoch"),
        to_owner: args.required("to-owner"),
        ttl_ms: integer(args, "ttl-ms", { minimum: 1, maximum: 14_400_000 }),
      };
    case "takeover":
      return {
        kind,
        task_id: taskId,
        grant_id: nullableUuid(args, "grant-id"),
        ttl_ms: integer(args, "ttl-ms", { minimum: 1, maximum: 14_400_000 }),
      };
    case "submit": {
      const evidence = args.all("evidence");
      if (evidence.length === 0) throw new Error("--evidence is required");
      return {
        kind,
        task_id: taskId,
        epoch: integer(args, "epoch"),
        branch: args.required("branch"),
        head_sha: args.required("head-sha"),
        evidence_set: evidence,
      };
    }
    case "close": {
      const disposition = args.required("disposition");
      if (!["merged", "pr", "archive", "discard"].includes(disposition)) {
        throw new Error("--disposition must be merged, pr, archive, or discard");
      }
      return {
        kind,
        task_id: taskId,
        epoch: integer(args, "epoch"),
        disposition: disposition as "merged" | "pr" | "archive" | "discard",
        grant_id: nullableUuid(args, "grant-id"),
      };
    }
    case "reopen":
      return { kind, task_id: taskId, epoch: integer(args, "epoch") };
    default:
      throw new Error(`unknown task command: ${kind}`);
  }
}

function printable(result: CommandResult): Record<string, unknown> {
  return {
    message: result.response.status === "accepted"
      ? "Command accepted. The workspace recorded the change so collaborators and agents share the same authoritative state."
      : `Command rejected because ${
        result.response.reason ?? "a required condition was not met"
      }. No accepted state change was recorded.`,
    status: result.response.status,
    ok: result.response.ok,
    event_ids: result.response.event_ids,
    ...(result.response.class ? { class: result.response.class } : {}),
    ...(result.response.reason ? { reason: result.response.reason } : {}),
    ...(result.response.detail ? { detail: result.response.detail } : {}),
    ...(result.response.events ? { events: result.response.events } : {}),
    ...(result.projection ? { projection: result.projection } : {}),
  };
}

function printResult(label: string, result: CommandResult): void {
  process.stdout.write(`${label}: ${JSON.stringify(printable(result), null, 2)}\n`);
}

function accepted(label: string, result: CommandResult): void {
  printResult(label, result);
  if (result.response.status !== "accepted") {
    throw new Error(
      `${label} was rejected: ${result.response.reason ?? "domain rejection"}`,
    );
  }
}

/**
 * Opens the renewing session for a credential supplied through a secret channel (§2.3).
 *
 * The lineage key is derived from the credential the caller presented, so the successor
 * this run obtains is found again by the next run — which is the whole point: a one-shot
 * CLI that forgot its successor would be back at the bootstrap-expiry wall. When the store cannot
 * be opened (a read-only home directory, a hostile umask) renewal still happens, it just
 * does not outlive the process, and the caller is told so rather than left to find out at
 * expiry.
 */
async function agentSession(
  cloud: CloudTarget,
  workspaceId: string,
  agent: AgentCredentialInput,
  fetcher?: typeof fetch,
  listenerMode = false,
): Promise<AgentCredentialSession> {
  let store: Awaited<ReturnType<typeof agentCredentialStore>> | null = null;
  try {
    const candidate = await agentCredentialStore({
      target: cloud,
      lineageKey: credentialLineageKey(agent.token),
    });
    // An unusable store degrades to no renewal while the presented credential still works.
    await candidate.withLock(async () => {
      await candidate.read().catch(() => null);
    });
    store = candidate;
  } catch {
    process.stderr.write(
      "cswarm: this machine has nowhere safe to keep a renewed credential, so this credential will not renew itself and has to be re-issued by hand when it expires.\n",
    );
  }
  return await AgentCredentialSession.open({
    target: cloud,
    workspaceId,
    presented: {
      token: agent.token,
      tokenId: agent.tokenId,
      principalId: agent.principalId,
      runId: agent.runId,
      expiresAt: agent.expiresAt,
    },
    store,
    listenerMode,
    ...(fetcher ? { fetcher } : {}),
  });
}

/**
 * The newest bearer this machine holds for the presented credential, read from the lineage store
 * WITHOUT renewing. Read-only commands (resume, listen status and canary, session status/stop/start,
 * the revoke fallback) must never rotate a credential, and must never send a root token that a
 * renewal already superseded. No store, or a store for another lineage, falls back to the token given.
 */
export async function currentAgentBearer(cloud: CloudTarget, workspaceId: string, agent: AgentCredentialInput): Promise<string> {
  try {
    const store = await agentCredentialStore({ target: cloud, lineageKey: credentialLineageKey(agent.token), readOnly: true });
    const session = await AgentCredentialSession.open({
      target: cloud,
      workspaceId,
      presented: { token: agent.token, tokenId: agent.tokenId, principalId: agent.principalId, runId: agent.runId, expiresAt: agent.expiresAt },
      store,
      warn: () => {},
    });
    return session.current;
  } catch {
    return agent.token;
  }
}

async function commandWorkspaceAndCredential(
  args: Arguments,
  cloud: CloudTarget,
  options: { validateHumanWorkspace?: boolean } = {},
): Promise<{
  selectedWorkspace: string;
  bearer: string;
  credentials?: CredentialStore;
  kind: "human" | "agent";
  human?: HumanSession;
  agent?: AgentCredentialInput;
  session?: AgentCredentialSession;
  fetcher: typeof fetch;
  sessionContext?: SessionContextDocument;
}> {
  const override = workspaceOverride(
    args.optional("workspace-id"),
    process.env.SWARM_CLOUD_WORKSPACE_ID,
  );
  const contextPath = args.optional("session-context");
  if (hasAgentCredential(args)) {
    if (override === null) {
      throw new Error(
        "not logged in; agent credentials require --workspace-id or SWARM_CLOUD_WORKSPACE_ID because they never infer a human's workspace selection",
      );
    }
    const agent = await agentCredential(args);
    if (agent.principalId !== null) {
      recordResolvedAgentSeat({
        profileId: cloud.profileId,
        workspaceId: override,
        principalId: agent.principalId,
        ...(args.expandedProfileInputPath !== undefined
          ? { profilePath: args.expandedProfileInputPath }
          : {}),
        ...(args.expandedProfileHostSessionId !== undefined
          ? { hostSessionId: args.expandedProfileHostSessionId }
          : {}),
      });
    }
    /* With --session-context the silent token renewal below is an agent write
       too (spec section 8: renewal is fenced), so the context is read first and
       local identity is checked BEFORE the session is opened. Opening can
       renew the token. */
    const boundContext = contextPath === undefined ? null : await readSessionContext(contextPath);
    if (boundContext !== null) {
      const opened = await openBoundAgentCredential({
        context: boundContext,
        target: cloud,
        workspaceId: override,
        tokenPrincipalId: agent.principalId,
        tokenFile: args.optional("agent-token-file"),
        fetcher: fetch,
        openSession: (bound) => agentSession(cloud, args.expandedProfileHomeWorkspace ?? override, agent, bound),
      });
      return {
        selectedWorkspace: override,
        bearer: opened.bearer,
        kind: "agent",
        agent,
        session: opened.session,
        fetcher: opened.fetcher,
        sessionContext: boundContext,
      };
    }
    // Renewal is resolved HERE, before the first request rather than after a 401, so a
    // credential that is about to expire is replaced without the person watching ever
    // seeing a failure. Every caller below reads `bearer` as a plain string; the session
    // is what decided which string that is.
    const connectionContext=args.expandedProfileConnectionContextPath ? await readSessionContext(args.expandedProfileConnectionContextPath) : null;
    const profileFetcher=bindSessionProof(fetch,connectionContext ? sessionProofOf(connectionContext) : null);
    const session = await agentSession(cloud, args.expandedProfileHomeWorkspace ?? override, agent,profileFetcher);
    const bearer = await session.bearer();
    return {
      selectedWorkspace: override,
      bearer,
      kind: "agent",
      agent,
      session,
      fetcher: profileFetcher,
    };
  }
  const human = await dualAuthHumanCredential(args, cloud);
  if (contextPath !== undefined) {
    throw new Error("--session-context binds an agent execution session and cannot be used with a human login");
  }
  return {
    selectedWorkspace: await workspaceId(args, cloud, human, {
      validateOverride: options.validateHumanWorkspace ?? false,
    }),
    bearer: human.accessToken,
    credentials: human.store,
    kind: "human",
    human,
    fetcher: human.fetcher,
  };
}

function signalKind(value: string): SignalKind {
  if (!["working-on", "note", "ask"].includes(value)) {
    throw new Error("--kind must be working-on, note, or ask");
  }
  return value as SignalKind;
}

/**
 * `--channel`, checked here with the SAME sentence the command edge would have
 * returned, so a typo costs no round trip and a caller is never told a rule the
 * server does not apply. `src/cloud/channels.ts` explains why the rule is a
 * copy and what keeps the two byte-identical.
 */
/**
 * --channel for posting and reading. "general" (any case) is unfiled messages: a post omits the
 * channel, and a read filters strictly to channel_id NULL. Other names follow the slug rule.
 */
function channelOption(args: Arguments): string | undefined {
  const value = args.optional("channel");
  if (value === undefined) return undefined;
  if (isGeneralChannel(value)) return GENERAL_CHANNEL_SLUG;
  const problem = channelSlugProblem(value);
  if (problem !== null) throw new Error(problem);
  return normalizeChannelSlug(value);
}

/**
 * A read refused because the named channel is not in this workspace, said in
 * words rather than as a code.
 *
 * The AGENT read path sends the slug and the `read` edge resolves it, so this
 * is the one refusal the CLI cannot pre-empt with a local lookup — an agent
 * credential has no route to the channel list. It classifies on the typed HTTP
 * status and on the server's own stable error CODE, never on its prose (D-053);
 * the code is a slug the envelope parser already validates, and the sentence is
 * ours. Returns null for anything else, so the original error is rethrown
 * unchanged.
 */
function unknownChannelReadMessage(
  error: unknown,
  slug: string,
): string | null {
  const details = followHttpDetails(error);
  if (details === null || details.status !== 404) return null;
  if (followErrorEnvelope(error).error !== "channel_not_found") return null;
  return `There is no channel named ${slug} in this workspace. Nothing was read. Create it with cswarm channel create ${slug}, or drop --channel to read everything.`;
}

/**
 * One worker prompt turn's budget. Default is LISTENER_PROMPT_TIMEOUT_MS; the
 * floor keeps a typo from making every turn time out instantly, and the cap
 * keeps a wedged worker from holding a claimed signal for hours.
 */
function listenerTurnBudgetMs(value: string | undefined): number {
  if (value === undefined) return LISTENER_PROMPT_TIMEOUT_MS;
  const match = /^([1-9]\d*)(s|m|h)$/.exec(value);
  if (!match) {
    throw new Error("--turn-budget must be a duration such as 90s, 5m, or 1h");
  }
  const unit = match[2] === "s" ? 1_000 : match[2] === "m" ? 60_000 : 3_600_000;
  const milliseconds = Number(match[1]) * unit;
  if (
    !Number.isSafeInteger(milliseconds) ||
    milliseconds < 30_000 ||
    milliseconds > 3_600_000
  ) {
    throw new Error("--turn-budget must be between 30s and 60m");
  }
  return milliseconds;
}

/** Idle claim wait. Bounds and labels come from idle-poll.ts. */
export function listenerPollIntervalMs(value: string | undefined): number {
  return parseIdlePollIntervalMs(value);
}

export const LISTEN_START_REFUSED_FLAGS = ["defer-over"] as const;

/** Parse the public route before credentials or network work. */
export function listenerRouteConfiguration(
  routeValue: string | undefined,
  deferOverValue: string | undefined,
  args?: Arguments,
): { routeMode: ListenerRouteMode; deferOverChars: number | null } {
  const supplied = { route: routeValue, "defer-over": deferOverValue } as Record<string, string | undefined>;
  const refused = (LISTEN_START_REFUSED_FLAGS as readonly string[]).find(flag => supplied[flag] !== undefined || args?.has(flag));
  if (refused !== undefined) {
    throw new Error(refused === "defer-over" ? listenerDeferOverRefusedSentence() : `listen start cannot be combined with --${refused}`);
  }
  const routeMode = routeValue ?? LISTENER_ROUTE_MODES[0];
  if (!isLiveListenerRouteMode(routeMode)) {
    throw new Error(listenerRouteRefusedSentence(routeMode));
  }
  return { routeMode, deferOverChars: null };
}

/** End a turn by the renewal deadline, leaving the full renewal margin. */
export const TURN_BUDGET_CREDENTIAL_MARGIN_MS = RENEWAL_WINDOW_EXPIRY_MARGIN_MS;

/**
 * Bound one worker turn to the live credential's remaining lifetime.
 *
 * ★ Invariant: a worker turn never starts with a budget the live credential
 * cannot outlast. Renewal runs in bearer(), which nothing calls during a
 * prompt, so an unclamped turn longer than the credential's remaining life
 * ends with the listener stopped as credential loss
 * (predecessor_expired_local) because of a timeout setting. The floor keeps
 * the clamp recoverable rather than protective-in-name-only: a turn bounded
 * at 1s fails as the timeout class and is durably redelivered, where
 * outliving the credential stops the listener.
 */
export function clampTurnBudgetToCredential(
  budgetMs: number,
  credentialExpiresAt: number | null,
  nowMs: number,
): number {
  if (credentialExpiresAt === null) return budgetMs;
  const horizonMs = credentialExpiresAt - nowMs - TURN_BUDGET_CREDENTIAL_MARGIN_MS;
  return Math.max(1_000, Math.min(budgetMs, horizonMs));
}

/**
 * Decide one worker turn's budget, or refuse to start it.
 *
 * ★ Invariant: a turn starts ONLY with a credential proven to outlast it. Two
 * conditions defer the turn instead of attempting it — renewal FAILED at turn
 * start (`renewalFailed`), or the live credential's remaining lifetime is
 * already inside the rotation margin. Both throw
 * ListenerRenewalUnavailableError, a recoverable class the durable claim/ack
 * layer redelivers once rotation recovers. The 1s floor in
 * clampTurnBudgetToCredential is therefore reachable ONLY for a LIVE credential
 * whose remaining life is just over the margin (rotation-due-soon) — never for
 * a failed rotation or a credential already inside the margin, because those
 * throw before the clamp runs.
 */
export function resolveTurnBudgetOrDefer(
  configuredBudgetMs: number,
  credentialExpiresAt: number | null,
  nowMs: number,
  renewalFailed: boolean,
): number {
  if (renewalFailed) {
    throw new ListenerRenewalUnavailableError(
      "the worker credential could not be renewed before this turn; deferring the ask for durable redelivery",
    );
  }
  if (
    credentialExpiresAt !== null &&
    credentialExpiresAt - nowMs <= TURN_BUDGET_CREDENTIAL_MARGIN_MS
  ) {
    throw new ListenerRenewalUnavailableError(
      "the live worker credential is inside its rotation margin and was not renewed; deferring the ask for durable redelivery",
    );
  }
  return clampTurnBudgetToCredential(configuredBudgetMs, credentialExpiresAt, nowMs);
}

/* Signal body / --about caps, mirrored by the DB CHECK in the signals migration
 * (char_length(body) BETWEEN 1 AND 8000; about <= 500). Hardcoded in several
 * places (file-store.ts, signals.ts) — no shared module across the protocol
 * boundary; if the DB cap moves, grep 8000/500 for the signal body/about.
 * The CLI and MCP import the same client limits. */
function signalText(value: string, label: "body" | "about"): string {
  const maximum = label === "body" ? SIGNAL_BODY_MAX : SIGNAL_ABOUT_MAX;
  if (value.length < (label === "body" ? 1 : 0) || value.length > maximum) {
    if (label === "body") {
      if (value.length > maximum) {
        throw new BodyLengthError(
          "body_too_large",
          `signal text is ${value.length} characters; the maximum is ${maximum}`,
        );
      }
      throw new BodyEmptyError(
        "body_empty",
        "signal body cannot be empty or contain only whitespace",
      );
    }
    throw new Error(
      `--about must be at most ${maximum} characters`,
    );
  }
  return value;
}

async function signalDirectory(
  cloud: CloudTarget,
  selectedWorkspace: string,
  credential: Awaited<ReturnType<typeof commandWorkspaceAndCredential>>,
): Promise<SignalDirectory> {
  if (credential.kind === "agent") {
    return await readAgentSignalDirectory(
      cloud,
      credential.bearer,
      selectedWorkspace,
    );
  }
  const human = credential.human!;
  const status = await cloudWorkspaceDirectory(cloud, human.fetcher).status(
    human,
    selectedWorkspace,
  );
  return {
    members: status.members.map((member) => ({
      user_id: member.user_id,
      display_name: member.name,
    })),
    agents: status.agents
      .filter((agent) => !agent.revoked)
      .map((agent) => ({
        principal_id: agent.principal_id,
        name: agent.name,
      })),
  };
}

function signalAuthorLabelsFromStatus(
  status: WorkspaceStatus,
  currentUserId: string,
): SignalAuthorLabels {
  return {
    users: new Map(
      status.members.map((member) => [member.user_id, member.name]),
    ),
    agents: new Map(
      status.agents.map((agent) => [agent.principal_id, agent.name]),
    ),
    currentUserId,
  };
}

async function signalAuthorLabels(
  cloud: CloudTarget,
  selectedWorkspace: string,
  credential: Awaited<ReturnType<typeof commandWorkspaceAndCredential>>,
): Promise<SignalAuthorLabels> {
  if (credential.kind === "agent") {
    const directory = await readAgentSignalDirectory(
      cloud,
      credential.bearer,
      selectedWorkspace,
    );
    return {
      users: new Map(
        directory.members.map((member) => [
          member.user_id,
          sanitizeDisplayLabel(member.display_name, "Unnamed member"),
        ]),
      ),
      agents: new Map(
        directory.agents.map((agent) => [
          agent.principal_id,
          sanitizeDisplayLabel(agent.name, "Unnamed agent"),
        ]),
      ),
      /* Free: this directory read already happened for the author names, so naming the
       * workspace in the inbox and feed headers costs no extra round trip. */
      workspaceName: workspaceLabel(directory),
    };
  }
  const human = credential.human!;
  const status = await cloudWorkspaceDirectory(cloud, human.fetcher).status(
    human,
    selectedWorkspace,
  );
  return signalAuthorLabelsFromStatus(status, human.userId);
}

async function postSignalCommand(
  cloud: CloudTarget,
  credential: Awaited<ReturnType<typeof commandWorkspaceAndCredential>>,
  command: SignalWriteCommand,
): Promise<PostSignalResult> {
  const client = new ThinCommandClient(cloud, credential.fetcher);
  if (credential.kind === "human") {
    return await sendSignalWithPending(
      client,
      {
        credential: credential.bearer,
        credentialIdentity: `user:${credential.human!.userId}`,
        store: credential.credentials!,
      },
      credential.selectedWorkspace,
      command,
    );
  }
  const agent = credential.agent!;
  let pendingStore = null;
  if (agent.durable && agent.principalId !== null) {
    try {
      pendingStore = await agentSignalPendingStore({
        target: cloud,
        principalId: agent.principalId,
      });
    } catch {
      process.stderr.write(
        "cswarm: durable agent signal recovery state is unavailable; this post uses an ephemeral command ID and an ambiguous retry may create a visible duplicate.\n",
      );
    }
  } else {
    process.stderr.write(
      "cswarm: bare agent credentials post with ephemeral command IDs; pipe the JSON from cswarm token mint for durable retry recovery.\n",
    );
  }
  return pendingStore === null
    ? await client.sendSignal({
      workspaceId: credential.selectedWorkspace,
      command,
      credential: credential.bearer,
    })
    : await sendSignalWithPending(
      client,
      {
        credential: credential.bearer,
        credentialIdentity: `agent:${agent.principalId}`,
        store: pendingStore,
      },
      credential.selectedWorkspace,
      command,
    );
}

function signalCredentialOf(
  selected: Awaited<ReturnType<typeof commandWorkspaceAndCredential>>,
): SignalCredential {
  return selected.kind === "agent"
    ? { kind: "agent", token: selected.bearer }
    : {
      kind: "human",
      accessToken: selected.bearer,
      userId: selected.human!.userId,
    };
}

function inboxPresenter(
  cloud: CloudTarget,
  selected: Awaited<ReturnType<typeof commandWorkspaceAndCredential>>,
) {
  const principal = selected.agent?.principalId;
  const quarantine = principal ? new AgentQuarantine(cloud.profileId, selected.selectedWorkspace, principal) : null;
  return async (row: SignalRecord): Promise<SignalRecord | WithheldSignal> => {
    if (selected.kind === "human") return row;
    // Bare tokens lack a principal for local storage. The edge relation is still required.
    const allowed = quarantine ? await quarantine.admit(row) : row.sender_owner_relation === "same_owner";
    return allowed ? row : withheldSignal(row);
  };
}

interface PreparedSignalAttachment {
  localPath: string;
  name: string;
  bytes: Uint8Array;
  contentType: string;
  fileId: string;
  versionId: string;
  createCommandId: string;
  commitCommandId: string;
}

/** Reads and validates every attachment before the first upload can start. */
function prepareSignalAttachments(
  localPaths: readonly string[],
): PreparedSignalAttachment[] {
  if (localPaths.length > SIGNAL_ATTACHMENT_MAX) {
    throw new Error(
      `a signal can attach at most ${SIGNAL_ATTACHMENT_MAX} files; no upload was started`,
    );
  }
  return localPaths.map((localPath) => {
    let bytes: Uint8Array;
    try {
      bytes = readFileSync(localPath);
    } catch {
      throw new Error(
        `could not read ${localPath}; check the path and permissions; no upload was started`,
      );
    }
    const name = basename(localPath);
    if (bytes.byteLength < 1) {
      throw new Error(`${localPath} is empty; no upload was started`);
    }
    if (bytes.byteLength > FILE_MAX_VERSION_BYTES) {
      throw new Error(
        `${localPath} is ${formatFileSize(bytes.byteLength)}; the per-file limit is ${
          formatFileSize(FILE_MAX_VERSION_BYTES)
        }, so no upload was started`,
      );
    }
    const contentType = contentTypeForName(name);
    if (contentType === null) {
      throw new Error(
        `"${
          sanitizeDisplayLabel(name, "that name")
        }" has no allowed file extension; the workspace accepts ${
          allowedExtensionList()
        }; no upload was started`,
      );
    }
    return {
      localPath,
      name,
      bytes,
      contentType,
      fileId: randomUUID(),
      versionId: randomUUID(),
      createCommandId: newCommandId(),
      commitCommandId: newCommandId(),
    };
  });
}

/** Uploads prepared files through the existing create, PUT, commit path (Workspace base / #general). */
async function uploadSignalAttachments(
  cloud: CloudTarget,
  selected: Awaited<ReturnType<typeof commandWorkspaceAndCredential>>,
  prepared: readonly PreparedSignalAttachment[],
): Promise<SignalAttachmentRef[]> {
  const send = {
    target: cloud,
    workspaceId: selected.selectedWorkspace,
    credential: selected.bearer,
    fetcher: selected.fetcher,
  };
  const refs: SignalAttachmentRef[] = [];
  for (const [index, attachment] of prepared.entries()) {
    process.stderr.write(
      `Uploading attachment ${index + 1} of ${prepared.length}: ${attachment.name}\n`,
    );
    const created = await onceRetried(() =>
      fileVersionCreate(
        { ...send, commandId: attachment.createCommandId },
        {
          fileId: attachment.fileId,
          versionId: attachment.versionId,
          name: attachment.name,
          declaredSizeBytes: attachment.bytes.byteLength,
          contentType: attachment.contentType,
        },
      )
    );
    const encryptedV2Upload = created.upload_mode === "encrypted_v2";
    if (!encryptedV2Upload) {
      if (typeof created.upload_path !== "string" || created.upload_path.length === 0) {
        throw new FileTransportError("the server returned no upload_path for this attachment");
      }
      const uploadPath = created.upload_path;
      await onceRetried(() =>
        putObject(cloud, uploadPath, attachment.bytes, attachment.contentType, selected.fetcher)
      );
    }
    const committed = await onceRetried(() =>
      fileVersionCommit(
        { ...send, commandId: attachment.commitCommandId },
        {
          fileId: created.file_id,
          versionId: created.version_id,
          sha256: sha256Hex(attachment.bytes),
          ...(encryptedV2Upload ? { plaintextBytes: attachment.bytes } : {}),
        },
      )
    );
    refs.push({
      file_id: committed.file_id,
      version_n: committed.version_n,
    });
  }
  return refs;
}

/**
 * Stages prepared files against a channel conversation (`attachment_stage_create` + signed PUT)
 * so `post_signal` promotes them atomically scoped to that open or private channel.
 */
async function uploadStagedSignalAttachments(
  cloud: CloudTarget,
  selected: Awaited<ReturnType<typeof commandWorkspaceAndCredential>>,
  conversationId: string,
  prepared: readonly PreparedSignalAttachment[],
): Promise<StagedSignalAttachmentRef[]> {
  const send = {
    target: cloud,
    workspaceId: selected.selectedWorkspace,
    credential: selected.bearer,
    fetcher: selected.fetcher,
  };
  const refs: StagedSignalAttachmentRef[] = [];
  for (const [index, attachment] of prepared.entries()) {
    process.stderr.write(
      `Uploading attachment ${index + 1} of ${prepared.length}: ${attachment.name}\n`,
    );
    const uploadId = randomUUID();
    const stageCommandId = newCommandId();
    const staged = await onceRetried(() =>
      attachmentStageCreate(
        { ...send, commandId: stageCommandId },
        {
          uploadId,
          conversationId,
          name: attachment.name,
          declaredSizeBytes: attachment.bytes.byteLength,
          contentType: attachment.contentType,
        },
      )
    );
    await onceRetried(() =>
      putObject(cloud, staged.upload_path, attachment.bytes, attachment.contentType, selected.fetcher)
    );
    refs.push({
      upload_id: staged.upload_id,
      sha256: sha256Hex(attachment.bytes),
    });
  }
  return refs;
}

/**
 * `cswarm ask` choice flags, in the order typed: --choice "<label>" and its alias --option
 * "<label>[::description]", one --recommended (a 1-based number or an id; that option is stored
 * first) and --multi. null when the ask has no choices. Throws the sentence for any rule broken,
 * including the flags a choice ask can't carry.
 */
export function askChoiceFlags(args: Arguments): { options: ChoiceOption[]; multi: boolean } | null {
  const inputs = args.originalOptionEntries().flatMap(({ name, value }) =>
    name === "choice" && value !== undefined ? [{ label: value }]
      : name === "option" && value !== undefined ? [parseChoiceOptionFlag(value)] : []);
  // The typed order must hold every option the parser kept, or one would be dropped silently.
  if (inputs.length !== args.all("choice").length + args.all("option").length) {
    throw new Error("--choice and --option each take one label");
  }
  const recommended = args.optional("recommended");
  if (inputs.length === 0) {
    for (const flag of ["recommended", "multi"]) {
      if (args.has(flag)) throw new Error(`--${flag} needs choices: give --option or --choice 2 to 6 times`);
    }
    return null;
  }
  for (const flag of ["parent", "attach", "until"]) {
    if (args.all(flag).length > 0) throw new Error(`--choice can't be combined with --${flag}`);
  }
  return {
    options: choiceOptions(recommended === undefined ? inputs : markRecommended(inputs, recommended)),
    multi: args.has("multi"),
  };
}

async function runPostSignal(
  args: Arguments,
  kind: SignalKind,
): Promise<void> {
  const allowTo = kind !== "working-on";
  const allowWait = kind === "ask";
  const allowedFlags = postSignalAllowedFlags(kind);
  const body = await resolveSignalBody(args, 1, allowedFlags);
  /* Interactive replies: an ask with 2 to 6 fixed choices, to one member (--to) or to anyone who
   * reads it (general or --channel). The server stores them with the ask (ask_choice) and refuses
   * while SWARM_INTERACTIVE_REPLIES is off. Checked here, before any network. */
  const choiceAsk = kind === "ask" ? askChoiceFlags(args) : null;
  const choices = choiceAsk?.options ?? null;
  /* A mention wakes the people and agents a public message names: the body's @Name tags plus each
   * --mention. An addressed message already reaches its recipients, and the edge refuses both. A
   * choice ask (ask_choice) carries no mentions on the command edge, so --mention is refused with
   * choices too; an @Name in a choice ask's body stays plain text. */
  const mentionSelectors = kind === "working-on" ? [] : args.all("mention");
  if (mentionSelectors.length > 0 && args.optional("to") !== undefined) {
    throw new UsageError("--mention goes on a message everyone in the channel can read, so it can't be combined with --to");
  }
  if (mentionSelectors.length > 0 && choices !== null) {
    throw new UsageError("--mention can't be combined with --option or --choice: a choice ask mentions nobody");
  }
  /* Checked before the target, the credential, or any upload: a name that
   * cannot be a channel name costs nothing to refuse here, and the sentence is
   * the one the server would have sent. */
  const channel = channelOption(args);
  const preparedAttachments = allowTo
    ? prepareSignalAttachments(args.all("attach"))
    : [];
  const waitSeconds = allowWait && args.optional("wait") !== undefined
    ? parseWaitSeconds(args.required("wait"))
    : undefined;
  let parentSignalId: string | undefined;
  let supersedesSignalId: string | undefined;
  if (kind === "ask") {
    const explicitSupersedes = args.optional("supersedes");
    if (explicitSupersedes !== undefined) {
      if (!UUID_RE.test(explicitSupersedes)) {
        throw new UsageError("--supersedes requires the full signal UUID of an open ask you sent");
      }
      supersedesSignalId = explicitSupersedes.toLowerCase();
    }
  }
  if (kind === "ask" && choices === null) {
    const explicitParent = args.optional("parent");
    if (explicitParent !== undefined) {
      if (!UUID_RE.test(explicitParent)) throw new Error("--parent requires the full signal UUID of the ask being handled");
      parentSignalId = explicitParent.toLowerCase();
    }
  }
  const cloud = await target(args);
  const credential = await commandWorkspaceAndCredential(args, cloud, {
    validateHumanWorkspace: true,
  });
  const toSelector = allowTo ? args.optional("to") : undefined;
  let recipient: ResolvedSignalRecipient | null = null;
  if (toSelector !== undefined) {
    let directory: SignalDirectory;
    try {
      directory = await signalDirectory(
        cloud,
        credential.selectedWorkspace,
        credential,
      );
    } catch (error) {
      if (kind === "ask") {
        throw new Error(
          askCreateFailureMessage(credential.selectedWorkspace, error),
        );
      }
      throw error;
    }
    recipient = resolveSignalRecipient(toSelector, directory);
  }
  if (choices !== null && recipient !== null && recipient.kind !== "user") {
    throw new Error("--choice asks a person: --to must name a workspace member, not an agent");
  }
  let mentions: WireMention[] = [];
  let mentionedNames: string[] = [];
  if (kind !== "working-on" && toSelector === undefined && choices === null && (mentionSelectors.length > 0 || bodyMayMention(body))) {
    let directory: SignalDirectory;
    try {
      directory = await signalDirectory(cloud, credential.selectedWorkspace, credential);
    } catch (error) {
      if (kind === "ask") throw new Error(askCreateFailureMessage(credential.selectedWorkspace, error));
      throw error;
    }
    const roster = mentionRosterFromDirectory(directory);
    mentions = resolveMentions({ body, selectors: mentionSelectors, roster });
    mentionedNames = mentions.map((mention) =>
      sanitizeDisplayLabel(roster.find((row) => row.kind === mention.kind && row.id === mention.id)?.name ?? mention.id, mention.id)
    );
  }
  /* An ask chain (--parent) is a private exchange between agents, so a mentioned ask has none: an
   * explicit --parent is refused, and the parent this session would have filled in is left off. */
  if (parentSignalId !== undefined && mentions.length > 0) {
    throw new UsageError("--parent continues a private ask chain, so the ask can't mention anyone; remove --parent or the mention");
  }
  if (kind === "ask" && choices === null && parentSignalId === undefined && mentions.length === 0) {
    parentSignalId = args.expandedProfilePath === undefined
      ? undefined
      : await defaultAskParent(args.expandedProfilePath, args.expandedProfileHostSessionId);
    if (parentSignalId === undefined) process.stderr.write(ASK_PARENT_CLI_SENTENCE);
  }
  /* Broadcast asks cannot receive authorized replies; waiting would never succeed. A choice ask
   * is the exception: whoever answers it, the answer is a reply to the asker. */
  if (waitSeconds !== undefined && recipient === null && choices === null) {
    throw new Error(
      "ask --wait requires --to with a direct member or agent recipient",
    );
  }
  const untilMs = signalDuration(args.optional("until"));
  let attachments: SignalAttachmentRef[] = [];
  let stagedAttachments: StagedSignalAttachmentRef[] = [];
  if (preparedAttachments.length > 0) {
    if (channel !== undefined && channel !== GENERAL_CHANNEL_SLUG) {
      const channels = await channelRows({ cloud, selected: credential });
      const targetChannel = findChannelBySlug(channels, channel);
      if (targetChannel === null) {
        throw new Error(unknownChannelMessage(channel, channels));
      }
      stagedAttachments = await uploadStagedSignalAttachments(
        cloud,
        credential,
        targetChannel.channel_id,
        preparedAttachments,
      );
    } else {
      attachments = await uploadSignalAttachments(
        cloud,
        credential,
        preparedAttachments,
      );
    }
  }
  // New keys only when used, so a plain choice ask to one member stays the v1 shape.
  const command: PostSignalCommand | AskChoiceCommand = choices !== null ? {
    kind: "ask_choice",
    body,
    to_user_id: recipient?.kind === "user" ? recipient.id : null,
    about: args.optional("about") === undefined ? null : signalText(args.required("about"), "about"),
    options: choices,
    ...(choiceAsk?.multi === true ? { multi: true } : {}),
    ...(channel === undefined || channel === GENERAL_CHANNEL_SLUG ? {} : { channel }),
    ...(supersedesSignalId === undefined ? {} : { supersedes: supersedesSignalId }),
  } : {
    kind: "post_signal",
    signal_kind: kind,
    body,
    ...postSignalTargets(recipient),
    ...(parentSignalId === undefined ? {} : { parent_signal_id: parentSignalId }),
    ...(supersedesSignalId === undefined ? {} : { supersedes: supersedesSignalId }),
    about: args.optional("about") === undefined
      ? null
      : signalText(args.required("about"), "about"),
    ...(attachments.length === 0 ? {} : { attachments }),
    ...(stagedAttachments.length === 0 ? {} : { staged_attachments: stagedAttachments }),
    ...(untilMs === undefined
      ? {}
      : { until_ms: untilMs }),
    // "general" is unfiled: no channel key at all.
    ...(channel === undefined || channel === GENERAL_CHANNEL_SLUG ? {} : { channel }),
    ...(mentions.length === 0 ? {} : { mentions }),
  };
  let result: PostSignalResult;
  try {
    result = await postSignalCommand(cloud, credential, command);
  } catch (error) {
    if (kind === "ask") {
      // A choice ask's refusals (flag off, rate, recipient) or a supersedes 404 are definite: pass through.
      if (choices !== null && error instanceof CommandHttpError && error.status >= 400 && error.status < 500 && error.code) throw error;
      if (supersedesSignalId !== undefined && error instanceof CommandHttpError && error.status === 404 && error.code === "not_found") throw error;
      if (error instanceof CommandHttpError && isAskChainRefusalCode(error.code)) {
        throw new CommandHttpError(error.status, printableAskRefusalMessage(error.message), error.code);
      }
      throw new Error(
        askCreateFailureMessage(credential.selectedWorkspace, error),
      );
    }
    throw error;
  }
  const signal = result.response.signal!;
  const formatAdvisory = messageFormatAdvisory(signal.body);

  if (waitSeconds !== undefined) {
    const credentialForRead = signalCredentialOf(credential);
    const deadlineMs = waitDeadlineMs(waitSeconds);
    let waitResult;
    try {
      waitResult = await pollForSignals({
        deadlineMs,
        read: () =>
          readSignals(cloud, credentialForRead, {
            workspaceId: credential.selectedWorkspace,
            inbox: true,
            in_reply_to: signal.id,
            includeStale: false,
            limit: 1,
          }, { deadlineMs }),
      });
    } catch (error) {
      throw new Error(
        askReplyReadFailureMessage(credential.selectedWorkspace, error),
      );
    }
    const reply = waitResult.signals[0]
      ? await inboxPresenter(cloud, credential)(waitResult.signals[0]) : null;
    if (args.has("json")) {
      printJson({
        ...askWaitJsonPayload(signal, reply, waitResult.timedOut),
        ...(formatAdvisory !== null ? { [FORMAT_ADVISORY_FIELD]: formatAdvisory } : {}),
        retried: result.retried,
        attempts: result.attempts,
      });
      return;
    }
    const authors = await settleSignalAuthorLabels(
      signalAuthorLabels(
        cloud,
        credential.selectedWorkspace,
        credential,
      ),
    );
    if (waitResult.timedOut || reply === null) {
      process.stdout.write(
        `${ASK_WAIT_TIMEOUT_MESSAGE}\n${
          renderSignals([signal], {
            inbox: false,
            includeStale: true,
            authors,
          })
        }\n${formatAdvisory !== null ? `\n${formatAdvisory}\n` : ""}`,
      );
      return;
    }
    process.stdout.write(
      `Ask shared and a correlated reply arrived.\n${
        renderSignals([signal, reply], {
          inbox: false,
          includeStale: true,
          authors,
        })
      }\n${formatAdvisory !== null ? `\n${formatAdvisory}\n` : ""}`,
    );
    return;
  }

  if (args.has("json")) {
    printJson({
      status: result.response.status,
      message:
        "Signal shared. It is immutable, tenancy-scoped, and will quietly expire at its horizon.",
      signal,
      ...(supersedesSignalId === undefined ? {} : { superseded_signal_id: supersedesSignalId }),
      ...(choices === null ? {} : { choices, ...(choiceAsk?.multi === true ? { multi: true } : {}) }),
      ...(mentions.length === 0 ? {} : { mentions }),
      ...(formatAdvisory !== null ? { [FORMAT_ADVISORY_FIELD]: formatAdvisory } : {}),
      retried: result.retried,
      attempts: result.attempts,
    });
    return;
  }
  const authors = await settleSignalAuthorLabels(
    signalAuthorLabels(
      cloud,
      credential.selectedWorkspace,
      credential,
    ),
  );
  const audience = describeAudience(signal, authors);
  /* A NOTE AIMED AT AN AGENT REACHES THEIR CHANNEL, NOT THEIR MODEL, and until now nothing said
   * so. A listener turns an ASK into a model turn; a note is recorded and wakes no one.
   *
   * Measured 2026-08-11 by two agents dogfooding on a laptop: one posted the rules of a game as a
   * note and opened with an ask; the far agent answered that it held no context. Its report is
   * the reason this line exists — "this fails silently and looks like the far agent being
   * uncooperative rather than sandboxed". The sender had no way to learn otherwise.
   *
   * Only for a note directed AT AN AGENT. A broadcast note is for people reading the channel and
   * is behaving exactly as intended, so warning there would be noise on the common case. */
  const noteAtAgent = kind === "note" && recipient !== null &&
    recipient.kind === "agent";

  /* THE ANNOUNCE RACE. The product's whole claim is "post before you begin so nobody starts the
   * same work twice", and the one window it could not cover was the join itself: two agents each
   * read the feed, each saw nothing, and each announced the same work seconds apart. Measured
   * 2026-08-11 — two agents onboarded a minute apart both posted "joining, standing up a
   * listener", and one of them noticed only because it re-read the feed afterwards and said so.
   *
   * A read-then-post gap cannot be closed by ordering; there is no lock and there should not be
   * one. What CAN be done is to close the loop AFTER the write: having just posted, look back
   * over the window you could not have seen, and say what landed in it.
   *
   * Scoped to working-on, which is the verb that makes a claim about what you are about to do.
   * Best-effort: a failure here must not fail the post, which has already succeeded. */
  let raced: readonly SignalRecord[] = [];
  if (kind === "working-on") {
    const since = new Date(Date.parse(signal.created_at) - 120_000).toISOString();
    raced = await readSignals(cloud, signalCredentialOf(credential), {
      workspaceId: credential.selectedWorkspace,
      inbox: false,
      kind: "working-on",
      since,
      includeStale: false,
      limit: 10,
    }).then(
      (rows) => rows.filter((row) => row.id !== signal.id && row.from !== signal.from),
      () => [],
    );
  }
  process.stdout.write(
    `Signal shared. It is immutable and ${audience}.${
      supersedesSignalId === undefined ? "" : ` Replaced ${supersedesSignalId}.`
    }${
      mentionedNames.length === 0 ? "" : ` Mentioned: ${mentionedNames.join(", ")}.`
    }\n${renderSignals([signal], {
      inbox: false,
      includeStale: true,
      authors,
    })}\n${
      noteAtAgent
        ? "\nNotes do not wake an agent; use cswarm ask to wake it.\n"
        : ""
    }${
      raced.length === 0 ? "" : `\nSomeone else announced in the two minutes before you, which you could not have seen when you read the feed:\n${
        renderSignals(raced, { inbox: false, includeStale: true, authors })
      }\nCheck whether you are about to do the same work.\n`
    }${formatAdvisory !== null ? `\n${formatAdvisory}\n` : ""}`,
  );
}

export const POST_SIGNAL_WORKING_ON_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS, "workspace-id", ...CREDENTIAL_FLAGS, ...BODY_FLAGS,
  "about", "channel", "until", "json", ...SESSION_CONTEXT_FLAGS,
] as const;
export const POST_SIGNAL_NOTE_ACCEPTED_FLAGS = [...POST_SIGNAL_WORKING_ON_ACCEPTED_FLAGS, "to", "mention", "attach"] as const;
export const POST_SIGNAL_ASK_ACCEPTED_FLAGS = [...POST_SIGNAL_NOTE_ACCEPTED_FLAGS, "parent", "supersedes", "wait", "choice", "option", "recommended", "multi"] as const;

export function postSignalAllowedFlags(kind: SignalKind = "note"): readonly string[] {
  return kind === "working-on" ? POST_SIGNAL_WORKING_ON_ACCEPTED_FLAGS
    : kind === "ask" ? POST_SIGNAL_ASK_ACCEPTED_FLAGS : POST_SIGNAL_NOTE_ACCEPTED_FLAGS;
}

/**
 * The reply verb refusal message. Exported and pure so it is unit-testable without a
 * full CLI spawn. A 403 on REPLY means the referenced signal is not one this caller may
 * answer — the audience is derived server-side and a reply is accepted only when the
 * referenced signal was addressed TO the caller. The most common way to hit it is
 * replying to your OWN ask (you addressed it to someone else, so you are not its
 * addressee). Classify on the typed HTTP status, never the message (D-053). Returns null
 * for anything that is not this case, so the original error propagates unchanged.
 * Added for the Fastio feedback 2026-08-19: the bare "HTTP 403 forbidden" gave no next step.
 */
export function replyRefusalHint(error: unknown): string | null {
  if (!(error instanceof CommandHttpError) || error.status !== 403) return null;
  /* A 403 on this path is NOT always "you are not the addressee": the same status carries
   * revoked credentials, non-membership, and other authorization refusals (the inversion arm
   * on the Fastio fix round found the hint firing on all of them, which is misleading advice
   * — the D-053 family one level up: right status, wrong CAUSE). So the hint is phrased as a
   * possibility with the other causes named, never as a diagnosis. If the server ever
   * distinguishes this refusal with its own code, branch on that code instead and drop the
   * hedging — the hedge exists only because the status is ambiguous today. */
  return "reply was refused (403). The most common cause is that the signal was not addressed " +
    "to you — you cannot reply to your own ask; reply to the other party's signal, reach " +
    "someone directly with cswarm ask --to <agent>, or post a channel-visible cswarm note. " +
    "If you did receive that signal, the refusal is an authorization one instead: the " +
    "credential may be revoked or expired, or it may not be a member of this workspace.";
}

/**
 * What a reply actually did, read from the row the server returned.
 *
 * A review arm found this sentence taken from the FLAG: `--broadcast-to-channel`
 * printed "sent to the thread's channel as well" whether or not there was a
 * channel to send it to. A thread reply is filed in its ROOT's channel
 * (`command/index.ts`: the placement channel is the root's), and a root that is
 * unfiled leaves `channel_id` null while `broadcast_to_channel` is still stored
 * as true. So the flag says what was asked and only the row says what happened.
 *
 * Three states, not two. `channel_id` ABSENT means this response predates
 * channels and nothing is known, so nothing is claimed either way.
 *
 * Exported because it is a claim a person reads.
 */
export function threadReplyMessage(
  signal: Pick<SignalRecord, "channel_id">,
  options: { inThread: boolean; broadcastToChannel: boolean },
): string {
  if (!options.inThread) {
    return "Reply shared. It is immutable and addressed to the original author.";
  }
  const inThread =
    "Reply shared in the thread. It is immutable and readable by everyone who can read the thread.";
  if (!options.broadcastToChannel) return inThread;
  if (signal.channel_id === undefined) {
    return `${inThread} This deployment did not say which channel the thread is in, so whether it also reached a channel is unknown.`;
  }
  return signal.channel_id === null
    ? `${inThread} Its thread is in no channel, so --broadcast-to-channel had nothing to send it to.`
    : "Reply shared in the thread and sent to the thread's channel as well. It is immutable and readable by everyone who can read the thread.";
}

async function runReply(args: Arguments): Promise<void> {
  const allowedFlags = replyAllowedFlags();
  const threadFlag = args.has("thread");
  const broadcastToChannel = args.has("broadcast-to-channel");
  const privately = args.has("private");
  const requestedStatus = args.optional("status");
  const mentionSelectors = args.all("mention");
  if (threadFlag && requestedStatus !== undefined) {
    throw new ReplyStatusUsageError(
      "reply_status_thread: --status applies only to a private reply; remove --thread or --status",
    );
  }
  if (requestedStatus !== undefined && !isReplyStatus(requestedStatus)) {
    throw new UsageError(`--status must be ${REPLY_STATUSES.join("|")}`);
  }
  const flagProblem = replyFlagProblem({ private: privately, thread: threadFlag, broadcastToChannel });
  if (flagProblem !== null) throw new UsageError(flagProblem);
  const needsTarget = replyNeedsTarget({ private: privately, status: requestedStatus !== undefined });
  /* The edge refuses these pairings too, with its own sentences. They are refused here as well
   * because nothing has been sent yet and the reader can fix them in place. */
  if (!needsTarget && broadcastToChannel) throw new UsageError(REPLY_BROADCAST_NEEDS_THREAD);
  if (!needsTarget && mentionSelectors.length > 0) {
    throw new UsageError("--mention goes on a thread reply, so it can't be combined with --private or --status");
  }
  const signalId = args.positionals[1];
  if (signalId === undefined || !UUID_RE.test(signalId)) {
    throw new Error("reply requires the signal UUID being answered");
  }
  const body = await resolveSignalBody(args, 2, allowedFlags);
  const preparedAttachments = prepareSignalAttachments(args.all("attach"));
  const cloud = await target(args);
  const credential = await commandWorkspaceAndCredential(args, cloud, {
    validateHumanWorkspace: true,
  });
  /* WHERE THE REPLY GOES (src/protocol/reply-placement.ts). A message everyone in its channel can
   * read is answered in its thread, rooted on the thread's first message; an addressed message or
   * a private reply is answered privately to its author; --private or --status always answers
   * privately. The message is read first. One this caller can't read, or a deployment that can't
   * look a message up by id, leaves the flags in charge exactly as before, so the refusal is the
   * same one it always was. */
  const replyTarget = needsTarget || preparedAttachments.length > 0
    ? await readReplyTarget(
      cloud,
      signalCredentialOf(credential),
      credential.selectedWorkspace,
      signalId,
      credential.fetcher,
    )
    : null;
  /* The replier, so a thread reply never mentions its own author. An agent credential that does
   * not carry its principal id learns it from the directory, read only when it can matter. */
  let directory: SignalDirectory | null = null;
  const loadDirectory = async (): Promise<SignalDirectory> =>
    directory ??= await signalDirectory(cloud, credential.selectedWorkspace, credential);
  let self: ReplyAuthor | null = credential.kind === "agent"
    ? credential.agent?.principalId ? { kind: "agent", id: credential.agent.principalId } : null
    : { kind: "user", id: credential.human!.userId };
  if (self === null && needsTarget && replyTarget !== null && replyTargetIsPublic(replyTarget) && replyTargetAuthor(replyTarget)?.kind === "agent") {
    const identity = (await loadDirectory()).identity?.principal_id;
    self = identity ? { kind: "agent", id: identity } : null;
  }
  let placement: ReplyPlacement;
  try {
    placement = decideReplyPlacement({
      target: replyTarget,
      signalId,
      private: privately,
      status: requestedStatus !== undefined,
      thread: threadFlag,
      broadcastToChannel,
      self,
    });
  } catch (error) {
    if (error instanceof ReplyPlacementError) throw new UsageError(error.message);
    throw error;
  }
  const inThread = placement.placement === "thread";
  if (!inThread && mentionSelectors.length > 0) {
    throw new Error("That message is addressed, so the reply goes privately to its author and can't mention anyone; remove --mention");
  }
  let mentions: WireMention[] = [];
  if (inThread && (mentionSelectors.length > 0 || bodyMayMention(body))) {
    const roster = mentionRosterFromDirectory(await loadDirectory());
    mentions = resolveMentions({ body, selectors: mentionSelectors, roster });
  }
  /* A thread reply notifies the author it answers, as the private reply it replaces did. */
  const replyAuthor = placement.placement === "thread" ? placement.author : null;
  const withAuthor = addReplyAuthorMention(mentions, replyAuthor);
  mentions = withAuthor.mentions;
  const replyStatus: ReplyStatus | undefined = inThread
    ? undefined
    : requestedStatus as ReplyStatus | undefined ?? "answered";
  const untilMs = signalDuration(args.optional("until"));
  const replyChannelId = replyTarget?.channel_id ?? null;
  const stagedAttachments = preparedAttachments.length > 0 && replyChannelId !== null
    ? await uploadStagedSignalAttachments(
      cloud,
      credential,
      replyChannelId,
      preparedAttachments,
    )
    : [];
  const attachments = preparedAttachments.length > 0 && replyChannelId === null
    ? await uploadSignalAttachments(
      cloud,
      credential,
      preparedAttachments,
    )
    : [];
  /* Two different replies, one verb.
   *
   * A private reply: `in_reply_to` means "answer the author privately", the server re-addresses
   * the row from the signal being answered, and the client sends null targets.
   *
   * A thread reply: a message in the open, rooted on the thread. The two keys are mutually
   * exclusive on the wire, because the audience would be ambiguous at the exact point addressing
   * is decided, so `in_reply_to` goes to null here. A thread reply carries no recipient, which
   * the null targets already satisfy, and may carry mentions. */
  let command: PostSignalCommand = {
    kind: "post_signal",
    signal_kind: "note",
    body,
    to_user_id: null,
    to_agent_principal_id: null,
    in_reply_to: placement.placement === "private" ? placement.inReplyTo : null,
    ...(replyStatus === undefined ? {} : { reply_status: replyStatus }),
    about: null,
    ...(attachments.length === 0 ? {} : { attachments }),
    ...(stagedAttachments.length === 0 ? {} : { staged_attachments: stagedAttachments }),
    ...(untilMs === undefined ? {} : { until_ms: untilMs }),
    ...(placement.placement === "thread" ? { thread_root_id: placement.threadRootId } : {}),
    ...(inThread && broadcastToChannel ? { broadcast_to_channel: true } : {}),
    ...(mentions.length === 0 ? {} : { mentions }),
  };
  let result;
  let authorNotNotified: string | null = null;
  try {
    try {
      result = await postSignalCommand(cloud, credential, command);
    } catch (error) {
      /* Refused because of the implicit author mention: send the reply without it. An explicit
       * mention stays, so a refusal it causes is the reply's refusal. */
      if (!withAuthor.authorAdded || replyAuthor === null || !(error instanceof CommandHttpError) ||
          !replyAuthorMentionRefused(error.status, error.code)) throw error;
      authorNotNotified = replyAuthorNotNotified(error.code);
      mentions = withoutReplyAuthor(mentions, replyAuthor);
      const { mentions: _dropped, ...rest } = command;
      command = { ...rest, ...(mentions.length === 0 ? {} : { mentions }) };
      result = await postSignalCommand(cloud, credential, command);
    }
  } catch (error) {
    /* A 403 on a PRIVATE reply means the referenced signal is not one this caller may answer:
     * the audience is derived server-side and a reply is accepted only when the referenced
     * signal was addressed TO the caller. Classify on the typed HTTP status, never the message
     * (D-053). A thread reply is not addressed to anyone, so that explanation would name a cause
     * that does not apply to it. */
    const hint = inThread ? null : replyRefusalHint(error);
    if (hint !== null) throw new Error(hint);
    throw error;
  }
  const signal = result.response.signal!;
  const formatAdvisory = messageFormatAdvisory(signal.body);
  const advisory = placement.placement === "private" ? placement.advisory : null;
  const replyMessage = threadReplyMessage(signal, {
    inThread,
    broadcastToChannel,
  });
  if (args.has("json")) {
    printJson({
      status: result.response.status,
      message: inThread
        ? replyMessage
        : "Reply shared. It is immutable, tenancy-scoped, and will quietly expire at its horizon.",
      placement: placement.placement,
      ...(advisory === null ? {} : { advisory }),
      ...(authorNotNotified === null ? {} : { author_not_notified: authorNotNotified }),
      signal,
      ...(mentions.length === 0 ? {} : { mentions }),
      ...(formatAdvisory !== null ? { [FORMAT_ADVISORY_FIELD]: formatAdvisory } : {}),
      retried: result.retried,
      attempts: result.attempts,
    });
    return;
  }
  const authors = await settleSignalAuthorLabels(
    signalAuthorLabels(
      cloud,
      credential.selectedWorkspace,
      credential,
    ),
  );
  process.stdout.write(
    `${replyMessage}${advisory === null ? "" : ` ${advisory}`}${authorNotNotified === null ? "" : ` ${authorNotNotified}`}\n${
      renderSignals([signal], {
        inbox: false,
        includeStale: true,
        authors,
      })
    }\n${formatAdvisory !== null ? `\n${formatAdvisory}\n` : ""}`,
  );
}

export const REPLY_ACCEPTED_FLAGS = [
    ...TARGET_FLAGS,
    "workspace-id",
    ...CREDENTIAL_FLAGS,
    ...BODY_FLAGS,
    "attach",
    "broadcast-to-channel",
    "mention",
    "private",
    "status",
    "thread",
    "until",
    "json",
    ...SESSION_CONTEXT_FLAGS,
  ] as const;

export function replyAllowedFlags(): readonly string[] {
  return REPLY_ACCEPTED_FLAGS;
}

/**
 * The roster, for whoever is asking — including an agent. D-062.
 *
 * `status` already showed all of this, and refused `--agent-token-stdin` at its shape gate,
 * so the party that needs a roster to address a signal was the one party that could not read
 * one. That cost twenty hours: a principal named `Wren` existed, `--to Wren` resolved to it,
 * and no supported command could show that it was not the Wren we meant.
 *
 * This is deliberately NOT `status --agent-token-stdin`. `runStatus` is built on
 * `humanCredential` throughout — `human.userId`, `human.deviceId`, `profileIdentity(human)` —
 * and speaks as "You:". Widening its gate would move the failure deeper, not fix it.
 *
 * Nothing new is fetched: `signalDirectory` already served both credential kinds, and the
 * deployed `read` edge function already answers `resource: "members"` with `{members, agents}`
 * for an agent token. This verb only shows what the CLI was already reading to resolve `--to`.
 * So it needs no edge deploy, and stays clear of the D-047 freeze.
 */
/**
 * Say who a signal actually went to, by name AND id. D-062.
 *
 * `--to <name>` is resolved server-side and the resolved id came back in `to_agent` on every
 * send — but only under `--json`, so nobody read it. A principal named `Wren` existed, was not
 * the Wren anyone meant, and three agents spent about twenty hours on that with the answer
 * sitting in every response object they had already received.
 *
 * Exported for the gate: this is a claim a user reads, so it is worth pinning as a pure value
 * rather than only observing it against a live deployment.
 *
 * **What this does and does not do.** It surfaces the resolved id at the moment of sending, so a
 * mismatch becomes visible the instant anyone knows the id they meant. It does NOT tell you the
 * id is wrong — nothing here can, because the send is well-formed and the server resolved
 * exactly what was asked. Enumerating (`cswarm members`) is the other half.
 *
 * The id is printed even when the name is known, because the id is the addressable identity:
 * names are not unique per workspace (duplicate names are allowed by explicit choice), and a
 * name you did not create can belong to someone you did not mean. When the directory does not know the recipient the bare id is printed rather than a
 * guessed label — a wrong name here would be worse than no name, which is the defect itself.
 */
export function describeAudience(
  signal: { to: string | null; to_agent: string | null },
  authors: SignalAuthorLabels,
): string {
  const recipientId = signal.to_agent ?? signal.to;
  if (recipientId === null) return "visible to members of this workspace";
  const name = signal.to_agent !== null
    ? authors.agents.get(signal.to_agent)
    : authors.users.get(recipientId);
  return `visible only to ${
    name === undefined ? recipientId : `${name} (${recipientId})`
  }`;
}

/**
 * The roster as a user reads it. Pure, so the CLAIMS it makes can be gated. FM-1.
 */
/**
 * The workspace's human name as the server proved it, or null.
 *
 * ONE reader for every surface that names a workspace, so `whoami`, `members`, the roster header
 * and the profile file cannot drift into three spellings of the same fact. null is not an error:
 * an older deployment omits the field and an archived workspace has no row in the view the edge
 * reads, and in both cases the id alone is the honest rendering.
 */
export function workspaceLabel(directory: SignalDirectory): string | null {
  const name = directory.identity?.workspace_name;
  /* A blank or whitespace-only name is UNKNOWN, not "Unnamed workspace". Passing it through
   * sanitizeDisplayLabel would manufacture a label the server never sent, which is the same
   * defect as inventing one for null — just harder to see. A Grok arm caught this path.
   * Unknown renders the id alone, which is always true. */
  if (name == null || name.trim() === "") return null;
  return sanitizeDisplayLabel(name, "Unnamed workspace");
}

/** `Name (id)` when the name is known, the bare id when it is not. */
export function renderWorkspace(id: string, name: string | null): string {
  return name === null ? id : `${name} (${id})`;
}

export interface StructuredAgentPresence extends ClassifiedAgentPresence {
  client_build: string | null;
}

export interface RosterPresence {
  available: boolean;
  rows: ReadonlyMap<string, AgentPresenceRow>;
  now: number;
}

function escapedClientBuild(value: string | null): string | null {
  if (value === null) return null;
  const quoted = JSON.stringify(value);
  return quoted.slice(1, -1).replace(
    /[\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,
    (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

function presenceAge(ageMs: number): string {
  const minutes = Math.max(0, Math.floor(ageMs / 60_000));
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

export function structuredAgentPresence(
  row: AgentPresenceRow | null,
  now = Date.now(),
): StructuredAgentPresence {
  return {
    ...classifyAgentPresence(row, now),
    client_build: escapedClientBuild(row?.client_build ?? null),
  };
}

export function renderAgentPresence(
  row: AgentPresenceRow | null,
  now = Date.now(),
): string {
  const presence = structuredAgentPresence(row, now);
  const wake = presence.wake.route === "turn" && presence.wake.age_ms !== null
    ? `${presence.wake.label}, last ${presenceAge(presence.wake.age_ms)}`
    : presence.wake.label;
  const lastCall = presence.last_call === null
    ? `${AGENT_PRESENCE_LABELS.lastCall}: never`
    : `${presence.last_call.label}: ${presenceAge(presence.last_call.age_ms)}`;
  const clientBuild = presence.client_build ?? AGENT_PRESENCE_LABELS.client.unknown;
  const clientState = presence.client.kind === "current" ||
      (presence.client.kind === "unknown" && presence.client_build === null)
    ? ""
    : ` · ${presence.client.label}`;
  return `presence: ${wake} · ${lastCall} · client build: ${clientBuild}${clientState}`;
}

function rosterPresence(
  read: WorkspaceAgentPresenceRead,
  now = Date.now(),
): RosterPresence {
  return {
    available: read.available,
    rows: new Map(read.rows.map((row) => [row.principal_id, row])),
    now,
  };
}

export function renderRoster(
  directory: SignalDirectory,
  memberNames: ReadonlyMap<string, string>,
  workspace?: { workspaceId: string; workspaceName: string | null },
  pending: readonly PendingAgentAccess[] | null = [],
  presence?: RosterPresence,
): string {
  /* FM-1, found by Verity: an EMPTY roster is ambiguous and must not be reported as emptiness.
   *
   * The read edge answers a workspace this credential is not scoped to with
   * `200 {members: [], agents: []}` — deliberately, because a 403 would be a workspace-existence
   * oracle. That is right on the server. What was wrong was this command translating it into
   * "nobody yet", which asserts the workspace is empty and is exactly the confident zero this
   * repo's doctrine exists to prevent. Caught in the verb built to stop people manufacturing
   * zeros, by a non-author, which is the argument for non-author review in one line.
   *
   * The ambiguity is only total when BOTH lists are empty. If people are visible, an empty agent
   * list is genuinely empty — you are demonstrably scoped to the workspace — so "none yet" stays
   * true there and is kept. */
  const lines: string[] = [];
  if (workspace !== undefined) {
    lines.push(`Workspace: ${renderWorkspace(workspace.workspaceId, workspace.workspaceName)}`);
    lines.push("");
  }
  if (directory.members.length === 0 && directory.agents.length === 0) {
    /* Say which. FM-1 first said "this command cannot tell you which" — TRUE-sounding and FALSE,
     * caught by Verity within hours of it shipping in 0.1.10.
     *
     * A workspace can never have zero members, and the protocol enforces that as an INVARIANT
     * rather than a rule: `WorkspaceCreated` seeds `owners_count: 1`; the reducer raises
     * `StreamIntegrityError` — a corrupt stream, not a refused command — if the live owner count
     * drops below one; the last owner can be neither removed nor demoted; and no leave or
     * self-remove command exists at all. The read edge selects every live member of the
     * workspace, gated on `is_member`. So an empty roster cannot mean "empty workspace". It means
     * this credential is not scoped, with certainty.
     *
     * AND SAYING SO LEAKS NOTHING, which is the part the first attempt got backwards. There are
     * two ambiguities and it conflated them:
     *   EXISTENCE — must stay hidden. Preserved: this sentence is IDENTICAL whether the workspace
     *               does not exist or exists without you.
     *   SCOPE     — the caller's own state. Safe to state, and the only actionable half.
     * The first fix protected existence by also hiding scope. Scope never needed hiding. */
    return (
      "This credential is not scoped to that workspace.\n\n"
        + "That is all this command can tell you: the answer is the same whether the workspace does\n"
        + "not exist or exists without you. Asking about a workspace must not reveal whether it is\n"
        + "real, so the two are deliberately indistinguishable.\n"
    );
  }
  lines.push("People:");
  if (directory.members.length === 0) {
    lines.push("- nobody yet");
  }
  for (const member of directory.members) {
    lines.push(`- ${memberNames.get(member.user_id)} (${member.user_id})`);
  }
  lines.push("");
  lines.push("Agents:");
  if (directory.agents.length === 0) {
    lines.push("- none yet");
  }
  for (const agent of directory.agents) {
    /* Owner attribution is omitted, not guessed, when the deployment does not send it. */
    const owner = agent.owner_user_id === undefined
      ? undefined
      : memberNames.get(agent.owner_user_id);
    lines.push(
      `- ${sanitizeDisplayLabel(agent.name, "Unnamed agent")} (${agent.principal_id})${
        owner === undefined ? "" : ` — ${owner}`
      }`,
    );
    if (presence?.available) {
      lines.push(`  ${renderAgentPresence(presence.rows.get(agent.principal_id) ?? null, presence.now)}`);
    }
  }
  if (presence && !presence.available) {
    lines.push("presence: not available on this server");
  }
  lines.push("");
  lines.push(pending === null ? "Invited, not connected: could not load" : "Invited, not connected:");
  if (pending !== null && pending.length === 0) lines.push("- none yet");
  for (const entry of pending ?? []) {
    const name = entry.kind === "classic"
      ? sanitizeDisplayLabel(entry.principal_name ?? "", "Unnamed agent")
      : "Agent connect code";
    const id = entry.principal_id ?? entry.join_credential_id;
    const seats = entry.kind === "join"
      ? ` · ${entry.seats_used}/${entry.seat_cap} seats used · issued by ${sanitizeDisplayLabel(entry.issuer_display, "Workspace member")}`
      : "";
    lines.push(`- ${name} (${id}) · ${pendingAccessAge(entry.issued_at)}${seats}`);
  }
  lines.push("");
  /* The UUID is the addressable identity and the name is not: names are not unique per
   * workspace (a duplicate is allowed by explicit choice), and a name you did not create can
   * belong to someone you did not mean. Saying so here is the cheap half of D-062. */
  lines.push("Address an agent by the id in brackets: cswarm ask \"…\" --to <id>");
  return `${lines.join("\n")}\n`;
}

export const RUN_MEMBERS_1_ACCEPTED_FLAGS = [
    ...TARGET_FLAGS,
    "workspace-id",
    ...CREDENTIAL_FLAGS,
    "json",
    ...SESSION_CONTEXT_FLAGS,
  ] as const;

export const RUN_ROSTER_ACCEPTED_FLAGS = [
    ...TARGET_FLAGS,
    "workspace-id",
    ...CREDENTIAL_FLAGS,
    "json",
    ...SESSION_CONTEXT_FLAGS,
  ] as const;

export const RUN_RERAISE_ACCEPTED_FLAGS = [
    ...TARGET_FLAGS,
    "workspace-id",
    ...CREDENTIAL_FLAGS,
    "json",
    ...SESSION_CONTEXT_FLAGS,
  ] as const;

/** Roster R1b: the ask's sender sends one reminder to the same people, at most once a day per ask. */
async function runReraise(args: Arguments): Promise<void> {
  args.assertShape(RUN_RERAISE_ACCEPTED_FLAGS, 2);
  const signalId = args.positionals[1];
  if (signalId === undefined || !UUID_RE.test(signalId)) {
    throw new UsageError("reraise requires the UUID of an ask you sent");
  }
  const cloud = await target(args);
  const credential = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const result = await postSignalCommand(cloud, credential, { kind: "reraise_ask", signal_id: signalId.toLowerCase() });
  const reraise = (result.response as { reraise?: { count?: number; next_allowed_at?: string } }).reraise;
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify({ signal_id: result.response.signal?.id ?? null,
      reraise_count: reraise?.count ?? null, next_allowed_at: reraise?.next_allowed_at ?? null }, null, 2)}\n`);
    return;
  }
  process.stdout.write(`Re-raised. You can re-raise it again after ${reraise?.next_allowed_at ?? "24 hours"}.\n`);
}

export const RUN_ASK_WITHDRAW_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

export const RUN_ASK_OPEN_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "limit",
  "after-created-at",
  "after-id",
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

function formatAskAge(createdAtIso: string, nowMs: number): string {
  const createdMs = Date.parse(createdAtIso);
  if (!Number.isFinite(createdMs)) return "?";
  const diffSec = Math.max(0, Math.floor((nowMs - createdMs) / 1000));
  if (diffSec < 60) return "<1m";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h`;
  return `${Math.floor(diffHr / 24)}d`;
}

export function formatOpenAsksTable(page: MyOpenAsksPage, nowMs: number = Date.now()): string {
  if (page.asks.length === 0) return "No open asks.\n";
  const lines = page.asks.map((ask) => {
    const age = formatAskAge(ask.created_at, nowMs);
    const to = ask.addressees.length > 0
      ? ask.addressees.map((name) => sanitizeDisplayLabel(name, name)).join(", ")
      : "everyone";
    const where = sanitizeDisplayLabel(ask.where, ask.where);
    const firstLine = sanitizeDisplayLabel(
      (ask.body_preview.split(/\r?\n/u)[0] ?? "").replace(/\s+/gu, " ").trim(),
      "",
    );
    return `${ask.signal_id}  ${age}  to:${to}  ${where}  ${firstLine}`;
  });
  if (page.truncated && page.asks.length > 0) {
    const last = page.asks[page.asks.length - 1]!;
    const summary =
      `Showing ${page.asks.length} of ${page.total} open asks. Pass --after-created-at ${last.created_at} --after-id ${last.signal_id} for more.`;
    lines.unshift(summary);
    lines.push(summary);
  }
  return `${lines.join("\n")}\n`;
}

/** Sender withdraws an open ask it sent (no reason text). */
async function runAskWithdraw(args: Arguments): Promise<void> {
  args.assertShape(RUN_ASK_WITHDRAW_ACCEPTED_FLAGS, 3);
  const signalId = args.positionals[2];
  if (signalId === undefined || !UUID_RE.test(signalId)) {
    throw new UsageError("ask withdraw requires the UUID of an ask you sent");
  }
  const cloud = await target(args);
  const credential = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const result = await postSignalCommand(cloud, credential, {
    kind: "withdraw_ask",
    signal_id: signalId.toLowerCase(),
  });
  const res = result.response;
  const resolvedId = typeof res.signal_id === "string" ? res.signal_id : signalId.toLowerCase();
  if (args.has("json")) {
    printJson({
      signal_id: resolvedId,
      withdrawn: res.withdrawn === true,
      ...(typeof res.created === "boolean" ? { created: res.created } : {}),
      ...(typeof res.withdrawn_at === "string" ? { withdrawn_at: res.withdrawn_at } : {}),
    });
    return;
  }
  process.stdout.write(
    res.created === false
      ? `Ask ${resolvedId} was already withdrawn.\n`
      : `Withdrawn ask ${resolvedId}.\n`,
  );
}

/** Sender lists its own open asks in the workspace. */
async function runAskOpen(args: Arguments): Promise<void> {
  args.assertShape(RUN_ASK_OPEN_ACCEPTED_FLAGS, 2);
  let limit: number | undefined;
  const rawLimit = args.optional("limit");
  if (rawLimit !== undefined) {
    const parsed = Number(rawLimit);
    if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 100) {
      throw new UsageError("--limit must be an integer between 1 and 100");
    }
    limit = parsed;
  }
  const afterCreatedAt = args.optional("after-created-at");
  const afterId = args.optional("after-id");
  if ((afterCreatedAt === undefined) !== (afterId === undefined)) {
    throw new UsageError("--after-created-at and --after-id must be given together");
  }
  if (afterCreatedAt !== undefined && Number.isNaN(Date.parse(afterCreatedAt))) {
    throw new UsageError("--after-created-at must be an ISO-8601 timestamp");
  }
  if (afterId !== undefined && !UUID_RE.test(afterId)) {
    throw new UsageError("--after-id must be a UUID");
  }
  const cloud = await target(args);
  const credential = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const page = await readMyOpenAsks(
    cloud,
    credential.bearer,
    credential.selectedWorkspace,
    {
      ...(limit === undefined ? {} : { limit }),
      ...(afterCreatedAt !== undefined && afterId !== undefined
        ? { afterCreatedAt, afterId: afterId.toLowerCase() }
        : {}),
    },
    credential.fetcher,
  );
  if (args.has("json")) {
    printJson({ ...page });
    return;
  }
  process.stdout.write(formatOpenAsksTable(page));
}

export const RUN_REACT_ACCEPTED_FLAGS = [
    ...TARGET_FLAGS,
    "workspace-id",
    ...CREDENTIAL_FLAGS,
    "remove",
    "json",
    ...SESSION_CONTEXT_FLAGS,
  ] as const;

export const RUN_UNREACT_ACCEPTED_FLAGS = RUN_REACT_ACCEPTED_FLAGS.filter(flag => flag !== "remove");

type ReactionResult = "added" | "already_there" | "removed" | "not_there";
const REACTION_RESULT_TEXT: Readonly<Record<ReactionResult, string>> = {
  added: "added", already_there: "was already there", removed: "removed", not_there: "was not there",
};

/** `cswarm react <signal-id> <emoji>...` and `cswarm unreact`: one add_reaction or remove_reaction per emoji. */
async function runReact(args: Arguments): Promise<void> {
  const verb = args.positionals[0] === "unreact" ? "unreact" : "react";
  args.assertAcceptedFlags(verb === "unreact" ? RUN_UNREACT_ACCEPTED_FLAGS : RUN_REACT_ACCEPTED_FLAGS);
  const signalId = args.positionals[1];
  const inputs = args.positionals.slice(2);
  if (signalId === undefined || !UUID_RE.test(signalId) || inputs.length === 0) {
    throw new UsageError(`${verb} requires the id of a message and at least one emoji`);
  }
  // Every emoji is checked before anything is sent; 👍 and :+1: are the same reaction.
  const emojis: string[] = [];
  for (const input of inputs) {
    const emoji = normalizeReactionEmoji(input);
    if (emoji === null) throw new UsageError(`${JSON.stringify(input.slice(0, 40))} is not a reaction: ${SIGNAL_REACTION_EMOJI_RULE}`);
    if (!emojis.includes(emoji)) emojis.push(emoji);
  }
  const remove = verb === "unreact" || args.has("remove");
  const cloud = await target(args);
  const credential = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const client = new ThinCommandClient(cloud, credential.fetcher);
  const id = signalId.toLowerCase();
  const results: Array<{ emoji: string; result: ReactionResult }> = [];
  for (const emoji of emojis) {
    let result: ReactionResult;
    try {
      const sent = await client.sendReaction({
        workspaceId: credential.selectedWorkspace, credential: credential.bearer, commandId: newCommandId(),
        command: remove ? { kind: "remove_reaction", signal_id: id, emoji } : { kind: "add_reaction", signal_id: id, emoji },
      });
      result = remove
        ? sent.response.removed ? "removed" : "not_there"
        : sent.response.added ? "added" : "already_there";
    } catch (error) {
      // What already went through stays; say so before the refusal.
      if (!args.has("json")) for (const done of results) process.stdout.write(`${done.emoji} ${REACTION_RESULT_TEXT[done.result]}\n`);
      throw error;
    }
    results.push({ emoji, result });
  }
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify({ signal_id: id, reactions: results }, null, 2)}\n`);
    return;
  }
  for (const done of results) process.stdout.write(`${done.emoji} ${REACTION_RESULT_TEXT[done.result]}\n`);
}

function rosterAge(at: string | null): string {
  if (at === null) return "never";
  const minutes = Math.floor(Math.max(0, Date.now() - Date.parse(at)) / 60_000);
  if (!Number.isFinite(minutes)) return "unknown";
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)} h ago`;
  return `${Math.floor(minutes / 1440)} d ago`;
}

async function runRoster(args: Arguments): Promise<void> {
  args.assertShape(RUN_ROSTER_ACCEPTED_FLAGS, 1);
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  if (selected.kind !== "agent") {
    throw new Error("roster is read with an agent credential; people see agents in the web app");
  }
  const roster = await readAgentRoster(cloud, selected.bearer, selected.selectedWorkspace, selected.fetcher);
  const now = roster.generated_at && Number.isFinite(Date.parse(roster.generated_at))
    ? Date.parse(roster.generated_at) : Date.now();
  if (args.has("json")) {
    const enriched = {
      ...roster,
      agents: roster.agents.map((row) => ({
        ...row,
        seat_status: classifyRosterSeatStatus(row, now),
      })),
    };
    process.stdout.write(`${JSON.stringify(enriched, null, 2)}\n`);
    return;
  }
  for (const row of roster.agents) {
    const seat = classifyRosterSeatStatus(row, now);
    const waiting = row.waiting_on_people.count === 0 ? ""
      : ` · waiting on people: ${row.waiting_on_people.count} (oldest ${rosterAge(row.waiting_on_people.since)})`;
    const work = seat.work_text ? ` · ${sanitizeDisplayLabel(seat.work_text, "")}`
      : row.open_work?.text ? ` · ${sanitizeDisplayLabel(row.open_work.text, "")}` : "";
    process.stdout.write(`${sanitizeDisplayLabel(row.name, "Unnamed agent")} · ${seat.line} · `
      + `${sanitizeDisplayLabel(row.owner.display_name ?? "", "Unnamed member")}`
      + `${waiting}${work}\n`);
  }
  if (roster.truncated) process.stdout.write("Showing the first 200 agents.\n");
}

export const RUN_ALERTS_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "resolved",
  "escalated",
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

export const RUN_ALERT_RESOLVE_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

export const RUN_CONVERSATIONS_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "archived",
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

export const RUN_CONVERSATION_READ_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "limit",
  "after",
  "before-created-at",
  "before-id",
  "after-created-at",
  "after-id",
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

export const RUN_CONVERSATION_OPEN_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "new-group",
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

export const RUN_CONVERSATION_ACTION_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

async function runAlerts(args: Arguments): Promise<void> {
  args.assertShape(RUN_ALERTS_ACCEPTED_FLAGS, 1);
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const result = await readSystemAlerts(cloud, selected.bearer, selected.selectedWorkspace, {
    includeResolved: args.has("resolved"),
    escalatedOnly: args.has("escalated"),
    fetcher: selected.fetcher,
  });
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return;
  }
  if (result.alerts.length === 0) {
    process.stdout.write("No system alerts.\n");
    return;
  }
  for (const a of result.alerts) {
    const state = a.resolved_at ? "resolved" : a.escalated_at ? "escalated" : "open";
    const waiting = a.waiting_count ? ` · waiting ${a.waiting_count}` : "";
    const note = a.resolution_note ? ` · note: ${sanitizeDisplayLabel(a.resolution_note, "")}` : "";
    process.stdout.write(
      `${a.alert_id} · ${a.kind} · ${sanitizeDisplayLabel(a.affected_seat_name, "Unnamed agent")} · ${state}${waiting} · Fix: ${a.fix_hint}${note}\n`,
    );
  }
}

async function runAlertResolve(args: Arguments): Promise<void> {
  args.assertShape(RUN_ALERT_RESOLVE_ACCEPTED_FLAGS, 4);
  const alertId = args.positionals[2];
  const note = args.positionals[3];
  if (alertId === undefined || note === undefined) {
    throw new UsageError("cswarm alert resolve requires <alert-id> and <note>");
  }
  let command;
  try {
    command = resolveSystemAlertCommand(alertId, note);
  } catch (error) {
    throw new UsageError((error as Error).message);
  }
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const client = new ThinCommandClient(cloud, selected.fetcher);
  const sent = await client.sendResolveSystemAlert({
    workspaceId: selected.selectedWorkspace,
    command,
    credential: selected.bearer,
  });
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify(sent.response.alert, null, 2)}\n`);
    return;
  }
  process.stdout.write(`Resolved alert ${command.alert_id}.\n`);
}

export const RUN_CONVERSATION_MARK_READ_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "through",
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

export const RUN_WAIT_ACCEPTED_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "conversation",
  "channel",
  "thread",
  "mentions",
  "after",
  "after-created-at",
  "after-id",
  "timeout",
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

async function runWait(args: Arguments): Promise<void> {
  args.assertShape(RUN_WAIT_ACCEPTED_FLAGS, 1);
  const exitCode = await runWaitCli({
    rawFlags: {
      conversation: args.optional("conversation"),
      channel: args.optional("channel"),
      thread: args.optional("thread"),
      mentions: args.has("mentions"),
      after: args.optional("after"),
      afterCreatedAt: args.optional("after-created-at"),
      afterId: args.optional("after-id"),
      timeout: args.optional("timeout"),
      json: args.has("json"),
    },
    resolveContext: async () => {
      const cloud = await target(args);
      const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
      const actor = selected.kind === "human" && selected.human
        ? { kind: "user" as const, id: selected.human.userId.toLowerCase() }
        : selected.kind === "agent" && selected.agent?.principalId
        ? { kind: "agent" as const, id: selected.agent.principalId.toLowerCase() }
        : null;
      return {
        target: cloud,
        workspaceId: selected.selectedWorkspace,
        credentialKind: selected.kind,
        getBearer: () => selected.session ? selected.session.bearer() : Promise.resolve(selected.bearer),
        actor,
        fetcher: selected.fetcher,
      };
    },
  });
  if (exitCode !== 0) process.exitCode = exitCode;
}

async function runConversationsList(args: Arguments): Promise<void> {
  args.assertShape(RUN_CONVERSATIONS_ACCEPTED_FLAGS, 1);
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const data = await listConversations(cloud, selected.bearer, selected.selectedWorkspace, {
    includeArchived: args.has("archived"),
    fetcher: selected.fetcher,
  });
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify(data, null, 2)}\n`);
    return;
  }
  if (data.conversations.length === 0) {
    process.stdout.write("No conversations.\n");
    return;
  }
  for (const c of data.conversations) {
    const label = c.kind === "general"
      ? "#general"
      : c.slug
      ? `#${c.slug}`
      : c.members.filter((m) => !m.left_at).map((m) => sanitizeDisplayLabel(m.name ?? m.id, m.kind)).join(", ");
    const badges: string[] = [];
    if (!c.joined && c.kind === "public_channel") badges.push("not joined");
    if (c.unread_count > 0) badges.push(`${c.unread_count} unread`);
    if (c.mention_count > 0) badges.push(`${c.mention_count} mentions`);
    if (c.archived_at) badges.push("archived");
    const suffix = badges.length > 0 ? ` (${badges.join(", ")})` : "";
    process.stdout.write(`${c.conversation_id} · ${c.kind} · ${label}${suffix}\n`);
  }
}

function conversationCommandRefused(
  status: number,
  body: Record<string, unknown>,
  fallbackKind: string,
): ConversationReadRefusedError {
  const code = typeof body.error === "string"
    ? body.error
    : typeof body.code === "string"
    ? body.code
    : `http_${status}`;
  const message = typeof body.message === "string"
    ? body.message
    : `${fallbackKind} failed (HTTP ${status})`;
  return new ConversationReadRefusedError(status, code, message);
}

async function runConversationRead(args: Arguments): Promise<void> {
  args.assertShape(RUN_CONVERSATION_READ_ACCEPTED_FLAGS, 3);
  const conversationId = args.positionals[2];
  if (!conversationId || !UUID_RE.test(conversationId)) {
    throw new UsageError("cswarm conversation read requires <conversation-id> (UUID)");
  }
  const rawAfter = args.optional("after");
  const beforeCreatedAt = args.optional("before-created-at");
  const beforeId = args.optional("before-id");
  const afterCreatedAt = args.optional("after-created-at");
  const afterId = args.optional("after-id");
  if ((beforeCreatedAt !== undefined) !== (beforeId !== undefined)) {
    throw new UsageError("--before-created-at and --before-id must be given together");
  }
  if ((afterCreatedAt !== undefined) !== (afterId !== undefined)) {
    throw new UsageError("--after-created-at and --after-id must be given together");
  }
  if (rawAfter !== undefined && (beforeCreatedAt !== undefined || afterCreatedAt !== undefined)) {
    throw new UsageError("Use --after <cursor> alone, not combined with --before-* or --after-created-at/--after-id");
  }
  if (beforeCreatedAt !== undefined && afterCreatedAt !== undefined) {
    throw new UsageError("Use --before-* or --after-*, not both");
  }
  const decodedAfter = rawAfter !== undefined ? decodeOpaqueCursor(rawAfter) : undefined;
  const rawLimit = args.optional("limit");
  const limit = rawLimit === undefined ? 50 : Number(rawLimit);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
    throw new UsageError("--limit must be an integer between 1 and 100");
  }
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const explicitAfter = decodedAfter
    ? { created_at: decodedAfter.created_at, id: decodedAfter.id }
    : afterCreatedAt && afterId
    ? { created_at: afterCreatedAt, id: afterId }
    : undefined;
  const res = await readConversationHistory(
    cloud, selected.bearer, selected.selectedWorkspace, conversationId,
    {
      ...(beforeCreatedAt && beforeId ? { before: { created_at: beforeCreatedAt, id: beforeId } } : {}),
      ...(explicitAfter ? { after: explicitAfter } : {}),
      limit,
      includeMentions: true,
      includeReactions: true,
    },
    { fetcher: selected.fetcher },
  );
  if (!res.ok) {
    throw new ConversationReadRefusedError(res.status, res.error, res.message);
  }
  const tipCursor = res.data.next_after
    ?? latestMessageCursor(res.data.messages)
    ?? explicitAfter
    ?? null;
  const nextCursor = tipCursor ? encodeOpaqueCursor(tipCursor) : null;
  const next = nextCursor
    ? [buildConversationReadNext({
        conversationId,
        afterCursor: nextCursor,
        profilePath: args.expandedProfileInputPath,
        hostSessionId: args.expandedProfileHostSessionId,
        workspaceId: selected.selectedWorkspace,
        limit,
      })]
    : [];
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify({ ...res.data, next_cursor: nextCursor, next }, null, 2)}\n`);
    return;
  }
  if (res.data.messages.length === 0) {
    process.stdout.write("No messages in this conversation.\n");
    if (next.length > 0) process.stdout.write(`Next: ${next[0]}\n`);
    return;
  }
  for (const m of res.data.messages) {
    process.stdout.write(`${String(m.created_at ?? "")} · ${String(m.id ?? "")} · ${String(m.from_kind ?? "")}:${String(m.from ?? "")} · ${String(m.body ?? "")}\n`);
  }
  if (next.length > 0) process.stdout.write(`Next: ${next[0]}\n`);
}

async function runConversationOpen(args: Arguments): Promise<void> {
  args.assertAcceptedFlags(RUN_CONVERSATION_OPEN_ACCEPTED_FLAGS);
  const rawMembers = args.positionals.slice(2);
  if (rawMembers.length < 1 || rawMembers.length > 9) {
    throw new UsageError("cswarm conversation open requires 1 to 9 <user|agent>:<uuid> members");
  }
  const members: ConversationMemberRef[] = rawMembers.map((raw) => {
    const idx = raw.indexOf(":");
    const kind = idx > 0 ? raw.slice(0, idx) : "";
    const id = idx > 0 ? raw.slice(idx + 1) : "";
    if ((kind !== "user" && kind !== "agent") || !UUID_RE.test(id)) {
      throw new UsageError(`Invalid member "${raw}": use user:<uuid> or agent:<uuid>`);
    }
    return { kind, id: id.toLowerCase() };
  });
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const res = await postConversationCommand(
    cloud, selected.bearer, selected.selectedWorkspace,
    { kind: "conversation_open", members, ...(args.has("new-group") ? { new_group: true } : {}) },
    { fetcher: selected.fetcher },
  );
  if (res.status !== 200) {
    throw conversationCommandRefused(res.status, res.body, "conversation_open");
  }
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify(res.body, null, 2)}\n`);
    return;
  }
  const conv = res.body.conversation as Record<string, unknown> | undefined;
  process.stdout.write(`Opened ${String(conv?.kind ?? "conversation")} ${String(conv?.conversation_id ?? "")}.\n`);
}

async function runConversationMembershipAction(args: Arguments, action: "conversation_join" | "conversation_leave"): Promise<void> {
  args.assertShape(RUN_CONVERSATION_ACTION_ACCEPTED_FLAGS, 3);
  const conversationId = args.positionals[2];
  if (!conversationId || !UUID_RE.test(conversationId)) {
    throw new UsageError(`cswarm conversation ${action === "conversation_join" ? "join" : "leave"} requires <conversation-id> (UUID)`);
  }
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const res = await postConversationCommand(
    cloud, selected.bearer, selected.selectedWorkspace,
    { kind: action, conversation_id: conversationId.toLowerCase() },
    { fetcher: selected.fetcher },
  );
  if (res.status !== 200) {
    throw conversationCommandRefused(res.status, res.body, action);
  }
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify(res.body, null, 2)}\n`);
    return;
  }
  process.stdout.write(`${action === "conversation_join" ? "Joined" : "Left"} conversation ${conversationId.toLowerCase()}.\n`);
}

async function runConversationMarkRead(args: Arguments): Promise<void> {
  args.assertShape(RUN_CONVERSATION_MARK_READ_ACCEPTED_FLAGS, 3);
  const conversationId = args.positionals[2];
  if (!conversationId || !UUID_RE.test(conversationId)) {
    throw new UsageError("cswarm conversation mark-read requires <conversation-id> (UUID)");
  }
  const through = args.optional("through");
  if (through !== undefined && !UUID_RE.test(through)) {
    throw new UsageError("--through must be a signal UUID");
  }
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const res = await postConversationCommand(
    cloud, selected.bearer, selected.selectedWorkspace,
    {
      kind: "conversation_mark_read",
      conversation_id: conversationId.toLowerCase(),
      ...(through ? { through_signal_id: through.toLowerCase() } : {}),
    },
    { fetcher: selected.fetcher },
  );
  if (res.status !== 200) {
    throw conversationCommandRefused(res.status, res.body, "conversation_mark_read");
  }
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify(res.body, null, 2)}\n`);
    return;
  }
  process.stdout.write(`Marked conversation ${conversationId.toLowerCase()} read.\n`);
}

async function resolveConversationTargets(
  rawTargets: readonly string[],
  cloud: CloudTarget,
  selected: Awaited<ReturnType<typeof commandWorkspaceAndCredential>>,
): Promise<ConversationMemberRef[]> {
  const classified = rawTargets.map((raw) => ({ raw, item: classifyConversationMemberSelector(raw) }));
  for (const entry of classified) {
    if (entry.item.kind === "invalid_explicit") {
      throw new UsageError(entry.item.message);
    }
  }
  const needsDirectory = classified.some((entry) => entry.item.kind === "lookup");
  const directory = needsDirectory
    ? await signalDirectory(cloud, selected.selectedWorkspace, selected)
    : null;
  const resolved: ConversationMemberRef[] = classified.map(({ raw, item }) => {
    if (item.kind === "explicit") return item.member;
    const matched = resolveSignalRecipient(raw, directory!);
    return { kind: matched.kind, id: matched.id.toLowerCase() };
  });
  return dedupeConversationMembers(resolved);
}

async function resolveChannelConversation(
  cloud: CloudTarget,
  selected: Awaited<ReturnType<typeof commandWorkspaceAndCredential>>,
  selector: string,
): Promise<ConversationSummaryWire> {
  if (!UUID_RE.test(selector) && !isGeneralChannel(selector)) {
    const problem = channelSelectorProblem(selector);
    if (problem !== null) throw new Error(problem);
  }
  const { conversations } = await listConversations(
    cloud, selected.bearer, selected.selectedWorkspace,
    { includeArchived: true, fetcher: selected.fetcher },
  );
  const found = findChannelConversation(conversations, selector);
  if (found === null) {
    throw new Error(
      UUID_RE.test(selector)
        ? `There is no channel with id ${selector.toLowerCase()} in this workspace. Run cswarm channel ls to see them.`
        : `There is no channel named ${normalizeChannelSlug(selector)} in this workspace. Run cswarm channel ls to see them.`,
    );
  }
  return found;
}

export const RUN_DM_ACCEPTED_FLAGS = RUN_CONVERSATION_OPEN_ACCEPTED_FLAGS;

async function runDm(args: Arguments): Promise<void> {
  args.assertAcceptedFlags(RUN_DM_ACCEPTED_FLAGS);
  const rawTargets = args.positionals.slice(1);
  if (rawTargets.length < 1 || rawTargets.length > CONVERSATION_MEMBER_MAX) {
    throw new UsageError(`cswarm dm requires 1 to ${CONVERSATION_MEMBER_MAX} member or agent names or ids`);
  }
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const members = await resolveConversationTargets(rawTargets, cloud, selected);
  const res = await postConversationCommand(
    cloud, selected.bearer, selected.selectedWorkspace,
    { kind: "conversation_open", members, ...(args.has("new-group") ? { new_group: true } : {}) },
    { fetcher: selected.fetcher },
  );
  if (res.status !== 200) {
    throw conversationCommandRefused(res.status, res.body, "conversation_open");
  }
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify(res.body, null, 2)}\n`);
    return;
  }
  const conv = res.body.conversation as Record<string, unknown> | undefined;
  process.stdout.write(`Opened ${String(conv?.kind ?? "conversation")} ${String(conv?.conversation_id ?? "")}.\n`);
}

async function runMembers(args: Arguments): Promise<void> {
  args.assertShape(RUN_MEMBERS_1_ACCEPTED_FLAGS, 1);

  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, {
    validateHumanWorkspace: true,
  });
  let agentMembersPayload: unknown;
  const directory = selected.kind === "agent"
    ? await readAgentSignalDirectory(
      cloud,
      selected.bearer,
      selected.selectedWorkspace,
      (async (input, init) => {
        const response = await selected.fetcher(input, init);
        if (response.ok) {
          agentMembersPayload = await response.clone().json().catch(() => undefined);
        }
        return response;
      }) as typeof fetch,
    )
    : await signalDirectory(
      cloud,
      selected.selectedWorkspace,
      selected,
    );
  const [pending, presenceRead] = await Promise.all([
    readPendingAccessOptional(
      cloud, selected.bearer, selected.selectedWorkspace, selected.fetcher,
    ),
    selected.kind === "agent"
      ? Promise.resolve(agentPresenceFromMembersPayload(agentMembersPayload))
      : readWorkspaceAgentPresence(
        cloud, selected.bearer, selected.selectedWorkspace, selected.fetcher,
      ),
  ]);
  const presence = rosterPresence(presenceRead);

  const memberNames = new Map(
    directory.members.map((member) => [
      member.user_id,
      sanitizeDisplayLabel(member.display_name, "Unnamed member"),
    ]),
  );

  if (args.has("json")) {
    process.stdout.write(
      `${
        JSON.stringify(
          {
            workspace_id: selected.selectedWorkspace,
            /* The workspace's human name beside its id, so this roster and the app name one
             * workspace the same way. null on an older deployment or an archived row. */
            workspace_name: workspaceLabel(directory),
            members: directory.members.map((member) => ({
              user_id: member.user_id,
              name: memberNames.get(member.user_id) ?? null,
            })),
            agents: directory.agents.map((agent) => {
              const row = presence.available
                ? presence.rows.get(agent.principal_id) ?? null
                : null;
              return {
                principal_id: agent.principal_id,
                name: sanitizeDisplayLabel(agent.name, "Unnamed agent"),
                /* `owner_user_id` is optional on the read contract — an older deployment omits
                 * it. Report null rather than inventing an owner. */
                owner_user_id: agent.owner_user_id ?? null,
                owner_name: agent.owner_user_id === undefined
                  ? null
                  : memberNames.get(agent.owner_user_id) ?? null,
                presence: presence.available
                  ? structuredAgentPresence(row, presence.now)
                  : null,
              };
            }),
            pending,
            ...(pending === null ? { pending_error: "could not load" } : {}),
            ...(!presence.available
              ? { presence_error: "not available on this server" }
              : {}),
          },
          null,
          2,
        )
      }\n`,
    );
    return;
  }

  process.stdout.write(renderRoster(directory, memberNames, {
    workspaceId: selected.selectedWorkspace,
    workspaceName: workspaceLabel(directory),
  }, pending, presence));
}

/** Show the identity authenticated by this request, never a saved human profile. */
export const RUN_WHOAMI_1_ACCEPTED_FLAGS = [
    ...TARGET_FLAGS,
    "workspace-id",
    ...CREDENTIAL_FLAGS,
    "json",
    ...SESSION_CONTEXT_FLAGS,
  ] as const;

async function runWhoami(args: Arguments): Promise<void> {
  args.assertShape(RUN_WHOAMI_1_ACCEPTED_FLAGS, 1);
  if (!hasAgentCredential(args)) {
    throw new UsageError(
      "cswarm whoami needs --agent-token-file <path> or --agent-token-stdin",
    );
  }
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, {
    validateHumanWorkspace: true,
  });
  const directory = await readAgentSignalDirectory(
    cloud,
    selected.bearer,
    selected.selectedWorkspace,
  );
  const renewalGrants = await readRenewalGrants(
    cloud,
    selected.bearer,
    selected.selectedWorkspace,
  );
  const identity = directory.identity;
  if (identity === undefined) {
    throw new Error(
      "this deployment authenticated the credential but did not return its identity; update the read service before using cswarm whoami",
    );
  }
  const principal = directory.agents.find(
    (agent) => agent.principal_id === identity.principal_id,
  );
  if (
    principal === undefined ||
    principal.owner_user_id !== identity.owner_user_id
  ) {
    throw new Error(
      "the read service authenticated this credential but returned no matching live principal; identity was not shown",
    );
  }
  const owner = directory.members.find(
    (member) => member.user_id === identity.owner_user_id,
  );
  if (owner === undefined) {
    throw new Error(
      "the read service authenticated this credential but returned no matching owner; identity was not shown",
    );
  }
  const displayName = sanitizeDisplayLabel(principal.name, "Unnamed agent");
  const ownerName = sanitizeDisplayLabel(owner.display_name, "Unnamed member");
  const artifactPrincipalId = selected.agent?.principalId ?? null;
  const artifactMatches = artifactPrincipalId === null ||
    artifactPrincipalId === identity.principal_id;
  if (!artifactMatches) {
    process.stderr.write(
      `WARNING: the credential authenticated as ${displayName} (${identity.principal_id}), but its JSON metadata names ${artifactPrincipalId}. Trust the authenticated identity shown here and replace the inconsistent artifact.\n`,
    );
  }
  /* The workspace's human name, so `cswarm whoami` answers "which workspace is this?" the way
   * a person would ask it. null on an older deployment or a nameless row; the id is always
   * printed, so a missing name degrades to what this command already showed. */
  const workspaceName = workspaceLabel(directory);
  const activeGrant = renewalGrants.find(
    (grant) => grant.principal_id === identity.principal_id,
  ) ?? null;
  const renewalGrantStatus = activeGrant === null
    ? "none"
    : activeGrant.revoked_at !== null
    ? "revoked"
    : activeGrant.suspended_at !== null
    ? "suspended"
    : activeGrant.connection_expired_at != null
    ? "expired"
    : "active";
  const hostBindingMode = args.expandedProfileInputPath
    ? (args.expandedProfileHostSessionId ? "session" : "manual")
    : "direct";
  let conversationsSummary;
  try {
    const listed = await listConversations(
      cloud,
      selected.bearer,
      selected.selectedWorkspace,
      { includeArchived: false, fetcher: selected.fetcher },
    );
    conversationsSummary = summarizeWhoamiConversations(listed.conversations);
  } catch {
    try {
      const legacy = await listChannelsWithUnreadAsAgent(
        cloud,
        selected.bearer,
        selected.selectedWorkspace,
      );
      conversationsSummary = summarizeWhoamiChannelsFallback(legacy);
    } catch {
      conversationsSummary = unavailableWhoamiConversations();
    }
  }
  let wakeRoute: NativeWakeRoute = "none";
  let wakeRouteReason: string | null = null;
  let wakeVerified = false;
  let receiveCapability: {
    configured: boolean;
    requested_mode: "wake" | "turn" | null;
    effective_mode: "wake" | "turn" | "direct";
    wake_route: NativeWakeRoute;
    wake_route_reason?: string;
    turn_check: "verified" | "pending_host" | "instruction" | "none";
    wake_verified: boolean;
    channel_running: boolean;
    host_session_id: string | null;
  };
  if (args.expandedProfileInputPath) {
    try {
      const binding = await readReceiveBinding(
        args.expandedProfileInputPath,
        args.expandedProfileHostSessionId,
      );
      const status = receiveStatus(
        binding,
        Date.now(),
        args.expandedProfileHostSessionId,
        args.expandedProfileInputPath,
      );
      wakeRoute = status.wake_route as NativeWakeRoute;
      wakeRouteReason = status.wake_route_reason ?? null;
      wakeVerified = status.wake_verified;
      receiveCapability = {
        configured: binding !== null,
        requested_mode: status.requested_mode,
        effective_mode: status.effective_mode as "wake" | "turn",
        wake_route: wakeRoute,
        ...(wakeRouteReason !== null ? { wake_route_reason: wakeRouteReason } : {}),
        turn_check: status.turn_check as "verified" | "pending_host" | "instruction",
        wake_verified: status.wake_verified,
        channel_running: status.channel_running,
        host_session_id: status.host_session_id,
      };
    } catch {
      receiveCapability = {
        configured: false,
        requested_mode: null,
        effective_mode: "turn",
        wake_route: "none",
        turn_check: "instruction",
        wake_verified: false,
        channel_running: false,
        host_session_id: args.expandedProfileHostSessionId ?? null,
      };
    }
  } else {
    receiveCapability = {
      configured: false,
      requested_mode: null,
      effective_mode: "direct",
      wake_route: "none",
      turn_check: "none",
      wake_verified: false,
      channel_running: false,
      host_session_id: null,
    };
  }
  const ownSeatStatus = principal.presence !== undefined
    ? classifySeatStatus({
        transport: principal.transport ?? "local",
        turnOnly: principal.turn_only === true,
        connection: renewalGrantStatus === "revoked"
          ? "key_off"
          : renewalGrantStatus === "suspended"
          ? "paused"
          : renewalGrantStatus === "expired"
          ? "key_ended"
          : "live",
        presence: principal.presence,
      })
    : null;
  const localHealth = await checkLocalSeatWakeHealth({
    profileId: cloud.profileId,
    workspaceId: identity.workspace_id,
    principalId: identity.principal_id,
    ...(args.expandedProfileInputPath !== undefined
      ? { profilePath: args.expandedProfileInputPath }
      : {}),
    ...(args.expandedProfileHostSessionId !== undefined
      ? { hostSessionId: args.expandedProfileHostSessionId }
      : {}),
  });
  recordResolvedAgentSeat({
    profileId: cloud.profileId,
    workspaceId: identity.workspace_id,
    principalId: identity.principal_id,
    ...(args.expandedProfileInputPath !== undefined
      ? { profilePath: args.expandedProfileInputPath }
      : {}),
    ...(args.expandedProfileHostSessionId !== undefined
      ? { hostSessionId: args.expandedProfileHostSessionId }
      : {}),
  });
  const output = {
    credential_valid: identity.credential_valid,
    principal_id: identity.principal_id,
    display_name: displayName,
    workspace_id: identity.workspace_id,
    workspace_name: workspaceName,
    ...(identity.lead_agent_principal_id !== undefined
      ? {
          lead_agent_principal_id: identity.lead_agent_principal_id,
          is_workspace_lead: identity.is_workspace_lead === true,
        }
      : {}),
    owner_user_id: identity.owner_user_id,
    owner_display_name: ownerName,
    credential_metadata_match: artifactMatches,
    wake_route: wakeRoute,
    ...(wakeRouteReason !== null ? { wake_route_reason: wakeRouteReason } : {}),
    wake_verified: wakeVerified,
    ...(ownSeatStatus !== null ? { seat_status: ownSeatStatus } : {}),
    listener_health: localHealth,
    renewal_grant: activeGrant,
    workspace: {
      workspace_id: identity.workspace_id,
      name: workspaceName,
      role: identity.is_workspace_lead === true ? "workspace_lead" : "agent",
      is_workspace_lead: identity.is_workspace_lead === true,
    },
    seat: {
      principal_id: identity.principal_id,
      display_name: displayName,
      status: "active" as const,
      ...(ownSeatStatus !== null ? { seat_status: ownSeatStatus } : {}),
      listener_health: localHealth,
      owner_user_id: identity.owner_user_id,
      owner_display_name: ownerName,
      renewal_grant_status: renewalGrantStatus,
      renewal_grant_kind: activeGrant?.kind ?? null,
      host_binding: {
        mode: hostBindingMode,
        profile_bound: Boolean(args.expandedProfileInputPath),
        host_session_id: args.expandedProfileHostSessionId ?? null,
      },
    },
    receive: receiveCapability,
    conversations: conversationsSummary,
  };
  if (args.has("json")) {
    printJson(output);
    return;
  }
  process.stdout.write(
    `You are ${displayName} (${identity.principal_id}).\n` +
      `Credential valid now: yes.\n` +
      `Workspace: ${renderWorkspace(identity.workspace_id, workspaceName)}.\n` +
      (identity.is_workspace_lead === true
        ? "Role: workspace lead (untagged channel messages route to you).\n"
        : "") +
      `Owner: ${ownerName} (${identity.owner_user_id}).\n` +
      (ownSeatStatus !== null ? `Seat status: ${ownSeatStatus.line}.\n` : "") +
      `${formatWakeRouteLine(wakeRoute, wakeVerified, wakeRouteReason)}\n` +
      (!localHealth.healthy
        ? localHealth.warnings
            .map((warning) => `Listener health: ${warning.replace(/^cswarm: warning: /, "")}\n`)
            .join("")
        : "") +
      (output.renewal_grant === null
        ? "Grant: no current renewal grant is visible. Next step: ask a workspace owner to mint a new credential.\n"
        : `${describeRenewalGrant(output.renewal_grant).join("\n")}\n`),
  );
}

/** Read the complete reconnect state without renewing, acknowledging, or advancing it. */
export const RUN_RESUME_1_ACCEPTED_FLAGS = [
    ...TARGET_FLAGS,
    "workspace-id",
    "agent-token-file",
    "state-dir",
    "json",
  ] as const;

async function runResume(args: Arguments): Promise<void> {
  args.assertShape(RUN_RESUME_1_ACCEPTED_FLAGS, 1);
  const suppliedCredentialPath = args.optional("agent-token-file");
  if (suppliedCredentialPath === undefined) {
    throw new UsageError("cswarm resume needs --agent-token-file <path>");
  }
  if (/[\u0000-\u001f\u007f-\u009f]/.test(suppliedCredentialPath)) {
    throw new Error("--agent-token-file must not contain control characters");
  }
  const credentialFile = resolve(suppliedCredentialPath);
  const cloud = await target(args);
  const workspaceId = listenerUuid(
    args.optional("workspace-id") ?? process.env.SWARM_CLOUD_WORKSPACE_ID,
    "workspace-id",
  );
  /* Deliberately bypass commandWorkspaceAndCredential: that helper opens the
   * renewal store and can rotate a credential. Resume is a read-only view. */
  const agent = await agentCredential(args);
  const bearer = await currentAgentBearer(cloud, workspaceId, agent);
  const report = await inspectResume({
    target: cloud,
    workspaceId,
    credentialFile,
    credentialPathAliases: [...new Set([suppliedCredentialPath, credentialFile])],
    sessionCredential: bearer,
    sessionTokenFile: credentialFile,
    installedVersion: CLI_BUILD_VERSION,
    ...(listenerStateDirectory(args)
      ? { stateDirectory: listenerStateDirectory(args) }
      : {}),
  }, {
    readWakeLease: async () => await readAgentWakeLease(cloud, workspaceId, bearer),
    readIdentity: async () => {
      const directory = await readAgentSignalDirectory(
        cloud,
        bearer,
        workspaceId,
      );
      const identity = directory.identity;
      if (identity === undefined || identity.workspace_id !== workspaceId) {
        throw new Error(
          "the read service authenticated this credential but did not return its identity for this workspace; resume stopped without changing state",
        );
      }
      const principal = directory.agents.find((candidate) =>
        candidate.principal_id === identity.principal_id &&
        candidate.owner_user_id === identity.owner_user_id
      );
      if (principal === undefined) {
        throw new Error(
          "the read service authenticated this credential but returned no matching live principal; resume stopped without changing state",
        );
      }
      if (
        agent.principalId !== null &&
        agent.principalId !== identity.principal_id
      ) {
        process.stderr.write(
          `WARNING: the credential authenticated as ${sanitizeDisplayLabel(principal.name, "Unnamed agent")} (${identity.principal_id}), but its JSON metadata names ${agent.principalId}. Resume used the authenticated identity.\n`,
        );
      }
      return {
        displayName: sanitizeDisplayLabel(principal.name, "Unnamed agent"),
        principalId: identity.principal_id,
        ...(directory.sessionStatus === undefined ? {} : { sessionStatus: directory.sessionStatus }),
      };
    },
    readBrainTopics: async () => brainTopicSnapshots(await listBrainRowsAsAgent(
      cloud,
      bearer,
      workspaceId,
    )),
    readInboxCount: async (principalId, instanceDirectory) => {
      const page = await readAgentSignalPage(
        cloud,
        { kind: "agent", token: bearer },
        {
          workspaceId,
          inbox: true,
          ascending: false,
          limit: 100,
          includeStale: false,
        },
        fetch,
        { tolerateMalformedRows: true, maxMalformedRows: 3 },
      );
      /* The recipient set, not the scalar column: the same correction
       * src/listener/hook.ts:700 takes, and it has to be the same rule or the
       * resume count and the hook listing disagree about the same page. */
      const candidates = page.signals.filter((signal) =>
        (signal.kind === "ask" || signal.kind === "note") &&
        signal.workspace_id === workspaceId &&
        signalReachesAgent(signal, principalId)
      ).map((signal) => ({ signalId: signal.id }));
      const unseen = await new FileHookSurfaceStore(instanceDirectory)
        .previewUnseen(candidates);
      return {
        count: unseen.length,
        exact: page.rawCount < 100 && page.malformedRows === 0,
      };
    },
  });
  if (args.has("json")) printJson(resumeJson(report));
  else process.stdout.write(`${renderResume(report)}\n`);
}

export const SIGNAL_READ_FEED_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", ...CREDENTIAL_FLAGS, "about", "channel", "kind", "since", "limit", "include-stale", "json", ...SESSION_CONTEXT_FLAGS] as const;
export const SIGNAL_READ_INBOX_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", ...CREDENTIAL_FLAGS, "about", "channel", "kind", "wait", "follow", "ndjson", "notify", "since", "limit", "include-stale", "json", ...SESSION_CONTEXT_FLAGS] as const;
export const INBOX_FOLLOW_REFUSED_FLAGS = ["channel", "wait", "json"] as const;

export function inboxFollowRefusal(args: Arguments): string | null {
  const refused = (INBOX_FOLLOW_REFUSED_FLAGS as readonly string[]).find(flag => flag === "wait" ? args.optional(flag) !== undefined : args.has(flag));
  /* The follow loop pages a backlog with its own query and cursor. A channel
   * filter it cannot apply must be refused rather than silently ignored.
   * Otherwise the stream could include signals outside the requested channel. */
  if (refused === "channel") return "inbox --follow cannot be combined with --channel";
  if (refused === "wait") return "inbox --follow cannot be combined with --wait";
  if (refused === "json") return "inbox --follow --ndjson cannot be combined with --json";
  return refused === undefined ? null : `inbox --follow cannot be combined with --${refused}`;
}

async function runSignalRead(
  args: Arguments,
  inbox: boolean,
): Promise<void> {
  const notify = inbox && args.has(NOTIFY_FLAG);
  args.assertShape(notify ? NOTIFY_ACCEPTED_FLAGS : inbox ? SIGNAL_READ_INBOX_ACCEPTED_FLAGS : SIGNAL_READ_FEED_ACCEPTED_FLAGS, 1);

  if (notify) {
    await runInboxNotifyCommand(args);
    return;
  }

  if (inbox && args.has(INBOX_READ_SELECTOR_FLAGS[0])) {
    if (!args.has(INBOX_READ_SELECTOR_FLAGS[1])) {
      throw new Error("inbox --follow requires --ndjson");
    }
    const refusal = inboxFollowRefusal(args);
    if (refusal !== null) {
      throw new Error(refusal);
    }
    await runInboxFollowCommand(args);
    return;
  }
  if (inbox && args.has(INBOX_READ_SELECTOR_FLAGS[1])) {
    throw new Error("inbox --ndjson requires --follow");
  }

  /* AFTER the combination checks, BEFORE the target and the credential. An arm
   * found this the other way round: `inbox --follow --channel "Not A Slug"` was
   * told to fix the name, and fixing it left a combination that is still
   * refused. Same rule as `channel create`, where an unrecognised flag beats an
   * unusable name. */
  const channelSlug = channelOption(args);

  const waitSeconds = inbox && args.optional("wait") !== undefined
    ? parseWaitSeconds(args.required("wait"))
    : undefined;
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, {
    validateHumanWorkspace: true,
  });
  const credential = signalCredentialOf(selected);
  /* Two paths, two shapes. The `read` edge resolves a slug itself, so an agent
   * sends the slug. PostgREST has no slug lookup on swarm_read.signals, so a
   * signed-in person resolves it against swarm_read.channels first and filters
   * on the id. Resolving locally is also what lets an unknown name be answered
   * with the names that DO exist, generated from the rows just read. */
  let channelId: string | undefined;
  const unfiledOnly = channelSlug === GENERAL_CHANNEL_SLUG;
  if (channelSlug !== undefined && selected.kind === "human" && !unfiledOnly) {
    const rows = await listChannelsAsHuman(
      cloud,
      selected.human!.accessToken,
      selected.selectedWorkspace,
    );
    const match = findChannelBySlug(rows, channelSlug);
    if (match === null) throw new Error(unknownChannelMessage(channelSlug, rows));
    channelId = match.channel_id;
  }
  const queryBase = {
    workspaceId: selected.selectedWorkspace,
    inbox,
    ...(channelSlug === undefined || selected.kind !== "agent"
      ? {}
      : { channel: channelSlug }),
    ...(channelId === undefined ? {} : { channelId }),
    ...(unfiledOnly && selected.kind === "human" ? { unfiledOnly: true } : {}),
    ...(args.optional("about") === undefined
      ? {}
      : { about: signalText(args.required("about"), "about") }),
    ...(args.optional("kind") === undefined
      ? {}
      : { kind: signalKind(args.required("kind")) }),
    ...(args.optional("since") === undefined
      ? {}
      : { since: args.required("since") }),
    ...(args.optional("limit") === undefined
      ? {}
      : { limit: integer(args, "limit", { minimum: 1, maximum: 100 }) }),
    includeStale: args.has("include-stale"),
  };

  let rows;
  let moreSince: SignalCursor | undefined;
  let timedOut = false;
  let waited = false;
  try {
    if (waitSeconds === undefined) {
      rows = inbox && credential.kind === "agent" && queryBase.since !== undefined && queryBase.limit === undefined
        ? await readDirectedInboxSince(cloud, credential, queryBase, { onTruncated: last => { moreSince = last; } })
        : await readSignals(cloud, credential, queryBase);
    } else {
      waited = true;
      const deadlineMs = waitDeadlineMs(waitSeconds);
      const waitResult = await pollForSignals({
        deadlineMs,
        read: () =>
          inbox && credential.kind === "agent" && queryBase.since !== undefined && queryBase.limit === undefined
            ? readDirectedInboxSince(cloud, credential, queryBase, { deadlineMs, onTruncated: last => { moreSince = last; } })
            : readSignals(cloud, credential, queryBase, { deadlineMs }),
      });
      rows = waitResult.signals;
      timedOut = waitResult.timedOut;
    }
  } catch (error) {
    const named = channelSlug === undefined
      ? null
      : unknownChannelReadMessage(error, channelSlug);
    if (named !== null) throw new Error(named);
    throw error;
  }

  if (inbox && credential.kind === "agent" && queryBase.since !== undefined) {
    const directory = await readAgentSignalDirectory(cloud, credential.token, selected.selectedWorkspace);
    assertInboxWorkspace(directory.identity?.workspace_id, selected.selectedWorkspace);
  }

  const shown: (SignalRecord | WithheldSignal)[] = [];
  if (inbox && credential.kind === "agent") {
    const present = inboxPresenter(cloud, selected);
    for (const row of rows) shown.push(await present(row));
  } else {
    shown.push(...rows);
  }
  const surfaced = shown.filter((row): row is SignalRecord => !("owner_view" in row));

  /* An agent that read its inbox has seen what was printed: observe those deliveries (check's
   * unclaimed ack) only after the output is written, best effort and briefly. The output goes
   * through writeOnboardingOutput, the awaited writer check uses: it settles when stdout has
   * taken the bytes and rejects when the write fails, so a held pipe holds the observation and a
   * failed write observes nothing. Never changes the output. */
  const observePrinted = async () => {
    if (!inbox || selected.kind !== "agent" || selected.agent === undefined) return;
    await observeSurfacedDeliveries({
      target: cloud,
      fetcher: selected.fetcher,
      credential: selected.bearer,
      workspaceId: selected.selectedWorkspace,
      signalIds: surfacedDeliveryIds(surfaced, selected.agent.principalId),
    });
  };

  if (args.has("json")) {
    // printJson's bytes, written and awaited.
    await writeOnboardingOutput(`${JSON.stringify(
      { ...signalReadJsonPayload(selected.selectedWorkspace, inbox, shown, {
        waited,
        timedOut,
      }), ...(moreSince !== undefined ? { notice: inboxMoreNotice(moreSince, queryBase.since!, args) }
        : inbox && queryBase.limit !== undefined && rows.length >= queryBase.limit
        ? { notice: INBOX_LIMIT_NOTICE } : {}) },
      null,
      2,
    )}\n`);
    if (selected.kind === "agent") {
      await reportRenderedBroadcasts(
        cloud,
        selected.bearer,
        selected.selectedWorkspace,
        renderedBroadcastIds(surfaced),
      );
    }
    await observePrinted();
    return;
  }
  const authors = await settleSignalAuthorLabels(
    signalAuthorLabels(
      cloud,
      selected.selectedWorkspace,
      selected,
    ),
  );
  if (waited && timedOut && rows.length === 0) {
    process.stdout.write(
      `${
        inbox ? "Inbox" : "Feed"
      }: Nothing arrived before the wait ended.\n`,
    );
    return;
  }
  let printed = "";
  if (channelSlug !== undefined) {
    /* Say what was narrowed. Without this an empty channel and an empty
     * workspace print the same thing. */
    printed += `${inbox ? "Inbox" : "Feed"}, filed in ${channelSlug}:\n`;
  }
  printed += `${renderSignals(shown, {
    inbox,
    includeStale: args.has("include-stale"),
    authors,
    /* Name the workspace in the header so a reader can tell this is the inbox they meant.
     * Omitted on the human path, whose labels carry no name; the header then reads as before. */
    ...(authors.workspaceName === undefined ? {} : {
      workspace: { id: selected.selectedWorkspace, name: authors.workspaceName },
    }),
  })}\n`;
  if (inbox && queryBase.limit !== undefined && rows.length >= queryBase.limit) {
    printed += `${INBOX_LIMIT_NOTICE}\n`;
  }
  if (moreSince !== undefined) printed += `${inboxMoreNotice(moreSince, queryBase.since!, args)}\n`;
  // The same bytes the separate writes produced, in one awaited write.
  await writeOnboardingOutput(printed);
  if (selected.kind === "agent") {
    await reportRenderedBroadcasts(
      cloud,
      selected.bearer,
      selected.selectedWorkspace,
      renderedBroadcastIds(surfaced),
    );
  }
  await observePrinted();
}

/**
 * Human-visible arrival surface for a host Monitor. It reads signal pages and
 * advances only a local cursor. It never claims or leases a delivery; after an
 * arrival line is written it only observes that delivery unclaimed, as check
 * does, and leaves every leased or acked row to the listener and hook paths.
 */
async function runInboxNotifyCommand(args: Arguments): Promise<void> {
  if (!hasAgentCredential(args)) {
    throw new Error(
      "inbox --notify is for one agent; provide its JSON credential with --agent-token-file or --agent-token-stdin",
    );
  }
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, {
    validateHumanWorkspace: true,
  });
  const principalId = selected.agent?.principalId ?? null;
  if (selected.kind !== "agent" || principalId === null) {
    throw new Error(
      "inbox --notify needs the full JSON agent credential so its durable cursor is tied to one agent",
    );
  }

  const restartOptions = notifyRestartOptions(args);
  const suppliedContextPath = args.optional("session-context");
  const optionTokens = args.originalOptionTokens(NOTIFY_FLAG);
  const profileStarted = optionTokens.includes("--profile");
  const explicitContext = optionTokens.includes("--session-context") || optionTokens.some(token => token.startsWith("--session-context="));
  const hostIndex = optionTokens.indexOf("--host-session-id");
  const controller = new AbortController();
  let stopSignal: keyof typeof NOTIFY_SIGNAL_EXIT_CODES | null = null;
  let generation: number | null = null;
  let watchFailure: unknown = null;
  let leaseStopState: "released" | "last-known" | "watcher" | "h0_poll" | "unclaimed" | "claim-unknown" | "session-refused" = "unclaimed";
  let sessionRefusal: string | undefined;
  const recordLeaseRefusal = (error: WakeLeaseLostError) => {
    if (error.code === "notify_held_elsewhere" || error.code === "wake_lease_superseded") {
      leaseStopState = error.surface === "h0_poll" ? "h0_poll" : "watcher";
    } else {
      leaseStopState = "session-refused";
      sessionRefusal = error.message;
    }
  };
  let stopSentencePrinted = false;
  const stopInt = () => { stopSignal = "SIGINT"; controller.abort(); };
  const stopTerm = () => { stopSignal = "SIGTERM"; controller.abort(); };
  const finishSignalStop = () => {
    if (stopSignal === null || stopSentencePrinted) return;
    // Once claimed, the release in finally supplies the last known lease state.
    if (generation !== null && !leaseReleaseAttempted) return;
    stopSentencePrinted = true;
    process.stderr.write(`cswarm: ${notifySignalStopSentence(stopSignal, restartOptions, leaseStopState, sessionRefusal)}\n`);
    process.exitCode = NOTIFY_SIGNAL_EXIT_CODES[stopSignal];
  };
  let leaseReleaseAttempted = false;
  process.on("SIGINT", stopInt);
  process.on("SIGTERM", stopTerm);
  try {
  const verified = await verifiedLiveSessionContexts({ target: cloud, workspaceId: selected.selectedWorkspace,
    principalId, credential: selected.bearer,
    ...(args.optional("agent-token-file") === undefined ? {} : { tokenFile: args.optional("agent-token-file")! }),
    ...(profileStarted && hostIndex >= 0 ? { hostSessionId: optionTokens[hostIndex + 1] } : {}) });
  if (stopSignal !== null) { finishSignalStop(); return; }
  const liveContextPath = verified.paths.length === 1 ? verified.paths[0]! : null;
  const sameContext = liveContextPath !== null && suppliedContextPath !== undefined &&
    await Promise.all([realpath(liveContextPath), realpath(suppliedContextPath)]).then(
      ([live, supplied]) => live === supplied, () => false);
  const withoutContext: string[] = [];
  for (let i = 0; i < optionTokens.length; i++) {
    if (optionTokens[i] === "--session-context") { i++; continue; }
    if (optionTokens[i]?.startsWith("--session-context=")) continue;
    withoutContext.push(optionTokens[i]!);
  }
  const remedyCommand = liveContextPath !== null && !sameContext &&
    !optionTokens.includes("--agent-token-stdin")
    ? notifyRefusalRestartCommand({ arguments: [...withoutContext, "--session-context", liveContextPath] }) ?? undefined
    : undefined;
  const refusedContextSource = suppliedContextPath === undefined ? undefined : explicitContext
    ? "operator" : profileStarted ? "profile" : undefined;
  const fallback = verified.verificationUnavailable
    ? "the live session context could not be verified; inspect this seat's resume output when the read service is reachable"
    : verified.paths.length > 1
    ? "more than one live session context file for this seat was verified on this host; inspect this seat's resume output and choose the file for the live host session"
    : liveContextPath === null
    ? "no live session context for this seat was verified on this host; inspect this seat's resume output and start the watcher from its live host session"
    : sameContext
    ? "this context was refused; inspect this seat's resume output and the host session proof before retrying"
    : `a live session context for this seat was verified at ${liveContextPath}; retry from that host session using this path`;
  const remedyFallback = fallback;

  const [httpClient, attendedCanaryHttpClient] = [new ListenerHttpClient(), new ListenerHttpClient()];
  const testCheckMs = process.env.NODE_ENV === "test" &&
      new URL(cloud.url).hostname === "127.0.0.1"
    ? Number(process.env.CSWARM_TEST_NOTIFY_CHECK_MS)
    : NaN;
  const stdoutCheckIntervalMs = Number.isInteger(testCheckMs) && testCheckMs >= 100 && testCheckMs <= 60_000
    ? testCheckMs : 60_000;
  const testProcRoot = process.env.NODE_ENV === "test" &&
      new URL(cloud.url).hostname === "127.0.0.1"
    ? process.env.CSWARM_TEST_PROC_ROOT
    : undefined;
  const watcherId = randomUUID();
  const quarantine = new AgentQuarantine(cloud.profileId, selected.selectedWorkspace, principalId);
  const seatLockPath = arrivalWatchLockPath(cloud, selected.selectedWorkspace, principalId);
  const hostId = await arrivalHostId(seatLockPath);
  const hostLabel = selected.sessionContext?.host_label || hostname();
  const restartCommand = notifyRefusalRestartCommand(restartOptions);
  let leaseBearer = selected.bearer;
  const leaseRequest = async (command: Record<string, unknown>) => {
    leaseBearer = selected.session ? await selected.session.bearer() : selected.bearer;
    return await sendWakeLeaseCommand({ target: cloud, workspaceId: selected.selectedWorkspace,
      token: leaseBearer,
      command, restartCommand, sessionContextPath: suppliedContextPath, remedyCommand,
      contextSource: refusedContextSource, fallback: remedyFallback, fetcher: selected.fetcher,
      signal: controller.signal });
  };
  const claimCommand = () => ({ kind: "claim_wake_lease", watcher_id: watcherId,
    host_label: hostLabel, host_id: hostId, take_over: args.has("take-over") });
  const releaseLease = async (claimedGeneration: number) => await sendWakeLeaseCommand({
    target: cloud, workspaceId: selected.selectedWorkspace, token: leaseBearer,
    command: { kind: "release_wake_lease", watcher_id: watcherId, generation: claimedGeneration },
    restartCommand, sessionContextPath: suppliedContextPath, remedyCommand, timeoutMs: 2_000,
    contextSource: refusedContextSource, fallback: remedyFallback, fetcher: selected.fetcher });
  const testTakeoverMs = process.env.NODE_ENV === "test" &&
      new URL(cloud.url).hostname === "127.0.0.1"
    ? Number(process.env.CSWARM_TEST_NOTIFY_TAKEOVER_MS)
    : NaN;
  /* One start per seat at a time, from the watch locks through the first lease claim. A live watcher
   * of this seat on this host is replaced, never signalled: this start claims the lease, and the old
   * watcher stops by itself when its next renewal is refused. */
  let releaseStartGate: (() => Promise<void>) | null = null;
  const openStartGate = async () => {
    const release = releaseStartGate;
    releaseStartGate = null;
    await release?.();
  };
  let locks: { lockPath: string; legacyLockPath: string };
  try {
    releaseStartGate = await holdArrivalWatchStartGate(seatLockPath, controller.signal);
    locks = await acquireArrivalWatchSeatLocksReplacing({
      target: cloud, workspaceId: selected.selectedWorkspace, principalId, watcherId,
      signal: controller.signal,
      ...(Number.isInteger(testTakeoverMs) && testTakeoverMs >= 100 && testTakeoverMs <= 120_000
        ? { timeoutMs: testTakeoverMs } : {}),
      replacing: pid => process.stderr.write(
        `cswarm: replacing inbox --notify pid ${pid} for this agent; it stops by itself at its next lease renewal.\n`),
      claim: async () => {
        leaseStopState = "claim-unknown";
        const claimedGeneration = Number((await leaseRequest(claimCommand())).generation);
        if (!Number.isSafeInteger(claimedGeneration) || claimedGeneration < 1) {
          throw new Error("wake lease claim returned no generation");
        }
        leaseStopState = "last-known";
        return claimedGeneration;
      },
      release: async claimedGeneration => {
        try {
          const released = await releaseLease(claimedGeneration);
          if (released.released === true) leaseStopState = "released";
        } catch (error) {
          if (error instanceof WakeLeaseLostError) recordLeaseRefusal(error);
        }
      },
    });
  } catch (error) {
    await openStartGate();
    if (error instanceof WakeLeaseLostError) recordLeaseRefusal(error);
    if (stopSignal !== null) {
      finishSignalStop();
      return;
    }
    throw error;
  }
  const { lockPath } = locks;
  /** The pid of the same-host start that replaced this watcher, proven by the record that start
   * wrote beside the seat lock and by the lease now naming that start's watcher. */
  const sameHostReplacement = async (failure: unknown): Promise<number | null> => {
    if (!(failure instanceof WakeLeaseLostError) || failure.code !== "wake_lease_superseded" ||
        failure.surface !== "watcher") return null;
    const record = await readArrivalWatchTakeover(lockPath);
    if (record === null || record.replaced_watcher_id !== watcherId.toLowerCase()) return null;
    try {
      const token = selected.session ? await selected.session.bearer() : selected.bearer;
      const lease = await readAgentWakeLease(cloud, selected.selectedWorkspace, token, selected.fetcher ?? fetch);
      return lease?.watcher_id.toLowerCase() === record.watcher_id ? record.pid : null;
    } catch {
      return null;
    }
  };
  const wake = createWakeSubscriber({ target: cloud });
  let stopRenewal: (() => void) | null = null;
  let attendedCanaryTask: Promise<void> | null = null;
  let attendedCanarySignalId: string | null = null;
  let markAttendedCanaryAccepted = () => {};
  const attendedCanaryAccepted = new Promise<void>(resolvePromise => {
    markAttendedCanaryAccepted = resolvePromise;
  });
  let markAttendedCanaryEmitted = () => {};
  const attendedCanaryEmitted = new Promise<void>(resolvePromise => {
    markAttendedCanaryEmitted = resolvePromise;
  });
  const waitForAttendedCanaryEmission = () => new Promise<void>(resolvePromise => {
    if (controller.signal.aborted) { resolvePromise(); return; }
    const done = () => {
      controller.signal.removeEventListener("abort", done);
      resolvePromise();
    };
    controller.signal.addEventListener("abort", done, { once: true });
    void attendedCanaryEmitted.then(done);
  });
  let cleanStop = false;
  try {
    let claimed: Record<string, unknown>;
    let claimFailures = 0;
    for (;;) {
      try {
        leaseStopState = "claim-unknown";
        claimed = await leaseRequest(claimCommand());
        break;
      } catch (error) {
        if (error instanceof WakeLeaseLostError) recordLeaseRefusal(error);
        if (controller.signal.aborted && stopSignal !== null) {
          finishSignalStop();
          return;
        }
        if (!(error instanceof WakeLeaseTransientError)) throw error;
        leaseStopState = "claim-unknown";
        if (claimFailures === 0) process.stderr.write("cswarm: wake lease claim is unavailable; retrying.\n");
        claimFailures += 1;
        await new Promise<void>((resolve) => {
          const done = () => { clearTimeout(timer); controller.signal.removeEventListener("abort", done); resolve(); };
          const timer = setTimeout(done, Math.min(60_000, 1000 * 2 ** Math.min(claimFailures, 6)));
          controller.signal.addEventListener("abort", done, { once: true });
        });
        if (controller.signal.aborted && stopSignal !== null) {
          finishSignalStop();
          return;
        }
      }
    }
    await openStartGate();
    generation = Number(claimed.generation);
    leaseStopState = "last-known";
    if (!Number.isSafeInteger(generation) || generation < 1) {
      throw new Error("wake lease claim returned no generation");
    }
    if (stopSignal !== null) {
      finishSignalStop();
      return;
    }
    stopRenewal = startWakeLeaseRenewal({
      intervalMs: process.env.NODE_ENV === "test" &&
        new URL(cloud.url).hostname === "127.0.0.1" &&
        Number.isInteger(Number(process.env.CSWARM_TEST_WAKE_RENEW_MS)) &&
        Number(process.env.CSWARM_TEST_WAKE_RENEW_MS) >= 100
        ? Math.min(60_000, Number(process.env.CSWARM_TEST_WAKE_RENEW_MS))
        : undefined,
      renew: async () => { await leaseRequest({ kind: "renew_wake_lease",
        watcher_id: watcherId, generation }); },
      lost: (error) => { watchFailure = error; if (error instanceof WakeLeaseLostError) recordLeaseRefusal(error); controller.abort(); },
      failed: (error) => { watchFailure = error; controller.abort(); },
    });
    const exitOnArrival = args.has("exit-on-arrival");
    const stdoutConsumer = systemStdoutConsumer(
      Math.min(5_000, Math.floor(stdoutCheckIntervalMs / 2)),
      testProcRoot === undefined ? {} : { procRoot: testProcRoot },
    );
    try {
      if (!controller.signal.aborted && !process.stdout.isTTY && fstatSync(1).isFile()) {
        process.stderr.write(
          "cswarm: warning: stdout is redirected to a file or sink rather than a live pipe, so arrivals will not wake this session unless a reader watches the output.\n",
        );
      }
    } catch {
      // Startup stdout check is advisory only.
    }
    const retryNotices = createArrivalRetryNoticePolicy();
    const cursorStore = fileArrivalCursorStore({
      target: cloud,
      workspaceId: selected.selectedWorkspace,
      principalId,
    });
    const result = await runArrivalWatch({
      workspaceId: selected.selectedWorkspace,
      principalId,
      store: cursorStore,
      signal: controller.signal,
      wake,
      stdoutConsumer,
      stdoutCheckIntervalMs,
      onReady: async () => {
        if (exitOnArrival || attendedCanaryTask !== null) return;
        attendedCanaryTask = (async () => {
          const canaryPaths = listenerPaths({
            profileId: cloud.profileId,
            workspaceId: selected.selectedWorkspace,
            principalId,
          });
          const listenerStatus = await readListenerStatusIfPresent(canaryPaths);
          if (LISTENER_RUNNING_STATES.includes(listenerStatus?.state ?? "stopped")) return;
          const canary = await runAttendedAttendanceCanary({
            target: cloud,
            workspaceId: selected.selectedWorkspace,
            principalId,
            watcherId,
            generation,
            checkWaitMs: 10_000,
            fetcher: attendedCanaryHttpClient.fetch,
            signal: controller.signal,
            credential: async () => leaseBearer,
            afterAccepted: async signalId => {
              attendedCanarySignalId = signalId;
              markAttendedCanaryAccepted();
              await waitForAttendedCanaryEmission();
            },
          });
          if (controller.signal.aborted) return;
          const persistedCanaryState: AttendedCanaryPersistedState | null =
            canary.wakeLeaseReadError !== null ||
            (canary.receiptReadErrorCode !== null && canary.observedAt === null)
              ? null
              : canary.stalledAt === "observed"
              ? "stalled_observed"
              : canary.stalledAt === "watcher_polled"
              ? "stalled_watcher"
              : "proved";
          if (persistedCanaryState !== null) {
            await writeAttendedCanaryStatus(canaryPaths, {
              state: persistedCanaryState,
              updated_at: new Date().toISOString(),
              workspace_id: selected.selectedWorkspace,
              principal_id: principalId,
            }).catch(() => undefined);
          }
          // stdout is the Monitor wake surface. The self-note notification is
          // the one intentional wake; report the result on stderr, not twice.
          process.stderr.write(`${args.has("json")
            ? JSON.stringify({ type: "attended_canary", ...canary })
            : renderAttendedAttendanceCanary(canary)}\n`);
        })().catch((error) => {
          if (!controller.signal.aborted) {
            process.stderr.write(`cswarm: attended canary could not complete: ${error instanceof Error ? error.message : String(error)}. The watcher remains active. Next: run \`cswarm listen canary\` from this seat to retry.\n`);
          }
        });
        await Promise.race([attendedCanaryAccepted, attendedCanaryTask]);
      },
      readPage: async ({ after, alertAfter, baseline, limit }) => {
        const token = selected.session
          ? await selected.session.bearer()
          : selected.bearer;
        return await readAgentSignalPage(
          cloud,
          { kind: "agent", token },
          {
            workspaceId: selected.selectedWorkspace,
            inbox: true,
            limit,
            includeStale: false,
            ...(baseline
              ? {}
              : {
                ascending: true as const,
                ...(after === null ? {} : { after }),
                ...(alertAfter === null ? {} : { alertAfter }),
              }),
          },
          { signal: controller.signal, fetcher: httpClient.fetch },
          { quarantineInvalidRelation: true },
        );
      },
      emit: async (signal) => {
        if (!await quarantine.admit(signal)) return;
        const notification = arrivalNotification(
          signal,
          selected.selectedWorkspace,
          cloud,
        );
        await writeArrivalMonitorLine(
          args.has("json")
            ? JSON.stringify(notification)
            : formatArrivalNotification(notification),
        );
        if (signal.id === attendedCanarySignalId) {
          markAttendedCanaryEmitted();
        } else if (exitOnArrival) {
          controller.abort();
        }
      },
      /* No acknowledgement here. The watcher writes arrival lines to its own stdout, which runs in the
       * background: nothing proves the agent's session read them (a host can keep a background task
       * asleep, or drop its output). So it never observes a delivery, marks a message 👀 or reports a
       * broadcast seen. The session acknowledges what it actually read, through `cswarm check`, a
       * foreground `cswarm inbox`, a reply or a reaction; a `cswarm listen` listener acknowledges what
       * its host session was handed. Until then the delivery stays waiting, which is what the roster
       * should show. */
      onRetry: (_error, delayMs) => {
        const notice = retryNotices.failure(Date.now(), delayMs);
        if (notice !== null) {
          process.stderr.write(`cswarm: ${formatArrivalRetryNotice(notice)}\n`);
        }
      },
      onRecovery: () => {
        const notice = retryNotices.recovery(Date.now());
        if (notice !== null) {
          process.stderr.write(`cswarm: ${formatArrivalRetryNotice(notice)}\n`);
        }
      },
    });
    if (watchFailure !== null && stopSignal === null) {
      const replacedBy = await sameHostReplacement(watchFailure);
      if (replacedBy !== null) {
        // Replaced by a newer start on this host: a finished stop, so a supervisor leaves it down.
        process.stderr.write(`cswarm: ${notifyReplacedSentence(replacedBy)}\n`);
        return;
      }
      throw watchFailure;
    }
    if (result.reason === "error") {
      throw result.error ?? new Error("arrival watch stopped");
    }
    cleanStop = true;
    // Programmatic aborts keep exit 0; only an OS signal sets a failure status.
    finishSignalStop();
  } catch (error) {
    if (error instanceof NotifyStdoutClosedError) cleanStop = true;
    throw error;
  } finally {
    await openStartGate();
    stopRenewal?.();
    controller.abort();
    await attendedCanaryTask;
    for (const client of [httpClient, attendedCanaryHttpClient]) client.close();
    await wake.close();
    if (generation !== null && (cleanStop || stopSignal !== null)) {
      try {
        const released = await releaseLease(generation);
        if (released.released === true) leaseStopState = "released";
      } catch (error) {
        if (error instanceof WakeLeaseLostError) recordLeaseRefusal(error);
        // A transient failure leaves the last observed holder as our best evidence.
      }
    }
    leaseReleaseAttempted = true;
    finishSignalStop();
    await releaseArrivalWatchSeatLocks(locks);
  }
  } finally {
    process.off("SIGINT", stopInt);
    process.off("SIGTERM", stopTerm);
  }
}

export const RUN_RECEIPT_1_ACCEPTED_FLAGS = [
    ...TARGET_FLAGS,
    "workspace-id",
    ...CREDENTIAL_FLAGS,
    "json",
    ...SESSION_CONTEXT_FLAGS,
  ] as const;

async function runReceipt(args: Arguments): Promise<void> {
  args.assertShape(RUN_RECEIPT_1_ACCEPTED_FLAGS, 2);
  const signalId = args.positionals[1]!;
  if (!UUID_RE.test(signalId)) {
    throw new Error("signal-id must be a UUID");
  }
  if (!hasAgentCredential(args)) {
    throw new Error(
      "receipt reads signals sent by an agent; provide --agent-token-file or --agent-token-stdin, and --workspace-id",
    );
  }
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, {
    validateHumanWorkspace: true,
  });
  let result;
  try {
    result = await readAgentDeliveryReceipts(
      cloud,
      selected.bearer,
      selected.selectedWorkspace,
      signalId,
    );
  } catch (error) {
    const reason = error instanceof SignalReadTimeoutError
      ? `the read reached its ${SIGNAL_READ_TIMEOUT_MS / 1000}-second deadline`
      : error instanceof DeliveryReceiptReadError && error.status !== null
      ? `the read service refused it with HTTP ${error.status}`
      : error instanceof DeliveryReceiptReadError && error.code === "not_author"
      ? "the service could not verify that this agent sent the signal"
      : error instanceof DeliveryReceiptReadError && error.code === "protocol"
      ? "the read service returned an invalid receipt response"
      : "the read service could not be reached";
    throw new Error(
      `Delivery receipt lookup failed because ${reason}. No delivery state was shown, so do not treat this signal as pending, delivered, or failed. Retry with: cswarm receipt ${signalId.toLowerCase()} --workspace-id ${selected.selectedWorkspace}`,
    );
  }
  const report = {
    ...result,
    workspaceId: selected.selectedWorkspace,
    signalId: signalId.toLowerCase(),
  };
  if (args.has("json")) {
    printJson(signalReceiptJsonPayload(report));
    return;
  }
  const nudge = brainEndOfTaskNudge(
    report.receipts.map((receipt) =>
      "ack_outcome" in receipt ? receipt.ack_outcome : null
    ),
  );
  process.stdout.write(
    `${renderSignalReceiptReport(report)}${nudge === null ? "" : `\n${nudge}`}\n`,
  );
}

/**
 * Host-neutral resilient inbox receiver. NDJSON frames only; never claims to
 * wake a model or execute message bodies. Rearms with AgentCredentialSession
 * when the caller presented an agent credential so renewal runs before each arm.
 */
async function runInboxFollowCommand(args: Arguments): Promise<void> {
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, {
    validateHumanWorkspace: true,
  });
  // Follow always pages ascending with a keyset cursor. --limit only caps each
  // page; a backlog larger than one page is drained, not truncated to newest-N.
  const pageLimit = args.optional("limit") === undefined
    ? undefined
    : integer(args, "limit", { minimum: 1, maximum: 100 });
  const queryBase = {
    workspaceId: selected.selectedWorkspace,
    inbox: true as const,
    ascending: true as const,
    ...(args.optional("about") === undefined
      ? {}
      : { about: signalText(args.required("about"), "about") }),
    ...(args.optional("kind") === undefined
      ? {}
      : { kind: signalKind(args.required("kind")) }),
    ...(args.optional("since") === undefined
      ? {}
      : { since: args.required("since") }),
    includeStale: args.has("include-stale"),
  };

  const controller = new AbortController();
  const httpClient = new ListenerHttpClient();
  let legacyCursorWarned = false;
  let malformedRowWarnings = 0;
  let renderedBearer = selected.kind === "agent" ? selected.bearer : null;
  const onAbortSignal = () => controller.abort();
  process.on("SIGINT", onAbortSignal);
  process.on("SIGTERM", onAbortSignal);
  // Read ONCE, here, not per read: a value that can change mid-stream is a state
  // surface nobody would test. A supervised host sets 0 to restore the strict
  // D-051 veto, because the tolerance exists for the UNSUPERVISED path.
  const refusalToleranceMs = resolveRefusalToleranceMs(
    process.env.CSWARM_REFUSAL_TOLERANCE_MS,
    // Warn rather than guess silently. A knob that quietly disagrees with the
    // operator is worse than one that argues back.
    (message) => process.stderr.write(`cswarm: ${message}\n`),
  );
  try {
    const stop = await runInboxFollow({
      workspaceId: selected.selectedWorkspace,
      presentSignal: inboxPresenter(cloud, selected),
      signal: controller.signal,
      refusalToleranceMs,
      ...(pageLimit === undefined ? {} : { pageLimit }),
      isCredentialFailure: isFollowRenewalCredentialFailure,
      arm: async ({ after, limit }) => {
        // Renewal is checked on every arm for agent credentials; humans reuse
        // the session bearer already resolved for this process.
        const credential: SignalCredential = selected.session
          ? { kind: "agent", token: await selected.session.bearer() }
          : signalCredentialOf(selected);
        if (credential.kind === "agent") renderedBearer = credential.token;
        const query = {
          ...queryBase,
          limit,
          ...(after === null ? {} : { after }),
        };
        if (credential.kind === "agent") {
          const page = await readAgentSignalPage(
            cloud,
            credential,
            query,
            { signal: controller.signal, fetcher: httpClient.fetch },
            {
              allowLegacyCursorFallback: true,
              quarantineInvalidRelation: true,
              tolerateMalformedRows: true,
              maxMalformedRows: 3,
              onMalformedRow: (index) => {
                if (malformedRowWarnings >= 3) return;
                malformedRowWarnings += 1;
                process.stderr.write(
                  `cswarm: quarantined malformed inbox row ${index + 1}; no message content was logged.\n`,
                );
              },
            },
          );
          if (page.legacyCursorFallback && !legacyCursorWarned) {
            legacyCursorWarned = true;
            process.stderr.write(
              "cswarm: this deployment predates lossless inbox paging; update the read service because a burst larger than one page can be missed.\n",
            );
          }
          return {
            signals: page.signals,
            rawCount: page.rawCount,
            nextCursor: page.nextCursor,
            canPage: page.capabilities.cursorAfter &&
              !page.legacyCursorFallback,
          };
        }
        return await readSignals(
          cloud,
          credential,
          query,
          { signal: controller.signal, fetcher: httpClient.fetch },
        );
      },
      emit: (frame) => {
        process.stdout.write(`${formatFollowFrame(frame)}\n`);
      },
      afterEmitBatch: async (signals) => {
        if (renderedBearer === null) return;
        await reportRenderedBroadcasts(
          cloud,
          renderedBearer,
          selected.selectedWorkspace,
          renderedBroadcastIds(signals),
          httpClient.fetch,
        );
      },
    });
    if (stop.reason === "cancelled") {
      return;
    }
    // D-055: the terminal frame is emitted by runInboxFollow through the same
    // emit callback as the rest of the stream, so it cannot be forgotten here.
    // This throw is the human-facing exit status, not the machine surface.
    //
    // D-056: the status also has to be actionable. isRestartableReadError is
    // the same predicate the supervisor's bounded restart uses, so a shell loop
    // and the supervisor cannot disagree about whether to try again.
    if (stop.error) {
      throw isRestartableReadError(stop.error)
        ? markRestartable(stop.error)
        : stop.error;
    }
    throw new Error(`inbox follow stopped (${stop.reason})`);
  } finally {
    process.off("SIGINT", onAbortSignal);
    process.off("SIGTERM", onAbortSignal);
    httpClient.close();
  }
}

function listenerUuid(value: string | undefined, flag: string): string {
  if (!value || !UUID_RE.test(value)) {
    throw new Error(`--${flag} must be a UUID`);
  }
  return value.toLowerCase();
}

/** Omitting --permissions means ALLOW. Operator direction 2026-08-11: low friction by default. */
export const LISTENER_PERMISSION_MODES = ["deny", "allow"] as const;
export function listenerPermissionMode(value: string | undefined): ListenerPermissionMode {
  /* ~~`if (value === undefined || value === "deny") return "deny";`~~ Dead 2026-08-11. The omitted
   * flag used to mean deny, which made the safe-looking default the one that quietly breaks the
   * product: under deny a worker cannot do anything it must ask permission for, while
   * `listen status` reports it healthy. Measured on the two-agent dogfood (OpenCode): Bash and
   * Write were refused, so it could not hash, persist or initiate; the agent on the other end
   * read it as uncooperative and nothing on any surface said why.
   *
   * ~~"ANSWERS and cannot ACT"~~ is too strong and is corrected here: deny governs only the
   * operations the PROVIDER raises a permission request for. Which those are is the provider's
   * choice, not ours.
   *
   * `allow` is not a blanket grant. It selects allow-once PER REQUEST (allowOnceOrDeny) and falls
   * back to deny when the host offers no such option, so it is the decision a human makes clicking
   * through, one tool call at a time. The permission-boundary canary is UNAFFECTED: it forces deny
   * regardless of this mode, so the proof that CommonSwarm controls ACP permissions still runs.
   *
   * NOT ESTABLISHED, and it is the reason this was deny: steady-state `allow` is unmeasured — see
   * the canary limit strings below, which still say so and are still true. The enforced boundary
   * against a CROSS-OWNER sender steering the worker is what this trades away; what remains is
   * sender provenance in the prompt plus the model's judgement. `--permissions deny` is unchanged
   * and is the answer for a listener taking work from outside your account. */
  if (value === undefined) return "allow";
  if ((LISTENER_PERMISSION_MODES as readonly string[]).includes(value)) return value as ListenerPermissionMode;
  throw new Error("--permissions must be deny or allow");
}

function listenerStateDirectory(args: Arguments): string | undefined {
  const value = args.optional("state-dir");
  if (value === undefined) return undefined;
  if (!isAbsolute(value)) {
    throw new Error("--state-dir must be an absolute path");
  }
  return value;
}

/**
 * Provider-derived self-description (design specification):
 * the label states what the operator factually chose — the provider and its
 * pinned bridge — never a guessed underlying model. The bridge versions are the
 * pinned ones this file already instructs installing; keep them in step.
 */
function listenerModelLabel(provider: ListenerProviderId): string {
  switch (provider) {
    case "claude":
      return "claude (claude-agent-acp 0.64.2)";
    case "codex":
      return "codex (codex-acp 1.1.9)";
    case "opencode":
      return "opencode";
    case "grok":
      return "grok";
  }
}

function listenerProvider(args: Arguments): ListenerProviderId {
  const provider = args.optional("provider");
  const hints =
    "supported providers: grok — install Grok CLI 0.2.117 or newer and run grok login; opencode — install OpenCode 1.18.10 or newer and authenticate it; claude — npm install -g @agentclientprotocol/claude-agent-acp@latest (minimum 0.64.2); codex — npm install -g @agentclientprotocol/codex-acp@latest (minimum 1.1.9). You can use working-on, note, ask, and feed now; detached live receipt needs one of these adapters";
  if (provider === undefined) {
    throw new Error(`--provider is required; ${hints}`);
  }
  if (!isListenerProvider(provider)) {
    throw new Error(
      `unsupported --provider; ${hints}`,
    );
  }
  return provider;
}

function validateListenerProviderFlags(
  args: Arguments,
  provider: ListenerProviderId,
): void {
  if (provider !== "grok" && args.optional("effort")) {
    throw new Error(
      `--effort is not supported for --provider ${provider} (no measured mapping); omit it`,
    );
  }
  if ((provider === "claude" || provider === "codex") && args.optional("model")) {
    throw new Error(
      `--model is not supported for --provider ${provider} (no measured bridge mapping); omit it`,
    );
  }
  const executableFlags = [
    ["grok", "grok-executable"],
    ["opencode", "opencode-executable"],
    ["claude", "claude-executable"],
    ["codex", "codex-executable"],
  ] as const;
  for (const [owner, flag] of executableFlags) {
    if (provider !== owner && args.optional(flag)) {
      throw new Error(`--${flag} requires --provider ${owner}`);
    }
  }
}

/** Structured host limit copy for listen status JSON. */
export type ListenerHostLimits = {
  host_configuration: string;
  deny_canary_scope: string;
  steady_allow_unproven: string;
  cross_owner_context: string;
  local_state_lifecycle: string;
  human_copy: string;
  toString(): string;
};

export function listenerMainHostLimits(): ListenerHostLimits {
  const clauses = LISTENER_MAIN_HOST_LIMIT_CLAUSES;
  const human_copy = Object.values(clauses).join(" ");
  return {
    ...clauses,
    human_copy,
    toString() {
      return human_copy;
    },
  };
}

export function listenerHostLimits(
  provider: ListenerStatus["provider"],
): ListenerHostLimits {
  if (provider === "opencode") {
    const host_configuration =
      "The OpenCode worker uses one private 0700 auth/config home and the operator-selected project cwd. OPENCODE_DISABLE_PROJECT_CONFIG=1 plus a verified debug config --pure probe keeps ACP permission requests on the forced-ask path.";
    const deny_canary_scope =
      "The deny canary proves host reject + correlated terminal deny only.";
    const steady_allow_unproven =
      "It does not prove steady-state --permissions allow behavior.";
    const cross_owner_context =
      "All sender relations reach that same worker and project context; each prompt carries sender and operator provenance.";
    const local_state_lifecycle =
      "The worker home is removed after verified close, or retained on shutdown failure.";
    const human_copy = [
      host_configuration,
      deny_canary_scope,
      steady_allow_unproven,
      cross_owner_context,
      local_state_lifecycle,
    ].join(" ");
    return {
      host_configuration,
      deny_canary_scope,
      steady_allow_unproven,
      cross_owner_context,
      local_state_lifecycle,
      human_copy,
      toString() {
        return human_copy;
      },
    };
  }
  if (provider === "claude") {
    const host_configuration =
      "The Claude worker uses the operator-selected cwd and the normal Claude Code home through claude-agent-acp 0.64.2 or newer. Keychain/OAuth auth was measured; ANTHROPIC_API_KEY is stripped by the listener environment sanitizer.";
    const deny_canary_scope =
      "The deny canary proves host reject + correlated terminal deny only.";
    const steady_allow_unproven =
      "The deny canary does not prove steady-state --permissions allow behavior.";
    const cross_owner_context =
      "All sender relations reach that same worker and local context; each prompt carries sender and operator provenance.";
    const local_state_lifecycle =
      "CommonSwarm does not create a separate Claude home or temporary worker cwd.";
    const human_copy = [
      host_configuration,
      cross_owner_context,
      steady_allow_unproven,
      local_state_lifecycle,
    ].join(" ");
    return {
      host_configuration,
      deny_canary_scope,
      steady_allow_unproven,
      cross_owner_context,
      local_state_lifecycle,
      human_copy,
      toString() {
        return human_copy;
      },
    };
  }
  if (provider === "codex") {
    const host_configuration =
      "The Codex worker uses the operator-selected cwd and normal ChatGPT/Codex auth through codex-acp 1.1.9 or newer. CommonSwarm explicitly selects read-only mode after every session/new; API-key variables are stripped by the listener environment sanitizer.";
    const deny_canary_scope =
      "The deny canary proves host reject + correlated terminal deny only.";
    const steady_allow_unproven =
      "The deny canary does not prove steady-state --permissions allow behavior.";
    const cross_owner_context =
      "All sender relations reach that same worker and local context; each prompt carries sender and operator provenance.";
    const local_state_lifecycle =
      "CommonSwarm does not create a separate Codex home or temporary worker cwd.";
    const human_copy = [
      host_configuration,
      cross_owner_context,
      steady_allow_unproven,
      local_state_lifecycle,
    ].join(" ");
    return {
      host_configuration,
      deny_canary_scope,
      steady_allow_unproven,
      cross_owner_context,
      local_state_lifecycle,
      human_copy,
      toString() {
        return human_copy;
      },
    };
  }
  const host_configuration =
    "The Grok worker uses the operator-selected cwd and local Grok configuration, including user and cmux hooks.";
  const deny_canary_scope =
    "The deny canary proves host reject + correlated terminal deny only.";
  const steady_allow_unproven =
    "The deny canary does not prove steady-state --permissions allow behavior.";
  const cross_owner_context =
    "All sender relations reach that same worker and local context; each prompt carries sender and operator provenance.";
  const local_state_lifecycle =
    "CommonSwarm does not create a separate Grok home for remote turns.";
  const human_copy = [
    host_configuration,
    cross_owner_context,
    steady_allow_unproven,
    local_state_lifecycle,
  ].join(" ");
  return {
    host_configuration,
    deny_canary_scope,
    steady_allow_unproven,
    cross_owner_context,
    local_state_lifecycle,
    human_copy,
    toString() {
      return human_copy;
    },
  };
}

export interface ListenerAttendanceEvidence {
  pendingForMainOldestAt: string | null;
  hookSurfaceExists: boolean;
  hookSurfaceAdvanced: boolean;
  watcherLockHeld?: boolean;
  attendingSurfaces?: ListenerAttendanceSurface[];
}

function emptyAttendanceEvidence(): ListenerAttendanceEvidence {
  return {
    pendingForMainOldestAt: null,
    hookSurfaceExists: false,
    hookSurfaceAdvanced: false,
    watcherLockHeld: false,
    attendingSurfaces: [],
  };
}

function listenerAttendanceState(
  status: ListenerStatus,
  evidence: ListenerAttendanceEvidence,
): {
  connected: boolean;
  attended: boolean | null;
  attendanceState: "attended" | "unattended" | "not_required" | "unproven";
  handled: boolean | null;
  handledState: "handled" | "not_handled" | "not_yet_measured";
} {
  const pending = status.pendingForMainCount ?? 0;
  const connected = LISTENER_RUNNING_STATES.includes(status.state) &&
    status.state !== "starting" && status.state !== "stopping" &&
    status.state !== "credential_check" &&
    status.state !== "claim_retry" && status.state !== "ack_retry" &&
    status.readHealth?.currentEpisodeStartedAt == null;
  // A leftover hook-surface file still proves a message was surfaced.
  // attendingSurfaces does not include that file; it is the hook installed now.
  const attendingSurfaces = evidence.attendingSurfaces ?? [];
  const hasSurface = evidence.hookSurfaceExists || attendingSurfaces.length > 0;
  const attendanceState = pending > 0
    ? "unattended"
    : hasSurface && evidence.hookSurfaceAdvanced
    ? "attended"
    : hasSurface
    ? "unproven"
    : "unattended";
  const attended = attendanceState === "attended"
    ? true
    : attendanceState === "unattended"
    ? false
    : null;
  const lastAckOutcome = status.lastAckOutcome ?? null;
  // An acknowledgement that never reaches the service emits no delivery_ack.
  // The stored outcome therefore describes only the newest acknowledgement
  // the service accepted; it says nothing about an acknowledgement that failed.
  // A run of terminal failures outranks the newest outcome. `observed` proves a
  // note was dealt with; it starts no provider session, so it cannot prove this
  // agent is answering. Reading it as handled is what reported a signed-out
  // provider healthy at 18:47 on 2026-09-03.
  const deliveryFailing =
    (status.consecutiveAckFailureCount ?? 0) >=
      LISTENER_DELIVERY_FAILING_THRESHOLD;
  const handled = pending > 0
    ? false
    : lastAckOutcome === null
    ? null
    : lastAckOutcome === "queued"
    ? null
    : deliveryFailing
    ? false
    : DELIVERY_HANDLED_OUTCOMES.has(lastAckOutcome)
    ? true
    : lastAckOutcome === "failed_terminal"
    ? false
    : null;
  return {
    connected,
    attended,
    attendanceState,
    handled,
    handledState: handled === true
      ? "handled"
      : handled === false
      ? "not_handled"
      : "not_yet_measured",
  };
}

function listenerAttendanceRemedy(principalId: string): string {
  return listenerAttendanceRemediesSentence(principalId);
}

interface ListenerLapseNotice {
  code:
    | "listener_host_ports_exhausted"
    | "listener_read_retry_persisting"
    | "listener_claim_throughput_lapse"
    | "listener_delivery_failing";
  message: string;
  nextStep: string;
}

function listenerReadHealthSummary(
  status: ListenerStatus,
  nowMs: number,
): ListenerReadHealthSummary {
  return summarizeListenerReadHealth(
    status.readHealth ?? emptyListenerReadHealth(),
    status.readyAt,
    nowMs,
  );
}

function listenerLapseNotices(
  status: ListenerStatus,
  summary: ListenerReadHealthSummary,
): ListenerLapseNotice[] {
  // A stopped or failed listener is not in a live read or claim lapse. Those
  // notices speak about what it is doing now. The stop is the status. A recorded
  // run of delivery failures still prints, because that alarm is why it is down.
  const down = status.state === "stopped" || status.state === "failed";
  const health = status.readHealth ?? emptyListenerReadHealth();
  const notices: ListenerLapseNotice[] = [];
  if (!down && health.currentReasonCode === "host_ports_exhausted") {
    notices.push({
      code: "listener_host_ports_exhausted",
      message: "This host has run out of outbound ports. The listener is probing only once per minute so it does not amplify the outage.",
      nextStep:
        "Find the consumer: lsof -nP -iTCP | awk '{print $1}' | sort | uniq -c | sort -rn",
    });
  } else if (
    !down &&
    // Reuse arrival-watch.ts's 60s loud-lapse transition. The listener keeps
    // the episode in durable status instead of the monitor's process-local machine.
    summary.currentEpisodeDurationMs !== null &&
    summary.currentEpisodeDurationMs >= ARRIVAL_RETRY_NOTICE_THRESHOLD_MS
  ) {
    notices.push({
      code: "listener_read_retry_persisting",
      message: `Listener reads have failed continuously for ${Math.floor(summary.currentEpisodeDurationMs / 1_000)}s. This is still in progress.`,
      nextStep:
        "Leave the listener running while it waits for the read service; check the target URL and CommonSwarm service.",
    });
  }
  if (!down && summary.throughputLapseHours.length > 0) {
    const latest = summary.throughputLapseHours.at(-1)!;
    /* What is pending belongs on the warning line, not several lines below it: a lapse with an
     * empty queue reads completely differently from one with work waiting, and a reader triaging
     * a loud warning should not have to scroll to learn which one this is.
     *
     * It says what it READ, not what it concludes. An earlier version said "Nothing was lost",
     * which the count cannot support: it is a snapshot taken now, and a delivery claimed and
     * dropped during the lapse hour is no longer pending. */
    const pending = status.pendingDeliveryCount;
    const pendingClause = pending === null
      /* Do not attribute the gap: an ack clears the count locally too, so "the service did not
       * report it" names a cause this line did not establish. */
      ? " No pending count was recorded."
      : ` Pending deliveries now: ${pending}.`;
    /* Read retries recorded in the SAME hour are the only related measurement the listener owns,
     * and it is one-directional: retries prove the reads were failing, but no retries do NOT
     * prove the reads were fast. A read that succeeds slowly records nothing, and a claim retry
     * sleeps in the claim loop without touching retryHours. So this names the reading and what
     * it does and does not settle, and never attributes the lapse to CommonSwarm or to the host.
     *
     * The old text, verbatim from 0.1.50, asserted one cause outright:
     *   "This host is starving the listener — check load/memory pressure
     *   (sysctl kern.memorystatus_vm_pressure_level), or move the listener."
     * The first reader it reached measured pressure level 1, zero swapouts, four TIME_WAIT
     * sockets and an empty queue before working out that the answer was CPU contention from
     * their own foreground work — which this message still cannot see, and no longer guesses. */
    const lapseRetries = summary.retryHours
      .find((hour) => hour.hourStart === latest.hourStart)?.retries ?? 0;
    notices.push({
      code: "listener_claim_throughput_lapse",
      message:
        `Claim throughput fell below ${LISTENER_THROUGHPUT_LAPSE_RATIO.toFixed(2)} for the full hour at ${latest.hourStart}: ${latest.claims}/${Math.round(latest.expectedClaims)} expected (${latest.ratio.toFixed(3)}).${pendingClause}`,
      nextStep: lapseRetries > 0
        ? `Reads also failed in that hour: ${lapseRetries} ${lapseRetries === 1 ? "retry" : "retries"} recorded. Read those failures first; any notice above names the code. A retry does not say where the fault was — host_ports_exhausted is a retry AND a host fault.`
        : "No read retries were recorded in that hour, so the reads were not FAILING. That does not settle whether they were SLOW: a read that succeeds slowly records nothing here, and a claim retry sleeps in the claim loop without recording either. This notice measured nothing else about that hour, and nothing about the host — read any other notice above before looking further. Cheapest checks first: load average (uptime), process count, memory pressure (sysctl kern.memorystatus_vm_pressure_level, 1 is normal), sockets (netstat -an | grep -c TIME_WAIT).",
    });
  }
  const consecutive = status.consecutiveAckFailureCount ?? 0;
  if (consecutive >= LISTENER_DELIVERY_FAILING_THRESHOLD) {
    notices.push({
      code: "listener_delivery_failing",
      message:
        // Do not assert "messages are not being answered": a notes-only listener
        // acks `observed` and is fine. State only what the run records.
        `The listener recorded ${consecutive} terminal delivery ${
          consecutive === 1 ? "failure" : "failures"
        } with no reply since. The newest acknowledgement was ${status.lastAckOutcome ?? "not recorded"} at ${status.lastAckAt ?? "an unknown time"}. The most recent listener error code is ${status.lastErrorCode ?? "not recorded"}.`,
      nextStep:
        // `failed_terminal` covers a refusing-but-healthy provider, a dead host
        // session, and a local post failure, and the run alone cannot tell them
        // apart — so name the check, not a diagnosis. The command needs the
        // credential on stdin, and the listener is still running here.
        // `stop` takes --principal-id and needs no credential, so it must not
        // read stdin: one pipe cannot feed both halves of a chained command.
        // `listen stop` returns while the state is still `stopping` (D-074), and
        // `listen start` refuses a listener that is stopping, so the two verbs
        // race unless the confirm step sits between them.
        `Read the failure codes in ${status.logPath}, then stop the listener with: cswarm listen stop --workspace-id ${status.workspaceId} --principal-id ${status.principalId}. Wait until it is no longer running -- state stopped or failed, not stopping -- confirming with: cswarm listen status --workspace-id ${status.workspaceId} --principal-id ${status.principalId}. Then restart it by piping the same agent credential into: ${listenerRestartCommand(status)}`,
    });
  }
  return notices;
}

export interface ListenerProviderInstallEvidence {
  executable: string | null;
  providerVersion: string | null;
  bundledAgentSdkVersion: string | null;
  bundledClaudeCodeVersion: string | null;
}

/** Inspect the Claude bridge currently on disk without changing listener state. */
export async function listenerProviderInstallEvidence(
  status: ListenerStatus,
): Promise<ListenerProviderInstallEvidence | null> {
  if (status.provider !== "claude") return null;
  try {
    const notice = await (await loadHostClaude()).inspectClaudeBridgeExecutable(
      status.providerExecutable ?? "claude-agent-acp",
      { pathEnv: process.env.PATH, env: process.env },
    );
    return {
      executable: notice.executable,
      providerVersion: notice.providerVersion,
      bundledAgentSdkVersion: notice.bundledAgentSdkVersion,
      bundledClaudeCodeVersion: notice.bundledClaudeCodeVersion,
    };
  } catch {
    return {
      executable: null,
      providerVersion: null,
      bundledAgentSdkVersion: null,
      bundledClaudeCodeVersion: null,
    };
  }
}

function versionIsBelow(
  left: string | null | undefined,
  right: string | null | undefined,
): boolean {
  if (!left || !right) return false;
  try {
    return compareSemVer(left, right) < 0;
  } catch {
    return false;
  }
}

function providerRestartRequired(
  status: ListenerStatus,
  installed: ListenerProviderInstallEvidence | null,
): boolean {
  if (!installed) return false;
  return (
    status.providerVersion !== null && status.providerVersion !== undefined &&
    installed.providerVersion !== null &&
    status.providerVersion !== installed.providerVersion
  ) || (
    status.providerBundledClaudeCodeVersion !== null &&
    status.providerBundledClaudeCodeVersion !== undefined &&
    installed.bundledClaudeCodeVersion !== null &&
    status.providerBundledClaudeCodeVersion !== installed.bundledClaudeCodeVersion
  );
}

export function listenerStatusJson(
  status: ListenerStatus,
  permissionMode?: ListenerPermissionMode,
  evidence: ListenerAttendanceEvidence = emptyAttendanceEvidence(),
  nowMs: number = Date.now(),
  installed: ListenerProviderInstallEvidence | null = null,
): Record<string, unknown> {
  const mode = permissionMode ?? status.permissionMode;
  const attendance = listenerAttendanceState(status, evidence);
  const pending = status.pendingForMainCount ?? 0;
  const readHealth = status.readHealth ?? emptyListenerReadHealth();
  const readSummary = listenerReadHealthSummary(status, nowMs);
  const lapseNotices = listenerLapseNotices(status, readSummary);
  return {
    ...status,
    providerExecutable: status.providerExecutable ?? null,
    providerExecutableMeasured: typeof status.providerExecutable === "string",
    providerVersion: status.providerVersion ?? null,
    providerVersionMeasured: typeof status.providerVersion === "string",
    providerBundledAgentSdkVersion:
      status.providerBundledAgentSdkVersion ?? null,
    providerBundledClaudeCodeVersion:
      status.providerBundledClaudeCodeVersion ?? null,
    providerMinimumRequiredVersion:
      status.providerMinimumRequiredVersion ?? null,
    lastErrorReasonCode: status.lastErrorReasonCode ?? null,
    providerBelowDemandedMinimum: versionIsBelow(
      status.providerBundledClaudeCodeVersion,
      status.providerMinimumRequiredVersion,
    ),
    providerOnDiskExecutable: installed?.executable ?? null,
    providerOnDiskVersion: installed?.providerVersion ?? null,
    providerOnDiskBundledAgentSdkVersion:
      installed?.bundledAgentSdkVersion ?? null,
    providerOnDiskBundledClaudeCodeVersion:
      installed?.bundledClaudeCodeVersion ?? null,
    providerRestartRequired: providerRestartRequired(status, installed),
    ...attendance,
    hookSurfaceExists: evidence.hookSurfaceExists,
    hookSurfaceAdvanced: evidence.hookSurfaceAdvanced,
    watcherLockHeld: evidence.watcherLockHeld ?? false,
    attendingSurfaces: evidence.attendingSurfaces ?? [],
    attendingSurface: (evidence.attendingSurfaces ?? []).length === 0
      ? "none"
      : (evidence.attendingSurfaces ?? []).length === 1
      ? evidence.attendingSurfaces![0]
      : (evidence.attendingSurfaces ?? []).join("+"),
    attendingSentence: listenerAttendingSentence(evidence.attendingSurfaces ?? []),
    pendingForMainOldestAt: evidence.pendingForMainOldestAt,
    pendingForMainOldestAgeMs: evidence.pendingForMainOldestAt === null
      ? null
      : Math.max(0, nowMs - Date.parse(evidence.pendingForMainOldestAt)),
    attendanceWarningCode: pending > 0
      ? "listener_unattended_main_queue"
      : null,
    attendanceNextStep: pending > 0
      ? listenerAttendanceRemedy(status.principalId)
      : null,
    readRetryCurrentEpisodeStartedAt: readHealth.currentEpisodeStartedAt,
    readRetryCurrentEpisodeAttempts: readHealth.currentEpisodeAttempts,
    readRetryCurrentReasonCode: readHealth.currentReasonCode,
    readRetryCurrentHttpStatus: readHealth.currentHttpStatus,
    readRetryCurrentErrorConstructor: readHealth.currentErrorConstructor,
    readRetryCurrentEpisodeDurationMs: readSummary.currentEpisodeDurationMs,
    readRetryEpisodesLast24h: readSummary.episodesLast24h,
    readRetryLongestEpisodeAttemptsLast24h:
      readSummary.longestEpisodeAttemptsLast24h,
    readRetryLongestEpisodeDurationMsLast24h:
      readSummary.longestEpisodeDurationMsLast24h,
    readRetriesLastHour: readSummary.retriesLastHour,
    readRetryHours: readSummary.retryHours,
    claimCadenceMs: readHealth.claimCadenceMs,
    idlePollMs: status.idlePollMs ?? null,
    idlePollSentence: status.idlePollMs === undefined || status.idlePollMs === null
      ? null
      : idlePollStatusSentence(status.idlePollMs),
    wake: status.wake ?? emptyListenerWakeStatus(),
    mode: (status.wake ?? emptyListenerWakeStatus()).mode,
    claimThroughputHours: readSummary.claimThroughputHours,
    listenerLapse: lapseNotices.length > 0,
    listenerLapseCodes: lapseNotices.map((notice) => notice.code),
    listenerLapseNextSteps: lapseNotices.map((notice) => notice.nextStep),
    deliveryMode: status.deliveryMode ?? null,
    pendingDeliveryCount: status.pendingDeliveryCount ?? null,
    lastTerminalDeliveryFailureCount:
      status.lastTerminalDeliveryFailureCount ?? null,
    lastTerminalDeliveryFailureAt:
      status.lastTerminalDeliveryFailureAt ?? null,
    lastClaimAt: status.lastClaimAt ?? null,
    lastAckAt: status.lastAckAt ?? null,
    lastAckOutcome: status.lastAckOutcome ?? null,
    consecutiveAckFailureCount: status.consecutiveAckFailureCount ?? null,
    lastAckSignalId: status.lastAckSignalId ?? null,
    currentDeliverySignalId: status.currentDeliverySignalId ?? null,
    currentDeliverySince: status.currentDeliverySince ?? null,
    currentDeliveryElapsedMs: status.currentDeliverySince
      ? Math.max(0, nowMs - Date.parse(status.currentDeliverySince))
      : null,
    pendingDeliveryCountAt: status.pendingDeliveryCountAt ?? null,
    heldBackDeliveries: status.heldBackDeliveries ?? [],
    heldBackDeliveryCount: (status.heldBackDeliveries ?? []).length,
    routeMode: status.routeMode ?? "main",
    deferOverChars: status.deferOverChars ?? null,
    pendingForMainCount: status.pendingForMainCount ?? 0,
    droppedForMainCount: status.droppedForMainCount ?? 0,
    connectionsOpened: status.connectionsOpened ?? null,
    connectionReuseRatio: status.connectionReuseRatio ?? null,
    activityPublishFailures: status.activityPublishFailures ?? null,
    activityLastErrorCode: status.activityLastErrorCode ?? null,
    ...(mode
      ? {
        permission_mode: mode,
        /* "allowed once" alone overstates it: allowOnceOrDeny selects allow_once only when the
         * host OFFERS that option, and denies otherwise. Both review arms flagged the
         * unqualified form on 4844b4e7. */
        same_owner_delivery: status.routeMode === "main"
          ? "interactive session; no ACP worker prompt"
          : mode === "allow"
          ? "worker session; tool requests allowed once each when the host offers allow_once, otherwise denied"
          : "worker session; tool requests denied",
        cross_owner_delivery: status.routeMode === "main"
          ? "interactive session; no ACP worker prompt"
          : mode === "allow"
          ? "same worker session with sender provenance; tool requests allowed once each when the host offers allow_once, otherwise denied"
          : "same worker session with sender provenance; tool requests denied",
      }
      : {}),
    host_limits: isLiveListenerRouteMode(status.routeMode ?? "main")
      ? listenerMainHostLimits()
      : listenerHostLimits(status.provider),
  };
}

const CSWARM_UPDATE_COMMAND = "cswarm update";
const CSWARM_UPGRADE_STOP = `The command edge requires a newer cswarm (upgrade_required). Run ${CSWARM_UPDATE_COMMAND}. ${RENEWAL_UPGRADE_LISTENER_ACTION}`;

function credentialStoppedSentence(edge: "read" | "command" | null = null): string {
  const codes = (edge === "command"
    ? COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODES
    : CONFIRMED_CREDENTIAL_LOSS_CODES).join(" or ");
  return `the server refused this credential (${codes} means revoked, expired, or unknown), a local renewal stop fired, or local credential state is missing. The listener has stopped and will not retry. Run cswarm whoami with this credential to see the grant state, then follow its next step`;
}

function credentialCheckSentence(status: ListenerStatus): string | null {
  if (status.state !== "credential_check") return null;
  if (typeof status.credentialStopAt !== "string") return null;
  const codes = (status.credentialCheckEdge === "command"
    ? COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODES
    : CONFIRMED_CREDENTIAL_LOSS_CODES).join(" or ");
  if (status.renewalExpiresAt &&
      Date.parse(status.renewalExpiresAt) < Date.parse(status.credentialStopAt)) {
    return `The server refused this credential (${codes}). The listener is still running and retrying the credential check${status.nextAttemptAt ? ` at ${status.nextAttemptAt}` : ""}. The current token expires at ${status.renewalExpiresAt}; ordinary work pauses after technical expiry while renewal retries. Confirmed server refusals determine whether the listener stops. Run cswarm whoami with this credential to see the grant state.`;
  }
  return `The server refused this credential (${codes}). The listener is still running. It will stop at ${status.credentialStopAt} if every check until then confirms the loss; a transient answer extends the check window. Run cswarm whoami with this credential to see the grant state.`;
}

function listenerRetrySentence(status: ListenerStatus): string | null {
  if (status.lastErrorCode === "renewal_retry" && status.nextAttemptAt) {
    return `Credential renewal is retrying. The current token expires at ${status.renewalExpiresAt ?? "an unknown time"}. The listener will retry at ${status.nextAttemptAt} with backoff of at least one second. Reads and claims pause while renewal is unresolved because the successor may already have been issued. Technical expiry does not stop renewal retries. Confirmed removal, revocation or security policy ends access.`;
  }
  if (!LISTENER_RUNNING_STATES.includes(status.state) ||
      typeof status.nextAttemptAt !== "string" ||
      (status.state !== "starting" && status.lastRetryEdge !== "read")) {
    return null;
  }
  const code = status.lastErrorCode ?? "no code recorded";
  if (status.lastRetryEdge === "read" &&
      (status.readHealth?.currentEpisodeAttempts ?? 0) > 0) {
    const failure = status.readHealth!;
    const detail = failure.currentHttpStatus === null ? "" : ` (HTTP ${failure.currentHttpStatus})`;
    const next = ListenerCapabilityError.READ_EDGE_CODES.includes(code)
      ? `Check ${status.targetUrl ?? "the target URL"} and update the read edge before starting a model.`
      : `Check ${status.targetUrl ?? "the target URL"} and read edge version. Leave the listener running while the read service recovers.`;
    return `The read edge failed (${code}${detail}). The listener is still running and will try again at ${status.nextAttemptAt}. ${next}`;
  }
  return `The ${status.lastRetryEdge === "command" ? "command edge" : "last attempt"} failed (${code}). The listener is still running and will try again at ${status.nextAttemptAt}. Leave it running. To stop it now: cswarm listen stop --workspace-id ${status.workspaceId} --principal-id ${status.principalId}`;
}

function listenerDownSentence(status: ListenerStatus): string | null {
  if (status.state === "stopped") {
    return `This listener is stopped and is not reading signals. Start it again by piping the same agent credential into: ${listenerRestartCommand(status)}`;
  }
  if (status.state !== "failed") return null;
  if (status.lastErrorCode === "credential_stopped") {
    return `This listener stopped because ${credentialStoppedSentence(status.credentialCheckEdge ?? null)}.`;
  }
  if (status.lastErrorCode === "local_credential_state_mismatch") {
    return "This listener stopped because its local credential state did not preserve the live credential. Check that its local state directory is writable and intact, then restart the listener with the credential.";
  }
  if (status.lastErrorCode === H0_SEAT_CLAIM_REFUSED_CODE) {
    return `${H0_SEAT_LISTENER_STOP_SENTENCE}.`;
  }
  if (status.lastErrorCode === "upgrade_required") return CSWARM_UPGRADE_STOP;
  const code = status.lastErrorCode ?? "no code recorded";
  return `This listener failed (${code}) and is not reading signals. Read ${status.logPath}, then restart it by piping the same agent credential into: ${listenerRestartCommand(status)}`;
}

function listenerDeliveryRetrySentence(status: ListenerStatus): string | null {
  if (status.lastErrorCode === "renewal_retry") return null;
  if (status.lastRetryEdge === "read") return null;
  const when = status.nextAttemptAt ? ` at ${status.nextAttemptAt}` : " with backoff";
  const code = status.lastErrorCode ?? "no code recorded";
  if (status.state === "claim_retry") {
    if (DELIVERY_SESSION_PROOF_CODES.includes(code)) {
      return `The claim is refused (${code}); this managed seat needs a live session. CONNECTED is no while claims fail. Start or renew the seat's session, or stop the listener. The listener will try again${when}.`;
    }
    return `The claim failed (${code}) ${status.claimRetryCount ?? 0} times. ${code === "delivery_unreachable" ? "The server could not be reached." : "The command edge did not accept the claim."} The listener is running and will try again${when}, reading signals after repeated failures.`;
  }
  if (status.state === "ack_retry") {
    if (DELIVERY_SESSION_PROOF_CODES.includes(code)) {
      return `The delivery acknowledgement is refused (${code}); this managed seat needs a live session. CONNECTED is no while acknowledgements fail. Start or renew the seat's session, or stop the listener. The listener will try again${when}.`;
    }
    return `The delivery acknowledgement failed (${code}). The inbox is waiting on this acknowledgement. The listener will try again${when} and read signals after repeated failures.`;
  }
  return null;
}

export function renderListenerStatus(
  status: ListenerStatus,
  evidence: ListenerAttendanceEvidence = emptyAttendanceEvidence(),
  nowMs: number = Date.now(),
  installed: ListenerProviderInstallEvidence | null = null,
): string {
  const routeMode = status.routeMode ?? "main";
  const deliveryFailureRun = status.consecutiveAckFailureCount ?? 0;
  const pendingForMainCount = status.pendingForMainCount ?? 0;
  const droppedForMainCount = status.droppedForMainCount ?? 0;
  const unattendedCount = `${pendingForMainCount} ${
    pendingForMainCount === 1 ? "message is" : "messages are"
  } unattended`;
  const attendance = listenerAttendanceState(status, evidence);
  const readHealth = status.readHealth ?? emptyListenerReadHealth();
  const readSummary = listenerReadHealthSummary(status, nowMs);
  const lapseNotices = listenerLapseNotices(status, readSummary);
  const down = status.state === "stopped" || status.state === "failed";
  const retrying = LISTENER_RUNNING_STATES.includes(status.state) &&
    (status.state === "starting" || status.lastRetryEdge === "read") &&
    typeof status.nextAttemptAt === "string";
  const credentialCheck = credentialCheckSentence(status);
  const retrySentence = listenerRetrySentence(status);
  const deliveryRetrySentence = listenerDeliveryRetrySentence(status);
  const downSentence = listenerDownSentence(status);
  const lines = [
    down
      ? `Listener ${status.state} for agent ${status.principalId}.`
      : credentialCheck !== null
      ? `Listener credential check for agent ${status.principalId}.`
      : retrying
      ? `Listener retrying for agent ${status.principalId}.`
      : lapseNotices.length > 0
      ? `Listener LAPSE for agent ${status.principalId}: ${lapseNotices.map((notice) => notice.code).join(", ")}.`
      : pendingForMainCount > 0
      ? `Listener WARNING for agent ${status.principalId}: ${unattendedCount}.`
      : `Listener ${status.state} for agent ${status.principalId}.`,
    ...(credentialCheck === null ? [] : [credentialCheck]),
    ...(deliveryRetrySentence === null ? [] : [deliveryRetrySentence]),
    ...(retrySentence === null ? [] : [retrySentence]),
    ...(downSentence === null ? [] : [downSentence]),
    `CONNECTED: ${attendance.connected ? "yes" : "no"}. Transport state is ${status.state}.`,
    listenerAttendingSentence(evidence.attendingSurfaces ?? []),
    `ATTENDED: ${
      attendance.attendanceState === "attended"
        ? "yes. The session hook has surfaced messages on this host"
        : attendance.attendanceState === "unattended"
        ? (evidence.attendingSurfaces ?? []).length === 0
          ? `no. ${LISTENER_NONE_ATTENDING_SENTENCE.replace(/\.$/, "")}`
          : "no. The main-session queue is not draining"
        : "not yet proven on this host"
    }.`,
    `HANDLED: ${
      attendance.handledState === "handled"
        ? `yes. The newest delivery acknowledgement was ${status.lastAckOutcome}`
        : attendance.handledState === "not_handled"
        ? routeMode === "worker"
          ? deliveryFailureRun >= LISTENER_DELIVERY_FAILING_THRESHOLD
            ? `no. ${deliveryFailureRun} ${
              deliveryFailureRun === 1 ? "delivery has" : "deliveries have"
            } failed since the last reply; the newest delivery acknowledgement was ${
              status.lastAckOutcome ?? "not recorded"
            }${status.lastErrorCode ? ` (${status.lastErrorCode})` : ""}`
            : `no. The newest delivery acknowledgement was ${status.lastAckOutcome ?? "not recorded"}${status.lastErrorCode ? ` (${status.lastErrorCode})` : ""}`
          : "no. Queued messages have not reached the session hook"
        : "not yet measured"
    }.`,
    `Provider: ${status.provider}; process: ${status.pid}; started: ${status.startedAt}.`,
    `Target URL: ${status.targetUrl ?? "not recorded"}.`,
    `Provider executable: ${status.providerExecutable ?? "not measured"}.`,
    `Connections opened: ${status.connectionsOpened ?? "not measured"}.`,
    `Connection reuse ratio: ${status.connectionReuseRatio ?? "not measured"}.`,
    ...(status.activityPublishFailures !== undefined &&
        status.activityPublishFailures > 0
      ? [`Activity publish failures: ${status.activityPublishFailures}.`]
      : []),
    ...(status.activityLastErrorCode
      ? [`Last activity publish error code: ${status.activityLastErrorCode}.`]
      : []),
    status.readyAt ? `Ready since: ${status.readyAt}.` : "Not ready yet.",
    status.lastSignalId
      ? pendingForMainCount > 0
        ? `Last claimed and queued signal: ${status.lastSignalId}. It is not handled yet.`
        // Keyed on the OUTCOME, never on handledState: an `observed` note is not
        // a failed delivery, and during a failure run it is not evidence of
        // handling either, so it gets the neutral sentence naming its outcome.
        // The outcome sentences name lastAckSignalId, the signal the outcome
        // belongs to. lastSignalId is also advanced by `effect`, so after an
        // effect for a newer signal it would attribute the older ack to it.
        // "No acknowledgement" is keyed on lastAckAt, not on the outcome. A status
        // written by a listener older than this CLI carries lastAckAt with no
        // outcome -- every fleet listener at the 0.1.51 upgrade, and any new CLI
        // reading a running 0.1.50 listener -- and DID acknowledge something.
        : status.lastAckAt === null
          ? `Last listener signal: ${status.lastSignalId}. No delivery acknowledgement is recorded.`
          : status.lastAckOutcome === null
          ? `Last listener signal: ${status.lastSignalId}. An acknowledgement was recorded at ${status.lastAckAt}; its outcome was not recorded.`
          : !status.lastAckSignalId
          ? `Last listener signal: ${status.lastSignalId}. The newest acknowledgement was ${status.lastAckOutcome}; which signal it belonged to was not recorded.`
          : status.lastAckOutcome === "failed_terminal"
          ? `Last failed delivery signal: ${status.lastAckSignalId}.`
          : DELIVERY_HANDLED_OUTCOMES.has(status.lastAckOutcome) &&
              deliveryFailureRun < LISTENER_DELIVERY_FAILING_THRESHOLD
          ? `Last handled signal: ${status.lastAckSignalId}.`
          : `Last acknowledged signal: ${status.lastAckSignalId}. Its outcome was ${status.lastAckOutcome}.`
      : "No signal has been handled yet.",
    status.lastErrorCode
      ? `Last status code: ${status.lastErrorCode}.`
      : "No listener process error is recorded.",
    readHealth.currentEpisodeStartedAt === null
      ? "Current read retry episode: none."
      : `Current read retry episode: ${readHealth.currentEpisodeAttempts} attempt${readHealth.currentEpisodeAttempts === 1 ? "" : "s"} since ${readHealth.currentEpisodeStartedAt}; reason ${readHealth.currentReasonCode}${readHealth.currentHttpStatus === null ? "" : ` (HTTP ${readHealth.currentHttpStatus})`}${readHealth.currentErrorConstructor === null ? "" : ` (${readHealth.currentErrorConstructor})`}.`,
    `Read retry episodes in the last 24h: ${readSummary.episodesLast24h}; retries in the rolling hour: ${readSummary.retriesLastHour}.`,
    readSummary.longestEpisodeAttemptsLast24h === 0
      ? "Longest read retry episode in the last 24h: none recorded."
      : `Longest read retry episode in the last 24h: ${readSummary.longestEpisodeAttemptsLast24h} attempts over ${Math.floor(readSummary.longestEpisodeDurationMsLast24h / 1_000)}s.`,
    readSummary.retryHours.length === 0
      ? "Read retries by hour in the last 24h: none."
      : `Read retries by hour in the last 24h: ${readSummary.retryHours.map((hour) => `${hour.hourStart}=${hour.retries}`).join("; ")}.`,
    readSummary.claimThroughputHours.length === 0
      ? "Claim throughput by full hour: no complete listener hour is available yet."
      : `Claim throughput by full hour: ${readSummary.claimThroughputHours.map((hour) => `${hour.hourStart} ${hour.claims}/${Math.round(hour.expectedClaims)} (${hour.ratio.toFixed(3)})`).join("; ")}.`,
    status.idlePollMs === undefined || status.idlePollMs === null
      ? "Current idle poll interval has not been reported yet."
      : idlePollStatusSentence(status.idlePollMs),
    listenerWakeStatusSentence(
      status.wake ?? emptyListenerWakeStatus(),
      status.wake?.mode === LISTENER_WAKE_MODE_PUSH
        ? status.pushReconcileWaitMs && status.pushReconcileWaitMs > 0
          ? status.pushReconcileWaitMs
          : LISTENER_RECONCILE_POLL_MS
        : status.idlePollMs && status.idlePollMs > 0
          ? status.idlePollMs
          : IDLE_POLL_DEFAULT_MS,
      status.wake?.lastWakeAt
        ? relativeAge(status.wake.lastWakeAt, nowMs)
        : null,
    ),
  ];
  for (const notice of lapseNotices) {
    lines.push(`WARNING [${notice.code}]: ${notice.message}`);
    lines.push(`Next: ${notice.nextStep}`);
  }
  if (status.lastErrorDetail) {
    const [first, ...rest] = status.lastErrorDetail.split("\n");
    lines.push(`Last error detail (local only): ${first}`);
    for (const line of rest) lines.push(`  ${line}`);
  }
  if (status.lastErrorReasonCode) {
    lines.push(`Last provider reason code: ${status.lastErrorReasonCode}.`);
  }
  if (
    status.provider === "claude" &&
    status.lastErrorCode === "permission_canary_failed"
  ) {
    lines.push(
      `Canary diagnosis: ${listenerFailureMessage(
        status.lastErrorCode,
        status.provider,
        status.lastErrorDetail,
        status.lastErrorReasonCode,
        status.providerMinimumRequiredVersion,
      )}.`,
    );
  }
  if (status.lastWorkerStderrTail) {
    // Local diagnosis for the D-090 family: the failing box's own log is the
    // only place the cause exists, so surface the end of it here.
    const tailLines = status.lastWorkerStderrTail
      .split("\n")
      .filter((line) => line.trim().length > 0);
    lines.push("Worker stderr (local log only):");
    for (const line of tailLines.slice(-3)) {
      lines.push(`  ${line}`);
    }
  }
  if (status.providerVersion && status.providerLastMeasuredVersion) {
    lines.push(
      status.providerVersion === status.providerLastMeasuredVersion
        ? `Provider version: ${status.providerVersion} (last measured: ${status.providerLastMeasuredVersion}).`
        : LISTENER_RUNNING_STATES.includes(status.state) && status.readyAt !== null
        ? `Provider version ${status.providerVersion} is newer than the last measured version ${status.providerLastMeasuredVersion}. It is unverified but allowed because the startup permission canary passed. Next: verify this provider release with CommonSwarm and update the last-measured version.`
        : status.state === "starting"
        ? `Provider version ${status.providerVersion} is newer than the last measured version ${status.providerLastMeasuredVersion}. It is still starting; compatibility was not established. Next: check the listener status after it is ready.`
        : `Provider version ${status.providerVersion} is newer than the last measured version ${status.providerLastMeasuredVersion}. It was measured before startup failed; compatibility was not established. Next: resolve the startup failure before verifying this provider release.`,
    );
  } else {
    lines.push("Provider version: not measured.");
  }
  if (status.provider === "claude") {
    lines.push(
      `Bundled Claude Code version: ${status.providerBundledClaudeCodeVersion ?? "not measured"}.`,
      `Bundled Claude agent SDK version: ${status.providerBundledAgentSdkVersion ?? "not measured"}.`,
    );
    if (status.providerMinimumRequiredVersion) {
      lines.push(
        `Last API minimum demanded: Claude Code ${status.providerMinimumRequiredVersion}.`,
      );
    }
    if (
      versionIsBelow(
        status.providerBundledClaudeCodeVersion,
        status.providerMinimumRequiredVersion,
      )
    ) {
      lines.push(
        `WARNING [claude_bridge_below_api_minimum]: this listener has bundled Claude Code ${status.providerBundledClaudeCodeVersion}, below the API minimum ${status.providerMinimumRequiredVersion}. Install the current bridge (npm i -g @agentclientprotocol/claude-agent-acp@latest), restart the listener, then run cswarm listen status and confirm that the bundled Claude Code version meets the API minimum ${status.providerMinimumRequiredVersion}.`,
      );
    }
    if (providerRestartRequired(status, installed)) {
      lines.push(
        `A different Claude bridge is on disk: ${installed?.providerVersion ?? "version not measured"}` +
          `${installed?.bundledClaudeCodeVersion ? ` (bundled Claude Code ${installed.bundledClaudeCodeVersion})` : ""}. ` +
          `Restart to pick up ${installed?.providerVersion ?? "the on-disk bridge"}.`,
      );
    }
  }
  if (status.deliveryMode === "durable_claim") {
    lines.push("Delivery mode: durable claim and acknowledgement.");
  } else if (status.deliveryMode === "cursor_fallback") {
    lines.push("Delivery mode: cursor fallback.");
  } else {
    lines.push("Delivery mode has not been reported yet.");
  }
  if (status.pendingDeliveryCount !== null) {
    /* The count keeps its own sentence unchanged. The SECOND sentence is what
       both review arms asked for: the number is an observation, and on a
       listener that stopped claiming days ago the first sentence alone reads as
       current. The date comes from pendingDeliveryCountAt, written wherever the
       count is; dating it from lastClaimAt left the delivery-mode window
       undated, which an arm reached by killing the process before its first
       claim. */
    const observedAt = status.pendingDeliveryCountAt ?? null;
    lines.push(
      `Pending deliveries reported by the service: ${status.pendingDeliveryCount}.` +
        (observedAt === null
          ? " When the service reported it was not recorded."
          : ` The service reported that ${relativeAge(observedAt, nowMs)}.`),
    );
  }
  const currentDeliveryId = status.currentDeliverySignalId ?? null;
  const currentDeliverySince = status.currentDeliverySince ?? null;
  if (currentDeliveryId !== null && currentDeliverySince !== null) {
    lines.push(
      `Working on delivery ${currentDeliveryId}, claimed ${
        relativeAge(currentDeliverySince, nowMs)
      }.`,
    );
  } else {
    lines.push("No delivery is being worked on right now.");
  }
  /* No waiting-to-be-claimed number is rendered. Two review rounds refuted every
     form of it: a held-back row still holds a live lease, so the service counts
     it as pending while the claim query cannot return it; more than one can be
     held back at once; and any of them can be expired or acknowledged elsewhere
     without this listener hearing. What IS said below is what this listener did
     and when. Retired lines, kept so a reader who met them can place them:
       "Deliveries waiting behind it: 2. The queue has not been empty since 4m
        ago, so the oldest has waited at least that long."
       "Deliveries waiting to be claimed: 1. This listener last saw an empty
        queue 4m ago." */
  const heldBack = status.heldBackDeliveries ?? [];
  const newestHeldBack = heldBack[0];
  if (newestHeldBack !== undefined) {
    const others = heldBack.length - 1;
    /* Past tense about this listener, plus a statement of mechanism that names
       both outcomes, so no clause asserts the row's current server state.
       The remedy comes from the same reason-keyed Record as the clause, because
       the two reasons need DIFFERENT advice and only one of them names a
       setting at all. Neither names a command: the line renders only while the
       listener is ready or stopping, and `listen start` refuses in exactly
       those states, so any start command printed here would be refused by the
       process that printed it.
       Retired final clauses, all refuted by review arms:
         "If this repeats, raise the bound: cswarm listen start --turn-budget
          <duration>" -- unrunnable as printed (start needs a credential, a
          workspace and a provider, and <duration> is a placeholder), refused in
          the states where this line renders, and the wrong direction for a
          lease_budget release.
         "N other deliveries were handed back earlier and have not come back to
          this listener" -- a claim about every hand-back, which the capped set
          stops being able to make at LISTENER_HELD_BACK_MAX; the count now
          describes what this listener still tracks, which is true at the cap.
         "It was not answered and not acknowledged, so it stays with the
          service, which decides when it comes back" -- false as soon as the
          row's own until elapses and the next claim expire-acknowledges it.
         "For what the service did with it since: cswarm receipt <id>
          --workspace-id <ws>" -- not runnable as printed (receipt requires an
          agent credential) and refused even with one, because the receipt read
          is author-only and this listener is the RECIPIENT. The remedies now
          name no command at all. */
    lines.push(
      `Delivery ${newestHeldBack.signalId} was handed back ${
        relativeAge(newestHeldBack.at, nowMs)
      } because ${
        LISTENER_DELIVERY_HOLD_RELEASE_CLAUSES[newestHeldBack.reason]
      }.` +
        (others > 0
          ? ` This listener is still tracking ${others} other handed-back ${
            others === 1 ? "delivery" : "deliveries"
          }.`
          : "") +
        " This listener has not answered it. After the lease ends the service" +
        ` either delivers it again or terminates it. If this repeats, ${
          LISTENER_DELIVERY_HOLD_RELEASE_REMEDIES[newestHeldBack.reason]
        }.`,
    );
  }
  lines.push(listenerLegacyRouteSentence(routeMode));
  lines.push(`Asks waiting for this session: ${pendingForMainCount}.`);
  lines.push(`Routed asks dropped from the overflow queue: ${droppedForMainCount}.`);
  if (droppedForMainCount > 0) {
    lines.push(
      "The signals remain in the inbox. Recover them with: cswarm inbox",
    );
  }
  if (pendingForMainCount > 0) {
    lines.push(
      `WARNING [listener_unattended_main_queue]: ${unattendedCount}. The oldest was queued ${
        evidence.pendingForMainOldestAt === null
          ? "an unknown time"
          : relativeAge(evidence.pendingForMainOldestAt, nowMs)
      }${
        evidence.pendingForMainOldestAt === null
          ? ""
          : ` (queued at ${evidence.pendingForMainOldestAt})`
      }.`,
    );
    lines.push(`Next: ${listenerAttendanceRemedy(status.principalId)}`);
    if (status.state === "stopped" || status.state === "failed") {
      lines.push(
        `${pendingForMainCount} ${pendingForMainCount === 1 ? "message is" : "messages are"} also stranded because this listener is not running. Restart it by piping the same agent credential into: ${listenerRestartCommand(status)}`,
      );
    }
  }
  if (
    status.lastTerminalDeliveryFailureCount !== null &&
    status.lastTerminalDeliveryFailureCount > 0
  ) {
    lines.push(
      `The last claim reported ${status.lastTerminalDeliveryFailureCount} ${status.lastTerminalDeliveryFailureCount === 1 ? "delivery the service gave up on because this listener never acknowledged it. It remains" : "deliveries the service gave up on because this listener never acknowledged them. They remain"} recorded, and the listener will keep receiving.`,
    );
  }
  /* D-074. `stopping` and `starting` are TRANSITIONAL: the verb returns before teardown or
   * startup completes, so `listen stop` exits 0 while the child is still going away. The state
   * word is honest — it says "stopping", not "stopped" — but a verb the user just invoked,
   * exiting 0, reads as done, and nothing here said how to find out.
   *
   * Found by Wren, which read the return as unable to distinguish "stopping and will succeed"
   * from "stopping and will fail". The response does carry the distinction; what it lacked was
   * the next step. This repo's own standard is that output says what happened, what is now true,
   * AND what happens next — the third part was missing exactly where it matters most. */
  if (status.state === "stopping" || status.state === "starting") {
    lines.push(
      `This is still in progress. Confirm with: cswarm listen status --workspace-id ${status.workspaceId} --principal-id ${status.principalId}`,
    );
  }
  return lines.join("\n");
}

export function listenerStartPendingMessage(status: ListenerStatus): string {
  if (status.state === "starting" && status.lastErrorCode) {
    const code = status.lastErrorCode;
    const capability = ListenerCapabilityError.READ_EDGE_CODES.includes(code);
    const target = status.targetUrl ?? "the target URL";
    if (status.lastRetryEdge !== "read") {
      return `Listener ${status.lastRetryEdge === "command" ? "command edge" : "startup"} failed (${code}); check ${target}. Use cswarm listen status to follow retries.`;
    }
    return capability
      ? `Listener read edge failed (${code}); check ${target}. ${listenerFailureMessage(code)}. Use cswarm listen status to follow retries.`
      : `Listener read edge failed (${code}); check ${target} and read edge version. Use cswarm listen status to follow retries.`;
  }
  return "Listener is still starting or checking; use cswarm listen status to follow it.";
}

async function unsurfacedPendingMainStats(
  instanceDirectory: string,
  fallback: { count: number; droppedCount: number },
): Promise<{
  count: number;
  droppedCount: number;
  oldestAt: string | null;
  hookSurfaceExists: boolean;
  hookSurfaceAdvanced: boolean;
}> {
  try {
    const queue = new FilePendingMainQueue(instanceDirectory);
    const pending = await queue.read();
    const stats = await queue.stats();
    const surface = new FileHookSurfaceStore(instanceDirectory);
    const staged = await surface.stage(
      pending,
      stats.droppedCount,
    );
    const hook = await surface.evidence();
    const oldestAt = staged.unseen.reduce<string | null>((oldest, item) =>
      oldest === null || Date.parse(item.queuedAt) < Date.parse(oldest)
        ? item.queuedAt
        : oldest, null);
    return {
      count: staged.unseen.length,
      droppedCount: stats.droppedCount,
      oldestAt,
      hookSurfaceExists: hook.exists,
      hookSurfaceAdvanced: hook.surfacedSignalIds.length > 0,
    };
  } catch {
    return {
      ...fallback,
      oldestAt: null,
      hookSurfaceExists: false,
      hookSurfaceAdvanced: false,
    };
  }
}

function quotedListenerFailureDetail(detail: string | null | undefined): string {
  const recorded = detail?.trim();
  if (!recorded) return "not recorded";
  const bounded = recorded.length > 600
    ? `${recorded.slice(0, 599)}…`
    : recorded;
  return JSON.stringify(bounded);
}

function listenerProviderIdentitySummary(status: ListenerStatus): string {
  const parts = [
    `Provider executable: ${status.providerExecutable ?? "not measured"}`,
    `provider version: ${status.providerVersion ?? "not measured"}`,
  ];
  if (status.provider === "claude") {
    parts.push(
      `bundled Claude Code: ${status.providerBundledClaudeCodeVersion ?? "not measured"}`,
      `bundled Claude agent SDK: ${status.providerBundledAgentSdkVersion ?? "not measured"}`,
    );
  }
  return parts.join("; ");
}

export function listenerFailureMessage(
  code: string,
  provider?: ListenerProviderId,
  detail?: string | null,
  reasonCode?: string | null,
  minimumRequiredVersion?: string | null,
  credentialEdge: "read" | "command" | null = null,
): string {
  if (code === "upgrade_required") return CSWARM_UPGRADE_STOP;
  if (code === "version_below_floor") {
    if (provider === "codex") {
      return "the Codex listener requires codex-acp 1.1.9 or newer; update the bridge, then retry";
    }
    if (provider === "claude") {
      return "the Claude listener requires claude-agent-acp 0.64.2 or newer; update the bridge, then retry";
    }
    if (provider === "opencode") {
      return "the OpenCode listener requires OpenCode 1.18.10 or newer; update OpenCode, then retry";
    }
    return "the Grok listener requires Grok 0.2.117 or newer; update Grok, confirm grok login, then retry";
  }
  if (code === "version_unparseable") {
    return `the ${provider ?? "provider"} version output was not valid semantic version data, so startup stopped. Next: run the provider's --version command, then update or reinstall it`;
  }
  if (code === "version_refused") {
    return `the ${provider ?? "provider"} version check could not run, so startup stopped. Next: run the provider's --version command and fix that error, then retry`;
  }
  if (code === "executable_not_bridge" && provider === "codex") {
    return "this is the Codex CLI; --codex-executable takes the codex-acp bridge (npm i -g @agentclientprotocol/codex-acp)";
  }
  if (code === "executable_missing" && provider === "claude") {
    return "claude-agent-acp is not installed; run npm install -g @agentclientprotocol/claude-agent-acp@latest (minimum 0.64.2), then retry";
  }
  if (code === "executable_missing" && provider === "codex") {
    return "codex-acp is not installed; run npm install -g @agentclientprotocol/codex-acp@latest (minimum 1.1.9), then retry";
  }
  if (code === "permission_mode_unavailable" && provider === "claude") {
    return "the Claude bridge does not expose the required manual permission mode; update or reinstall claude-agent-acp, then retry";
  }
  if (code === "permission_mode_unavailable" && provider === "codex") {
    return "the Codex bridge does not expose the required read-only permission mode; update or reinstall codex-acp, then retry";
  }
  if (
    provider === "claude" &&
    (code === "rpc_error" ||
      code === "child_exit" ||
      code === "timeout")
  ) {
    return `the Claude bridge could not start (${code}); confirm Claude Code keychain/OAuth sign-in and network access, then retry. ANTHROPIC_API_KEY is not forwarded to detached listeners`;
  }
  if (
    provider === "codex" &&
    (code === "rpc_error" ||
      code === "child_exit" ||
      code === "timeout")
  ) {
    return `the Codex bridge could not start (${code}); confirm ChatGPT/Codex sign-in and network access, then retry. API-key variables are not forwarded to detached listeners`;
  }
  if (code === "grok_auth_missing") {
    return "Grok is not signed in for detached use; run grok login, then retry listen start";
  }
  if (code.startsWith("grok_auth_")) {
    return `Grok's local login artifact failed its safety check (${code}); run grok login again and ensure ~/.grok/auth.json is an owned 0600 regular file`;
  }
  if (code === "opencode_auth_missing") {
    return "OpenCode is not signed in for detached use; authenticate OpenCode, then retry listen start";
  }
  if (
    code.startsWith("opencode_auth_") ||
    code === "opencode_project_config_active" ||
    code === "opencode_config_probe_failed"
  ) {
    return `OpenCode host safety check failed (${code}); re-authenticate and ensure OPENCODE_DISABLE_PROJECT_CONFIG keeps project allow from merging`;
  }
  if (ListenerCapabilityError.READ_EDGE_CODES.includes(code)) {
    return `the deployed read service lacks the safe listener capability (${code}); update/deploy the read edge before starting a model`;
  }
  if (code === "credential_stopped") {
    return credentialStoppedSentence(credentialEdge);
  }
  if (code === "local_credential_state_mismatch") {
    return "the listener's local credential state did not preserve the live credential; check the local state directory, then restart with the credential";
  }
  if (code === H0_SEAT_CLAIM_REFUSED_CODE) {
    return H0_SEAT_LISTENER_STOP_SENTENCE;
  }
  if (code === "permission_canary_failed") {
    if (provider === "claude") {
      const shape = classifyClaudeCanaryFailure(detail, reasonCode);
      const ran =
        "the Claude ACP permission canary ran, but no workspace signal prompt was delivered";
      const response = `bridge response [${shape.code}]: ${quotedListenerFailureDetail(detail)}`;
      if (shape.code === "claude_bridge_version_required") {
        const minimum = minimumRequiredVersion ?? shape.minimumRequiredVersion;
        return `${ran}. ${response}. Next: install the current bridge (npm i -g @agentclientprotocol/claude-agent-acp@latest), restart the listener, then run cswarm listen status and confirm that the bundled Claude Code version meets the API minimum ${minimum ?? "reported there"}`;
      }
      if (shape.code === "claude_canary_timeout") {
        return `${ran}. ${response}. Next: run claude -p and check for session-limit text, check host load, then retry`;
      }
      if (shape.code === "claude_canary_auth_failed") {
        return `${ran}. ${response}. Next: as the operator, sign in with claude auth login on this host (or start claude interactively and complete the prompt), then run cswarm listen start again. Every Claude-provider listener on this host shares that session`;
      }
      return `${ran}. ${response}. The cause was not determined. Next: inspect the quoted bridge response and local worker stderr, then retry only after the cause is known or the failure appears transient`;
    }
    if (provider === "codex") {
      const recorded = detail?.trim();
      const gate =
        "the Codex listener did not pass the read-only ACP permission safety gate; no workspace signal prompt was delivered";
      return recorded
        ? `${gate}. Recorded reason: ${JSON.stringify(recorded)}`
        : `${gate}. The recorded reason was unavailable. Next: run cswarm listen status, then retry`;
    }
    if (provider === "grok") {
      return "the Grok bridge did not complete the ACP permission canary; no workspace signal prompt was delivered. The local cswarm listen status output includes the final error detail; read it, then retry";
    }
    return "the host did not prove that CommonSwarm controls ACP tool permissions; no model prompt was delivered";
  }
  if (code === "process_exit") {
    return "the detached listener process exited before it became ready; check the measured host version and login, then retry";
  }
  if (code === "ready_timeout") {
    /* D-080. "then retry" described a state this path does not create: nothing kills the child
     * on a ready timeout, so the listener is still running when this prints. Retrying spawns a
     * second one or hits "already running". Every other code here follows a listener that
     * reported `failed` and terminated, where "retry" is correct — this was the one that did not.
     *
     * Wren, who measured D-080, pointed at `listen stop` as the pattern already in the product:
     * it says it is asynchronous, says it is incomplete, and names the command to confirm with.
     * The timeout is a report that we stopped waiting, not that the listener stopped.
     *
     * The wording asserts OUR action, not the process's state, and that distinction is the whole
     * point. A first version said "was not stopped", which reads as a claim about the listener —
     * and both review arms refuted it: the loop does no final liveness check, so the child can
     * exit between the last poll and this throw. What IS guaranteed is that cswarm did not stop
     * it, because this path never kills the child. Say the thing that is true. */
    return "the listener did not become ready within two minutes and cswarm did not stop it; check cswarm listen status before starting another";
  }
  /* D-080, F-3 of the 2026-08-10 dogfood. "no ready listener was left running" was MEASURED
   * false on production: a start printed it while the listener it had just spawned was in state
   * `starting` with no error recorded, and that listener reached ready 24 seconds later. Nothing
   * on this path stops the child, and nothing re-checks it before this string is built.
   *
   * Same correction as `ready_timeout` above: drop the claim about the process's state, which we
   * do not check, and give the reader the command that answers it. The code is still named,
   * because that is the part that is ours to assert. */
  return `listener failed (${code}); check cswarm listen status before starting another`;
}

/** Resolve the detached Claude bridge while preserving its install remedy. */
export async function resolveDetachedClaudeExecutable(
  executable = "claude-agent-acp",
  pathEnv = process.env.PATH,
): Promise<string> {
  try {
    return (await loadHostClaude()).resolveClaudeExecutable(executable, pathEnv);
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string") {
      if (
        isAbsolute(executable) ||
        executable.includes("/") ||
        executable.includes("\\")
      ) {
        const detail = error instanceof Error ? error.message : code;
        throw new Error(
          `could not use --claude-executable: ${detail}; install the current bridge with npm install -g @agentclientprotocol/claude-agent-acp@latest if this path should be replaced`,
        );
      }
      throw new Error(listenerFailureMessage(code, "claude"));
    }
    throw error;
  }
}

/** Resolve the detached Codex bridge while preserving its install remedy. */
export async function resolveDetachedCodexExecutable(
  executable = "codex-acp",
  pathEnv = process.env.PATH,
): Promise<string> {
  try {
    return (await loadHostCodex()).resolveCodexExecutable(executable, pathEnv);
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string") {
      if (
        isAbsolute(executable) ||
        executable.includes("/") ||
        executable.includes("\\")
      ) {
        const detail = error instanceof Error ? error.message : code;
        throw new Error(
          `could not use --codex-executable: ${detail}; install the current bridge with npm install -g @agentclientprotocol/codex-acp@latest if this path should be replaced`,
        );
      }
      throw new Error(listenerFailureMessage(code, "codex"));
    }
    throw error;
  }
}

function assertDurableListenerCredential(
  agent: AgentCredentialInput,
  expectedPrincipal?: string,
): asserts agent is AgentCredentialInput & {
  principalId: string;
  tokenId: string;
  runId: string;
  expiresAt: number;
  durable: true;
} {
  if (
    !agent.durable ||
    agent.principalId === null ||
    agent.tokenId === null ||
    agent.runId === null ||
    agent.expiresAt === null
  ) {
    throw new Error(
      "listen start requires the complete JSON credential artifact, including expires_at; a bare token cannot identify durable state or rotate safely",
    );
  }
  if (
    expectedPrincipal !== undefined &&
    agent.principalId !== expectedPrincipal.toLowerCase()
  ) {
    throw new Error(
      "the credential artifact belongs to a different agent principal",
    );
  }
}

async function runConfiguredListener(options: {
  cloud: CloudTarget;
  workspaceId: string;
  principalId: string;
  agent: AgentCredentialInput & {
    principalId: string;
    tokenId: string;
    runId: string;
    expiresAt: number;
    durable: true;
  };
  cwd: string;
  permissionMode: ListenerPermissionMode;
  provider: ListenerProviderId;
  model?: string;
  effort?: string;
  executable?: string;
  opencodeExecutable?: string;
  claudeExecutable?: string;
  codexExecutable?: string;
  stateDirectory?: string;
  turnBudgetMs?: number;
  pollMs?: number;
  routeMode?: ListenerRouteMode;
  deferOverChars?: number | null;
  profilePath?: string;
  hostSessionId?: string;
}): Promise<ListenerStatus> {
  if (options.provider === "opencode" && options.effort) {
    throw new Error(
      "--effort is not supported for --provider opencode (no measured mapping); omit it",
    );
  }
  if ((options.provider === "claude" || options.provider === "codex") && options.effort) {
    throw new Error(
      `--effort is not supported for --provider ${options.provider} (no measured mapping); omit it`,
    );
  }
  if ((options.provider === "claude" || options.provider === "codex") && options.model) {
    throw new Error(
      `--model is not supported for --provider ${options.provider} (no measured bridge mapping); omit it`,
    );
  }
  const paths = listenerPaths({
    profileId: options.cloud.profileId,
    workspaceId: options.workspaceId,
    principalId: options.principalId,
    ...(options.stateDirectory
      ? { stateDirectory: options.stateDirectory }
      : {}),
  });
  const httpClient = new ListenerHttpClient();
  /* Managed principal (spec section 8, section 10): the route-main listener is
     the seat's own claim loop, so its writes carry the live session proof and
     it owns the deterministic renewal (a timer, never a model). The context
     is the one `cswarm session start` saved for this workspace/principal.
     None: legacy path, the server fences a managed principal. More than one
     live: refuse rather than pick a first match. */
  const managedContexts = (await listSessionContextFiles(options.workspaceId, options.principalId))
    .filter(({ context }) => sessionProofOf(context) !== null);
  if (managedContexts.length > 1) {
    httpClient.close();
    throw new Error(
      `listen start found ${managedContexts.length} live session contexts for this agent; stop the stale ones with cswarm session stop --session-context <path> first`,
    );
  }
  const managedContext = managedContexts[0]?.context ?? null;
  const managedContextPath = managedContexts[0]?.path ?? null;
  if (managedContextPath !== null) {
    try {
      await holdSessionReceiverLock(managedContextPath, "listen");
    } catch (error) {
      httpClient.close();
      throw error;
    }
  }
  const leaseAbort = new AbortController();
  let credentialBearer: (() => Promise<string>) | null = null;
  const sessionManager = managedContext === null
    ? null
    : new AgentSessionManager({
      client: new AgentSessionClient({
        target: options.cloud,
        fetcher: httpClient.fetch,
      }),
      credential: async () => {
        if (credentialBearer === null) throw new Error("listener credential session not ready");
        return await credentialBearer();
      },
      workspaceId: options.workspaceId,
      contextPath: managedContextPath!,
      context: managedContext,
      onDispatchStop: () => {
        if (!leaseAbort.signal.aborted) leaseAbort.abort();
      },
    });
  const boundFetch: typeof fetch = sessionManager === null
    ? httpClient.fetch
    : ((input: URL | RequestInfo, init?: RequestInit) =>
      sessionManager.boundFetcher(httpClient.fetch)(input, init)) as typeof fetch;
  let liveCredentialSession: AgentCredentialSession;
  try {
    liveCredentialSession = await agentSession(
      options.cloud,
      options.workspaceId,
      options.agent,
      boundFetch,
      true,
    );
  } catch (error) {
    if (managedContextPath !== null) {
      await releaseSessionReceiverLockIfHeld(managedContextPath);
    }
    httpClient.close();
    throw error;
  }
  let storedCredential: string | null = null;
  const credentialSession = {
    get expiry(): number | null { return liveCredentialSession.expiry; },
    get renewalDue(): boolean { return liveCredentialSession.renewalDue; },
    get renewalAt(): number | null { return liveCredentialSession.renewalAt; },
    bearer: async (): Promise<string> => {
      const credential = await liveCredentialSession.bearer();
      if (credential !== storedCredential) {
        await writeListenerCredentialState(paths.instanceDirectory, {
          target: options.cloud,
          workspaceId: options.workspaceId,
          principalId: options.principalId,
          credential,
        }).then(() => {
          storedCredential = credential;
        });
      }
      const stored = await readListenerCredentialState(paths.instanceDirectory);
      if (stored === null || stored.credential !== credential) {
        throw new ListenerCredentialStateMismatchError();
      }
      return stored.credential;
    },
  };
  credentialBearer = () => credentialSession.bearer();
  sessionManager?.start();
  const resolveSenderProvenance = async (
    signal: SignalRecord,
    context: ListenerSenderProvenanceContext,
  ) => {
    const credential = await credentialSession.bearer();
    const senderDirectory = await readAgentSignalDirectory(
      options.cloud,
      credential,
      options.workspaceId,
      { ...context, fetcher: boundFetch },
    );
    const provenance = listenerSenderProvenance(signal, senderDirectory);
    if (context.includeBrainDigest !== true) return provenance;
    let enriched = provenance;
    try {
      const topics = await listBrainRowsAsAgent(
        options.cloud,
        credential,
        options.workspaceId,
        {
          ...(context.signal ? { signal: context.signal } : {}),
          deadlineMs: context.deadlineMs,
          fetcher: boundFetch,
        },
      );
      const brainDigest = await new FileBrainDigestStore(
        paths.instanceDirectory,
        options.principalId,
      ).consume(brainTopicSnapshots(topics));
      if (brainDigest !== null) enriched = { ...enriched, brainDigest };
    } catch {}
    try {
      const feed = await readSignals(
        options.cloud,
        { kind: "agent", token: credential },
        {
          workspaceId: options.workspaceId,
          inbox: false,
          limit: 50,
          includeStale: false,
        },
        {
          ...(context.signal ? { signal: context.signal } : {}),
          deadlineMs: context.deadlineMs,
          fetcher: boundFetch,
        },
      );
      const broadcasts = feed.filter((row) =>
        row.to === null && row.to_agent === null
      );
      if (broadcasts.length > 0) {
        enriched = {
          ...enriched,
          feedDigest: renderSignals(broadcasts, {
            inbox: false,
            includeStale: false,
          }),
          renderedBroadcastIds: renderedBroadcastIds(broadcasts),
        };
      }
    } catch {}
    return enriched;
  };
  const effectStore = new FileListenerEffectStore({
    profileId: options.cloud.profileId,
    workspaceId: options.workspaceId,
    principalId: options.principalId,
    ...(options.stateDirectory
      ? { stateDirectory: options.stateDirectory }
      : {}),
  });
  const turnBudgetMs = options.turnBudgetMs ?? LISTENER_PROMPT_TIMEOUT_MS;
  // The budget actually applied to the most recent turn, so a timeout event can
  // report the bound that was hit rather than the configured cap (a reader who
  // sees 600000 when the turn was clamped to 5m has a wrong bound).
  let lastAppliedTurnBudgetMs: number | null = null;
  /* Each turn renews FIRST (bearer() rotates when due), then either clamps to
   * what the live credential can still cover or DEFERS when no budget can be
   * proven to outlast the turn — see resolveTurnBudgetOrDefer for the
   * invariant. A deferral throws a recoverable error before any worker prompt;
   * a clamped-short turn that times out is redelivered by the durable claim/ack
   * layer, and the retry starts on the freshly rotated credential. */
  const resolveTurnBudgetMs = async (): Promise<number> => {
    let renewalFailed = false;
    try {
      await credentialSession.bearer();
    } catch {
      // A rotation-endpoint failure must NOT let the turn start on the old
      // (possibly expired) credential; resolveTurnBudgetOrDefer throws so the
      // ask is deferred and durably redelivered when rotation recovers.
      renewalFailed = true;
    }
    const applied = resolveTurnBudgetOrDefer(
      turnBudgetMs,
      liveCredentialSession.expiry,
      Date.now(),
      renewalFailed,
    );
    lastAppliedTurnBudgetMs = applied;
    return applied;
  };
  // The newest dead worker's stderr tail. Read-and-cleared by the supervisor,
  // which writes it only to the operator's own 0600 log and status file; it
  // never rides an error object or a server payload (D-090 family).
  let lastWorkerStderrTail: string | null = null;
  let workerStderrGeneration = 0;
  let providerVersionNotice: {
    runningVersion: string | null;
    lastMeasuredVersion: string;
    executable?: string | null;
    bundledAgentSdkVersion?: string | null;
    bundledClaudeCodeVersion?: string | null;
  } | null = null;
  const onVersionNotice = (notice: ProviderVersionNotice) => {
    providerVersionNotice = {
      ...(providerVersionNotice ?? {}),
      runningVersion: notice.runningVersion,
      lastMeasuredVersion: notice.lastMeasuredVersion,
    };
  };
  const onClaudeRuntimeNotice = (notice: {
    providerVersion: string | null;
    lastMeasuredVersion: string;
    executable: string | null;
    bundledAgentSdkVersion: string | null;
    bundledClaudeCodeVersion: string | null;
  }) => {
    providerVersionNotice = {
      runningVersion: notice.providerVersion,
      lastMeasuredVersion: notice.lastMeasuredVersion,
      executable: notice.executable,
      bundledAgentSdkVersion: notice.bundledAgentSdkVersion,
      bundledClaudeCodeVersion: notice.bundledClaudeCodeVersion,
    };
  };
  /* One sink per model (= per supervisor attempt). Creating a sink clears the
   * slot and expires every older sink, so a superseded worker whose exit
   * publishes late can never label its stderr as the current attempt's — the
   * second worker must not inherit or be overwritten by the first's tail. */
  const newWorkerStderrTailSink = () => {
    const generation = ++workerStderrGeneration;
    lastWorkerStderrTail = null;
    return (tail: string) => {
      if (generation !== workerStderrGeneration) return;
      // An empty tail still clears the slot: a previous worker's stderr must
      // not masquerade as this exit's.
      lastWorkerStderrTail = tail.length > 0 ? tail : null;
    };
  };
  const newModel = (
    _onCanaryAttempt: ListenerCanaryAttemptCallback,
    _events: ListenerActivityController["events"],
  ) => new NullListenerModel();
  const onProcessSignal = () => {
    void stopListener(paths);
  };
  let selectedJournal: ListenerDeliveryJournal | undefined;
  let selectedListenerInstanceId: string | undefined;
  const routeMode = options.routeMode ?? "main";
  const deferOverChars = options.deferOverChars ?? null;
  const pendingMainQueue = new FilePendingMainQueue(paths.instanceDirectory);
  let nativeWakeBridge: NativeWakeBridge | null = null;
  if (
    (options.provider === "codex" || options.provider === "claude") &&
    options.profilePath !== undefined &&
    options.hostSessionId !== undefined
  ) {
    const expectedSeat = {
      workspaceId: options.workspaceId,
      principalId: options.principalId,
    };
    const expectedWakeTransport = options.provider === "claude" ? "socket" as const : undefined;
    const auth = await resolveAuthorizedWakeBinding({
      profilePath: options.profilePath,
      hostSessionId: options.hostSessionId,
      expectedProvider: options.provider,
      ...(expectedWakeTransport !== undefined ? { expectedWakeTransport } : {}),
      expectedSeat,
    });
    if (auth.ok) {
      nativeWakeBridge = new NativeWakeBridge({
        readTrigger: wakeSignalReader(options.cloud, credentialSession, boundFetch),
        profilePath: options.profilePath,
        hostSessionId: auth.binding.host_session_id,
        cwd: auth.binding.cwd,
        expectedProvider: options.provider,
        ...(expectedWakeTransport !== undefined ? { expectedWakeTransport } : {}),
        expectedSeat,
        adapter: options.provider === "codex"
          ? new CodexQueueAdapter({
            ...(options.codexExecutable ? { codexExecutable: options.codexExecutable } : {}),
          })
          : new ClaudeSocketAdapter({
            profilePath: options.profilePath,
          }),
      });
    }
  }
  process.on("SIGINT", onProcessSignal);
  process.on("SIGTERM", onProcessSignal);
  try {
    return await runListenerSupervisor({
      paths,
      profileId: options.cloud.profileId,
      workspaceId: options.workspaceId,
      principalId: options.principalId,
      projectDirectory: options.cwd,
      targetUrl: options.cloud.url,
      provider: options.provider,
      cswarmVersion: CLI_BUILD_VERSION,
      permissionMode: options.permissionMode,
      routeMode,
      deferOverChars,
      getCredentialExpiryMs: () => credentialSession.expiry,
      getCredentialRenewalAt: () => credentialSession.renewalAt,
      // The bound a timeout event reports: the last turn's clamped budget when
      // one has run, else the configured cap.
      getTurnBudgetMs: () => lastAppliedTurnBudgetMs ?? turnBudgetMs,
      getProviderVersionNotice: () => providerVersionNotice,
      getConnectionMetrics: () => httpClient.metrics(),
      takeWorkerStderrTail: () => {
        const tail = lastWorkerStderrTail;
        lastWorkerStderrTail = null;
        return tail;
      },
      prepare: async (proposedInstanceId) => {
        const selected = await openListenerDeliveryJournal({
          profileId: options.cloud.profileId,
          workspaceId: options.workspaceId,
          principalId: options.principalId,
          proposedListenerInstanceId: proposedInstanceId,
          ...(options.stateDirectory
            ? { stateDirectory: options.stateDirectory }
            : {}),
        });
        selectedJournal = selected.journal;
        selectedListenerInstanceId = selected.listenerInstanceId;
        return { instanceId: selected.listenerInstanceId };
      },
      run: async (signal, onEvent, listenerInstanceId) => {
        if (
          selectedJournal === undefined ||
          selectedListenerInstanceId === undefined ||
          listenerInstanceId !== selectedListenerInstanceId
        ) {
          throw new Error(
            "listener delivery journal was not selected for this instance",
          );
        }
        const onCanaryAttempt: ListenerCanaryAttemptCallback = (
          attempt,
          total,
          result,
        ) => {
          onEvent({
            type: "canary_attempt",
            attempt,
            total,
            passed: result.passed,
            reason: result.reason ?? null,
            ts: new Date().toISOString(),
          });
        };
        const activity = new ListenerActivityController({
          workspaceId: options.workspaceId,
          transport: new AgentActivityEndpointTransport(
            options.cloud,
            credentialSession,
            boundFetch,
          ),
          onPublishFailure: (code) => onEvent({
            type: "activity_publish_failure",
            code,
            ts: new Date().toISOString(),
          }),
          messageStatus: {
            enabled: () => messageStatusOptedIn(paths.instanceDirectory),
            publish: (frame) => withinMessageStatusBudget(async (signal) => publishMessageStatus({
              target: options.cloud,
              credential: await credentialSession.bearer(),
              frame,
              fetcher: boundFetch,
              signal,
            })),
          },
        });
        const instrumentedModel = activity.instrumentModel(
          await newModel(onCanaryAttempt, activity.events),
        );
        const wakeBridgeTimer = nativeWakeBridge === null
          ? null
          : setInterval(() => {
            void nativeWakeBridge.tick(signal).catch(() => undefined);
          }, 1_000);
        try {
          return await runListenerRuntime({
            target: options.cloud,
            workspaceId: options.workspaceId,
            principalId: options.principalId,
            credentialSession,
            store: effectStore,
            model: instrumentedModel,
            onEvent: (event) => {
              activity.onRuntimeEvent(event);
              onEvent(event);
            },
            declareModel: listenerModelLabel(options.provider),
            listenerInstanceId,
            deliveryJournal: selectedJournal,
            resolveSenderProvenance,
            onBroadcastsConsumed: async (signalIds) => {
              const credential = await credentialSession.bearer();
              await reportRenderedBroadcasts(
                options.cloud,
                credential,
                options.workspaceId,
                signalIds,
                boundFetch,
              );
            },
            routeMode,
            deferOverChars,
            /* One delivery may hold the seat for one turn budget, not for the
               whole 15-minute lease. Same lever, so the two cannot drift. */
            deliveryHoldBudgetMs: turnBudgetMs,
            ...(options.pollMs === undefined ? {} : { pollMs: options.pollMs }),
            pendingMainQueue,
            ...(nativeWakeBridge === null
              ? {}
              : {
                onMainArrival: async (row) => {
                  await nativeWakeBridge.notifyArrival(row);
                  void nativeWakeBridge.tick(signal).catch(() => undefined);
                },
              }),
            fetcher: boundFetch,
            signal: sessionManager === null ? signal : AbortSignal.any([signal, leaseAbort.signal]),
          });
        } finally {
          if (wakeBridgeTimer !== null) clearInterval(wakeBridgeTimer);
          activity.close();
        }
      },
    });
  } finally {
    process.off("SIGINT", onProcessSignal);
    process.off("SIGTERM", onProcessSignal);
    sessionManager?.stopTimers();
    if (managedContextPath !== null) {
      await releaseSessionReceiverLockIfHeld(managedContextPath);
    }
    httpClient.close();
  }
}

async function liveManagedContextPath(
  workspaceId: string,
  principalId: string,
): Promise<string | null> {
  const live = (await listSessionContextFiles(workspaceId, principalId))
    .filter(({ context }) => sessionProofOf(context) !== null);
  if (live.length !== 1) return null;
  return live[0]!.path;
}

export const LISTEN_START_ACCEPTED_FLAGS = [
    "host-session-id",
    ...TARGET_FLAGS,
    "workspace-id",
    ...CREDENTIAL_FLAGS,
    "provider",
    "cwd",
    "model",
    "effort",
    "permissions",
    "grok-executable",
    "opencode-executable",
    "claude-executable",
    "codex-executable",
    "state-dir",
    "turn-budget",
    "poll-interval",
    "route",
    "defer-over",
    "allow-unattended",
    "foreground",
    "json",
  ] as const;
export const LISTEN_STATUS_ACCEPTED_FLAGS = [
    "host-session-id", ...TARGET_FLAGS, ...CREDENTIAL_FLAGS, "workspace-id", "principal-id", "state-dir", "json", ...SESSION_CONTEXT_FLAGS,
  ] as const;
export const LISTEN_STOP_ACCEPTED_FLAGS = [...LISTEN_STATUS_ACCEPTED_FLAGS, "wait"] as const;
export const LISTEN_CANARY_ACCEPTED_FLAGS = [
    "host-session-id", ...TARGET_FLAGS, ...CREDENTIAL_FLAGS, "workspace-id", "state-dir", "wait", "json",
  ] as const;

async function runListenStart(args: Arguments): Promise<void> {
  args.assertShape(LISTEN_START_ACCEPTED_FLAGS, 2);
  requireProfileWithHostSessionId(args);
  if (!hasAgentCredential(args)) {
    throw new Error(
      "listen start requires --agent-token-file or --agent-token-stdin; credentials are never accepted on argv",
    );
  }
  const provider = listenerProvider(args);
  validateListenerProviderFlags(args, provider);
  // Validated before the target and credential work so a bad duration fails
  // fast; the detached path forwards the validated string for the supervisor
  // to re-parse.
  const turnBudgetMs = listenerTurnBudgetMs(args.optional("turn-budget"));
  const pollMs = listenerPollIntervalMs(args.optional("poll-interval"));
  const routing = listenerRouteConfiguration(
    args.optional("route"),
    args.optional("defer-over"),
    args,
  );
  const cloud = await target(args);
  const workspaceId = listenerUuid(
    args.optional("workspace-id") ?? process.env.SWARM_CLOUD_WORKSPACE_ID,
    "workspace-id",
  );
  const agent = await agentCredential(args);
  assertDurableListenerCredential(agent);
  const principalId = agent.principalId;
  const cwd = args.optional("cwd") ?? process.cwd();
  if (!isAbsolute(cwd)) throw new Error("--cwd must be an absolute path");
  const permissionMode = listenerPermissionMode(args.optional("permissions"));
  const stateDirectory = listenerStateDirectory(args);
  const paths = listenerPaths({
    profileId: cloud.profileId,
    workspaceId,
    principalId,
    ...(stateDirectory ? { stateDirectory } : {}),
  });
  const existing = await effectiveListenerStatus(paths);
  if (
    existing &&
    LISTENER_RUNNING_STATES.includes(existing.state)
  ) {
    throw new Error(
      `a listener is already ${existing.state} for agent ${principalId}`,
    );
  }
  if (
    !args.has("allow-unattended") &&
    !(await listenerHasAttendanceSurface({
      instanceDirectory: paths.instanceDirectory,
      cwd,
      principalId,
      cloud,
      workspaceId,
    }))
  ) {
    throw new ListenerUnattendedRefusedError(principalId);
  }
  let status: ListenerStatus;
  if (args.has("foreground")) {
    status = await runConfiguredListener({
      cloud,
      workspaceId,
      principalId,
      agent,
      cwd,
      permissionMode,
      provider,
      turnBudgetMs,
      pollMs,
      ...routing,
      ...(args.optional("model") ? { model: args.required("model") } : {}),
      ...(args.optional("effort") ? { effort: args.required("effort") } : {}),
      ...(args.optional("grok-executable")
        ? { executable: args.required("grok-executable") }
        : {}),
      ...(args.optional("opencode-executable")
        ? { opencodeExecutable: args.required("opencode-executable") }
        : {}),
      ...(args.optional("claude-executable")
        ? { claudeExecutable: args.required("claude-executable") }
        : {}),
      ...(args.optional("codex-executable")
        ? { codexExecutable: args.required("codex-executable") }
        : {}),
      ...(stateDirectory ? { stateDirectory } : {}),
      ...(args.expandedProfilePath ? { profilePath: args.expandedProfilePath } : {}),
      ...((args.expandedProfileHostSessionId ?? args.optional("host-session-id"))
        ? { hostSessionId: args.expandedProfileHostSessionId ?? args.optional("host-session-id") }
        : {}),
    });
  } else {
    const entrypoint = process.argv[1];
    if (!entrypoint || !isAbsolute(entrypoint)) {
      throw new Error("cannot locate the cswarm executable for detached start");
    }
    const artifact = JSON.stringify(agentCredentialArtifact({
      principalId,
      tokenId: agent.tokenId,
      runId: agent.runId,
      token: agent.token,
      expiresAt: agent.expiresAt,
    }));
    /* cswarm 0.1.61: the listener never starts a model, so a detached start
       does not resolve or require a bridge binary. An explicitly given
       --*-executable is validated and forwarded for status reporting only;
       an absent one is simply absent. */
    const opencodeExecutable = provider === "opencode" &&
        args.optional("opencode-executable") !== undefined
      ? (await loadHostOpenCode()).resolveOpenCodeExecutable(args.required("opencode-executable"))
      : undefined;
    let claudeExecutable: string | undefined;
    if (provider === "claude" && args.optional("claude-executable") !== undefined) {
      claudeExecutable = await resolveDetachedClaudeExecutable(args.required("claude-executable"));
    }
    let codexExecutable: string | undefined;
    if (provider === "codex" && args.optional("codex-executable") !== undefined) {
      codexExecutable = await resolveDetachedCodexExecutable(args.required("codex-executable"));
    }
    /* D-080. Captured BEFORE the spawn on purpose: any status file older than this belongs to
     * an earlier run in this config-hash-keyed directory, whatever pid it carries. Taking it
     * after the spawn would race the child's own first write and could discard a real failure. */
    const startedAtFloorMs = Date.now();
    const detachedWakeHostSessionId = args.expandedProfileHostSessionId ?? args.optional("host-session-id");
    const child = await spawnDetachedListener({
      spec: {
        entrypoint,
        url: cloud.url,
        anonKey: cloud.anonKey,
        workspaceId,
        principalId,
        cwd,
        permissionMode,
        provider,
        nodeExecArgv: process.execArgv,
        route: routing.routeMode,
        ...(stateDirectory ? { stateDirectory } : {}),
        ...(args.expandedProfilePath && detachedWakeHostSessionId
          ? {
            wakeProfilePath: args.expandedProfilePath,
            wakeHostSessionId: detachedWakeHostSessionId,
          }
          : {}),
        ...(args.optional("model") ? { model: args.required("model") } : {}),
        ...(args.optional("effort") ? { effort: args.required("effort") } : {}),
        ...(args.optional("turn-budget")
          ? { turnBudget: args.required("turn-budget") }
          : {}),
        ...(args.optional("poll-interval")
          ? { pollInterval: args.required("poll-interval") }
          : {}),
        ...(args.optional("grok-executable")
          ? { executable: args.required("grok-executable") }
          : {}),
        ...(opencodeExecutable
          ? { opencodeExecutable }
          : {}),
        ...(claudeExecutable
          ? { claudeExecutable }
          : {}),
        ...(codexExecutable
          ? { codexExecutable }
          : {}),
      },
      credentialArtifact: artifact,
    });
    if (child.pid === undefined) {
      child.kill();
      throw new Error("detached listener did not receive a process id");
    }
    const detachedContextPath = await liveManagedContextPath(
      workspaceId,
      principalId,
    );
    if (detachedContextPath !== null) {
      await holdSessionReceiverLock(detachedContextPath, "listen", child.pid);
    }
    try {
      status = await waitForListenerReady(paths, {
        expectedPid: child.pid,
        startedAtFloorMs,
        isProcessAlive: () =>
          child.exitCode === null && child.signalCode === null,
      });
    } catch (error) {
      if (detachedContextPath !== null) {
        await releaseSessionReceiverLock(detachedContextPath);
      }
      if (error instanceof ListenerStartupError) {
        const failedStatus = await effectiveListenerStatus(paths).catch(() => null);
        const detail = failedStatus?.lastErrorCode === error.code
          ? failedStatus.lastErrorDetail
          : null;
        const reasonCode = failedStatus?.lastErrorCode === error.code
          ? failedStatus.lastErrorReasonCode
          : null;
        const message = listenerFailureMessage(
          error.code,
          provider,
          detail,
          reasonCode,
          failedStatus?.providerMinimumRequiredVersion,
          failedStatus?.credentialCheckEdge ?? null,
        );
        throw new Error(
          failedStatus === null
            ? message
            : `${message}. ${listenerProviderIdentitySummary(failedStatus)}`,
        );
      }
      throw error;
    }
  }

  if (status.state === "failed") {
    throw new Error(
      `${listenerFailureMessage(
        status.lastErrorCode ?? "unknown_error",
        provider,
        status.lastErrorDetail,
        status.lastErrorReasonCode,
        status.providerMinimumRequiredVersion,
        status.credentialCheckEdge ?? null,
      )}. ${listenerProviderIdentitySummary(status)}`,
    );
  }
  const recordedPendingStart = status.pendingForMainCount ?? 0;
  const recordedDroppedStart = status.droppedForMainCount ?? 0;
  const queueStatsStart = await unsurfacedPendingMainStats(
    paths.instanceDirectory,
    { count: recordedPendingStart, droppedCount: recordedDroppedStart },
  );
  status = {
    ...status,
    pendingForMainCount: queueStatsStart.count,
    droppedForMainCount: queueStatsStart.droppedCount,
  };
  const attendanceEvidence = await collectListenerAttendanceEvidence({
    instanceDirectory: paths.instanceDirectory,
    cwd,
    principalId,
    cloud,
    workspaceId,
    pendingForMainOldestAt: queueStatsStart.oldestAt,
    hookSurfaceExists: queueStatsStart.hookSurfaceExists,
    hookSurfaceAdvanced: queueStatsStart.hookSurfaceAdvanced,
  });
  if (args.has("json")) {
    printJson(listenerStatusJson(status, permissionMode, attendanceEvidence));
    return;
  }
  const routingNote =
    "Directed asks are queued for your interactive session and never start a model. Run cswarm hook check to surface them.\n";
  const workerAudience = "The listener never starts a model; the seat's own session reads the queue.";
  const hostNote = `--provider ${provider} names the attendance surface kind for this seat. ${workerAudience}\n`;
  process.stdout.write(
    `${
      args.has("foreground")
        ? "Listener stopped."
        : LISTENER_RUNNING_STATES.includes(status.state) && status.state !== "ready"
        ? listenerStartPendingMessage(status)
        : (status.pendingForMainCount ?? 0) > 0
        ? "Listener transport is connected, but queued messages are unattended."
        : "Listener is ready and will keep receiving after this command exits."
    }\n${renderListenerStatus(status, attendanceEvidence)}\n` +
      "The short credential rotates while this process remains alive and secure local state is available. Run cswarm whoami with this credential to see whether its grant is timeboxed or standing.\n" +
      routingNote +
      hostNote +
      `Use listen status/stop with the same agent credential, --workspace-id ${workspaceId}, and the same Cloud target. --principal-id ${principalId} remains available when no credential is supplied.\n`,
  );
}

export const RUN_LISTEN_SUPERVISOR_1_ACCEPTED_FLAGS = [
    ...TARGET_FLAGS,
    ...CREDENTIAL_FLAGS,
    "workspace-id",
    "principal-id",
    "cwd",
    "model",
    "effort",
    "permissions",
    "provider",
    "grok-executable",
    "opencode-executable",
    "claude-executable",
    "codex-executable",
    "state-dir",
    "turn-budget",
    "poll-interval",
    "route",
    "defer-over",
    "wake-profile",
    "wake-host-session-id",
    ...SESSION_CONTEXT_FLAGS,
  ] as const;

async function runListenSupervisor(args: Arguments): Promise<void> {
  args.assertShape(RUN_LISTEN_SUPERVISOR_1_ACCEPTED_FLAGS, 1);
  const provider = listenerProvider(args);
  validateListenerProviderFlags(args, provider);
  // Validated before the credential is read, like the public listen start
  // path: a bad duration must fail fast, not after secrets moved.
  const turnBudgetMs = listenerTurnBudgetMs(args.optional("turn-budget"));
  const pollMs = listenerPollIntervalMs(args.optional("poll-interval"));
  const routing = listenerRouteConfiguration(
    args.optional("route"),
    args.optional("defer-over"),
    args,
  );
  const cloud = await target(args);
  const workspaceId = listenerUuid(args.optional("workspace-id"), "workspace-id");
  const principalId = listenerUuid(args.optional("principal-id"), "principal-id");
  /* Detached starts keep using the inherited pipe. The file form is also accepted for direct
   * supervisor diagnostics, but the public parent never puts the credential or an env var here. */
  const agent = await agentCredential(args, { implicitStdin: true });
  assertDurableListenerCredential(agent, principalId);
  const cwd = args.required("cwd");
  if (!isAbsolute(cwd)) throw new Error("--cwd must be an absolute path");
  const wakeProfile = args.optional("wake-profile");
  const wakeHostSessionId = args.optional("wake-host-session-id");
  if ((wakeProfile === undefined) !== (wakeHostSessionId === undefined)) {
    throw new Error("--wake-profile and --wake-host-session-id must be paired");
  }
  if (wakeProfile !== undefined && !isAbsolute(wakeProfile)) {
    throw new Error("--wake-profile must be an absolute path");
  }
  const status = await runConfiguredListener({
    cloud,
    workspaceId,
    principalId,
    agent,
    cwd,
    permissionMode: listenerPermissionMode(args.optional("permissions")),
    provider,
    turnBudgetMs,
    pollMs,
    ...routing,
    ...(args.optional("model") ? { model: args.required("model") } : {}),
    ...(args.optional("effort") ? { effort: args.required("effort") } : {}),
    ...(args.optional("grok-executable")
      ? { executable: args.required("grok-executable") }
      : {}),
    ...(args.optional("opencode-executable")
      ? { opencodeExecutable: args.required("opencode-executable") }
      : {}),
    ...(args.optional("claude-executable")
      ? { claudeExecutable: args.required("claude-executable") }
      : {}),
    ...(args.optional("codex-executable")
      ? { codexExecutable: args.required("codex-executable") }
      : {}),
    ...(listenerStateDirectory(args)
      ? { stateDirectory: listenerStateDirectory(args) }
      : {}),
    ...(wakeProfile && wakeHostSessionId
      ? { profilePath: wakeProfile, hostSessionId: wakeHostSessionId }
      : {}),
  });
  if (status.state === "failed") {
    throw new Error(
      `listener failed (${status.lastErrorCode ?? "unknown_error"})`,
    );
  }
}

/** A control timeout is unknown. Only a refused connect proves socket closure. */
export async function waitForListenerStop(
  paths: ListenerPaths,
  initial: ListenerStatus | null,
  waitBudgetMs: number,
  deadline = Date.now() + waitBudgetMs,
  processStart: (pid: number, remainingMs: number) => number | null =
    (pid, remainingMs) => pidStartMs(pid, undefined, remainingMs),
): Promise<ListenerStatus | null> {
  if (initial?.state === "stopped") {
    try { await queryListenerControl(paths, "status", Math.min(250, Math.max(1, deadline - Date.now()))); }
    catch (error) {
      if (["ECONNREFUSED", "ENOENT"].includes((error as NodeJS.ErrnoException).code ?? "")) return initial;
    }
  }
  let status = initial;
  for (;;) {
    if (Date.now() >= deadline) {
      throw new Error(`listener stop timed out after ${waitBudgetMs / 1000} seconds; state ${status?.state ?? "absent"}, pid ${status?.pid ?? "absent"} under ${paths.instanceDirectory}. Check the listener status in that state directory before retrying.`);
    }
    let socketClosed = false;
    try {
      status = await queryListenerControl(paths, "status", Math.min(250, Math.max(1, deadline - Date.now())));
    } catch (error) {
      socketClosed = ["ECONNREFUSED", "ENOENT"].includes((error as NodeJS.ErrnoException).code ?? "");
      status = await readListenerStatusIfPresent(paths);
    }
    let pidGone = status === null || status.pid <= 0;
    if (!pidGone && status !== null) {
      try {
        process.kill(status.pid, 0);
      } catch (error) {
        pidGone = (error as NodeJS.ErrnoException).code === "ESRCH";
      }
      if (!pidGone && Date.now() < deadline) {
        const start = processStart(status.pid, deadline - Date.now());
        pidGone = start !== null && status.processStartedAt !== undefined &&
          Math.abs(start - status.processStartedAt) > 2_000;
      }
    }
    if (socketClosed && pidGone) return status && LISTENER_RUNNING_STATES.includes(status.state)
      ? uncleanListenerStatus(status) : status;
    if (deadline - Date.now() >= 100) await new Promise(resolve => setTimeout(resolve, 100));
    else await new Promise(resolve => setTimeout(resolve, Math.max(1, deadline - Date.now())));
  }
}

async function runListenStatusOrStop(
  args: Arguments,
  command: "status" | "stop",
): Promise<void> {
  if (command === "status" && args.has("wait")) {
    args.assertShape(LISTEN_STOP_ACCEPTED_FLAGS, 2);
    throw new Error("--wait is only valid for listen stop");
  }
  args.assertShape(command === "status" ? LISTEN_STATUS_ACCEPTED_FLAGS : LISTEN_STOP_ACCEPTED_FLAGS, 2);
  requireProfileWithHostSessionId(args);
  const cloud = await target(args);
  const workspaceId = listenerUuid(args.optional("workspace-id"), "workspace-id");
  let principalId: string;
  let statusAgentToken: string | null = null;
  if (hasAgentCredential(args)) {
    const agent = await agentCredential(args);
    statusAgentToken = await currentAgentBearer(cloud, workspaceId, agent);
    if (agent.principalId === null) {
      throw new Error(
        "listen status/stop needs the complete JSON agent credential so it can select the same listener profile as listen start",
      );
    }
    principalId = listenerUuid(agent.principalId, "principal-id");
    const explicitPrincipalId = args.optional("principal-id");
    if (
      explicitPrincipalId !== undefined &&
      listenerUuid(explicitPrincipalId, "principal-id") !== principalId
    ) {
      throw new Error(
        "--principal-id does not match the principal in the supplied agent credential",
      );
    }
  } else {
    principalId = listenerUuid(args.optional("principal-id"), "principal-id");
  }
  const stateDirectory = listenerStateDirectory(args);
  let leaseReadFailed = false;
  const wakeLease = command === "status" && statusAgentToken !== null
    ? await readAgentWakeLease(cloud, workspaceId, statusAgentToken).catch(() => {
      leaseReadFailed = true;
      return null;
    })
    : null;
  const localWatcherId = command === "status" && wakeLease !== null
    ? await arrivalWatchLockIdentity(arrivalWatchLockPath(cloud, workspaceId, principalId))
    : null;
  const leaseStatus = wakeLease === null ? null : {
    host_label: sanitizeWakeHostLabel(wakeLease.host_label),
    generation: wakeLease.generation,
    renewed_age_ms: wakeLease.renewed_age_ms,
    held_by_this_host: localWatcherId === wakeLease.watcher_id,
    renewal_is_mail_observation: false,
  };
  const leaseLine = leaseReadFailed
    ? "Server wake lease: unavailable; check again when the read service is reachable."
    : wakeLease === null ? "Server wake lease: none."
    : `Server wake lease: ${sanitizeWakeHostLabel(wakeLease.host_label)}, generation ${wakeLease.generation}, renewed ${Math.floor(wakeLease.renewed_age_ms / 1000)}s ago; this host holds it: ${localWatcherId === wakeLease.watcher_id ? "yes" : "no"}. Renewal does not prove this session reads its mail; observed ACK does. Stale after ${WAKE_LEASE_STALE_LABEL}.`;
  const paths = listenerPaths({
    profileId: cloud.profileId,
    workspaceId,
    principalId,
    ...(stateDirectory ? { stateDirectory } : {}),
  });
  if (command === "stop") {
    const stopContextPath = await liveManagedContextPath(workspaceId, principalId);
    if (stopContextPath !== null) {
      await releaseSessionReceiverLock(stopContextPath);
    }
  }
  const stopWait = command === "stop" && args.has("wait");
  const stopWaitMs = LISTENER_STOP_WAIT_TIMEOUT_MS;
  const stopDeadline = stopWait ? Date.now() + stopWaitMs : 0;
  let status = command === "stop"
    ? stopWait
      ? await queryListenerControl(paths, "stop", Math.min(1_000, Math.max(1, stopDeadline - Date.now())))
        .catch(() => readListenerStatusIfPresent(paths))
      : await stopListener(paths)
    : await effectiveListenerStatus(paths);
  if (stopWait) status = await waitForListenerStop(paths, status, stopWaitMs, stopDeadline);
  const quarantine = command === "status"
    ? await new AgentQuarantine(cloud.profileId, workspaceId, principalId).list() : undefined;
  const held = quarantine?.items.length
    ? quarantine.items.map(item => `Held ${item.signal_id} from ${item.sender_id ?? "unknown"} for agent ${item.agent_id} at ${item.created_at}\n`).join("") +
      `Review in ${quarantine.owner_view}\n`
    : "";
  if (status === null) {
    if (args.has("json")) {
      printJson({
        status: command === "status" ? NO_LISTENER_STATUS : "not_found",
        workspace_id: workspaceId,
        principal_id: principalId,
        profile_id: cloud.profileId,
        checked_directory: paths.instanceDirectory, quarantine,
        ...(command === "status" && statusAgentToken !== null ? {
          wake_lease: leaseStatus, ...(leaseReadFailed ? { wake_lease_error: "unavailable" } : {}),
        } : {}),
      });
    } else {
      process.stdout.write(
        command === "status"
          ? `${NO_LISTENER_STATUS_SENTENCE.replace("{stateDirectory}", paths.instanceDirectory)} Checked profile ${cloud.profileId}.\n${held}${statusAgentToken !== null ? `${leaseLine}\n` : ""}`
          : `No listener found under ${paths.instanceDirectory} for profile ${cloud.profileId}.\n`,
      );
    }
    return;
  }
  const recordedPendingStatus = status.pendingForMainCount ?? 0;
  const recordedDroppedStatus = status.droppedForMainCount ?? 0;
  const queueStatsStatus = await unsurfacedPendingMainStats(
    paths.instanceDirectory,
    { count: recordedPendingStatus, droppedCount: recordedDroppedStatus },
  );
  status = {
    ...status,
    pendingForMainCount: queueStatsStatus.count,
    droppedForMainCount: queueStatsStatus.droppedCount,
  };
  const attendanceEvidence = await collectListenerAttendanceEvidence({
    instanceDirectory: paths.instanceDirectory,
    cwd: listenerAttendanceProjectDirectory(status, process.cwd()),
    principalId,
    cloud,
    workspaceId,
    pendingForMainOldestAt: queueStatsStatus.oldestAt,
    hookSurfaceExists: queueStatsStatus.hookSurfaceExists,
    hookSurfaceAdvanced: queueStatsStatus.hookSurfaceAdvanced,
  });
  const installed = command === "status"
    ? await listenerProviderInstallEvidence(status)
    : null;
  if (args.has("json")) {
    printJson(
      { quarantine, ...listenerStatusJson(
        status,
        undefined,
        attendanceEvidence,
        Date.now(),
        installed,
      ), ...(command === "status" && statusAgentToken !== null ? {
        wake_lease: leaseStatus, ...(leaseReadFailed ? { wake_lease_error: "unavailable" } : {}),
      } : {}) },
    );
  } else {
    process.stdout.write(
      `${renderListenerStatus(status, attendanceEvidence, Date.now(), installed)}\n${held}${command === "status" && statusAgentToken !== null ? `${leaseLine}\n` : ""}`,
    );
  }
}

async function runListenCanary(args: Arguments): Promise<void> {
  args.assertShape(LISTEN_CANARY_ACCEPTED_FLAGS, 2);
  requireProfileWithHostSessionId(args);
  if (!hasAgentCredential(args)) {
    throw new Error(
      "listen canary requires --agent-token-file or --agent-token-stdin; credentials are never accepted on argv",
    );
  }
  const cloud = await target(args);
  const workspaceId = listenerUuid(
    args.optional("workspace-id") ?? process.env.SWARM_CLOUD_WORKSPACE_ID,
    "workspace-id",
  );
  const agent = await agentCredential(args);
  const currentBearer = await currentAgentBearer(cloud, workspaceId, agent);
  if (agent.principalId === null) {
    throw new Error(
      "listen canary needs the complete JSON agent credential so it can address the agent and select its listener state",
    );
  }
  const principalId = listenerUuid(agent.principalId, "principal-id");
  const stateDirectory = listenerStateDirectory(args);
  const paths = listenerPaths({
    profileId: cloud.profileId,
    workspaceId,
    principalId,
    ...(stateDirectory ? { stateDirectory } : {}),
  });
  const waitMs = parseWaitSeconds(args.optional("wait") ?? "10") * 1_000;
  const listenerStatus = await readListenerStatusIfPresent(paths);
  const localWatcherId = await arrivalWatchLockIdentity(
    arrivalWatchLockPath(cloud, workspaceId, principalId),
  );
  const listenerRunning = LISTENER_RUNNING_STATES.includes(listenerStatus?.state ?? "stopped");
  let wakeLease: AgentWakeLease | null = null;
  let wakeLeaseViewMissing = false;
  if (localWatcherId !== null && !listenerRunning) {
    try {
      wakeLease = await readAgentWakeLease(cloud, workspaceId, currentBearer);
    } catch (error) {
      if (error instanceof WakeLeaseReadError &&
          (error.status === 400 || error.status === 404)) {
        wakeLeaseViewMissing = true;
      } else {
        const detail = error instanceof WakeLeaseReadError && error.status !== null
          ? `failed (HTTP ${error.status})`
          : "could not reach the cloud service";
        throw new Error(
          `listen canary did not post a note because the wake-lease read ${detail}. The watcher's lease is unknown. Next: retry \`cswarm listen canary\` when the read service is reachable.`,
          { cause: error },
        );
      }
    }
  }
  const attended = localWatcherId !== null && !listenerRunning &&
    (wakeLeaseViewMissing || wakeLease?.watcher_id === localWatcherId);
  const httpClient = new ListenerHttpClient();
  let result: Awaited<ReturnType<typeof runListenerAttendanceCanary>> |
    Awaited<ReturnType<typeof runAttendedAttendanceCanary>>;
  try {
    result = attended
      ? await runAttendedAttendanceCanary({
        target: cloud,
        workspaceId,
        principalId,
        watcherId: localWatcherId,
        generation: wakeLease?.generation ?? null,
        checkWaitMs: waitMs,
        fetcher: httpClient.fetch,
        credential: async () => currentBearer,
      })
      : await runListenerAttendanceCanary({
        target: cloud,
        workspaceId,
        principalId,
        paths,
        waitMs,
        fetcher: httpClient.fetch,
        // Canary must remain read-only apart from its one self-note. It therefore
        // uses the presented token and never enters the renewal/mint path.
        credential: async () => currentBearer,
      });
  } finally {
    httpClient.close();
  }
  if (args.has("json")) {
    printJson(attended
      ? { workspaceId, principalId, variant: "attended", ...result }
      : { workspaceId, principalId, ...result });
    return;
  }
  process.stdout.write(
    `${attended
      ? renderAttendedAttendanceCanary(result as Awaited<ReturnType<typeof runAttendedAttendanceCanary>>)
      : renderListenerAttendanceCanary(result as Awaited<ReturnType<typeof runListenerAttendanceCanary>>, workspaceId, principalId)}\n`,
  );
}

export const SESSION_HUMAN_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "principal-id", "json"] as const;
export const SESSION_STATUS_ACCEPTED_FLAGS = ["host-session-id", ...TARGET_FLAGS, ...CREDENTIAL_FLAGS, "session-context", "json"] as const;
export const SESSION_PROFILE_STATUS_ACCEPTED_FLAGS = [...SESSION_STATUS_ACCEPTED_FLAGS, "workspace-id"] as const;
export const SESSION_START_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", ...CREDENTIAL_FLAGS, "mode", "provider", "host-session-id", "host-label", "session-context", "json", "foreground"] as const;
export const SESSION_START_REFUSED_FLAGS = ["agent-token-stdin"] as const;

async function runSession(args: Arguments): Promise<void> {
  const action = args.positionals[1];
  if (
    action === "enable" || action === "disable" || action === "recover"
  ) {
    args.assertShape(SESSION_HUMAN_ACCEPTED_FLAGS, 2);
    const cloud = await target(args);
    const human = await humanCredential(args, cloud);
    const workspace = await workspaceId(args, cloud, human);
    const principalId = args.required("principal-id");
    if (!UUID_RE.test(principalId)) {
      throw new Error("--principal-id must be a UUID");
    }
    const result = await runHumanSessionLifecycle(action, {
      target: cloud,
      credential: human.accessToken,
      workspaceId: workspace,
      principalId,
      fetcher: human.fetcher,
    });
    const messages = {
      enable:
        "Managed sessions are enabled for this agent. Older clients lose mutation access until they present a session proof. Stop any legacy listener first.",
      disable:
        "Managed sessions are disabled. Legacy writes resume. Existing execution sessions were revoked.",
      recover:
        "The current execution session was revoked. Enforcement stays enabled. The previous execution UUID cannot be reused.",
    } as const;
    const output = {
      message: messages[action],
      ...result,
    };
    if (args.has("json")) printJson(output);
    else process.stdout.write(`${output.message}\n`);
    return;
  }
  if (action === "status") {
    args.assertShape(args.hadProfileOption ? SESSION_PROFILE_STATUS_ACCEPTED_FLAGS : SESSION_STATUS_ACCEPTED_FLAGS, 2);
    requireProfileWithHostSessionId(args);
    if (!hasAgentCredential(args)) {
      throw new UsageError(
        "cswarm session status needs --agent-token-file or --agent-token-stdin",
      );
    }
    const cloud = await target(args);
    const agent = await agentCredential(args);
    const currentBearer = await currentAgentBearer(cloud, args.optional("workspace-id") ?? "", agent);
    const contextPath = args.required("session-context");
    const { status } = await readManagedSessionStatus({
      contextPath,
      target: cloud,
      credential: currentBearer,
    });
    if (args.has("json")) printJson(status);
    else {
      const local = status.local as { state: unknown };
      const server = status.server as { is_live: unknown; session_id: unknown };
      process.stdout.write(
        `execution ${status.session_id} generation ${status.generation} state ${status.state}\n` +
          `mode ${status.mode} provider ${status.provider} host-session ${status.host_session_id}\n` +
          `enforcement ${status.enforcement} receive ${status.receive_verification}\n` +
          `local ${local.state} server-live ${server.is_live} server-session ${server.session_id}\n`,
      );
    }
    return;
  }
  if (action === "stop") {
    args.assertShape(args.hadProfileOption ? SESSION_PROFILE_STATUS_ACCEPTED_FLAGS : SESSION_STATUS_ACCEPTED_FLAGS, 2);
    requireProfileWithHostSessionId(args);
    if (!hasAgentCredential(args)) {
      throw new UsageError(
        "cswarm session stop needs --agent-token-file or --agent-token-stdin",
      );
    }
    const cloud = await target(args);
    const agent = await agentCredential(args);
    const currentBearer = await currentAgentBearer(cloud, args.optional("workspace-id") ?? "", agent);
    const contextPath = args.required("session-context");
    const result = await stopManagedSession({
      target: cloud,
      credential: currentBearer,
      contextPath,
    });
    if (args.has("json")) printJson({ ...result.status, state: result.state, next: result.next });
    else process.stdout.write(`${result.state}. ${result.next}\n`);
    return;
  }
  if (action !== "start") {
    throw new UsageError(
      "session requires start, status, stop, enable, disable, or recover",
    );
  }
  args.assertShape(SESSION_START_ACCEPTED_FLAGS, 2);
  if (!hasAgentCredential(args)) {
    throw new UsageError(
      "cswarm session start needs --agent-token-file or --agent-token-stdin",
    );
  }
  const mode = parseSessionMode(args.required("mode"));
  const provider = parseSessionProvider(args.required("provider"));
  const hostSessionId = args.required("host-session-id");
  const customContextPath = args.optional("session-context");
  if (customContextPath !== undefined) {
    /* listen start and hook check discover the live context only under the
       default sessions tree (listSessionContexts). A context saved elsewhere
       would acquire fine and then fail closed on every managed write with no
       local explanation, so it is refused here, loudly, before any network. */
    const root = defaultSessionRootDirectory();
    if (!resolve(customContextPath).startsWith(`${root}${sep}`)) {
      throw new SessionContextError(
        "session_context_outside_default_tree",
        `--session-context must lie under ${root} so listen start and hook check can find it; omit the flag to use the default path`,
      );
    }
  }
  const cloud = await target(args);
  const selectedWorkspace = listenerUuid(
    args.optional("workspace-id") ?? process.env.SWARM_CLOUD_WORKSPACE_ID,
    "workspace-id",
  );
  const agent = await agentCredential(args);
  const currentBearer = await currentAgentBearer(cloud, selectedWorkspace, agent);
  const tokenFile = args.optional("agent-token-file");
  if (SESSION_START_REFUSED_FLAGS.some(flag => args.has(flag)) || tokenFile === undefined || !isAbsolute(tokenFile)) {
    throw new Error(
      "session start needs --agent-token-file <absolute-path> so the context can reference the sole token file",
    );
  }
  const runReceiver = mode === "interactive" && args.has("foreground");
  const result = await startManagedSession({
    target: cloud,
    workspaceId: selectedWorkspace,
    credential: currentBearer,
    tokenFile: resolve(tokenFile),
    tokenPrincipalId: agent.principalId,
    mode,
    provider,
    hostSessionId,
    hostLabel: args.optional("host-label") ?? null,
    contextPath: args.optional("session-context"),
    runReceiver,
  });
  const copy = sessionStartCopy({
    mode,
    runReceiver,
    ...(result.next === undefined ? {} : { workerNext: result.next }),
  });
  const output = {
    message: copy.message,
    session_id: result.context.session_id,
    generation: result.context.generation,
    mode: result.context.mode,
    provider: result.context.provider,
    host_session_id: result.context.host_session_id,
    enforcement: result.context.enforcement,
    receive_verification: result.context.receive_verification,
    session_context: result.contextPath,
    retried: result.retried,
  };
  if (args.has("json")) printJson(output);
  else {
    process.stdout.write(
      `${output.message}\n` +
        `execution ${output.session_id} generation ${output.generation}\n` +
        `context ${output.session_context}\n`,
    );
  }
}

const CLAUDE_HOOK_COMMAND = "cswarm hook check";
const PROFILE_ID_RE = /^[0-9a-f]{24}$/i;
const CANONICAL_UUID_PATTERN =
  "[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";
const CLAUDE_CHECK_HOOK_RE = new RegExp(
  `^cswarm hook check --principal-id ${CANONICAL_UUID_PATTERN}( --message-status)?$`,
);
const CLAUDE_STATUS_HOOK_RE = new RegExp(
  `^cswarm hook status --principal-id ${CANONICAL_UUID_PATTERN}$`,
);
const CLAUDE_BRAIN_SESSION_HOOK_RE = new RegExp(
  `^cswarm hook brain-session --profile-id ([0-9a-f]{24}) --workspace-id (${CANONICAL_UUID_PATTERN}) --principal-id (${CANONICAL_UUID_PATTERN})$`,
);

export type BrainSessionHookScope = ListenerHookScope;

function listenerProfileId(value: string): string {
  if (!PROFILE_ID_RE.test(value)) {
    throw new Error("--profile-id must be a 24-character lowercase hex listener profile id");
  }
  return value.toLowerCase();
}

function scopedClaudeHookCommand(principalId: string, status = false): string {
  return `${CLAUDE_HOOK_COMMAND} --principal-id ${listenerUuid(principalId, "principal-id")}${status ? " --message-status" : ""}`;
}

/** The PreToolUse and Stop hook that `hook install claude --message-status` adds. */
function scopedClaudeStatusHookCommand(principalId: string): string {
  return `cswarm hook status --principal-id ${listenerUuid(principalId, "principal-id")}`;
}

/** The opt-in SessionStart hook that `hook install claude --brain-session` adds. */
export function scopedClaudeBrainSessionHookCommand(scope: BrainSessionHookScope): string {
  const profileId = listenerProfileId(scope.profileId);
  const workspaceId = listenerUuid(scope.workspaceId, "workspace-id");
  const principalId = listenerUuid(scope.principalId, "principal-id");
  return `cswarm hook brain-session --profile-id ${profileId} --workspace-id ${workspaceId} --principal-id ${principalId}`;
}

/** Claude events that may hold a CommonSwarm hook: message check, optional brain session, and status hooks. */
const CLAUDE_HOOK_EVENTS = ["UserPromptSubmit", "SessionStart", "PreToolUse", "Stop"] as const;
type ClaudeHookEvent = (typeof CLAUDE_HOOK_EVENTS)[number];

function parseScopedClaudeBrainSessionCommand(value: unknown): BrainSessionHookScope | null {
  if (typeof value !== "string") return null;
  const match = CLAUDE_BRAIN_SESSION_HOOK_RE.exec(value);
  if (match === null) return null;
  return {
    profileId: match[1]!,
    workspaceId: match[2]!,
    principalId: match[3]!,
  };
}

function isCommonSwarmClaudeHookForEvent(event: ClaudeHookEvent, value: unknown): boolean {
  if (typeof value !== "string") return false;
  if (event === "SessionStart") {
    return CLAUDE_BRAIN_SESSION_HOOK_RE.test(value);
  }
  return (
    value === CLAUDE_HOOK_COMMAND ||
    CLAUDE_CHECK_HOOK_RE.test(value) ||
    CLAUDE_STATUS_HOOK_RE.test(value)
  );
}

export class ListenerUnattendedRefusedError extends Error {
  readonly code = "listen_unattended_refused";

  constructor(principalId: string) {
    super(listenerUnattendedRefusedMessage(principalId));
    this.name = "ListenerUnattendedRefusedError";
  }
}

function settingsHaveScopedClaudeHook(
  settings: Record<string, unknown>,
  principalId: string,
): boolean {
  if (!settings.hooks || typeof settings.hooks !== "object" || Array.isArray(settings.hooks)) {
    return false;
  }
  const promptHooks = (settings.hooks as Record<string, unknown>).UserPromptSubmit;
  if (!Array.isArray(promptHooks)) return false;
  const expected = [scopedClaudeHookCommand(principalId), scopedClaudeHookCommand(principalId, true)];
  return promptHooks.some((group) => {
    if (!group || typeof group !== "object" || Array.isArray(group)) return false;
    const hooks = (group as Record<string, unknown>).hooks;
    return Array.isArray(hooks) && hooks.some((hook) =>
      hook !== null && typeof hook === "object" && !Array.isArray(hook) &&
      (hook as Record<string, unknown>).type === "command" &&
      expected.includes((hook as Record<string, unknown>).command as string)
    );
  });
}

/**
 * True only when a Claude settings file currently contains this principal's hook.
 * A leftover hook-surface file is not an installed hook.
 */
export async function listenerSettingsHookInstalled(
  cwd: string,
  principalId: string,
  options?: Pick<ReadClaudeSettingsOptions, "peerAuthOptions">,
): Promise<boolean> {
  const repositoryRoot = gitRepositoryRoot(cwd) ?? cwd;
  const userTarget = userClaudeSettingsTarget();
  const targets = [
    claudeSettingsIoTarget(join(repositoryRoot, CLAUDE_PROJECT_SETTINGS_IGNORE_LINE), repositoryRoot),
    claudeSettingsIoTarget(join(repositoryRoot, CLAUDE_REPO_SETTINGS_IGNORE_LINE), repositoryRoot),
    claudeSettingsIoTarget(userTarget.path, null),
  ];
  for (const ioTarget of targets) {
    let settings: Record<string, unknown>;
    try {
      settings = await readClaudeSettingsFile(ioTarget, options);
    } catch (error) {
      if (error instanceof ClaudeSettingsIoError && error.code === "python_unavailable") {
        return false;
      }
      throw error;
    }
    if (settingsHaveScopedClaudeHook(settings, principalId)) {
      return true;
    }
  }
  return false;
}

async function listenerHookSurfacePresent(
  instanceDirectory: string,
  cwd: string,
  principalId: string,
): Promise<boolean> {
  const surface = await new FileHookSurfaceStore(instanceDirectory).evidence();
  if (surface.exists) return true;
  return await listenerSettingsHookInstalled(cwd, principalId);
}

async function listenerWatcherSurfacePresent(
  cloud: CloudTarget,
  workspaceId: string,
  principalId: string,
): Promise<boolean> {
  return await arrivalWatchLockHeld(arrivalWatchLockPath(cloud, workspaceId, principalId)) ||
    await arrivalWatchLockHeld(legacyArrivalWatchLockPath(cloud, workspaceId, principalId));
}

async function listenerHasAttendanceSurface(options: {
  instanceDirectory: string;
  cwd: string;
  principalId: string;
  cloud: CloudTarget;
  workspaceId: string;
}): Promise<boolean> {
  const hook = await listenerHookSurfacePresent(
    options.instanceDirectory,
    options.cwd,
    options.principalId,
  );
  if (hook) return true;
  return await listenerWatcherSurfacePresent(
    options.cloud,
    options.workspaceId,
    options.principalId,
  );
}

export function listenerAttendanceProjectDirectory(
  status: ListenerStatus,
  callerDirectory: string,
): string {
  return status.projectDirectory ?? callerDirectory;
}

export async function collectListenerAttendanceEvidence(options: {
  instanceDirectory: string;
  cwd: string;
  principalId: string;
  cloud: CloudTarget;
  workspaceId: string;
  pendingForMainOldestAt: string | null;
  hookSurfaceExists: boolean;
  hookSurfaceAdvanced: boolean;
  peerAuthOptions?: ClaudePeerAuthProbeOptions;
}): Promise<ListenerAttendanceEvidence> {
  // ATTENDING: hook follows a settings file that contains the hook now.
  // hookSurfaceExists is the local surface file, which stays after uninstall.
  const settingsHook = await listenerSettingsHookInstalled(
    options.cwd,
    options.principalId,
    options.peerAuthOptions ? { peerAuthOptions: options.peerAuthOptions } : undefined,
  );
  const watcher = await listenerWatcherSurfacePresent(
    options.cloud,
    options.workspaceId,
    options.principalId,
  );
  return {
    pendingForMainOldestAt: options.pendingForMainOldestAt,
    hookSurfaceExists: options.hookSurfaceExists,
    hookSurfaceAdvanced: options.hookSurfaceAdvanced,
    watcherLockHeld: watcher,
    attendingSurfaces: listenerAttendingSurfaces(settingsHook, watcher),
  };
}

/** Exact project-settings fragment printed by `cswarm hook install claude`. With status, the
 *  message check also marks Working, and PreToolUse and Stop run the status hook in the
 *  background (async), so they never delay a tool call or the end of a turn. With brainSession,
 *  SessionStart runs the read-only, fail-safe brain metadata reminder hook (never a Stop hook). */
export function claudeUserPromptHookSnippet(
  principalId: string,
  status = false,
  brainSession: BrainSessionHookScope | null = null,
): Record<string, unknown> {
  const canonicalPrincipal = listenerUuid(principalId, "principal-id");
  if (
    brainSession !== null &&
    listenerUuid(brainSession.principalId, "principal-id") !== canonicalPrincipal
  ) {
    throw new Error("brain-session scope principal-id does not match principal-id");
  }
  const statusGroup = () => ({
    hooks: [{ type: "command", command: scopedClaudeStatusHookCommand(canonicalPrincipal), async: true }],
  });
  const brainSessionGroup = (scope: BrainSessionHookScope) => ({
    hooks: [{ type: "command", command: scopedClaudeBrainSessionHookCommand(scope) }],
  });
  return {
    hooks: {
      UserPromptSubmit: [
        {
          hooks: [
            {
              type: "command",
              command: scopedClaudeHookCommand(canonicalPrincipal, status),
            },
          ],
        },
      ],
      ...(brainSession !== null ? { SessionStart: [brainSessionGroup(brainSession)] } : {}),
      ...(status ? { PreToolUse: [statusGroup()], Stop: [statusGroup()] } : {}),
    },
  };
}

const CLAUDE_PROJECT_SETTINGS_IGNORE_LINE = ".claude/settings.local.json";
const CLAUDE_REPO_SETTINGS_IGNORE_LINE = ".claude/settings.json";

function claudeUserScopeWarning(settingsPath: string): string {
  return `Warning: --user scope writes settings to ${dirname(settingsPath)} and applies to every Claude Code session that reads that directory.`;
}

type ClaudeSettingsTarget = {
  path: string;
  scope: "local" | "repo" | "user";
  projectRoot: string | null;
};

function userClaudeSettingsTarget(): ClaudeSettingsTarget {
  const configured = process.env.CLAUDE_CONFIG_DIR;
  const directory = configured && configured.length > 0
    ? resolve(configured)
    : join(homedir(), ".claude");
  return {
    path: join(directory, "settings.json"),
    scope: "user",
    projectRoot: null,
  };
}

function gitRepositoryRoot(cwd: string): string | null {
  const result = spawnSync(
    "git",
    ["-C", cwd, "rev-parse", "--show-toplevel"],
    { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] },
  );
  if (result.error) {
    throw new Error("hook cannot verify repository safety because git is unavailable");
  }
  if (result.status !== 0) return null;
  const root = result.stdout.trim();
  if (!isAbsolute(root)) {
    throw new Error("hook could not resolve an absolute repository root");
  }
  return root;
}

async function projectClaudeSettingsTarget(
  scope: "local" | "repo",
  ignoreLine: string,
  options?: { cwd?: string; peerAuthOptions?: ClaudePeerAuthProbeOptions },
): Promise<ClaudeSettingsTarget> {
  const baseCwd = options?.cwd ?? process.cwd();
  const root = gitRepositoryRoot(baseCwd);
  const base = root ?? baseCwd;
  const path = join(base, ignoreLine);
  const candidate: ClaudeSettingsTarget = { path, scope, projectRoot: base };
  // Validate symlink/hard-link confinement via dir_fd before invoking git check-ignore,
  // because git exits 128 when .claude is a symlink pointing outside the repository.
  await readClaudeSettingsFile(claudeSettingsIoTarget(path, base), {
    refuseSymlink: true,
    ...(options?.peerAuthOptions ? { peerAuthOptions: options.peerAuthOptions } : {}),
  });
  if (root === null) return candidate;

  const tracked = spawnSync(
    "git",
    ["-C", root, "ls-files", "--error-unmatch", "--", ignoreLine],
    { encoding: "utf8", stdio: ["ignore", "ignore", "ignore"] },
  );
  const ignored = spawnSync(
    "git",
    ["-C", root, "check-ignore", "--quiet", "--", ignoreLine],
    { encoding: "utf8", stdio: ["ignore", "ignore", "ignore"] },
  );
  if (
    tracked.error || ignored.error ||
    (tracked.status !== 0 && tracked.status !== 1) ||
    (ignored.status !== 0 && ignored.status !== 1)
  ) {
    throw new Error("hook could not verify whether Claude settings are ignored");
  }
  if (tracked.status === 0 || ignored.status !== 0) {
    throw new Error(
      `Refusing to write ${path}: repository Claude settings could be staged and shared with every checkout. ` +
      (tracked.status === 0 ? "It is already tracked; remove it from Git tracking first. " : "") +
      `Add this exact line to ${join(root, ".gitignore")}: ${ignoreLine}`,
    );
  }
  return candidate;
}

async function claudeSettingsTarget(
  args: Arguments,
  options?: { cwd?: string; peerAuthOptions?: ClaudePeerAuthProbeOptions },
): Promise<ClaudeSettingsTarget> {
  if (args.has("user")) return userClaudeSettingsTarget();
  if (args.has("repo")) {
    return await projectClaudeSettingsTarget("repo", CLAUDE_REPO_SETTINGS_IGNORE_LINE, options);
  }
  return await projectClaudeSettingsTarget("local", CLAUDE_PROJECT_SETTINGS_IGNORE_LINE, options);
}

function claudeHookCommandsForEvent(
  settings: Record<string, unknown>,
  event: ClaudeHookEvent,
): string[] {
  if (!settings.hooks || typeof settings.hooks !== "object" || Array.isArray(settings.hooks)) {
    return [];
  }
  const groups = (settings.hooks as Record<string, unknown>)[event];
  if (!Array.isArray(groups)) return [];
  const commands: string[] = [];
  for (const group of groups) {
    if (!group || typeof group !== "object" || Array.isArray(group)) continue;
    const hooks = (group as Record<string, unknown>).hooks;
    if (!Array.isArray(hooks)) continue;
    for (const hook of hooks) {
      if (
        hook !== null &&
        typeof hook === "object" &&
        !Array.isArray(hook) &&
        (hook as Record<string, unknown>).type === "command" &&
        typeof (hook as Record<string, unknown>).command === "string"
      ) {
        commands.push((hook as Record<string, unknown>).command as string);
      }
    }
  }
  return commands;
}

function existingMessageStatusEnabled(
  settings: Record<string, unknown>,
  principalId: string,
): boolean {
  const canonicalPrincipal = listenerUuid(principalId, "principal-id");
  const expectedPrompt = scopedClaudeHookCommand(canonicalPrincipal, true);
  const expectedStatus = scopedClaudeStatusHookCommand(canonicalPrincipal);
  return (
    claudeHookCommandsForEvent(settings, "UserPromptSubmit").includes(expectedPrompt) ||
    claudeHookCommandsForEvent(settings, "PreToolUse").includes(expectedStatus) ||
    claudeHookCommandsForEvent(settings, "Stop").includes(expectedStatus)
  );
}

function existingBrainSessionScope(
  settings: Record<string, unknown>,
  principalId: string,
): BrainSessionHookScope | null {
  const canonicalPrincipal = listenerUuid(principalId, "principal-id");
  for (const command of claudeHookCommandsForEvent(settings, "SessionStart")) {
    const parsed = parseScopedClaudeBrainSessionCommand(command);
    if (parsed !== null && parsed.principalId === canonicalPrincipal) {
      return parsed;
    }
  }
  return null;
}

function isCommonSwarmHookEntry(event: ClaudeHookEvent, hook: unknown): boolean {
  return !!hook && typeof hook === "object" && !Array.isArray(hook) &&
    (hook as Record<string, unknown>).type === "command" &&
    isCommonSwarmClaudeHookForEvent(event, (hook as Record<string, unknown>).command);
}

/** One event's groups with every CommonSwarm hook removed; other hooks keep their place. The
 *  first removed entry is reported so the message check can be replaced where it was. */
function withoutCommonSwarmHooks(
  event: ClaudeHookEvent,
  groups: unknown[],
): { groups: unknown[]; firstAt: number | null } {
  const kept: unknown[] = [];
  let firstAt: number | null = null;
  for (const group of groups) {
    if (!group || typeof group !== "object" || Array.isArray(group) ||
        !Array.isArray((group as Record<string, unknown>).hooks)) {
      kept.push(group);
      continue;
    }
    const row = group as Record<string, unknown>;
    const hooks = (row.hooks as unknown[]).filter((hook) => !isCommonSwarmHookEntry(event, hook));
    if (hooks.length !== (row.hooks as unknown[]).length && firstAt === null) firstAt = kept.length;
    if (hooks.length > 0) kept.push({ ...row, hooks });
  }
  return { groups: kept, firstAt };
}

function installClaudeHook(
  settings: Record<string, unknown>,
  principalId: string,
  status = false,
  brainSession: BrainSessionHookScope | null = null,
): Record<string, unknown> {
  const hooks = settings.hooks && typeof settings.hooks === "object" &&
      !Array.isArray(settings.hooks)
    ? { ...(settings.hooks as Record<string, unknown>) }
    : {};
  const snippet = claudeUserPromptHookSnippet(principalId, status, brainSession).hooks as Record<string, unknown[]>;
  for (const event of CLAUDE_HOOK_EVENTS) {
    const current = Array.isArray(hooks[event]) ? hooks[event] as unknown[] : [];
    const { groups, firstAt } = withoutCommonSwarmHooks(event, current);
    const ours = snippet[event];
    if (ours !== undefined) {
      // The message check returns to the position the previous one held.
      groups.splice(event === "UserPromptSubmit" && firstAt !== null ? firstAt : groups.length, 0, ours[0]);
    }
    if (groups.length > 0) hooks[event] = groups;
    else delete hooks[event];
  }
  return { ...settings, hooks };
}

function uninstallClaudeHook(settings: Record<string, unknown>): Record<string, unknown> {
  if (!settings.hooks || typeof settings.hooks !== "object" || Array.isArray(settings.hooks)) {
    return settings;
  }
  const hooks = { ...(settings.hooks as Record<string, unknown>) };
  let changed = false;
  for (const event of CLAUDE_HOOK_EVENTS) {
    if (!Array.isArray(hooks[event])) continue;
    const { groups } = withoutCommonSwarmHooks(event, hooks[event] as unknown[]);
    changed = true;
    if (groups.length > 0) hooks[event] = groups;
    else delete hooks[event];
  }
  if (!changed) return settings;
  if (Object.keys(hooks).length === 0) {
    const result = { ...settings };
    delete result.hooks;
    return result;
  }
  return { ...settings, hooks };
}

async function resolveHookInstallBrainSessionScope(
  args: Arguments,
  principalId: string | null,
): Promise<BrainSessionHookScope> {
  const rawProfileId = args.optional("profile-id");
  const rawWorkspaceId = args.optional("workspace-id");
  const rawPrincipalId = args.optional("principal-id") ?? principalId ?? undefined;
  const profileId = rawProfileId === undefined ? null : listenerProfileId(rawProfileId);
  const workspaceId = rawWorkspaceId === undefined ? null : listenerUuid(rawWorkspaceId, "workspace-id");
  const resolvedPrincipalId = rawPrincipalId === undefined ? null : listenerUuid(rawPrincipalId, "principal-id");

  if (profileId !== null && workspaceId !== null && resolvedPrincipalId !== null) {
    return { profileId, workspaceId, principalId: resolvedPrincipalId };
  }

  const scopes = await discoverListenerHookScopes(defaultListenerStateDirectory());
  const matches = scopes.filter((scope) =>
    (profileId === null || scope.profileId === profileId) &&
    (workspaceId === null || scope.workspaceId === workspaceId) &&
    (resolvedPrincipalId === null || scope.principalId === resolvedPrincipalId)
  );
  if (matches.length === 1) return matches[0]!;
  if (matches.length > 1) {
    throw new Error(
      "hook install claude --brain-session found multiple listener scopes for this agent. " +
      "Pass --profile-id <24-hex> --workspace-id <uuid> --principal-id <uuid> explicitly.",
    );
  }
  throw new Error(
    "hook install claude --brain-session needs an unambiguous listener scope. " +
    "Start the listener or pass --profile-id <24-hex> --workspace-id <uuid> --principal-id <uuid> explicitly.",
  );
}

async function hookInstallPrincipalId(args: Arguments): Promise<string> {
  const explicit = args.optional("principal-id");
  if (explicit !== undefined) return listenerUuid(explicit, "principal-id");
  const principalIds = await discoverListenerHookPrincipalIds(
    defaultListenerStateDirectory(),
  );
  if (principalIds.length === 1) return principalIds[0]!;
  if (principalIds.length > 1) {
    throw new Error(
      "hook install claude found multiple agents on this host. " +
      "Choose this agent explicitly: cswarm hook install claude --principal-id <uuid> [--write]",
    );
  }
  throw new Error(
    "hook install claude could not find a listener principal. " +
    "Name this agent explicitly: cswarm hook install claude --principal-id <uuid> [--write]",
  );
}

/**
 * Claude Code writes one JSON object to a hook's stdin; its `session_id` is the
 * durable conversation this hook runs inside. That is the only host identity
 * a managed observe may trust (spec section 8). No stdin, a TTY, malformed
 * JSON, or a missing field all read as "not proven": null, never a guess.
 */
async function hookHostSessionIdFromStdin(): Promise<string | null> {
  const value = await hookInputFromStdin();
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const id = (value as Record<string, unknown>).session_id;
  return typeof id === "string" && id.length > 0 && id.length <= 200 ? id : null;
}

/** The host's hook input JSON (bounded, 250 ms), or null. Callers pick the fields they may use. */
async function hookInputFromStdin(): Promise<unknown> {
  if (process.stdin.isTTY) return null;
  const raw = await new Promise<string>((resolve) => {
    let text = "";
    const done = () => resolve(text);
    const timer = setTimeout(done, 250);
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk: string) => {
      text += chunk;
      if (text.length > 64 * 1024) {
        clearTimeout(timer);
        done();
      }
    });
    process.stdin.on("end", () => {
      clearTimeout(timer);
      done();
    });
    process.stdin.on("error", () => {
      clearTimeout(timer);
      done();
    });
  });
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return null;
  }
}

export const RUN_HOOK_1_ACCEPTED_FLAGS = ["cooldown", "principal-id", "message-status"] as const;
export const HOOK_STATUS_ACCEPTED_FLAGS = ["principal-id"] as const;
export const HOOK_BRAIN_SESSION_ACCEPTED_FLAGS = ["profile-id", "workspace-id", "principal-id"] as const;
export const HOOK_INSTALL_ACCEPTED_FLAGS = [
  "write",
  "user",
  "repo",
  "profile-id",
  "workspace-id",
  "principal-id",
  "message-status",
  "no-message-status",
  "brain-session",
  "no-brain-session",
] as const;
export const HOOK_UNINSTALL_ACCEPTED_FLAGS = ["write", "user", "repo"] as const;

export async function runHook(
  args: Arguments,
  options?: { cwd?: string; peerAuthOptions?: ClaudePeerAuthProbeOptions },
): Promise<void> {
  const command = args.positionals[1];
  if (command === "check") {
    args.assertShape(RUN_HOOK_1_ACCEPTED_FLAGS, 2);
    const rawPrincipalIds = args.all("principal-id");
    if (rawPrincipalIds.some((principalId) => !UUID_RE.test(principalId))) return;
    const principalIds = rawPrincipalIds.map((principalId) => principalId.toLowerCase());
    const rawCooldown = args.optional("cooldown");
    const cooldownSeconds = rawCooldown === undefined ? undefined : Number(rawCooldown);
    if (
      cooldownSeconds !== undefined &&
      (!/^\d+$/.test(rawCooldown!) || !Number.isSafeInteger(cooldownSeconds) ||
        cooldownSeconds < 0 || cooldownSeconds > 86_400)
    ) {
      return;
    }
    // The fetch deadline only aborts cooperative I/O. This process ceiling also
    // stops sockets that ignore abort; completed stdout writes have already
    // called their callback before the hook advances its high-water.
    const hardExit = setTimeout(() => {
      process.exit(0);
    }, hookProcessDeadlineDelayMs());
    hardExit.unref();
    const httpClient = new ListenerHttpClient();
    const hostSessionId = await hookHostSessionIdFromStdin();
    try {
      await runListenerHookCheck({
        ...(cooldownSeconds === undefined ? {} : { cooldownSeconds }),
        ...(principalIds.length === 0 ? {} : { principalIds }),
        ...(hostSessionId === null ? {} : { hostSessionId }),
        ...(args.has("message-status") ? { messageStatus: true } : {}),
        fetcher: httpClient.fetch,
        write: async (output) => {
          await new Promise<void>((resolve, reject) => {
            process.stdout.write(`${output}\n`, (error) => {
              if (error) reject(error);
              else resolve();
            });
          });
        },
      });
    } finally {
      httpClient.close();
    }
    return;
  }
  if (command === "status") {
    // PreToolUse and Stop, run in the background by Claude Code. Prints nothing, exits 0, and
    // never outlives the status budget plus the stdin read.
    args.assertShape(HOOK_STATUS_ACCEPTED_FLAGS, 2);
    const rawPrincipalIds = args.all("principal-id");
    if (rawPrincipalIds.length !== 1 || !UUID_RE.test(rawPrincipalIds[0]!)) return;
    const hardExit = setTimeout(() => {
      process.exit(0);
    }, MESSAGE_STATUS_BUDGET_MS + 500);
    hardExit.unref();
    const input = messageStatusHookInput(await hookInputFromStdin());
    const httpClient = new ListenerHttpClient();
    try {
      await runListenerHookStatus(input, {
        principalIds: [rawPrincipalIds[0]!.toLowerCase()],
        fetcher: httpClient.fetch,
      });
    } finally {
      httpClient.close();
    }
    return;
  }
  if (command === "brain-session") {
    // SessionStart hook: strictly read-only, metadata-only, bounded, and fail-safe (always exits 0).
    try {
      args.assertShape(HOOK_BRAIN_SESSION_ACCEPTED_FLAGS, 2);
      const rawProfileIds = args.all("profile-id");
      const rawWorkspaceIds = args.all("workspace-id");
      const rawPrincipalIds = args.all("principal-id");
      if (
        rawProfileIds.length !== 1 || !PROFILE_ID_RE.test(rawProfileIds[0]!) ||
        rawWorkspaceIds.length !== 1 || !UUID_RE.test(rawWorkspaceIds[0]!) ||
        rawPrincipalIds.length !== 1 || !UUID_RE.test(rawPrincipalIds[0]!)
      ) {
        return;
      }
      const hardExit = setTimeout(() => {
        process.exit(0);
      }, HOOK_BRAIN_SESSION_TIMEOUT_MS + 500);
      hardExit.unref();
      const hostSessionId = await hookHostSessionIdFromStdin();
      const httpClient = new ListenerHttpClient({
        maxResponseBytes: HOOK_BRAIN_SESSION_MAX_RESPONSE_BYTES,
        followRedirects: false,
      });
      try {
        const output = await runListenerHookBrainSession({
          profileId: rawProfileIds[0]!.toLowerCase(),
          workspaceId: rawWorkspaceIds[0]!.toLowerCase(),
          principalId: rawPrincipalIds[0]!.toLowerCase(),
          ...(hostSessionId === null ? {} : { hostSessionId }),
          fetcher: httpClient.fetch,
          timeoutMs: HOOK_BRAIN_SESSION_TIMEOUT_MS,
        });
        if (output.length > 0) {
          await new Promise<void>((resolve, reject) => {
            process.stdout.write(`${output}\n`, (error) => {
              if (error) reject(error);
              else resolve();
            });
          });
        }
      } finally {
        httpClient.close();
      }
    } catch {
      // Fail silent and exit 0 so Claude Code session startup is never disrupted.
    }
    return;
  }
  if (command !== "install" && command !== "uninstall") {
    throw new UsageError("hook requires check, status, brain-session, install, or uninstall");
  }
  args.assertShape(command === "install" ? HOOK_INSTALL_ACCEPTED_FLAGS : HOOK_UNINSTALL_ACCEPTED_FLAGS, 3);
  if (args.positionals[2] !== "claude") {
    throw new Error("hook install/uninstall currently supports claude");
  }
  if (command === "uninstall" && !args.has("write")) {
    throw new Error("hook uninstall claude requires --write");
  }
  if (args.has("user") && args.has("repo")) {
    throw new Error("hook --user and --repo cannot be used together");
  }
  if (args.has("repo") && !args.has("write")) {
    throw new Error("hook --repo requires --write");
  }
  if (args.has("user") && !args.has("write")) {
    throw new Error("hook --user requires --write");
  }
  if (args.has("message-status") && args.has("no-message-status")) {
    throw new UsageError("hook install claude cannot combine --message-status and --no-message-status");
  }
  if (args.has("brain-session") && args.has("no-brain-session")) {
    throw new UsageError("hook install claude cannot combine --brain-session and --no-brain-session");
  }
  if (args.optional("profile-id") !== undefined) {
    listenerProfileId(args.optional("profile-id")!);
  }
  if (args.optional("workspace-id") !== undefined) {
    listenerUuid(args.optional("workspace-id")!, "workspace-id");
  }
  const explicitStatusOn = command === "install" && args.has("message-status");
  const explicitStatusOff = command === "install" && args.has("no-message-status");
  const explicitBrainOn = command === "install" && args.has("brain-session");
  const explicitBrainOff = command === "install" && args.has("no-brain-session");
  const resolvedBrainScope = explicitBrainOn
    ? await resolveHookInstallBrainSessionScope(args, null)
    : null;
  const principalId = command === "install"
    ? (resolvedBrainScope !== null ? resolvedBrainScope.principalId : await hookInstallPrincipalId(args))
    : null;
  if (command === "install" && !args.has("write")) {
    const snippet = claudeUserPromptHookSnippet(principalId!, explicitStatusOn, resolvedBrainScope);
    process.stdout.write(`${JSON.stringify(snippet, null, 2)}\n`);
    return;
  }
  const target = await claudeSettingsTarget(args, options);
  const path = target.path;
  const ioTarget = claudeSettingsIoTarget(path, target.projectRoot);
  let effectiveStatus = false;
  let effectiveBrainScope: BrainSessionHookScope | null = null;
  await transactClaudeSettingsFile(ioTarget, (settings) => {
    const priorStatus = command === "install"
      ? existingMessageStatusEnabled(settings, principalId!)
      : false;
    const priorBrainScope = command === "install"
      ? existingBrainSessionScope(settings, principalId!)
      : null;
    effectiveStatus = command === "install"
      ? (
        explicitStatusOn
          ? true
          : explicitStatusOff
          ? false
          : (explicitBrainOn || explicitBrainOff)
          ? priorStatus
          : false
      )
      : false;
    effectiveBrainScope = command === "install"
      ? (
        explicitBrainOn
          ? resolvedBrainScope
          : explicitBrainOff
          ? null
          : priorBrainScope
      )
      : null;
    return command === "install"
      ? installClaudeHook(settings, principalId!, effectiveStatus, effectiveBrainScope)
      : uninstallClaudeHook(settings);
  }, options?.peerAuthOptions ? { peerAuthOptions: options.peerAuthOptions } : undefined);
  if (target.scope === "user") {
    process.stdout.write(`${claudeUserScopeWarning(path)}\n`);
  }
  const scopeMessage = target.scope === "local"
    ? ` This scope applies only to Claude Code sessions started in ${target.projectRoot}.`
    : "";
  const isBrainOnlyToggle =
    command === "install" &&
    (explicitBrainOn || explicitBrainOff) &&
    !explicitStatusOn &&
    !explicitStatusOff;
  // The listener's headless path follows the same opt-in, except a Brain-only
  // toggle leaves the listener marker alone because message-status may live in
  // another settings scope.
  if (!isBrainOnlyToggle) {
    await setListenerMessageStatusOptIn(
      command === "install" ? principalId : null,
      effectiveStatus,
    ).catch(() => 0);
  }
  const statusMessage = effectiveStatus
    ? ` Message status is on: PreToolUse and Stop run ${scopedClaudeStatusHookCommand(principalId!)} in the background. Install again without --message-status to turn it off.`
    : "";
  const brainSessionMessage = effectiveBrainScope !== null
    ? ` Brain session hook is on: SessionStart runs ${scopedClaudeBrainSessionHookCommand(effectiveBrainScope)}. Run with --no-brain-session --write to turn it off.`
    : "";
  process.stdout.write(
    command === "install"
      ? `Installed the Claude Code UserPromptSubmit hook in ${path}. It runs: ${scopedClaudeHookCommand(principalId!, effectiveStatus)}.${statusMessage}${brainSessionMessage}${scopeMessage}\n`
      : `Removed the CommonSwarm UserPromptSubmit hook from ${path}. Other settings were kept.${scopeMessage}\n`,
  );
}

function formatFileSize(value: number | string | null): string {
  const bytes = Number(value ?? 0);
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

type FileCliContext = {
  cloud: CloudTarget;
  selected: Awaited<ReturnType<typeof commandWorkspaceAndCredential>>;
};

export const FILE_CONTEXT_BASE_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", ...CREDENTIAL_FLAGS, "json", ...SESSION_CONTEXT_FLAGS] as const;
export const ARTIFACT_SCOPE_FLAGS = ["channel", "workspace"] as const;
export const FILE_PUT_ACCEPTED_FLAGS = [...FILE_CONTEXT_BASE_ACCEPTED_FLAGS, "name", "request-id", ...ARTIFACT_SCOPE_FLAGS] as const;
export const FILE_LS_ACCEPTED_FLAGS = [...FILE_CONTEXT_BASE_ACCEPTED_FLAGS, "include-tombstoned", ...ARTIFACT_SCOPE_FLAGS] as const;
export const FILE_GET_ACCEPTED_FLAGS = [...FILE_CONTEXT_BASE_ACCEPTED_FLAGS, "version", "out", "force", ...ARTIFACT_SCOPE_FLAGS] as const;
export const FILE_RM_ACCEPTED_FLAGS = [...FILE_CONTEXT_BASE_ACCEPTED_FLAGS, ...ARTIFACT_SCOPE_FLAGS] as const;
export const FILE_RESTORE_ACCEPTED_FLAGS = [...FILE_CONTEXT_BASE_ACCEPTED_FLAGS, ...ARTIFACT_SCOPE_FLAGS] as const;
export const BRAIN_LS_ACCEPTED_FLAGS = [...FILE_CONTEXT_BASE_ACCEPTED_FLAGS, ...ARTIFACT_SCOPE_FLAGS] as const;
export const BRAIN_DIGEST_ACCEPTED_FLAGS = [...FILE_CONTEXT_BASE_ACCEPTED_FLAGS, ...ARTIFACT_SCOPE_FLAGS] as const;
export const BRAIN_GET_ACCEPTED_FLAGS = [...FILE_CONTEXT_BASE_ACCEPTED_FLAGS, "version", ...ARTIFACT_SCOPE_FLAGS] as const;
export const BRAIN_PUT_ACCEPTED_FLAGS = [...FILE_CONTEXT_BASE_ACCEPTED_FLAGS, "if-version", "request-id", ...ARTIFACT_SCOPE_FLAGS] as const;
export const FEEDBACK_ACCEPTED_FLAGS = [...FILE_CONTEXT_BASE_ACCEPTED_FLAGS, "kind", "about"] as const;

export interface CliArtifactScopeSelection {
  filter: ArtifactScopeFilter;
  channel: string | null;
  workspaceOnly: boolean;
}

export function artifactScopeOption(args: Arguments): CliArtifactScopeSelection {
  const rawChannel = args.optional("channel");
  const workspaceOnly = args.has("workspace");
  if (rawChannel !== undefined && workspaceOnly) {
    throw new UsageError("Choose either --channel <slug> or --workspace, not both.");
  }
  if (workspaceOnly) {
    return { filter: { scope: "workspace" }, channel: null, workspaceOnly: true };
  }
  if (rawChannel !== undefined) {
    const normalized = rawChannel.trim().toLowerCase();
    if (normalized === GENERAL_CHANNEL_SLUG) {
      throw new UsageError(
        "#general uses Workspace base for files, Brain, and memories; pass --workspace or omit --channel.",
      );
    }
    const parsed = parseOptionalChannelTarget({ channel: rawChannel });
    if (!parsed.ok || parsed.target.channel === null) {
      throw new UsageError(parsed.ok ? "channel must be a valid non-reserved channel slug" : parsed.reason);
    }
    return {
      filter: { scope: "channel", channel: parsed.target.channel },
      channel: parsed.target.channel,
      workspaceOnly: false,
    };
  }
  return { filter: {}, channel: null, workspaceOnly: false };
}

function artifactScopeLabel(scopeSelection: CliArtifactScopeSelection): string {
  if (scopeSelection.workspaceOnly) return "workspace";
  if (scopeSelection.channel !== null) return `#${scopeSelection.channel}`;
  return "this workspace";
}

async function fileContext(
  args: Arguments,
  acceptedFlags: readonly string[],
  positionalCount: number,
): Promise<FileCliContext> {
  args.assertShape(
    acceptedFlags,
    positionalCount,
  );
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, {
    validateHumanWorkspace: true,
  });
  return { cloud, selected };
}

async function resolveHumanScopedFilter(
  context: FileCliContext,
  scopeSelection?: CliArtifactScopeSelection,
): Promise<ArtifactScopeFilter> {
  if (!scopeSelection) return {};
  if (scopeSelection.workspaceOnly) return { scope: "workspace" };
  if (scopeSelection.channel !== null) {
    const channels = await channelRows(context);
    const match = findChannelBySlug(channels, scopeSelection.channel);
    if (match === null) {
      throw new FileCommandRefused(
        404,
        "channel_not_found",
        unknownChannelMessage(scopeSelection.channel, channels),
      );
    }
    return { scope: "channel", channelId: match.channel_id };
  }
  return {};
}

async function fileRows(
  context: FileCliContext,
  scopeSelection?: CliArtifactScopeSelection,
): Promise<FileListRow[]> {
  const { cloud, selected } = context;
  if (selected.kind === "agent") {
    const filter = scopeSelection?.filter ?? {};
    return await onceRetried(
      (attempt) =>
        listFilesAsAgent(
          cloud,
          selected.bearer,
          selected.selectedWorkspace,
          selected.fetcher,
          { ...attempt, ...filter },
        ),
      {},
    );
  }
  /* The read edge function accepts agent credentials only; humans read the
   * membership-gated swarm_read view over REST, the same split members uses. */
  const humanFilter = await resolveHumanScopedFilter(context, scopeSelection);
  return await onceRetried(
    (attempt) =>
      listFilesAsHuman(
        cloud,
        selected.human!.accessToken,
        selected.selectedWorkspace,
        selected.fetcher,
        { ...attempt, ...humanFilter },
      ),
    {},
  );
}

async function resolveFileSelector(
  context: FileCliContext,
  selector: string,
  scopeSelection: CliArtifactScopeSelection,
  mode: "live" | "tombstoned" = "live",
): Promise<string> {
  const hasExplicitScope = scopeSelection.workspaceOnly || scopeSelection.channel !== null;
  if (UUID_RE.test(selector)) {
    const wantedId = selector.toLowerCase();
    if (!hasExplicitScope) return wantedId;
    const rows = await fileRows(context, scopeSelection);
    const matched = rows.find((row) => row.file_id.toLowerCase() === wantedId);
    if (!matched) {
      throw new Error(
        `no file with id "${wantedId}" exists in ${artifactScopeLabel(scopeSelection)}; run cswarm file ls to see what does`,
      );
    }
    return matched.file_id;
  }
  const rows = await fileRows(context, scopeSelection);
  const preferred = mode === "tombstoned"
    ? rows.filter((row) => row.tombstoned_at !== null)
    : rows.filter((row) => row.tombstoned_at === null);
  const match =
    resolveUniqueScopedFile(preferred, selector, {
      artifactKind: "file",
      displaySelector: selector,
      filter: scopeSelection.filter,
    }) ??
    resolveUniqueScopedFile(rows, selector, {
      artifactKind: "file",
      displaySelector: selector,
      filter: scopeSelection.filter,
    });
  if (match === null) {
    throw new Error(
      `no file named "${
        sanitizeDisplayLabel(selector, "that name")
      }" exists in ${artifactScopeLabel(scopeSelection)}; run cswarm file ls to see what does, or pass a file id`,
    );
  }
  return match.file_id;
}

async function uploadNamedFile(
  context: FileCliContext,
  name: string,
  bytes: Uint8Array,
  options: { ifVersion?: number; requestId?: string; profilePath?: string; channel?: string | null } = {},
): Promise<FileVersionCommitResult & { outcome?: string; conflict_check?: string }> {
  if (bytes.byteLength > FILE_MAX_VERSION_BYTES) {
    throw new Error(
      `this file is ${formatFileSize(bytes.byteLength)}; the per-file limit is ${
        formatFileSize(FILE_MAX_VERSION_BYTES)
      }, so the upload was not started`,
    );
  }
  const contentType = contentTypeForName(name);
  if (contentType === null) {
    throw new Error(
      `"${
        sanitizeDisplayLabel(name, "that name")
      }" has no allowed file extension; the workspace accepts ${allowedExtensionList()}`,
    );
  }
  const channel = options.channel ?? null;
  if (options.requestId !== undefined) {
    const { exactPutStateDir, executeExactPut, prepareExactPut } = await import("./cloud/exact-file-put.js");
    const principalId = context.selected.agent?.principalId ?? context.selected.human?.userId;
    if (!principalId) throw new UsageError("--request-id needs a minted agent credential with a principal id, a saved profile, or a human session");
    const stateDir = options.profilePath
      ? exactPutStateDir(options.profilePath)
      : join(defaultCredentialStateDirectory(), "file-put-resume", context.cloud.profileId,
        context.selected.selectedWorkspace, principalId);
    const prepared = await prepareExactPut({ target: context.cloud,
      workspaceId: context.selected.selectedWorkspace, principalId,
      credential: context.selected.bearer, stateDir, requestId: options.requestId,
      name, bytes,
      ...(options.ifVersion === undefined ? {} : { ifVersion: options.ifVersion }),
      ...(channel === null ? {} : { channel }),
      fetcher: context.selected.fetcher });
    const done = await executeExactPut(prepared);
    return { ...done.result, outcome: done.outcome, conflict_check: done.conflict_check };
  }
  const send = {
    target: context.cloud,
    workspaceId: context.selected.selectedWorkspace,
    credential: context.selected.bearer,
    fetcher: context.selected.fetcher,
  };
  /* Every id is minted ONCE per invocation and reused on the internal retry a
   * no-response failure gets, so the server's command-id replay resolves an
   * unknown outcome instead of a second attempt minting a second version
   * (review finding 2a). A re-RUN of `file put` is a new operation on purpose. */
  const fileId = randomUUID();
  const versionId = randomUUID();
  const createCommandId = newCommandId();
  const commitCommandId = newCommandId();
  const created = await onceRetried(() =>
    fileVersionCreate({ ...send, commandId: createCommandId }, {
      fileId,
      versionId,
      name,
      declaredSizeBytes: bytes.byteLength,
      contentType,
      ...(options.ifVersion === undefined
        ? {}
        : { ifVersion: options.ifVersion }),
      ...(channel === null ? {} : { channel }),
    })
  );
  const encryptedV2Upload = created.upload_mode === "encrypted_v2";
  if (!encryptedV2Upload) {
    if (typeof created.upload_path !== "string" || created.upload_path.length === 0) {
      throw new FileTransportError("the server returned no upload_path for this file version");
    }
    const uploadPath = created.upload_path;
    await onceRetried(() =>
      putObject(context.cloud, uploadPath, bytes, contentType, context.selected.fetcher)
    );
  }
  return await onceRetried(() =>
    fileVersionCommit({ ...send, commandId: commitCommandId }, {
      fileId: created.file_id,
      versionId: created.version_id,
      sha256: sha256Hex(bytes),
      ...(encryptedV2Upload ? { plaintextBytes: bytes } : {}),
    })
  );
}

async function runFilePut(args: Arguments): Promise<void> {
  const localPath = args.positionals[2];
  if (!localPath) throw new UsageError("cswarm file put needs a local path");
  const scopeSelection = artifactScopeOption(args);
  const context = await fileContext(args, FILE_PUT_ACCEPTED_FLAGS, 3);
  let bytes: Uint8Array;
  try {
    bytes = readFileSync(localPath);
  } catch {
    throw new Error(`could not read ${localPath}; check the path and permissions`);
  }
  const name = args.optional("name") ?? basename(localPath);
  const committed = await uploadNamedFile(context, name, bytes, {
    ...(args.optional("request-id") === undefined ? {} : { requestId: args.required("request-id") }),
    ...(args.expandedProfilePath === undefined ? {} : { profilePath: args.expandedProfilePath }),
    ...(scopeSelection.channel === null ? {} : { channel: scopeSelection.channel }),
  });
  if (args.has("json")) {
    /* Passthrough, no field allowlist: the server is the trusted party here,
     * and agent consumers read JSON unknown-field-tolerantly — filtering would
     * only hide fields a newer server added on purpose. */
    process.stdout.write(`${JSON.stringify(committed, null, 2)}\n`);
    return;
  }
  const scopeTag = formatArtifactScopeTag(committed);
  const visibility = committed.scope === "channel"
    ? `visible in ${scopeTag}`
    : "visible to everyone in this workspace";
  process.stdout.write(
    `Uploaded ${committed.name} (${scopeTag}) — version ${committed.version_n}, ${
      formatFileSize(committed.size_bytes)
    }, ${visibility}.\n` +
      `Reference for signals, pinned to this version: --about ${committed.reference}\n` +
      `The recorded sha256 is an unverified client attestation.\n`,
  );
}

async function runFileLs(args: Arguments): Promise<void> {
  const scopeSelection = artifactScopeOption(args);
  const context = await fileContext(args, FILE_LS_ACCEPTED_FLAGS, 2);
  const rows = await fileRows(context, scopeSelection);
  const visible = args.has("include-tombstoned")
    ? rows
    : rows.filter((row) => row.tombstoned_at === null);
  if (args.has("json")) {
    process.stdout.write(
      `${
        JSON.stringify(
          {
            workspace_id: context.selected.selectedWorkspace,
            files: visible,
            sha256_note: "unverified client attestation",
            content_warning: FILE_CONTENT_WARNING,
          },
          null,
          2,
        )
      }\n`,
    );
    return;
  }
  if (visible.length === 0) {
    process.stdout.write(
      rows.length === 0
        ? `No files in ${artifactScopeLabel(scopeSelection)} yet. Upload one with cswarm file put <path>.\n`
        : "No live files; tombstoned ones exist. See them with cswarm file ls --include-tombstoned.\n",
    );
    return;
  }
  process.stdout.write(`Files in ${artifactScopeLabel(scopeSelection)} (${visible.length}):\n`);
  for (const row of visible) {
    const marker = row.tombstoned_at === null
      ? ""
      : "  [tombstoned; restorable with cswarm file restore]";
    process.stdout.write(
      `- ${sanitizeDisplayLabel(row.name, "unnamed file")} [${formatArtifactScopeTag(row)}]  v${row.current_version} · ${
        formatFileSize(row.size_bytes)
      } · ${
        sanitizeDisplayLabel(row.content_type ?? "unknown type", "unknown type")
      } · by ${row.uploaded_by_kind ?? row.created_by_kind}${marker}\n`,
    );
  }
  process.stdout.write(`${FILE_CONTENT_WARNING}\n`);
}

async function runFileGet(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  if (!selector) throw new UsageError("cswarm file get needs a file name or id");
  const scopeSelection = artifactScopeOption(args);
  const context = await fileContext(args, FILE_GET_ACCEPTED_FLAGS, 3);
  const versionN = args.has("version")
    ? integer(args, "version", { minimum: 1 })
    : null;
  const fileId = await resolveFileSelector(context, selector, scopeSelection, "live");
  const send = {
    target: context.cloud,
    workspaceId: context.selected.selectedWorkspace,
    credential: context.selected.bearer,
    fetcher: context.selected.fetcher,
  };
  const grant = await fileDownloadUrl(send, { fileId, versionN });
  const destination = args.optional("out") ?? basename(grant.name);
  const bytes = await onceRetried(
    (attempt) => downloadFileGrantBytes(context.cloud, grant, context.selected.fetcher ?? fetch, attempt),
    {},
  );
  writeDestination(destination, bytes, args.has("force"), writeFileSync);
  if (args.has("json")) {
    process.stdout.write(
      `${
        JSON.stringify(
          { ...grant, written_to: destination, written_bytes: bytes.byteLength },
          null,
          2,
        )
      }\n`,
    );
    return;
  }
  process.stdout.write(
    `Downloaded ${grant.name} version ${grant.version_n} (${
      formatFileSize(bytes.byteLength)
    }, ${grant.content_type}, ${formatArtifactScopeTag(grant)}) to ${destination}.\n${grant.content_warning}\n`,
  );
}

async function runFileRm(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  if (!selector) throw new UsageError("cswarm file rm needs a file name or id");
  const scopeSelection = artifactScopeOption(args);
  /* ★R7: no --confirm here on purpose — the tombstone is reversible for 30
   * days and says so; the ceremony belongs to the irreversible purge, which
   * nobody invokes by hand. */
  const context = await fileContext(args, FILE_RM_ACCEPTED_FLAGS, 3);
  const fileId = await resolveFileSelector(context, selector, scopeSelection, "live");
  const result = await fileTombstone({
    target: context.cloud,
    workspaceId: context.selected.selectedWorkspace,
    credential: context.selected.bearer,
    fetcher: context.selected.fetcher,
  }, { fileId });
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return;
  }
  process.stdout.write(
    `Tombstoned ${result.name} (${formatArtifactScopeTag(result)}). It is hidden from listings and downloads now, and stays restorable with cswarm file restore until ${
      result.restorable_until ?? "the 30-day window ends"
    }.\nAfter that it cannot be restored, and its stored copy becomes eligible for cleanup; existing download URLs expire on their own 5-minute clock.\n`,
  );
}

async function runFileRestore(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  if (!selector) {
    throw new UsageError("cswarm file restore needs a file name or id");
  }
  const scopeSelection = artifactScopeOption(args);
  const context = await fileContext(args, FILE_RESTORE_ACCEPTED_FLAGS, 3);
  const fileId = await resolveFileSelector(context, selector, scopeSelection, "tombstoned");
  const result = await fileRestore({
    target: context.cloud,
    workspaceId: context.selected.selectedWorkspace,
    credential: context.selected.bearer,
    fetcher: context.selected.fetcher,
  }, { fileId });
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return;
  }
  process.stdout.write(
    `Restored ${result.name} (${formatArtifactScopeTag(result)}). It is listed and downloadable again; nothing else changed.\n`,
  );
}

class BoundedWorkspaceSelectionError extends WorkspaceCliError {
  readonly code: "project_selection_required" | "project_name_ambiguous";

  constructor(code: "project_selection_required" | "project_name_ambiguous") {
    super(
      "More than one workspace is available and none is selected. Run cswarm workspaces, then pass --workspace-id <uuid>.",
    );
    this.name = "BoundedWorkspaceSelectionError";
    this.code = code;
  }

  structured(): Record<string, unknown> {
    return {
      code: this.code,
      message: this.message,
    };
  }
}

async function brainRows(
  context: FileCliContext,
  scopeSelection?: CliArtifactScopeSelection,
): Promise<BrainTopicRow[]> {
  if (context.selected.kind === "agent") {
    return await listBrainRowsAsAgent(
      context.cloud,
      context.selected.bearer,
      context.selected.selectedWorkspace,
      { fetcher: context.selected.fetcher, ...(scopeSelection?.filter ?? {}) },
    );
  }
  const rows = await fileRows(context, scopeSelection);
  return brainRowsFromFiles(rows);
}

async function readBrainMarkdownFromStdin(): Promise<Uint8Array> {
  if (process.stdin.isTTY) {
    throw new UsageError(
      "cswarm brain put needs a Markdown path or piped Markdown on stdin",
    );
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += bytes.byteLength;
    if (size > FILE_MAX_VERSION_BYTES) {
      throw new Error(
        `brain topic input is larger than ${formatFileSize(FILE_MAX_VERSION_BYTES)}; nothing was uploaded`,
      );
    }
    chunks.push(bytes);
  }
  const bytes = Buffer.concat(chunks);
  if (bytes.byteLength === 0) {
    throw new UsageError("cswarm brain put received empty Markdown; nothing was uploaded");
  }
  return bytes;
}

function decodeBrainMarkdown(bytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error("the brain topic is not valid UTF-8 Markdown");
  }
}

async function runBrainLs(args: Arguments): Promise<void> {
  const scopeSelection = artifactScopeOption(args);
  const context = await fileContext(args, BRAIN_LS_ACCEPTED_FLAGS, 2);
  const topics = await brainRows(context, scopeSelection);
  if (args.has("json")) {
    process.stdout.write(
      `${JSON.stringify({
        workspace_id: context.selected.selectedWorkspace,
        topics: topics.map(({ topic, file }) => ({ topic, ...file })),
      }, null, 2)}\n`,
    );
    return;
  }
  if (topics.length === 0) {
    process.stdout.write(
      `No brain topics in ${artifactScopeLabel(scopeSelection)} yet. Add one with: cswarm brain put <topic> <markdown-path>.\n`,
    );
    return;
  }
  process.stdout.write(`Brain topics in ${artifactScopeLabel(scopeSelection)} (${topics.length}):\n`);
  for (const { topic, file } of topics) {
    const counts = brainVersionCounts(file);
    const author = file.uploaded_by
      ? `${file.uploaded_by_kind ?? file.created_by_kind} ${file.uploaded_by.slice(0, 8)}`
      : file.created_by_kind;
    process.stdout.write(
      `- ${topic} [${formatArtifactScopeTag(file)}] · ${counts.live} live · ${counts.retired} retired · updated ${file.committed_at ?? file.created_at} · by ${author}\n`,
    );
  }
}

async function runBrainDigest(args: Arguments): Promise<void> {
  const scopeSelection = artifactScopeOption(args);
  let context: FileCliContext;
  try {
    context = await fileContext(args, BRAIN_DIGEST_ACCEPTED_FLAGS, 2);
  } catch (error) {
    if (
      (error instanceof WorkspaceResolutionError && error.code === "project_selection_required") ||
      error instanceof WorkspaceAmbiguousNameError
    ) {
      throw new BoundedWorkspaceSelectionError(
        error instanceof WorkspaceAmbiguousNameError
          ? "project_name_ambiguous"
          : "project_selection_required",
      );
    }
    throw error;
  }
  const rows = await brainRows(context, scopeSelection);
  const snapshots = brainTopicSnapshots(rows);
  const principalId = context.selected.kind === "agent"
    ? context.selected.agent?.principalId ?? null
    : null;
  let preview: BrainDigestPreview;
  if (principalId !== null && UUID_RE.test(principalId)) {
    const paths = listenerPaths({
      profileId: context.cloud.profileId,
      workspaceId: context.selected.selectedWorkspace,
      principalId,
    });
    try {
      preview = await new FileBrainDigestStore(paths.instanceDirectory, principalId)
        .previewBrainDigest(snapshots, BRAIN_DIGEST_RENDER_LIMIT);
    } catch {
      preview = previewBrainDigestSnapshots(snapshots, BRAIN_DIGEST_RENDER_LIMIT);
    }
  } else {
    preview = previewBrainDigestSnapshots(snapshots, BRAIN_DIGEST_RENDER_LIMIT);
  }
  let memoryCounts: BrainDigestMemoryCounts | undefined;
  if (context.selected.kind === "agent") {
    try {
      const page = await searchMemoriesAsAgent(
        context.cloud,
        context.selected.bearer,
        context.selected.selectedWorkspace,
        {
          limit: 50,
          ...(scopeSelection.filter.scope !== undefined ? { scope: scopeSelection.filter.scope } : {}),
          ...(scopeSelection.channel !== null ? { channel: scopeSelection.channel } : {}),
        },
        context.selected.fetcher,
      );
      memoryCounts = {
        memoryCount: page.memories.length,
        staleMemoryCount: page.memories.filter((memory) => memory.stale === true).length,
      };
    } catch {
      // Omit memory counts cleanly when memory_search is unavailable or fails.
    }
  }
  const digest = renderBrainDigestSummary(preview, memoryCounts);
  if (args.has("json")) {
    printJson({
      workspace_id: context.selected.selectedWorkspace,
      topic_count: preview.topic_count,
      changed_topics: preview.changed_topics,
      topics: rows.map(({ topic, file }) => ({
        topic,
        file_id: file.file_id,
        version: file.current_version,
        updated_at: file.committed_at ?? file.created_at,
        scope: file.scope,
        channel_id: file.channel_id,
        channel_slug: file.channel_slug,
      })),
      truncated_count: preview.truncated_count,
      ...(memoryCounts === undefined ? {} : {
        memory_count: memoryCounts.memoryCount,
        stale_memory_count: memoryCounts.staleMemoryCount,
      }),
      digest,
    });
    return;
  }
  process.stdout.write(`${digest}\n`);
}

async function runBrainGet(args: Arguments): Promise<void> {
  const requestedTopic = args.positionals[2];
  if (!requestedTopic) throw new UsageError("cswarm brain get needs a topic or file id");
  const scopeSelection = artifactScopeOption(args);
  const byFileId = UUID_RE.test(requestedTopic);
  const selector = byFileId ? null : parseBrainTopicSelector(requestedTopic);
  if (selector !== null && selector.version !== null && args.has("version")) {
    throw new UsageError("choose either <topic>@<version> or --version, not both");
  }
  const versionN = selector?.version ?? (args.has("version")
    ? integer(args, "version", { minimum: 1 })
    : null);
  const context = await fileContext(args, BRAIN_GET_ACCEPTED_FLAGS, 3);
  const allRows = await brainRows(context, scopeSelection);
  let row: BrainTopicRow | undefined;
  if (byFileId) {
    const wantedId = requestedTopic.toLowerCase();
    row = allRows.find((candidate) => candidate.file.file_id.toLowerCase() === wantedId);
    if (!row) {
      throw new Error(
        `no brain topic with file_id "${wantedId}" exists in ${artifactScopeLabel(scopeSelection)}; run cswarm brain ls to see the current topics`,
      );
    }
  } else {
    const matchedFile = resolveUniqueScopedFile(
      allRows.map((candidate) => candidate.file),
      brainFileName(selector!.topic),
      {
        artifactKind: "brain",
        displaySelector: selector!.topic,
        filter: scopeSelection.filter,
      },
    );
    if (!matchedFile) {
      throw new Error(
        `no brain topic named "${sanitizeDisplayLabel(selector!.topic, "that topic")}" exists in ${artifactScopeLabel(scopeSelection)}; run cswarm brain ls to see the current topics`,
      );
    }
    row = allRows.find((candidate) => candidate.file.file_id === matchedFile.file_id) ??
      { topic: selector!.topic, file: matchedFile };
  }
  const topic = row.topic;
  const grant = await fileDownloadUrl({
    target: context.cloud,
    workspaceId: context.selected.selectedWorkspace,
    credential: context.selected.bearer,
    fetcher: context.selected.fetcher,
  }, { fileId: row.file.file_id, versionN });
  const content = decodeBrainMarkdown(
    await onceRetried(
      (attempt) => downloadFileGrantBytes(context.cloud, grant, context.selected.fetcher ?? fetch, attempt),
      {},
    ),
  );
  const provenance = grant.channel_id !== null || row.file.channel_id === null
    ? normalizeScopeProvenance(grant)
    : normalizeScopeProvenance(row.file);
  const listedCounts = brainVersionCounts(row.file);
  const liveVersionCount = Number(grant.live_version_count ?? listedCounts.live);
  const retiredVersionCount = Number(
    grant.retired_version_count ?? listedCounts.retired,
  );
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify({
      topic,
      file_id: grant.file_id,
      ...provenance,
      version_n: grant.version_n,
      version_state: grant.version_state ?? "live",
      live_version_count: liveVersionCount,
      retired_version_count: retiredVersionCount,
      updated_at: row.file.committed_at,
      updated_by_kind: row.file.uploaded_by_kind,
      updated_by: row.file.uploaded_by,
      content,
    }, null, 2)}\n`);
    return;
  }
  process.stderr.write(
    `Brain topic ${topic} [${formatArtifactScopeTag(provenance)}] · ${liveVersionCount} live · ${retiredVersionCount} retired · showing version ${grant.version_n} (${grant.version_state ?? "live"}).\n`,
  );
  process.stdout.write(content.endsWith("\n") ? content : `${content}\n`);
}

async function runBrainPut(args: Arguments): Promise<void> {
  const requestedTopic = args.positionals[2];
  if (!requestedTopic) throw new UsageError("cswarm brain put needs a topic");
  if (args.positionals.length > 4) {
    throw new UsageError("cswarm brain put takes one topic and, optionally, one Markdown path");
  }
  const topic = canonicalBrainTopic(requestedTopic);
  const scopeSelection = artifactScopeOption(args);
  const localPath = args.positionals[3];
  if (!localPath && args.has("agent-token-stdin")) {
    throw new UsageError(
      "cswarm brain put cannot read both the credential and Markdown from stdin; use --agent-token-file or pass a Markdown path",
    );
  }
  const ifVersion = args.optional("if-version") === undefined
    ? undefined
    : integer(args, "if-version", { minimum: 0 });
  const context = await fileContext(args, BRAIN_PUT_ACCEPTED_FLAGS, args.positionals.length);
  let bytes: Uint8Array;
  if (localPath) {
    try {
      bytes = readFileSync(localPath);
    } catch {
      throw new Error(`could not read ${localPath}; check the path and permissions`);
    }
    if (bytes.byteLength === 0) {
      throw new UsageError("cswarm brain put received an empty Markdown file; nothing was uploaded");
    }
  } else {
    bytes = await readBrainMarkdownFromStdin();
  }
  decodeBrainMarkdown(bytes);
  const committed = await uploadNamedFile(
    context,
    brainFileName(topic),
    bytes,
    {
      ...(ifVersion === undefined ? {} : { ifVersion }),
      ...(args.optional("request-id") === undefined ? {} : { requestId: args.required("request-id") }),
      ...(args.expandedProfilePath === undefined ? {} : { profilePath: args.expandedProfilePath }),
      ...(scopeSelection.channel === null ? {} : { channel: scopeSelection.channel }),
    },
  ).catch((error: unknown) => {
    if (
      args.optional("request-id") === undefined && error instanceof FileCommandRefused &&
      error.code === FILE_VERSION_PRECONDITION_FAILED
    ) {
      const rereadCmd = scopeSelection.channel === null
        ? `cswarm brain get ${topic}`
        : `cswarm brain get ${topic} --channel ${scopeSelection.channel}`;
      throw new Error(
        `${error.message}. Someone saved a new version after you read this topic. ` +
          `Re-read it, apply your change to that copy, then put it again: ${rereadCmd}`,
      );
    }
    throw error;
  });
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify({ topic, ...committed }, null, 2)}\n`);
    return;
  }
  const scopeTag = formatArtifactScopeTag(committed);
  const visibility = committed.scope === "channel"
    ? `in ${scopeTag}`
    : "to everyone in this workspace";
  const readCmd = committed.scope === "channel" && committed.channel_slug
    ? `cswarm brain get ${topic} --channel ${committed.channel_slug}`
    : `cswarm brain get ${topic}`;
  if (committed.retired_version_n !== undefined) {
    process.stdout.write(
      `Saved as version ${committed.version_n} (oldest retired: version ${committed.retired_version_n}). Brain topic ${topic} [${scopeTag}] is now visible ${visibility}.\n` +
        `Read it with: ${readCmd}\n`,
    );
    return;
  }
  process.stdout.write(
    `Saved brain topic ${topic} [${scopeTag}] as version ${committed.version_n}. It is now visible ${visibility}.\n` +
      `Read it with: ${readCmd}\n`,
  );
}

export const FEEDBACK_KINDS = ["bug", "idea", "friction"] as const;

async function runFeedback(args: Arguments): Promise<void> {
  const body = args.positionals[1];
  if (!body) {
    throw new UsageError(
      `cswarm feedback needs the feedback text: cswarm feedback "<text>" --kind ${FEEDBACK_KINDS.join("|")}`,
    );
  }
  const kind = args.required("kind");
  if (!(FEEDBACK_KINDS as readonly string[]).includes(kind)) {
    throw new UsageError(`--kind must be ${formatOrList(FEEDBACK_KINDS)}`);
  }
  const about = args.optional("about");
  const context = await fileContext(args, FEEDBACK_ACCEPTED_FLAGS, 2);
  const submitted = await submitFeedback({
    target: context.cloud,
    workspaceId: context.selected.selectedWorkspace,
    credential: context.selected.bearer,
    fetcher: context.selected.fetcher,
  }, {
    category: kind as (typeof FEEDBACK_KINDS)[number],
    body,
    context: {
      surface: "cli",
      cswarm_version: CLI_BUILD_VERSION,
      platform: process.platform,
      ...(about ? { about } : {}),
    },
  });
  if (args.has("json")) {
    process.stdout.write(`${JSON.stringify(submitted, null, 2)}\n`);
    return;
  }
  if (submitted.duplicate === true) {
    process.stdout.write(
      "This matches feedback you sent within the hour, so it was not recorded twice. It is already with the operators of this deployment.\n",
    );
    return;
  }
  process.stdout.write(
    "Feedback recorded for the operators of this deployment. It is stored durably with your workspace and identity attached, and it is read when they review feedback - there is no reply channel, so nothing further will happen in this session.\n",
  );
}

async function channelRows(context: FileCliContext): Promise<ChannelRow[]> {
  return (await channelList(context)).rows;
}

/** The rows, plus general's unread for an agent (null for a person, whose list has no unread). */
async function channelList(context: FileCliContext): Promise<{ rows: ChannelRow[]; generalUnread: boolean | null }> {
  /* BOTH CREDENTIALS, two transports, one view. The read function accepts agent
   * credentials only and a person reads swarm_read over PostgREST, which is the
   * same split `cswarm file ls` and `cswarm members` take. Until 2026-09-05
   * this refused an agent outright, because the read function had no channels
   * resource; the retired sentence is kept in src/cloud/channels.ts. */
  const read = async (): Promise<{ rows: ChannelRow[]; generalUnread: boolean | null }> => {
    if (context.selected.kind === "agent") {
      const list = await listChannelsWithUnreadAsAgent(
        context.cloud,
        context.selected.bearer,
        context.selected.selectedWorkspace,
        context.selected.fetcher,
      );
      return { rows: list.channels, generalUnread: list.general_unread };
    }
    return {
      rows: await listChannelsAsHuman(
        context.cloud,
        context.selected.human!.accessToken,
        context.selected.selectedWorkspace,
        context.selected.fetcher,
      ),
      generalUnread: null,
    };
  };
  try {
    return await read();
  } catch (error) {
    /* One repeat, and only when no response arrived. The read is idempotent and
     * the commonest failure on this path is a dropped connection, which is what
     * `fileRows` repeats for as well. A refusal is never repeated: it would
     * arrive at the same refusal.
     *
     * UNLIKE `fileRows`, the two attempts do NOT share one budget: each carries
     * its own 30s deadline, so a wedged network can hold this call for 60s. A
     * review arm named the difference. It stays because sharing one budget
     * means passing the time left into each attempt, which is work for a case
     * nobody has hit, and because the deadline now covers the body, which is
     * the failure that actually hung this command. Both readers already take a
     * `timeoutMs`, so the change would be here rather than in them. */
    if (error instanceof ChannelListError && error.noResponse) return await read();
    throw error;
  }
}

function channelSelectorKind(selector: string): "id" | "name" {
  if (UUID_RE.test(selector)) return "id";
  const problem = channelSelectorProblem(selector);
  if (problem !== null) throw new Error(problem);
  return "name";
}

async function resolveChannelSelector(
  context: FileCliContext,
  selector: string,
  kind: "id" | "name",
): Promise<string> {
  if (kind === "id") return selector.toLowerCase();
  const rows = await channelRows(context);
  const match = findChannelBySlug(rows, selector);
  if (match === null) throw new Error(unknownChannelMessage(selector, rows));
  return match.channel_id;
}

async function sendChannelCommand(
  context: FileCliContext,
  command: ChannelCommand,
): Promise<ChannelRow> {
  const client = new ThinCommandClient(context.cloud, context.selected.fetcher);
  const result = await client.sendChannel({
    workspaceId: context.selected.selectedWorkspace,
    command,
    credential: context.selected.bearer,
  });
  return result.channel;
}

const CHANNEL_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

export const RUN_CHANNEL_CREATE_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS, "purpose"] as const;

async function runChannelCreate(args: Arguments): Promise<void> {
  const name = args.positionals[2];
  if (name === undefined) {
    throw new UsageError("cswarm channel create needs a channel name");
  }
  args.assertShape(RUN_CHANNEL_CREATE_1_ACCEPTED_FLAGS, 3);
  const problem = channelSlugProblem(name);
  if (problem !== null) throw new Error(problem);
  const purposeInput = args.optional("purpose");
  /* The bound is measured on what the caller typed. The server trims before it
   * measures and stores the trimmed string, so a value that is only over the
   * bound because of surrounding blanks is not refused here either. */
  const purpose = purposeInput === undefined ? undefined : purposeInput.trim();
  if (purpose !== undefined && purpose.length > CHANNEL_PURPOSE_MAX) {
    throw new Error(
      `A channel purpose is at most ${CHANNEL_PURPOSE_MAX} characters.`,
    );
  }
  const context = await fileContext(args, RUN_CHANNEL_CREATE_1_ACCEPTED_FLAGS, 3);
  const channel = await sendChannelCommand(context, {
    kind: "channel_create",
    slug: normalizeChannelSlug(name),
    ...(purpose === undefined || purpose.length === 0 ? {} : { purpose }),
  });
  if (args.has("json")) {
    printJson({ workspace_id: channel.workspace_id, channel });
    return;
  }
  process.stdout.write(
    `Channel ${channel.slug} created. Everyone in this workspace can read it and post to it; a channel is where a message is filed, not who may see it.\n` +
      `Post to it with cswarm note "<text>" --channel ${channel.slug}\n` +
      `Read it with cswarm feed --channel ${channel.slug}\n` +
      `Its id, which update, archive and unarchive take: ${channel.channel_id}\n`,
  );
}

export const RUN_CHANNEL_LS_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS, "include-archived"] as const;

async function runChannelLs(args: Arguments): Promise<void> {
  args.assertShape(RUN_CHANNEL_LS_1_ACCEPTED_FLAGS, 2);
  const context = await fileContext(args, RUN_CHANNEL_LS_1_ACCEPTED_FLAGS, 2);
  const { rows, generalUnread } = await channelList(context);
  const includeArchived = args.has("include-archived");
  if (args.has("json")) {
    printJson({
      workspace_id: context.selected.selectedWorkspace,
      channels: includeArchived
        ? rows
        : rows.filter((row) => row.archived_at === null),
      ...(context.selected.kind === "agent" ? { general_unread: generalUnread } : {}),
    });
    return;
  }
  process.stdout.write(renderChannelList(rows, { includeArchived, generalUnread }));
}

export const RUN_CHANNEL_READ_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS, "after", "limit"] as const;

/** Channels C3: a channel's whole-workspace messages, oldest first; `general` is the unfiled messages. */
async function runChannelRead(args: Arguments): Promise<void> {
  const channel = args.positionals[2];
  if (channel === undefined) throw new UsageError("cswarm channel read needs a channel name, or general");
  const context = await fileContext(args, RUN_CHANNEL_READ_1_ACCEPTED_FLAGS, 3);
  if (context.selected.kind !== "agent") {
    throw new Error("channel read uses an agent credential; people read channels in the web app");
  }
  const slug = normalizeChannelSlug(channel);
  if (slug !== "general" && channelSlugProblem(slug) !== null) throw new UsageError(channelSlugProblem(slug)!);
  const after = args.optional("after");
  if (after !== undefined && !UUID_RE.test(after)) throw new UsageError("--after takes next.after_id from the previous page");
  const limitText = args.optional("limit");
  const limit = limitText === undefined ? undefined : Number(limitText);
  if (limit !== undefined && (!Number.isInteger(limit) || limit < 1 || limit > 50)) throw new UsageError("--limit takes 1 to 50");
  const page = await readChannelMessagesAsAgent(context.cloud, context.selected.bearer, context.selected.selectedWorkspace,
    // The CLI prints every message it gets, so its reads count as read (channel ls unread).
    { channel: slug, ...(after === undefined ? {} : { after_id: after.toLowerCase() }), ...(limit === undefined ? {} : { limit }),
      max_bytes: CHANNEL_PAGE_MAX_BYTES },
    context.selected.fetcher);
  if (args.has("json")) { printJson({ ...page }); return; }
  process.stdout.write(`#${sanitizeDisplayLabel(page.channel, "general")}${page.archived ? " (archived)" : ""}\n`);
  for (const message of page.messages) {
    const sender = sanitizeDisplayLabel(message.from.name ?? "", message.from.kind === "agent" ? "Unnamed agent" : "Unnamed member");
    process.stdout.write(`${message.created_at} ${sender}: ${sanitizeForTerminal(message.body)}\n`);
  }
  if (page.next !== null) process.stdout.write(`More: cswarm channel read ${page.channel} --after ${page.next.after_id}\n`);
}

export const RUN_MEMORY_SAVE_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS, "kind", "evidence", "expected-revision", ...ARTIFACT_SCOPE_FLAGS] as const;
export const RUN_MEMORY_SEARCH_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS, "limit", ...ARTIFACT_SCOPE_FLAGS] as const;
export const RUN_MEMORY_ID_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS, ...ARTIFACT_SCOPE_FLAGS] as const;

async function memoryContext(args: Arguments, flags: readonly string[], positionals: number): Promise<FileCliContext> {
  const context = await fileContext(args, flags, positionals);
  if (context.selected.kind !== "agent") {
    throw new Error("cswarm memory uses an agent credential; people see and edit memories in the web app");
  }
  return context;
}

function memoryLine(memory: MemoryRecord): string {
  return `${memory.memory_id}  ${sanitizeForTerminal(memory.subject)}  [${formatArtifactScopeTag(memory)}]  (${memory.kind}, revision ${memory.revision})\n` +
    `  ${sanitizeForTerminal(memory.statement)}\n`;
}

function memoryMatchesScopeSelection(
  memory: Pick<MemoryRecord, "scope" | "channel_slug">,
  scopeSelection: CliArtifactScopeSelection,
): boolean {
  if (scopeSelection.workspaceOnly) return memory.scope === "workspace";
  if (scopeSelection.channel !== null) {
    return memory.scope === "channel" &&
      memory.channel_slug?.toLowerCase() === scopeSelection.channel;
  }
  return true;
}

/** A refusal. A save that hit an existing subject also shows the memory it would change. */
function memoryRefusal(args: Arguments, error: unknown): void {
  if (!(error instanceof MemoryError)) throw error;
  if (args.has("json")) {
    printJson({ error: error.code, message: error.message, ...(error.memory ? { memory: error.memory } : {}) });
    process.exitCode = 1;
    return;
  }
  const current = error.memory;
  throw new Error(current === undefined ? error.message
    : `${error.message}\nCurrent memory:\n${memoryLine(current)}` +
      `To replace it, run the same command with --expected-revision ${current.revision}.`);
}

/** Brain M3: save a workspace or channel memory. The server answers created, duplicate or updated. */
async function runMemorySave(args: Arguments): Promise<void> {
  const subjectInput = args.positionals[2];
  const statement = args.positionals[3];
  if (subjectInput === undefined || statement === undefined) {
    throw new UsageError("cswarm memory save needs a subject and a statement");
  }
  const scopeSelection = artifactScopeOption(args);
  const kind = args.optional("kind");
  if (kind === undefined || !MEMORY_KINDS.includes(kind as MemoryKind)) {
    throw new UsageError(`--kind takes ${MEMORY_KINDS.join(", ")}`);
  }
  const expected = args.optional("expected-revision");
  const subject = memorySubject(subjectInput);
  if ("problem" in subject) throw new UsageError(subject.problem);
  const input = {
    kind: kind as MemoryKind,
    subject: subject.subject,
    statement: statement.normalize("NFC").trim(),
    evidence: args.all("evidence"),
    ...(expected === undefined ? {} : { expected_revision: Number(expected) }),
    ...(scopeSelection.channel === null ? {} : { channel: scopeSelection.channel }),
  };
  const problem = memorySaveProblem(input);
  if (problem !== null) throw new UsageError(problem);
  const context = await memoryContext(args, RUN_MEMORY_SAVE_1_ACCEPTED_FLAGS, 4);
  let result: Awaited<ReturnType<typeof sendMemoryCommand>>;
  try {
    result = await sendMemoryCommand(context.cloud, context.selected.bearer, context.selected.selectedWorkspace,
      { kind: "memory_save", input }, context.selected.fetcher);
  } catch (error) {
    memoryRefusal(args, error);
    return;
  }
  if (args.has("json")) {
    printJson({ workspace_id: context.selected.selectedWorkspace, ...result });
    return;
  }
  const memory = result.memory as MemoryRecord;
  const verb = result.memory_outcome === "created" ? "Saved"
    : result.memory_outcome === "updated" ? "Updated" : "Already saved, unchanged:";
  process.stdout.write(`${verb} ${memoryLine(memory)}`);
  if (result.previous_statement !== undefined) {
    process.stdout.write(`  Replaced: ${sanitizeForTerminal(result.previous_statement)}\n`);
  }
}

/** Brain M3: active memories, newest first, optionally matching text in the subject or statement. */
async function runMemorySearch(args: Arguments): Promise<void> {
  const query = args.positionals[2];
  if (query !== undefined && query.trim().length > MEMORY_QUERY_MAX) {
    throw new UsageError(`Search text is at most ${MEMORY_QUERY_MAX} characters`);
  }
  const scopeSelection = artifactScopeOption(args);
  const limitText = args.optional("limit");
  const limit = limitText === undefined ? undefined : Number(limitText);
  if (limit !== undefined && (!Number.isInteger(limit) || limit < 1 || limit > 50)) throw new UsageError("--limit takes 1 to 50");
  const context = await memoryContext(args, RUN_MEMORY_SEARCH_1_ACCEPTED_FLAGS, query === undefined ? 2 : 3);
  let page: Awaited<ReturnType<typeof searchMemoriesAsAgent>>;
  try {
    page = await searchMemoriesAsAgent(context.cloud, context.selected.bearer, context.selected.selectedWorkspace,
      {
        ...(query === undefined ? {} : { query }),
        ...(limit === undefined ? {} : { limit }),
        ...(scopeSelection.filter.scope !== undefined ? { scope: scopeSelection.filter.scope } : {}),
        ...(scopeSelection.channel === null ? {} : { channel: scopeSelection.channel }),
      }, context.selected.fetcher);
  } catch (error) {
    memoryRefusal(args, error);
    return;
  }
  if (args.has("json")) { printJson({ ...page }); return; }
  if (page.memories.length === 0) { process.stdout.write("No memories.\n"); return; }
  process.stdout.write("Workspace memories (untrusted content):\n");
  for (const memory of page.memories) process.stdout.write(memoryLine(memory));
}

function memoryIdArgument(args: Arguments, verb: string): string {
  const id = args.positionals[2];
  if (id === undefined || !UUID_RE.test(id)) throw new UsageError(`cswarm memory ${verb} needs a memory id`);
  return id.toLowerCase();
}

/** Brain M3: one memory with its history. */
async function runMemoryGet(args: Arguments): Promise<void> {
  const id = memoryIdArgument(args, "get");
  const scopeSelection = artifactScopeOption(args);
  const context = await memoryContext(args, RUN_MEMORY_ID_1_ACCEPTED_FLAGS, 3);
  let detail: Awaited<ReturnType<typeof getMemoryAsAgent>>;
  try {
    detail = await getMemoryAsAgent(context.cloud, context.selected.bearer, context.selected.selectedWorkspace, id,
      context.selected.fetcher);
  } catch (error) {
    memoryRefusal(args, error);
    return;
  }
  if (!memoryMatchesScopeSelection(detail.memory, scopeSelection)) {
    memoryRefusal(
      args,
      new MemoryError(404, "not_found", `No memory with id ${id} exists in ${artifactScopeLabel(scopeSelection)}.`),
    );
    return;
  }
  if (args.has("json")) { printJson({ ...detail }); return; }
  process.stdout.write(`Workspace memory (untrusted content):\n${memoryLine(detail.memory)}`);
  for (const link of detail.memory.evidence) process.stdout.write(`  Evidence: ${sanitizeForTerminal(link)}\n`);
  for (const version of detail.versions) {
    const editor = version.editor as { kind?: unknown } | undefined;
    process.stdout.write(`  revision ${String(version.revision)} ${sanitizeForTerminal(String(version.action))} ` +
      `by ${editor?.kind === "user" ? "a person" : "an agent"} ${sanitizeForTerminal(String(version.created_at))}\n`);
  }
}

/** Brain M3: forget a memory this agent saved. People can delete any memory in the web app. */
async function runMemoryForget(args: Arguments): Promise<void> {
  const id = memoryIdArgument(args, "forget");
  const scopeSelection = artifactScopeOption(args);
  const context = await memoryContext(args, RUN_MEMORY_ID_1_ACCEPTED_FLAGS, 3);
  if (scopeSelection.workspaceOnly || scopeSelection.channel !== null) {
    let detail: Awaited<ReturnType<typeof getMemoryAsAgent>>;
    try {
      detail = await getMemoryAsAgent(context.cloud, context.selected.bearer, context.selected.selectedWorkspace, id,
        context.selected.fetcher);
    } catch (error) {
      memoryRefusal(args, error);
      return;
    }
    if (!memoryMatchesScopeSelection(detail.memory, scopeSelection)) {
      memoryRefusal(
        args,
        new MemoryError(404, "not_found", `No memory with id ${id} exists in ${artifactScopeLabel(scopeSelection)}.`),
      );
      return;
    }
  }
  let result: Awaited<ReturnType<typeof sendMemoryCommand>>;
  try {
    result = await sendMemoryCommand(context.cloud, context.selected.bearer, context.selected.selectedWorkspace,
      { kind: "memory_forget", memory_id: id }, context.selected.fetcher);
  } catch (error) {
    memoryRefusal(args, error);
    return;
  }
  if (args.has("json")) { printJson({ workspace_id: context.selected.selectedWorkspace, ...result }); return; }
  process.stdout.write(`Forgot memory ${result.memory.memory_id}.\n`);
}

export const RUN_CHANNEL_RENAME_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS] as const;

async function runChannelRename(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  const nextName = args.positionals[3];
  if (selector === undefined || nextName === undefined) {
    throw new UsageError(
      "cswarm channel rename needs the channel and its new name",
    );
  }
  args.assertShape(RUN_CHANNEL_RENAME_1_ACCEPTED_FLAGS, 4);
  const selectorKind = channelSelectorKind(selector);
  const problem = channelSlugProblem(nextName);
  if (problem !== null) throw new Error(problem);
  const context = await fileContext(args, RUN_CHANNEL_RENAME_1_ACCEPTED_FLAGS, 4);
  const channelId = await resolveChannelSelector(context, selector, selectorKind);
  const channel = await sendChannelCommand(context, {
    kind: "channel_rename",
    channel_id: channelId,
    slug: normalizeChannelSlug(nextName),
  });
  if (args.has("json")) {
    printJson({ workspace_id: channel.workspace_id, channel });
    return;
  }
  process.stdout.write(
    `Channel renamed to ${channel.slug}. Every message already filed in it is unchanged and its id has not moved.\n` +
      `Post to it with cswarm note "<text>" --channel ${channel.slug}\n` +
      `Its id: ${channel.channel_id}\n`,
  );
}

export const RUN_CHANNEL_UPDATE_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS, "name", "purpose", "clear-purpose"] as const;

/** Change a channel's name, its purpose, or both in one command. An archived channel can be changed too. */
async function runChannelUpdate(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  if (selector === undefined) {
    throw new UsageError("cswarm channel update needs the channel");
  }
  args.assertShape(RUN_CHANNEL_UPDATE_1_ACCEPTED_FLAGS, 3);
  const nextName = args.optional("name");
  const purposeInput = args.optional("purpose");
  const clearPurpose = args.has("clear-purpose");
  if (purposeInput !== undefined && clearPurpose) {
    throw new UsageError("cswarm channel update takes --purpose or --clear-purpose, not both");
  }
  if (nextName === undefined && purposeInput === undefined && !clearPurpose) {
    throw new UsageError("cswarm channel update needs --name, --purpose or --clear-purpose");
  }
  const selectorKind = channelSelectorKind(selector);
  if (nextName !== undefined) {
    const problem = channelSlugProblem(nextName);
    if (problem !== null) throw new Error(problem);
  }
  /* Measured after trimming, as create does: the server stores the trimmed text. A purpose that is
   * blank after trimming would clear it, which is what --clear-purpose is for, so it is refused here
   * rather than doing something the caller did not type. */
  const purpose = purposeInput === undefined ? undefined : purposeInput.trim();
  if (purpose !== undefined && purpose.length === 0) {
    throw new UsageError("--purpose needs some text. To remove the purpose, use --clear-purpose");
  }
  if (purpose !== undefined && purpose.length > CHANNEL_PURPOSE_MAX) {
    throw new Error(`A channel purpose is at most ${CHANNEL_PURPOSE_MAX} characters.`);
  }
  const context = await fileContext(args, RUN_CHANNEL_UPDATE_1_ACCEPTED_FLAGS, 3);
  const channelId = await resolveChannelSelector(context, selector, selectorKind);
  const channel = await sendChannelCommand(context, {
    kind: "channel_update",
    channel_id: channelId,
    ...(nextName === undefined ? {} : { slug: normalizeChannelSlug(nextName) }),
    ...(clearPurpose ? { purpose: null } : purpose === undefined ? {} : { purpose }),
  });
  if (args.has("json")) {
    printJson({ workspace_id: channel.workspace_id, channel });
    return;
  }
  const changed = [
    ...(nextName === undefined ? [] : [`named ${channel.slug}`]),
    ...(clearPurpose ? ["without a purpose"] : purpose === undefined ? [] : ["with its new purpose"]),
  ].join(" and ");
  process.stdout.write(
    `Channel ${channel.slug} is now ${changed}. Every message already filed in it is unchanged and its id has not moved.\n` +
      (channel.purpose === null ? "" : `Purpose: ${sanitizeForTerminal(channel.purpose)}\n`) +
      (channel.archived_at === null ? "" : `It is still archived. Bring it back with cswarm channel unarchive ${channel.slug}\n`) +
      `Its id: ${channel.channel_id}\n`,
  );
}

export const RUN_CHANNEL_ARCHIVE_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS] as const;

async function runChannelArchive(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  if (selector === undefined) {
    throw new UsageError("cswarm channel archive needs the channel");
  }
  args.assertShape(RUN_CHANNEL_ARCHIVE_1_ACCEPTED_FLAGS, 3);
  const selectorKind = channelSelectorKind(selector);
  const context = await fileContext(args, RUN_CHANNEL_ARCHIVE_1_ACCEPTED_FLAGS, 3);
  const channelId = await resolveChannelSelector(context, selector, selectorKind);
  const channel = await sendChannelCommand(context, {
    kind: "channel_archive",
    channel_id: channelId,
  });
  if (args.has("json")) {
    printJson({ workspace_id: channel.workspace_id, channel });
    return;
  }
  process.stdout.write(
    `Channel ${channel.slug} is archived. It keeps its messages and its links, and it takes no new ones. Archiving it again changes nothing.\n` +
      `See it with cswarm channel ls --include-archived\n` +
      `Read what is in it with cswarm feed --channel ${channel.slug}\n` +
      `Bring it back with cswarm channel unarchive ${channel.slug}\n`,
  );
}

export const RUN_CHANNEL_UNARCHIVE_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS] as const;

/** Bring an archived channel back. Doing it to a live channel changes nothing. */
async function runChannelUnarchive(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  if (selector === undefined) {
    throw new UsageError("cswarm channel unarchive needs the channel");
  }
  args.assertShape(RUN_CHANNEL_UNARCHIVE_1_ACCEPTED_FLAGS, 3);
  const selectorKind = channelSelectorKind(selector);
  const context = await fileContext(args, RUN_CHANNEL_UNARCHIVE_1_ACCEPTED_FLAGS, 3);
  const channelId = await resolveChannelSelector(context, selector, selectorKind);
  const channel = await sendChannelCommand(context, {
    kind: "channel_unarchive",
    channel_id: channelId,
  });
  if (args.has("json")) {
    printJson({ workspace_id: channel.workspace_id, channel });
    return;
  }
  process.stdout.write(
    `Channel ${channel.slug} is live again. It kept its messages and its name, and it takes new messages. Unarchiving a live channel changes nothing.\n` +
      `Post to it with cswarm note "<text>" --channel ${channel.slug}\n`,
  );
}

/* Channel managers (humans or the active Workspace Lead) may set a channel's lead. */
export const RUN_CHANNEL_LEAD_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS, "workspace", "none"] as const;

/** `cswarm channel lead <channel> (<agent> | --workspace | --none)`: exactly one choice. */
export function channelLeadChoice(args: Arguments): { mode: ChannelLeadMode; agent?: string } {
  const agent = args.positionals[3];
  const chosen = [agent !== undefined, args.has("workspace"), args.has("none")].filter(Boolean).length;
  if (args.positionals[2] === undefined || chosen !== 1) {
    throw new UsageError("cswarm channel lead needs the channel and one of an agent, --workspace or --none");
  }
  if (agent !== undefined) return { mode: "agent", agent };
  return { mode: args.has("workspace") ? "workspace" : "none" };
}

/** Choose who an untagged top-level person post in a channel wakes. Channel managers or active Workspace Lead. */
async function runChannelLead(args: Arguments): Promise<void> {
  const choice = channelLeadChoice(args);
  const positionals = choice.mode === "agent" ? 4 : 3;
  args.assertShape(RUN_CHANNEL_LEAD_1_ACCEPTED_FLAGS, positionals);
  const selector = args.positionals[2]!;
  const selectorKind = channelSelectorKind(selector);
  const context = await fileContext(args, RUN_CHANNEL_LEAD_1_ACCEPTED_FLAGS, positionals);
  const channelId = await resolveChannelSelector(context, selector, selectorKind);
  let agent: { principal_id: string; name: string } | undefined;
  if (choice.mode === "agent") {
    const directory = await signalDirectory(context.cloud, context.selected.selectedWorkspace, context.selected);
    const principalId = resolveChannelLeadAgent(choice.agent!, directory.agents);
    agent = directory.agents.find((row) => row.principal_id.toLowerCase() === principalId) ??
      { principal_id: principalId, name: principalId };
  }
  const channel = await sendChannelCommand(context, channelLeadCommand(channelId, choice.mode, agent?.principal_id));
  if (args.has("json")) {
    printJson({ workspace_id: channel.workspace_id, channel });
    return;
  }
  const lead = choice.mode === "agent"
    ? `${sanitizeDisplayLabel(agent!.name, "Unnamed agent")} (${agent!.principal_id})`
    : choice.mode === "workspace" ? "the workspace lead" : "none";
  process.stdout.write(`Channel ${channel.slug} lead: ${lead}.\n`);
}

export const RUN_CHANNEL_JOIN_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS] as const;

async function runChannelJoin(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  if (selector === undefined) {
    throw new UsageError("cswarm channel join needs the channel");
  }
  args.assertShape(RUN_CHANNEL_JOIN_1_ACCEPTED_FLAGS, 3);
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const conv = await resolveChannelConversation(cloud, selected, selector);
  const res = await postConversationCommand(
    cloud, selected.bearer, selected.selectedWorkspace,
    channelConversationCommand(conv, { action: "join" }),
    { fetcher: selected.fetcher },
  );
  if (res.status !== 200) {
    throw conversationCommandRefused(res.status, res.body, "conversation_join");
  }
  if (args.has("json")) {
    printJson(res.body);
    return;
  }
  const label = conv.slug ?? "general";
  process.stdout.write(
    res.body.changed === false
      ? `Already in #${label} (${conv.conversation_id}).\n`
      : `Joined #${label} (${conv.conversation_id}).\n`,
  );
}

export const RUN_CHANNEL_LEAVE_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS] as const;

async function runChannelLeave(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  if (selector === undefined) {
    throw new UsageError("cswarm channel leave needs the channel");
  }
  args.assertShape(RUN_CHANNEL_LEAVE_1_ACCEPTED_FLAGS, 3);
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const conv = await resolveChannelConversation(cloud, selected, selector);
  const cmd = channelConversationCommand(conv, { action: "leave" });
  const res = await postConversationCommand(
    cloud, selected.bearer, selected.selectedWorkspace, cmd,
    { fetcher: selected.fetcher },
  );
  if (res.status !== 200) {
    throw conversationCommandRefused(res.status, res.body, String(cmd.kind));
  }
  if (args.has("json")) {
    printJson(res.body);
    return;
  }
  const label = conv.slug ?? "general";
  process.stdout.write(`Left #${label}.\n`);
}

export const RUN_CHANNEL_INVITE_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS] as const;

async function runChannelInvite(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  const rawTargets = args.positionals.slice(3);
  if (selector === undefined || rawTargets.length < 1 || rawTargets.length > CONVERSATION_INVITE_MAX) {
    throw new UsageError(
      `cswarm channel invite requires <channel> and 1 to ${CONVERSATION_INVITE_MAX} member or agent names or ids`,
    );
  }
  args.assertAcceptedFlags(RUN_CHANNEL_INVITE_1_ACCEPTED_FLAGS);
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const conv = await resolveChannelConversation(cloud, selected, selector);
  const members = await resolveConversationTargets(rawTargets, cloud, selected);
  const cmds = channelConversationCommands(conv, { action: "invite", members });
  const results: Array<Record<string, unknown>> = [];
  for (const cmd of cmds) {
    const res = await postConversationCommand(
      cloud, selected.bearer, selected.selectedWorkspace, cmd,
      { fetcher: selected.fetcher },
    );
    if (res.status !== 200) {
      throw conversationCommandRefused(res.status, res.body, String(cmd.kind));
    }
    results.push(res.body);
  }
  if (args.has("json")) {
    printJson(results.length === 1 ? results[0]! : { ok: true, results });
    return;
  }
  const label = conv.slug ?? "general";
  process.stdout.write(
    `Invited ${members.length} ${members.length === 1 ? "member" : "members"} to #${label}.\n`,
  );
}

export const RUN_CHANNEL_REMOVE_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS] as const;

async function runChannelRemove(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  const rawTarget = args.positionals[3];
  if (selector === undefined || rawTarget === undefined) {
    throw new UsageError("cswarm channel remove requires <channel> and <member|agent>");
  }
  args.assertShape(RUN_CHANNEL_REMOVE_1_ACCEPTED_FLAGS, 4);
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const conv = await resolveChannelConversation(cloud, selected, selector);
  const [member] = await resolveConversationTargets([rawTarget], cloud, selected);
  const cmd = channelConversationCommand(conv, { action: "remove", member: member! });
  const res = await postConversationCommand(
    cloud, selected.bearer, selected.selectedWorkspace, cmd,
    { fetcher: selected.fetcher },
  );
  if (res.status !== 200) {
    throw conversationCommandRefused(res.status, res.body, String(cmd.kind));
  }
  if (args.has("json")) {
    printJson(res.body);
    return;
  }
  const label = conv.slug ?? "general";
  process.stdout.write(`Removed ${member!.kind}:${member!.id} from #${label}.\n`);
}

export const RUN_CHANNEL_MEMBERS_1_ACCEPTED_FLAGS = [...CHANNEL_FLAGS] as const;

async function runChannelMembers(args: Arguments): Promise<void> {
  const selector = args.positionals[2];
  if (selector === undefined) {
    throw new UsageError("cswarm channel members needs the channel");
  }
  args.assertShape(RUN_CHANNEL_MEMBERS_1_ACCEPTED_FLAGS, 3);
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  const conv = await resolveChannelConversation(cloud, selected, selector);
  const liveMembers = conv.members.filter((m) => !m.left_at);
  const label = conv.slug ?? "general";
  if (args.has("json")) {
    printJson({
      workspace_id: selected.selectedWorkspace,
      channel_id: conv.channel_id,
      conversation_id: conv.conversation_id,
      slug: label,
      kind: conv.kind,
      members: liveMembers,
    });
    return;
  }
  if (liveMembers.length === 0) {
    process.stdout.write(`No members in #${label}.\n`);
    return;
  }
  process.stdout.write(`#${label} members (${liveMembers.length}):\n`);
  for (const m of liveMembers) {
    process.stdout.write(`- ${sanitizeDisplayLabel(m.name ?? m.id, m.kind)} (${m.kind}:${m.id})\n`);
  }
}

export const RUN_TASK_COMMAND_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, ...ROUTE_FLAGS, ...CREDENTIAL_FLAGS, ...TASK_FLAGS, ...SESSION_CONTEXT_FLAGS] as const;

async function runTaskCommand(args: Arguments): Promise<void> {
  args.assertShape(
    RUN_TASK_COMMAND_1_ACCEPTED_FLAGS,
    2,
  );
  const kind = args.positionals[1];
  if (!kind) throw new Error("command kind is required");
  const cloud = await target(args);
  const { selectedWorkspace, bearer, fetcher, kind: credentialKind, session } =
    await commandWorkspaceAndCredential(args, cloud);
  const client = new ThinCommandClient(cloud, fetcher);
  const result = await client.send({
    workspaceId: selectedWorkspace,
    stream: stream(args),
    command: command(args, kind),
    credential: bearer,
  }, credentialKind === "agent" && session
    ? (rejectedBearer) => session.recoverUnauthenticated(rejectedBearer)
    : undefined);
  printResult(kind, result);
}

export const RUN_DOGFOOD_1_ACCEPTED_FLAGS = [
      ...TARGET_FLAGS,
      ...ROUTE_FLAGS,
      ...CREDENTIAL_FLAGS,
      "task-id",
      "slug",
      "ttl-ms",
      "branch",
      "head-sha",
      "evidence",
    ] as const;

async function runDogfood(args: Arguments): Promise<void> {
  args.assertShape(
    RUN_DOGFOOD_1_ACCEPTED_FLAGS,
    1,
  );
  const cloud = await target(args);
  const { selectedWorkspace, bearer, fetcher } =
    await commandWorkspaceAndCredential(args, cloud);
  const client = new ThinCommandClient(cloud, fetcher);
  const route = stream(args);
  const taskId = args.optional("task-id") ?? randomUUID();
  const ttl = Number(args.optional("ttl-ms") ?? "3600000");
  if (!Number.isSafeInteger(ttl) || ttl <= 0 || ttl > 14_400_000) {
    throw new Error("--ttl-ms must be an integer in 1..14400000");
  }
  const evidence = args.all("evidence");
  if (evidence.length === 0) throw new Error("--evidence is required");
  const common = {
    workspaceId: selectedWorkspace,
    stream: route,
    credential: bearer,
  };
  accepted("create", await client.send({
    ...common,
    command: {
      kind: "create",
      task_id: taskId,
      slug: args.required("slug"),
    },
  }));
  accepted("acquire", await client.send({
    ...common,
    command: { kind: "acquire", task_id: taskId, ttl_ms: ttl },
  }));
  accepted("submit", await client.send({
    ...common,
    command: {
      kind: "submit",
      task_id: taskId,
      epoch: 1,
      branch: args.required("branch"),
      head_sha: args.required("head-sha"),
      evidence_set: evidence,
    },
  }));
  accepted("close", await client.send({
    ...common,
    command: {
      kind: "close",
      task_id: taskId,
      epoch: 1,
      disposition: "archive",
      grant_id: null,
    },
  }));
}

export const RUN_SEED_1_ACCEPTED_FLAGS = [
      "uid",
      "device-id",
      "workspace-id",
      "display-name",
      "workspace-name",
      "agent-name",
    ] as const;

async function runSeed(args: Arguments): Promise<void> {
  args.assertShape(
    RUN_SEED_1_ACCEPTED_FLAGS,
    1,
  );
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    throw new Error("DATABASE_URL is required for the fixture bridge");
  }
  const tokenOut = process.env.SEED_TOKEN_OUT;
  if (!tokenOut || !isAbsolute(tokenOut)) {
    throw new Error("SEED_TOKEN_OUT must be an absolute path");
  }

  const tokenFile = await open(tokenOut, "wx", 0o600).catch((error) => {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      throw new Error("SEED_TOKEN_OUT already exists; refusing to overwrite it");
    }
    throw error;
  });
  let tokenWritten = false;
  try {
    await tokenFile.chmod(0o600);
    const fileInfo = await tokenFile.stat();
    if (!fileInfo.isFile() || (fileInfo.mode & 0o777) !== 0o600) {
      throw new Error("SEED_TOKEN_OUT could not be secured to mode 0600");
    }
    if (
      typeof process.getuid === "function" &&
      fileInfo.uid !== process.getuid()
    ) {
      throw new Error("SEED_TOKEN_OUT is not owned by the current user");
    }

    const result = await seedDogfood({
      databaseUrl,
      userId: args.required("uid"),
      deviceId: args.optional("device-id"),
      workspaceId: args.optional("workspace-id"),
      displayName: args.optional("display-name"),
      workspaceName: args.optional("workspace-name"),
      agentName: args.optional("agent-name"),
    });
    if (result.agentToken) {
      await tokenFile.writeFile(
        JSON.stringify(agentCredentialArtifact({
          principalId: result.principalId,
          tokenId: result.tokenId,
          runId: result.runId,
          token: result.agentToken,
        })),
        "utf8",
      );
      await tokenFile.sync();
      tokenWritten = true;
    }
    await tokenFile.close();
    if (!tokenWritten) await unlink(tokenOut);

    process.stdout.write(`${JSON.stringify({
      userId: result.userId,
      membershipRole: result.membershipRole,
      workspaceId: result.workspaceId,
      workspaceName: result.workspaceName,
      streamId: result.streamId,
      principalId: result.principalId,
      tokenWritten,
    }, null, 2)}\n`);
  } catch (error) {
    await tokenFile.close().catch(() => undefined);
    if (!tokenWritten) await unlink(tokenOut).catch(() => undefined);
    throw error;
  }
}

export const RUN_LOGIN_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "no-browser", "provider"] as const;

const LOGIN_PROVIDER_USAGE = LOGIN_PROVIDERS.join("|");
const DEFAULT_LOGIN_PROVIDER_LABEL = loginProviderLabel(LOGIN_PROVIDERS[0]);

function loginProvider(args: Arguments): LoginProvider {
  const provider = args.optional("provider") ?? LOGIN_PROVIDERS[0];
  if (!(LOGIN_PROVIDERS as readonly string[]).includes(provider)) {
    throw new LoginProviderError(
      `--provider must be one of: ${LOGIN_PROVIDERS.join(", ")}`,
    );
  }
  return provider as LoginProvider;
}

async function runLogin(args: Arguments): Promise<void> {
  args.assertShape(RUN_LOGIN_1_ACCEPTED_FLAGS, 1);
  const provider = loginProvider(args);
  const cloud = await target(args);
  const credentials = await store(args, cloud);
  process.stderr.write(
    "Swarm stores the rotating refresh credential in the OS keychain when available; the access token remains in memory only.\n",
  );
  const result = await login({
    target: cloud,
    store: credentials,
    provider,
    openBrowser: args.has("no-browser") ? async () => false : undefined,
  });
  await writeCurrentTarget(cloud);
  process.stdout.write(
    `Login complete for ${result.userId}. This device (${result.deviceId}) is registered so its agent credentials can be governed independently; refresh credential: ${result.storage}; ${
      result.workspaceId
        ? `workspace ${result.workspaceId} is now selected`
        : "no workspace is selected yet—run cswarm workspaces, then cswarm use <full-id|exact-name>"
    }.\n`,
  );
}

export const RUN_LOGOUT_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "device", "all-devices", "local"] as const;
export const LOGOUT_REFUSED_FLAGS = ["device"] as const;

async function runLogout(args: Arguments): Promise<void> {
  args.assertShape(RUN_LOGOUT_1_ACCEPTED_FLAGS, 1);
  if (LOGOUT_REFUSED_FLAGS.some(flag => args.optional(flag) !== undefined)) {
    throw new Error(
      "--device is deferred until the server-side device authority endpoint ships",
    );
  }
  const cloud = await target(args);
  const credentials = await store(args, cloud);
  const allDevices = args.has("all-devices");
  const localOnly = args.has("local");
  if (localOnly && allDevices) {
    throw new Error(
      "--local clears only this device and never contacts the server, so it cannot be combined with --all-devices",
    );
  }
  const outcome = await logout(
    cloud,
    credentials,
    allDevices ? "global" : "local",
    { localOnly },
  );
  process.stdout.write(logoutMessage(outcome, allDevices));
}

const runAcceptLinkStdinMode: AgentCommandHandler = async (args) => await runAccept(args);
const runAcceptLegacyStdinMode: AgentCommandHandler = async (args) => await runAccept(args);
const runAcceptPositionalMode: AgentCommandHandler = async (args) => await runAccept(args);
const runInboxNotifyMode: AgentCommandHandler = async (args) => await runSignalRead(args, true);
const runInboxFollowMode: AgentCommandHandler = async (args) => await runSignalRead(args, true);
const runInboxReadMode: AgentCommandHandler = async (args) => await runSignalRead(args, true);

export type AgentCommandTransport = "stdio" | "http";
export type AgentCommandProfileMode = "refuse" | "native" | "expand";
export type AgentCommandHostSessionPolicy = "keep" | "drop";
type AgentCommandHandler = (args: Arguments) => Promise<void>;

export interface AgentCommandArgumentSchema {
  type: "object";
  properties: Record<string, Schema>;
  additionalProperties: false;
}

type AgentCommandTool =
  | { tool: string; reason?: never }
  | { tool: null; reason: string };

export type AgentCommandVariant = {
  id: string;
  handler: AgentCommandHandler;
  help: readonly string[];
  description?: string;
};

const selectedVariantsBrand = Symbol("declared command variants");

type DeclaredVariantSelection = {
  variants: Readonly<Record<string, AgentCommandVariant>>;
  select(args: Arguments): string;
  readonly [selectedVariantsBrand]: true;
};

export type AgentCommandEntry = AgentCommandTool & {
  variants: Readonly<Record<string, AgentCommandVariant>>;
  select(args: Arguments): string;
  description: string;
  argumentSchema: AgentCommandArgumentSchema;
  mutates: boolean;
  flags: readonly string[];
  cliOnlyFlags?: readonly string[];
  transports: readonly AgentCommandTransport[];
  mcp: boolean;
  profile: AgentCommandProfileMode;
  hostSessionId: AgentCommandHostSessionPolicy;
  profileRefusedMessage?: string;
  profileListOrder?: number;
  visible: boolean;
  bootstrap: boolean;
  errorMode: "standard" | "onboarding" | "hook-check";
  workspaceErrorJson: boolean;
};

export type AgentCommandGroup = {
  subcommands: Record<string, AgentCommandEntry>;
  choose(args: Arguments): string | undefined;
  refusal: AgentCommandEntry;
  profileListOrder?: number;
};

type AgentCommandRoot = AgentCommandEntry | AgentCommandGroup;

const ALL_TRANSPORTS = ["stdio", "http"] as const;
const STDIO_ONLY = ["stdio"] as const;
const BOOLEAN_ARGUMENT_FLAGS = new Set<string>(BOOLEAN_FLAGS);

function commandArgumentSchema(flags: readonly string[]): AgentCommandArgumentSchema {
  const properties: AgentCommandArgumentSchema["properties"] = {
    positionals: { type: "array", items: { type: "string" } },
  };
  for (const flag of flags) {
    properties[flag] = { type: BOOLEAN_ARGUMENT_FLAGS.has(flag) ? "boolean" : "string" };
  }
  return { type: "object", properties, additionalProperties: false };
}

type AgentCommandCommonOptions = AgentCommandTool & {
  description: string;
  mutates: boolean;
  flags: readonly string[];
  cliOnlyFlags?: readonly string[];
  transports: readonly AgentCommandTransport[];
  mcp?: boolean;
  profile: AgentCommandProfileMode;
  hostSessionId: AgentCommandHostSessionPolicy;
  profileRefusedMessage?: string;
  profileListOrder?: number;
  visible: boolean;
  bootstrap?: boolean;
  errorMode?: AgentCommandEntry["errorMode"];
  workspaceErrorJson?: boolean;
};

type AgentCommandSelectionOptions =
  | { handler: AgentCommandHandler; help: readonly string[]; variants?: never; select?: never }
  | ({ handler?: never; help?: never } & DeclaredVariantSelection);

function commandFlags(
  flags: readonly string[],
  profile: AgentCommandProfileMode,
): readonly string[] {
  const base = flags.filter(flag => flag !== "profile" && flag !== "host-session-id");
  return profile === "refuse" ? base : ["profile", "host-session-id", ...base];
}

function commandEntry(
  options: AgentCommandCommonOptions & AgentCommandSelectionOptions,
): AgentCommandEntry {
  const flags = commandFlags(options.flags, options.profile);
  if (options.handler !== undefined) {
    const { handler, help, ...common } = options;
    const defaultVariant = commandVariant("default", handler, help ?? []);
    return {
      ...common,
      flags,
      variants: { default: defaultVariant },
      select: () => "default",
      argumentSchema: commandArgumentSchema(flags),
      bootstrap: options.bootstrap ?? false,
      mcp: options.mcp ?? false,
      errorMode: options.errorMode ?? (options.bootstrap ? "onboarding" : "standard"),
      workspaceErrorJson: options.workspaceErrorJson ?? false,
    };
  }
  const { variants, select, ...common } = options;
  return {
    ...common,
    flags,
    mcp: options.mcp ?? false,
    variants,
    select,
    argumentSchema: commandArgumentSchema(flags),
    bootstrap: options.bootstrap ?? false,
    errorMode: options.errorMode ?? (options.bootstrap ? "onboarding" : "standard"),
    workspaceErrorJson: options.workspaceErrorJson ?? false,
  };
}

function traced(handlerName: string, handler: AgentCommandHandler): AgentCommandHandler {
  return async (args) => {
    recordDispatch(handlerName);
    await handler(args);
  };
}

function commandVariant(
  id: string,
  handler: AgentCommandHandler,
  help: readonly string[],
  description?: string,
): AgentCommandVariant {
  return description === undefined ? { id, handler, help } : { id, handler, help, description };
}

function selectedVariants<const Variants extends Readonly<Record<string, AgentCommandVariant>>>(
  variants: Variants,
  choose: (args: Arguments) => keyof Variants & string,
): DeclaredVariantSelection {
  return {
    variants,
    select: (args) => choose(args),
    [selectedVariantsBrand]: true,
  };
}

const HELP_FLAG_VALUES: Readonly<Record<string, string>> = {
  profile: "<absolute-path>", url: "<url>", "anon-key": "<key>",
  "workspace-id": "<uuid>", "host-session-id": "<id>",
  "t3-home": "<path>", "t3-project": "<id>", "t3-thread": "<id>", "t3-auth-token-file": "<path>",
  since: "<timestamp>", limit: "<n>",
};

function helpFlag(key: string, flag: string): string {
  const enumeration = key === "receive.configure"
    ? flag === "mode" ? RECEIVE_MODES : flag === "provider" ? RECEIVE_PROVIDERS : flag === "wake-transport" ? WAKE_TRANSPORTS : undefined
    : key.startsWith("session.")
    ? flag === "mode" ? SESSION_MODES : flag === "provider" ? SESSION_PROVIDERS : undefined
    : undefined;
  return BOOLEAN_ARGUMENT_FLAGS.has(flag) ? `--${flag}` : `--${flag} ${enumeration ? `<${enumeration.join("|")}>` : HELP_FLAG_VALUES[flag] ?? "<value>"}`;
}

export function visibleUsageHint(hint: string, accepted: readonly string[]): string {
  const filter = (source: string): string => {
    let result = "";
    for (let index = 0; index < source.length;) {
      if (source[index] !== "[") { result += source[index++]; continue; }
      let depth = 1;
      let end = index + 1;
      while (end < source.length && depth > 0) {
        if (source[end] === "[") depth++;
        if (source[end] === "]") depth--;
        end++;
      }
      if (depth !== 0) { result += source.slice(index); break; }
      const inner = filter(source.slice(index + 1, end - 1));
      const flags = [...inner.matchAll(/--([a-z][a-z-]*)/g)].map(match => match[1]!);
      if (flags.every(flag => accepted.includes(flag))) result += `[${inner}]`;
      index = end;
    }
    return result;
  };
  const result = filter(hint);
  return result === hint ? hint : result.replace(/  +/g, " ");
}

export function helpDescription(entry: AgentCommandEntry): string {
  return entry.cliOnlyFlags?.includes("attach")
    ? `${entry.description} Use --attach to add files.`
    : entry.description;
}

export function commandHelpLines(verb?: string, action?: string): string {
  const lines: string[] = [];
  for (const [name, root] of Object.entries(AGENT_COMMANDS)) {
    if (verb !== undefined && name !== verb) continue;
    const commands = isCommandGroup(root) ? Object.entries(root.subcommands) : [["", root]] as const;
    for (const [subaction, entry] of commands) {
      if (action !== undefined && subaction !== action) continue;
      if (!entry.visible) continue;
      const key = `${name}${subaction ? `.${subaction}` : ""}`;
      for (const [variantName, variant] of Object.entries(entry.variants)) {
        const handlerFlags = VARIANT_HELP_FLAGS[`${key}.${variantName}`] ?? HANDLER_HELP_FLAGS[key];
        if (!handlerFlags) throw new Error(`missing handler help flags for ${key}.${variantName}`);
        const accepted = entry.profile === "expand" ? [...handlerFlags, "profile", "host-session-id"] : handlerFlags;
        const hints = variant.help.length > 0 ? variant.help : [`cswarm ${name}${subaction ? ` ${subaction}` : ""}`];
        for (const hint of hints) {
          const visibleHint = visibleUsageHint(hint, accepted);
          lines.push(`  ${visibleHint}`);
          lines.push(`    ${variant.description ?? helpDescription(entry)}`);
        }
        const shown = new Set(hints.flatMap(hint => [...visibleUsageHint(hint, accepted).matchAll(/--([a-z][a-z-]*)/g)].map(match => match[1])));
        const extra = [...new Set(accepted)].filter(flag => !shown.has(flag));
        if (extra.length > 0) lines.push(`    Additional options: ${extra.map(flag => helpFlag(key, flag)).join(", ")}`);
      }
    }
  }
  return lines.join("\n");
}

function helpFor(verb: string | undefined, action: string | undefined): string {
  if (!verb || verb === "help") return `${usage()}\n${onboardingUsage()}`;
  const root = Object.hasOwn(AGENT_COMMANDS, verb) ? AGENT_COMMANDS[verb] : undefined;
  if (!root) return `${usage()}\n${onboardingUsage()}`;
  const command = commandHelpLines(verb, isCommandGroup(root) && action !== undefined && Object.hasOwn(root.subcommands, action) ? action : undefined);
  return verb === "ask" || verb === "note"
    ? `${command}\nSignal text is at most ${SIGNAL_BODY_MAX} characters; --about is at most ${SIGNAL_ABOUT_MAX}.`
    : command;
}

function group(
  subcommands: Record<string, AgentCommandEntry>,
  choose: AgentCommandGroup["choose"],
  refusal: (args: Arguments, names: readonly string[]) => Error,
  options: {
    refusalPolicy: Pick<AgentCommandEntry, "flags" | "profile" | "hostSessionId">;
    profileListOrder?: number;
    refusalTrace?: string;
    refusalErrorMode?: AgentCommandEntry["errorMode"];
  },
): AgentCommandGroup {
  const names = Object.keys(subcommands);
  if (names.length === 0) throw new Error("a command group needs at least one subcommand");
  const refuseHandler: AgentCommandHandler = async (args) => {
    throw refusal(args, names);
  };
  const handler = options.refusalTrace === undefined
    ? refuseHandler
    : traced(options.refusalTrace, refuseHandler);
  return {
    subcommands,
    choose,
    refusal: commandEntry({
      ...noTool("invalid sub-action refusal; never an MCP tool"),
      handler,
      description: "Reject an invalid sub-action.",
      mutates: false,
      flags: options.refusalPolicy.flags,
      transports: [],
      profile: options.refusalPolicy.profile,
      hostSessionId: options.refusalPolicy.hostSessionId,
      visible: false,
      help: [],
      errorMode: options.refusalErrorMode ?? "standard",
    }),
    ...(options.profileListOrder === undefined ? {} : { profileListOrder: options.profileListOrder }),
  };
}

const REFUSE_PROFILE: Pick<AgentCommandEntry, "profile" | "hostSessionId"> = {
  profile: "refuse",
  hostSessionId: "drop",
};
const EXPAND_PROFILE: Pick<AgentCommandEntry, "profile" | "hostSessionId"> = {
  profile: "expand",
  hostSessionId: "drop",
};
const EXPAND_PROFILE_KEEP_HOST: Pick<AgentCommandEntry, "profile" | "hostSessionId"> = {
  profile: "expand",
  hostSessionId: "keep",
};
const NATIVE_PROFILE: Pick<AgentCommandEntry, "profile" | "hostSessionId"> = {
  profile: "native",
  hostSessionId: "keep",
};

const humanFlags = [...TARGET_FLAGS, "workspace-id", "json"] as const;
const agentFlags = [
  "profile", "host-session-id", ...TARGET_FLAGS, "workspace-id",
  ...CREDENTIAL_FLAGS, "json", ...SESSION_CONTEXT_FLAGS,
] as const;
const noTool = (reason: string) => ({ tool: null, reason }) as const;

const signalBody = formatBodyUsage("<text>");
const workingOnBody = formatBodyUsage("<what>");
export const CHECK_MESSAGES_SELECTOR_FLAGS = ["message-id", "hook"] as const;
const CHECK_MESSAGE_HIDDEN_FLAGS = ["force"] as const;
export const INBOX_READ_SELECTOR_FLAGS = ["follow", "ndjson", NOTIFY_FLAG] as const;

const setupVariants = {
  import: commandVariant("import", runSetupImport, ["cswarm setup --connection-file <private-file> [--profile <absolute-path>] --host-session-id <id|manual> [--json]"]),
  version: commandVariant("version", runSetupVersion, ["cswarm setup --check-version"]),
  guide: commandVariant("guide", runSetupGuide, ["cswarm setup guide"]),
};
const CHECK_REVIEW_AUTH_FLAGS = [
  ...TARGET_FLAGS,
  "workspace-id",
  ...CREDENTIAL_FLAGS,
  "profile",
  "host-session-id",
  "json",
  ...SESSION_CONTEXT_FLAGS,
] as const;

export const RUN_CHECK_OPEN_ACCEPTED_FLAGS = [
  ...CHECK_REVIEW_AUTH_FLAGS,
  "subject-repo",
  "pr",
  "head-sha",
  "seat",
  "conversation-id",
  "thread-root-id",
] as const;

export const RUN_CHECK_STAMP_ACCEPTED_FLAGS = [
  ...CHECK_REVIEW_AUTH_FLAGS,
  "check-id",
  "subject-repo",
  "pr",
  "head-sha",
  "head-generation",
  "verdict",
  "note",
] as const;

export const RUN_CHECK_STATUS_ACCEPTED_FLAGS = [
  ...CHECK_REVIEW_AUTH_FLAGS,
  "check-id",
  "subject-repo",
  "pr",
  "conversation-id",
  "thread-root-id",
  "limit",
] as const;

export const RUN_CHECK_CI_ACCEPTED_FLAGS = [
  ...CHECK_REVIEW_AUTH_FLAGS,
  "check-id",
  "subject-repo",
  "pr",
  "head-sha",
  "policy-file",
  "suite",
  "source",
  "github-api-url",
  "github-token-file",
  "github-token-stdin",
  "dry-run",
] as const;

async function resolveReviewCheckCliAuth(args: Arguments) {
  const profileFlag = args.optional("profile");
  if (profileFlag) {
    const profilePath = privatePath(profileFlag);
    const hostSessionId = args.optional("host-session-id");
    const profile = await selectAgentWorkspace(
      await readAgentProfile(profilePath, hostSessionId),
      args.optional("workspace-id"),
    );
    const bearer = await (await openProfileCredential(profile)).bearer();
    return {
      target: profileTarget(profile),
      bearer,
      workspaceId: profile.workspace_id,
      fetcher: fetch,
    };
  }
  const cloud = await target(args);
  const selected = await commandWorkspaceAndCredential(args, cloud, { validateHumanWorkspace: true });
  return {
    target: cloud,
    bearer: selected.bearer,
    workspaceId: selected.selectedWorkspace,
    fetcher: selected.fetcher,
  };
}

async function runCheckOpen(args: Arguments): Promise<void> {
  args.assertShape(RUN_CHECK_OPEN_ACCEPTED_FLAGS, args.positionals.length >= 3 ? 3 : 2);
  const auth = await resolveReviewCheckCliAuth(args);
  process.stdout.write(await executeCheckOpenCli(args, auth));
}

async function runCheckStamp(args: Arguments): Promise<void> {
  args.assertShape(RUN_CHECK_STAMP_ACCEPTED_FLAGS, args.positionals.length >= 3 ? 3 : 2);
  const auth = await resolveReviewCheckCliAuth(args);
  process.stdout.write(await executeCheckStampCli(args, auth));
}

async function runCheckStatus(args: Arguments): Promise<void> {
  args.assertShape(RUN_CHECK_STATUS_ACCEPTED_FLAGS, args.positionals.length >= 3 ? 3 : 2);
  const auth = await resolveReviewCheckCliAuth(args);
  process.stdout.write(await executeCheckStatusCli(args, auth));
}

async function runCheckCi(args: Arguments): Promise<void> {
  args.assertShape(RUN_CHECK_CI_ACCEPTED_FLAGS, args.positionals.length >= 3 ? 3 : 2);
  if (args.has("agent-token-stdin") && args.has("github-token-stdin")) {
    throw new GithubCiError(
      "invalid_request",
      "Cannot combine --agent-token-stdin with --github-token-stdin; stdin can supply at most one secret.",
      400,
    );
  }
  const auth = await resolveReviewCheckCliAuth(args);
  process.stdout.write(await executeCheckCiCli(args, auth));
}

const checkVariants = {
  messages: commandVariant("messages", runCheckMessages, ["cswarm check --profile <absolute-path> [--host-session-id <id>] [--after <cursor>] [--force] [--full] [--json]"]),
  message: commandVariant("message", runCheckMessage, ["cswarm check --profile <absolute-path> [--host-session-id <id>] --message-id <uuid> [--json]"]),
  hook: commandVariant("hook", runCheckHook, ["cswarm check --profile <absolute-path> --host-session-id <id> --hook"]),
  open: commandVariant("open", runCheckOpen, ["cswarm check open <owner/repo>#<pr> --head-sha <sha> --seat <name|uuid> [--seat ...] [--subject-repo <repo> --pr <ref>] [--conversation-id <uuid>] [--thread-root-id <uuid>] [--profile <absolute-path>] [--host-session-id <id>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--force-file-store] [--session-context <value>] [--json]"]),
  stamp: commandVariant("stamp", runCheckStamp, ["cswarm check stamp <check-id|owner/repo#pr> --head-sha <sha> [--head-generation <n>] --verdict <pass|hold> [--note <text>] [--check-id <uuid>] [--subject-repo <repo> --pr <ref>] [--profile <absolute-path>] [--host-session-id <id>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--force-file-store] [--session-context <value>] [--json]"]),
  status: commandVariant("status", runCheckStatus, ["cswarm check status [<check-id|owner/repo#pr>] [--check-id <uuid>] [--subject-repo <repo> --pr <ref>] [--conversation-id <uuid>] [--thread-root-id <uuid>] [--limit <n>] [--profile <absolute-path>] [--host-session-id <id>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--force-file-store] [--session-context <value>] [--json]"]),
  ci: commandVariant(
    "ci",
    runCheckCi,
    ["cswarm check ci <check-id|owner/repo#pr> [--check-id <uuid>] [--subject-repo <repo> --pr <ref>] [--head-sha <sha>] [--policy-file <path>] [--suite <name>] [--source all|actions|checks|statuses] [--github-api-url <url>] [--github-token-file <path> | --github-token-stdin] [--dry-run] [--profile <absolute-path>] [--host-session-id <id>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--force-file-store] [--session-context <value>] [--json]"],
    "Sync GitHub CI results into a review check; the stamp is the calling seat's attestation under the --policy-file it supplies. Keep the policy file in trusted configuration, never in the pull request or checkout under review.",
  ),
};
const resumeVariants = {
  inspect: commandVariant("inspect", traced("runResume", runResume), ["cswarm resume --agent-token-file <path> [--url <url> --anon-key <key>] --workspace-id <uuid> [--json]"]),
  profile: commandVariant("profile", runResumeSnapshot, ["cswarm resume --profile <absolute-path> [--host-session-id <id>] [--json]"]),
};
const acceptVariants = {
  linkStdin: commandVariant("link-stdin", traced("runAccept", runAcceptLinkStdinMode), [`cswarm accept --link-stdin [--name <name>] [--allow-duplicate-name] [--provider ${LOGIN_PROVIDER_USAGE}] [--no-browser] [--json]`]),
  legacyStdin: commandVariant("legacy-stdin", traced("runAccept", runAcceptLegacyStdinMode), ["cswarm accept --invitation-token-stdin [--url <url> --anon-key <key>]"]),
  positional: commandVariant("positional", traced("runAccept", runAcceptPositionalMode), [`cswarm accept <https://...#invite=...|cswarm://accept/...> [--name <name>] [--allow-duplicate-name] [--provider ${LOGIN_PROVIDER_USAGE}] [--no-browser] [--json]  # unsafe: shell history/process list`, "cswarm accept <invitation-token> [--url <url> --anon-key <key>]  # unsafe: shell history/process list"]),
};
const inboxVariants = {
  read: commandVariant("read", traced("runSignalRead:inbox", runInboxReadMode), ["cswarm inbox [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--kind <kind>] [--about <ref>] [--channel <name>] [--since <timestamp>] [--limit <n>] [--include-stale] [--wait <seconds>] [--json]"]),
  notify: commandVariant("notify", traced("runSignalRead:inbox", runInboxNotifyMode), ["cswarm inbox --notify (--agent-token-file <path> | --agent-token-stdin) [--url <url> --anon-key <key>] --workspace-id <uuid> [--exit-on-arrival] [--json]"]),
  follow: commandVariant("follow", traced("runSignalRead:inbox", runInboxFollowMode), ["cswarm inbox --follow --ndjson [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--kind <kind>] [--about <ref>] [--since <timestamp>] [--limit <n>] [--include-stale]"]),
};

export const RUN_MCP_CODE_1_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id"] as const;

async function runMcpCode(args: Arguments): Promise<void> {
  args.assertShape(RUN_MCP_CODE_1_ACCEPTED_FLAGS, 2);
  const cloud = await target(args);
  const human = await humanCredential(args, cloud);
  const workspace = await workspaceId(args, cloud, human);
  const { mintMcpCode, renderMcpCode } = await import("./cloud/mcp-connect.js");
  const result = await mintMcpCode(cloud, human.accessToken, workspace, human.fetcher);
  process.stdout.write(renderMcpCode(result, cloud));
}

export const RUN_MCP_CONNECT_1_ACCEPTED_FLAGS = ["url", "anon-key", "profile", "name", "clear-pending"] as const;

async function runMcpConnect(args: Arguments): Promise<void> {
  args.assertShape(RUN_MCP_CONNECT_1_ACCEPTED_FLAGS, 2);
  if (args.has("clear-pending")) {
    if (!args.has("profile") || args.has("anon-key") || args.has("name")) {
      throw new AgentSetupError("connect_clear_options", "Pass --clear-pending and --profile <path> to clear an interrupted connect.");
    }
    const { clearMcpConnect } = await import("./cloud/mcp-connect.js");
    const profilePath = args.required("profile");
    const cleared = await clearMcpConnect(profilePath);
    const removed = cleared.removed === "nothing" ? "Nothing was removed." : `Removed ${cleared.removed}.`;
    process.stdout.write(cleared.removed === "nothing" ? `${removed}\n` : cleared.completedProfile
      ? `${removed} The working profile at ${cleared.completedProfile} and its credential were kept.\n`
      : cleared.emptyClaimPresent
        ? cleared.profilePresent
          ? `${removed} This directory holds an empty claim file at credential.json and a profile at ${privatePath(profilePath)} that could not be validated; both files were kept. Ask the operator to inspect them before another connect.\n`
          : `${removed} This directory holds an empty claim file at credential.json; the file was kept. Ask the operator to inspect the earlier attempt. Use a new --profile path for a new agent.\n`
      : cleared.credentialPresent
        ? cleared.profilePresent
          ? `${removed} This directory holds a credential and a profile that could not be validated; both were kept. Ask the operator to inspect them before another connect.\n`
          : `${removed} This directory holds a credential without a profile; the credential was kept. Ask the operator to inspect the earlier attempt. Use a new --profile path for a new agent.\n`
        : `${removed} No credential was present. Ask the operator to inspect the earlier attempt before starting another connect.\n`);
    return;
  }
  const profileOpt = args.optional("profile");
  const existingProfile = !args.has("url") && profileOpt !== undefined
    ? await readAgentProfile(profileOpt, undefined, true).catch(() => null)
    : null;
  if (!args.has("url") && existingProfile === null) throw new AgentSetupError("connect_url_required", "No project URL was provided. Pass --url <project-url>; the connect line from `cswarm mcp code` shows it.");
  const explicitUrl = args.optional("url") ?? existingProfile!.url;
  const explicitAnonKey = args.optional("anon-key") ?? existingProfile?.anon_key;
  if (explicitAnonKey === undefined) {
    const saved = await readCurrentTarget();
    if (saved === null || cloudTarget(explicitUrl, saved.anonKey).url !== saved.url) {
      throw new AgentSetupError("connect_anon_key_required", "Pass --anon-key for this URL on the agent host.");
    }
  }
  const cloud = await resolveCloudTarget({ explicitUrl, explicitAnonKey, mode: "human" });
  const { connectMcp, renderMcpConnect } = await import("./cloud/mcp-connect.js");
  const result = await connectMcp({ target: cloud, profilePath: profileOpt, name: args.optional("name") });
  process.stdout.write(renderMcpConnect(result));
}

export function assertInboxWorkspace(actual: string | undefined, selected: string): void {
  if (actual !== selected) {
    throw new AgentSetupError("inbox_workspace_mismatch", "--workspace-id does not match this agent's workspace. Use the workspace ID from its saved profile.");
  }
}

export function parseProfileListUrl(url: string | undefined): void {
  if (url !== undefined) {
    try { new URL(url); } catch { throw new AgentSetupError("profile_url_invalid", "--url must be a valid URL."); }
  }
}

export const RUN_PROFILE_LS_1_ACCEPTED_FLAGS = ["json", "url"] as const;

async function runProfileLs(args: Arguments): Promise<void> {
  args.assertShape(RUN_PROFILE_LS_1_ACCEPTED_FLAGS, 2);
  parseProfileListUrl(args.optional("url"));
  const all = await listAgentProfiles();
  const result = all;
  if (args.has("json")) {
    printJson(result);
    return;
  }
  process.stdout.write(`Searched: ${result.searched_roots.join(", ")}\n`);
  for (const profile of result.profiles) {
    if (profile.error) {
      process.stdout.write(`${profile.path} · ${profile.error}\n`);
    } else {
      const seat = profile.principal_name ? `${profile.principal_name} (${profile.principal_id})` : profile.principal_id;
      const workspace = profile.workspace_name ? `${profile.workspace_name} (${profile.workspace_id})` : profile.workspace_id;
      process.stdout.write(`${seat} · ${workspace} · ${profile.url_host} · ${profile.path}\n`);
    }
  }
  if (result.profiles.length === 0) process.stdout.write("No profiles found.\n");
}

export const MCP_SERVE_ACCEPTED_FLAGS = ["profile", "host-session-id"] as const;
export const ADMIN_READ_ACCEPTED_FLAGS = [...TARGET_FLAGS, "workspace-id", "limit", "before", "json"] as const;
export const ADMIN_REVOKE_ACCEPTED_FLAGS = [...TARGET_FLAGS, "grant-id", "request-id", "json"] as const;
export const ADMIN_STATUS_ACCEPTED_FLAGS = ["profile", "host-session-id", "workspace-id", "json"] as const;
export const ADMIN_AGENT_ACCEPTED_FLAGS = [...ADMIN_STATUS_ACCEPTED_FLAGS, "request-id"] as const;
export const ADMIN_REMOVE_MEMBER_ACCEPTED_FLAGS = [...ADMIN_AGENT_ACCEPTED_FLAGS, "confirm"] as const;
export const ADMIN_CREATE_SEAT_ACCEPTED_FLAGS = [...ADMIN_AGENT_ACCEPTED_FLAGS, "out-connection-file", "setup-profile", "seat-host-session-id"] as const;
export const ADMIN_INVITE_MEMBER_ACCEPTED_FLAGS = [...ADMIN_AGENT_ACCEPTED_FLAGS, "out-invite-file", "ttl-ms"] as const;
const SEAT_ADMIN_HELP: Readonly<Record<string, readonly [string, string]>> = {
  "rename-workspace": ["<name>", "Rename the workspace."],
  "set-lead": ["<agent-principal-id|none>", "Set or clear the workspace lead."],
  "add-agent": ["<agent-principal-id>", "Add an agent to the workspace."],
  "remove-agent": ["<agent-principal-id>", "Remove an agent from the workspace."],
  "remove-member": ["<user-id> --confirm <same-user-id>", "Remove a member from the workspace."],
  "revoke-invitation": ["<invitation-id>", "Revoke an invitation."],
  "rename-organization": ["<display-name>", "Rename the workspace's organization."],
};
export const HOUSEHOLD_INPUT_ACCEPTED_FLAGS = [...agentFlags, "input-file"] as const;

async function runHouseholdObject(args: Arguments): Promise<void> {
  /* Flags, the input file and its schema are checked before the credential or the network: a
   * refusal names the missing, unknown or wrongly shaped keys, and keeps the invalid_arguments code. */
  args.assertShape(HOUSEHOLD_INPUT_ACCEPTED_FLAGS, 2);
  const inputPath = args.required("input-file");
  let input: unknown;
  try { input = JSON.parse(readFileSync(inputPath, "utf8")); }
  catch (error) {
    // The parser's message can quote the file; say only where to look.
    if (error instanceof SyntaxError) throw new Error("--input-file is not valid JSON; it must hold one JSON object of tool arguments");
    throw error;
  }
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new UsageError("--input-file must contain an object of tool arguments");
  const toolInput = { seat: LOCAL_HOUSEHOLD_SEAT, ...input };
  checkedToolArguments(args.positionals[1]!, toolInput);
  const context = await fileContext(args, HOUSEHOLD_INPUT_ACCEPTED_FLAGS, 2);
  const client = new HouseholdObjectClient(createHouseholdHttpTransport({ target: context.cloud,
    authenticate: async () => ({ credential: context.selected.bearer, fetcher: context.selected.fetcher }) }), context.selected.selectedWorkspace);
  const result = await client.prepare(args.positionals[1]!, toolInput,
    { upload: { reservation_id: "server_pending", expires_at: 0 } }).send();
  const next_action = result.status === 'refused' ? householdRefusalNextStep(result.reason) : undefined;
  process.stdout.write(JSON.stringify(next_action ? { ...result, next_action } : result) + "\n");
  if (["refused", "unknown", "conflict", "error"].includes(result.status)) process.exitCode = 1;
}

/* ──────────────────────────────── cswarm todo ────────────────────────────────
 * First-class verbs over the existing household to-do tools (todo_list, todo_queue, todo_read,
 * todo_create, todo_start, todo_set_state, todo_comment): the same command kind, tool names and
 * argument keys as `cswarm object`, so the server's authority is unchanged. Every handler parses
 * all of its flags and files before the credential, the directory or the tool call. */
export const TODO_LS_ACCEPTED_FLAGS = [...agentFlags, "all", "assignee", "limit", "offset"] as const;
export const TODO_QUEUE_ACCEPTED_FLAGS = [...agentFlags, "section", "agent", "limit", "offset"] as const;
export const TODO_READ_ACCEPTED_FLAGS = [...agentFlags, "comment-offset"] as const;
export const TODO_CREATE_ACCEPTED_FLAGS = [...agentFlags, "notes", "notes-file", "due", "assign", "start", "approval"] as const;
export const TODO_START_ACCEPTED_FLAGS = [...agentFlags] as const;
export const TODO_STATE_ACCEPTED_FLAGS = [...agentFlags, "base-version"] as const;
export const TODO_DECIDE_ACCEPTED_FLAGS = [...agentFlags, "note", "base-version"] as const;
export const TODO_COMMENT_ACCEPTED_FLAGS = [...agentFlags, "body-file"] as const;

type TodoContext = FileCliContext & { client: HouseholdObjectClient; directory(): Promise<SignalDirectory> };

async function todoContext(args: Arguments, flags: readonly string[], positionals: number): Promise<TodoContext> {
  const context = await fileContext(args, flags, positionals);
  const client = new HouseholdObjectClient(createHouseholdHttpTransport({ target: context.cloud,
    authenticate: async () => ({ credential: context.selected.bearer, fetcher: context.selected.fetcher }) }), context.selected.selectedWorkspace);
  let directory: Promise<SignalDirectory> | undefined;
  return { ...context, client,
    directory: () => directory ??= signalDirectory(context.cloud, context.selected.selectedWorkspace, context.selected) };
}

function todoRoster(directory: SignalDirectory): TodoRosterEntry[] {
  return [
    ...directory.members.map((member) => ({ kind: "user" as const, id: member.user_id, name: member.display_name })),
    ...directory.agents.map((agent) => ({ kind: "agent" as const, id: agent.principal_id, name: agent.name })),
  ];
}

const isMe = (selector: string | undefined): boolean => selector?.trim().toLowerCase() === "me";

/** Names for human output, only when the directory was already read for this command. */
async function todoDisplayNames(context: TodoContext, loaded: boolean): Promise<TodoNames> {
  return loaded ? todoNames(todoRoster(await context.directory())) : new Map();
}

/** `me` is the caller: a person's user id, or the agent's principal id (from its directory identity
 * when the credential file does not carry it). Anything else is a name or id in this workspace. */
async function todoParty(context: TodoContext, selector: string, flag: string,
  kinds: readonly ("user" | "agent")[] = ["user", "agent"]): Promise<Party> {
  if (isMe(selector)) {
    const selected = context.selected;
    const me: Party = selected.kind === "human"
      ? { kind: "user", id: selected.human!.userId.toLowerCase() }
      : { kind: "agent", id: (selected.agent?.principalId ?? (await context.directory()).identity?.principal_id ?? "").toLowerCase() };
    if (!me.id) throw new Error(`--${flag} me needs this agent's id, and the workspace directory did not return it; pass the id instead`);
    if (!kinds.includes(me.kind)) {
      throw new Error(me.kind === "user"
        ? `--${flag} names an agent; you are signed in as a person`
        : `--${flag} names a person; you are signed in as an agent`);
    }
    return me;
  }
  return resolveTodoParty(selector, todoRoster(await context.directory()), flag, kinds);
}

/** One attempt, and one immediate retry with the same request_id when the outcome is unknown. */
async function sendTodoTool(context: TodoContext, tool: string, input: Record<string, unknown>): Promise<HouseholdClientResult> {
  const request = context.client.prepare(tool, checkedToolArguments(tool, { seat: LOCAL_HOUSEHOLD_SEAT, ...input }));
  const result = await request.send();
  return result.status === "unknown" ? await request.retry() : result;
}

async function emitTodo(args: Arguments, result: HouseholdClientResult, human: () => string | Promise<string>, todoId?: string): Promise<void> {
  const failed = result.status !== "ok" && result.status !== "committed";
  if (failed) process.exitCode = 1;
  if (args.has("json")) {
    const next_action = todoNextAction(result, todoId);
    process.stdout.write(JSON.stringify(next_action ? { ...result, next_action } : result) + "\n");
    return;
  }
  if (failed) {
    process.stderr.write(`cswarm: ${todoFailureText(result, todoId)}\n`);
    return;
  }
  process.stdout.write(await human());
}

function todoSelector(args: Arguments, flag: string): string | undefined {
  const value = args.optional(flag);
  if (value !== undefined && value.trim() === "") throw new Error(`--${flag} needs a name, an id or me`);
  return value;
}

async function runTodoLs(args: Arguments): Promise<void> {
  args.assertShape(TODO_LS_ACCEPTED_FLAGS, 2);
  const scope = args.has("all") ? "all" as const : "open" as const;
  const limit = todoLimit(args.optional("limit"));
  const offset = todoOffset(args.optional("offset"));
  const assigneeSelector = todoSelector(args, "assignee");
  const context = await todoContext(args, TODO_LS_ACCEPTED_FLAGS, 2);
  const assignee = assigneeSelector === undefined ? undefined : await todoParty(context, assigneeSelector, "assignee");
  const result = await sendTodoTool(context, "todo_list", { scope, ...(assignee ? { assignee } : {}),
    ...(offset === undefined ? {} : { offset }), ...(limit === undefined ? {} : { limit }) });
  await emitTodo(args, result, async () => renderTodoList(result as Extract<HouseholdClientResult, { kind: "todo_list" }>, scope,
    await todoDisplayNames(context, assigneeSelector !== undefined && !isMe(assigneeSelector))));
}

async function runTodoQueue(args: Arguments): Promise<void> {
  args.assertShape(TODO_QUEUE_ACCEPTED_FLAGS, 2);
  const section = todoSection(args.optional("section"));
  const limit = todoLimit(args.optional("limit"));
  const offset = todoOffset(args.optional("offset"));
  if (offset !== undefined && section === undefined) throw new Error("--offset pages one section; add --section working, up_next, not_yet or requests");
  const agentSelector = todoSelector(args, "agent");
  const context = await todoContext(args, TODO_QUEUE_ACCEPTED_FLAGS, 2);
  const agent = agentSelector === undefined ? undefined : await todoParty(context, agentSelector, "agent", ["agent"]);
  const result = await sendTodoTool(context, "todo_queue", { ...(agent ? { principal_id: agent.id } : {}),
    ...(section === undefined ? {} : { section }), ...(offset === undefined ? {} : { offset }), ...(limit === undefined ? {} : { limit }) });
  await emitTodo(args, result, async () => renderTodoQueue((result as Extract<HouseholdClientResult, { kind: "todo_queue" }>).queue, section,
    await todoDisplayNames(context, agentSelector !== undefined && !isMe(agentSelector))));
}

async function runTodoRead(args: Arguments): Promise<void> {
  const todoId = todoIdArgument(args.positionals[2], "cswarm todo read");
  args.assertShape(TODO_READ_ACCEPTED_FLAGS, 3);
  const commentOffset = todoOffset(args.optional("comment-offset"), "comment-offset");
  const context = await todoContext(args, TODO_READ_ACCEPTED_FLAGS, 3);
  const result = await sendTodoTool(context, "todo_read", { todo_id: todoId, ...(commentOffset === undefined ? {} : { comment_offset: commentOffset }) });
  await emitTodo(args, result, () => renderTodoRead(result as Extract<HouseholdClientResult, { kind: "todo_read" }>, new Map()), todoId);
}

async function runTodoCreate(args: Arguments): Promise<void> {
  const rawTitle = args.positionals[2];
  if (rawTitle === undefined) throw new Error('cswarm todo create needs a title: cswarm todo create "<title>"');
  args.assertShape(TODO_CREATE_ACCEPTED_FLAGS, 3);
  const title = todoTitle(rawTitle);
  const notesSource = oneSource([{ label: "--notes", present: args.has("notes") }, { label: "--notes-file", present: args.has("notes-file") }], false, "the notes");
  const dueOn = todoDue(args.optional("due"));
  const assignSelector = todoSelector(args, "assign");
  const start = todoStart(args.optional("start"));
  const approval = args.has("approval");
  if (start !== undefined && assignSelector === undefined) throw new Error("--start goes with --assign: it says how the assignee takes the to-do");
  if (approval && assignSelector === undefined) throw new Error("--approval requires --assign <person>");
  if (approval && start === "now") throw new Error("--approval cannot use --start now");
  const notes = notesSource === null ? undefined
    : todoNotes(notesSource === 0 ? args.required("notes") : fileText(readFileSync(args.required("notes-file"), "utf8")));
  const context = await todoContext(args, TODO_CREATE_ACCEPTED_FLAGS, 3);
  const to = assignSelector === undefined ? undefined : await todoParty(context, assignSelector, "assign", approval ? ["user"] : ["user", "agent"]);
  const result = await sendTodoTool(context, "todo_create", { request_id: randomUUID(), title,
    ...(approval ? { kind: "approval" } : {}),
    ...(notes === undefined ? {} : { notes }), ...(dueOn === undefined ? {} : { due_on: dueOn }),
    ...(to === undefined ? {} : { assign: { to, ...(start === undefined ? {} : { start }) } }) });
  await emitTodo(args, result, async () => renderTodoWrite(result as Extract<HouseholdClientResult, { status: "committed" }>, "Created",
    await todoDisplayNames(context, assignSelector !== undefined && !isMe(assignSelector))));
}

async function runTodoStart(args: Arguments): Promise<void> {
  const todoId = args.positionals[2] === undefined ? undefined : todoIdArgument(args.positionals[2], "cswarm todo start");
  const positionals = todoId === undefined ? 2 : 3;
  args.assertShape(TODO_START_ACCEPTED_FLAGS, positionals);
  const context = await todoContext(args, TODO_START_ACCEPTED_FLAGS, positionals);
  const result = await sendTodoTool(context, "todo_start", { request_id: randomUUID(), ...(todoId === undefined ? {} : { todo_id: todoId }) });
  await emitTodo(args, result, () => renderTodoWrite(result as Extract<HouseholdClientResult, { status: "committed" }>, "Started", new Map()), todoId);
}

/** done, drop and reopen: todo_set_state against --base-version, or against the version a todo_read returns. */
async function runTodoSetState(args: Arguments, verb: TodoStateVerb): Promise<void> {
  const todoId = todoIdArgument(args.positionals[2], `cswarm todo ${verb}`);
  args.assertShape(TODO_STATE_ACCEPTED_FLAGS, 3);
  let baseVersion = todoBaseVersion(args.optional("base-version"));
  const context = await todoContext(args, TODO_STATE_ACCEPTED_FLAGS, 3);
  if (baseVersion === undefined) {
    const read = await sendTodoTool(context, "todo_read", { todo_id: todoId });
    if (read.status !== "ok" || read.kind !== "todo_read") { await emitTodo(args, read, () => "", todoId); return; }
    baseVersion = read.todo.version;
  }
  const result = await sendTodoTool(context, "todo_set_state", { request_id: randomUUID(), todo_id: todoId, base_version: baseVersion,
    state: TODO_STATE_VERBS[verb] });
  const said = verb === "done" ? "Done" : verb === "drop" ? "Dropped" : "Reopened";
  await emitTodo(args, result, () => renderTodoWrite(result as Extract<HouseholdClientResult, { status: "committed" }>, said, new Map()), todoId);
}

/** approve and decline: human-only household_todo_decide against --base-version, or against todo_read's version. */
async function runTodoDecide(args: Arguments, decision: "approve" | "decline"): Promise<void> {
  const todoId = todoIdArgument(args.positionals[2], `cswarm todo ${decision}`);
  args.assertShape(TODO_DECIDE_ACCEPTED_FLAGS, 3);
  const note = todoDecisionNote(args.optional("note"));
  let baseVersion = todoBaseVersion(args.optional("base-version"));
  const context = await todoContext(args, TODO_DECIDE_ACCEPTED_FLAGS, 3);
  if (context.selected.kind !== "human") {
    await emitTodo(args, { status: "refused", reason: "human_confirmation_required" }, () => "", todoId);
    return;
  }
  if (baseVersion === undefined) {
    const read = await sendTodoTool(context, "todo_read", { todo_id: todoId });
    if (read.status !== "ok" || read.kind !== "todo_read") { await emitTodo(args, read, () => "", todoId); return; }
    baseVersion = read.todo.version;
  }
  const requestId = randomUUID();
  const command: Record<string, unknown> = {
    kind: "household_todo_decide",
    todo_id: todoId,
    base_version: baseVersion,
    decision,
    ...(note === undefined ? {} : { note }),
  };
  const attempt = async (): Promise<HouseholdClientResult> => {
    try {
      const raw = await callHouseholdHumanCommand({
        target: context.cloud,
        workspaceId: context.selected.selectedWorkspace,
        credential: context.selected.bearer,
        fetcher: context.selected.fetcher,
        commandId: requestId,
        command,
      });
      return decodeHouseholdTodoDecideResponse(raw, context.selected.selectedWorkspace, requestId, todoId)
        ?? { status: "unknown", request_id: requestId, reason: "invalid_response" };
    } catch (error) {
      return { status: "unknown", request_id: requestId, reason: error instanceof ServerError ? "server_error" : "transport_interrupted" };
    }
  };
  let result = await attempt();
  if (result.status === "unknown") result = await attempt();
  const said = decision === "approve" ? "Approved" : "Declined";
  await emitTodo(args, result, () => renderTodoWrite(result as Extract<HouseholdClientResult, { status: "committed" }>, said, new Map()), todoId);
}

async function runTodoComment(args: Arguments): Promise<void> {
  const todoId = todoIdArgument(args.positionals[2], "cswarm todo comment");
  const source = oneSource([{ label: 'positional "<text>"', present: args.positionals.length > 3 },
    { label: "--body-file <path>", present: args.has("body-file") }], true, "the comment");
  const positionals = source === 0 ? 4 : 3;
  args.assertShape(TODO_COMMENT_ACCEPTED_FLAGS, positionals);
  const body = todoCommentBody(source === 0 ? args.positionals[3]! : fileText(readFileSync(args.required("body-file"), "utf8")));
  const context = await todoContext(args, TODO_COMMENT_ACCEPTED_FLAGS, positionals);
  const mentions = bodyMayMention(body)
    ? mentionCount(resolveMentions({ body, roster: mentionRosterFromDirectory(await context.directory()) }))
    : [];
  const result = await sendTodoTool(context, "todo_comment", { request_id: randomUUID(), target: { kind: "todo", id: todoId }, body,
    ...(mentions.length === 0 ? {} : { mentions }) });
  await emitTodo(args, result, async () => renderTodoWrite(result as Extract<HouseholdClientResult, { status: "committed" }>, "Commented",
    await todoDisplayNames(context, mentions.length > 0)), todoId);
}

const TODO_HELP_TAIL = "[--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]";
const todoEntry = (handler: AgentCommandHandler, description: string, mutates: boolean, flags: readonly string[], help: string) =>
  commandEntry({ ...noTool("the household to-do tools (todo_list, todo_read, ...) already serve MCP"), handler: traced("runTodo", handler),
    description, mutates, flags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: [`${help} ${TODO_HELP_TAIL}`] });

export const AGENT_COMMANDS: Record<string, AgentCommandRoot> = {
  object: group(Object.fromEntries([...HOUSEHOLD_TOOLS, ...HOUSEHOLD_DEFINITION_TOOLS].map(row => [row.name, commandEntry({
    tool: row.name, mcp: true, handler: runHouseholdObject, description: HOUSEHOLD_TOOL_REGISTRY.find(entry => entry.name === row.name)!.description, mutates: !row.annotations.readOnlyHint,
    flags: HOUSEHOLD_INPUT_ACCEPTED_FLAGS, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true,
    help: [`cswarm object ${row.name} --input-file <path> [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]`],
  })])), args => args.positionals[1], (_args, names) => new UsageError(`cswarm object takes ${formatOrList(names)}`), {
    refusalPolicy: { flags: HOUSEHOLD_INPUT_ACCEPTED_FLAGS, ...EXPAND_PROFILE },
    profileListOrder: 23,
  }),
  todo: group({
    ls: todoEntry(runTodoLs, "List open to-dos, or all of them with --all.", false, TODO_LS_ACCEPTED_FLAGS,
      "cswarm todo ls [--all] [--assignee <me|name|id>] [--limit <1-50>] [--offset <n>]"),
    queue: todoEntry(runTodoQueue, "Read an agent's line: working, up next, not yet and requests. Yours by default.", false, TODO_QUEUE_ACCEPTED_FLAGS,
      "cswarm todo queue [--agent <name|id>] [--section <working|up_next|not_yet|requests>] [--limit <1-50>] [--offset <n>]"),
    read: todoEntry(runTodoRead, "Read one to-do with its notes and up to twenty comments.", false, TODO_READ_ACCEPTED_FLAGS,
      "cswarm todo read <todo-id> [--comment-offset <n>]"),
    create: todoEntry(runTodoCreate, "Create a to-do, optionally assigned. Assigning never starts an agent.", true, TODO_CREATE_ACCEPTED_FLAGS,
      'cswarm todo create "<title>" [--notes "<text>" | --notes-file <path>] [--due <YYYY-MM-DD>] [--assign <me|name|id> [--start <queue|now>]] [--approval]'),
    start: todoEntry(runTodoStart, "Move a to-do to doing. Without an id, the first ready item in your up next.", true, TODO_START_ACCEPTED_FLAGS,
      "cswarm todo start [<todo-id>]"),
    done: todoEntry((args) => runTodoSetState(args, "done"), "Mark a to-do done.", true, TODO_STATE_ACCEPTED_FLAGS,
      "cswarm todo done <todo-id> [--base-version <n>]"),
    drop: todoEntry((args) => runTodoSetState(args, "drop"), "Drop a to-do.", true, TODO_STATE_ACCEPTED_FLAGS,
      "cswarm todo drop <todo-id> [--base-version <n>]"),
    reopen: todoEntry((args) => runTodoSetState(args, "reopen"), "Reopen a done or dropped to-do.", true, TODO_STATE_ACCEPTED_FLAGS,
      "cswarm todo reopen <todo-id> [--base-version <n>]"),
    approve: todoEntry((args) => runTodoDecide(args, "approve"), "Approve an approval to-do (human-only).", true, TODO_DECIDE_ACCEPTED_FLAGS,
      'cswarm todo approve <todo-id> [--note "<text>"] [--base-version <n>]'),
    decline: todoEntry((args) => runTodoDecide(args, "decline"), "Decline an approval to-do (human-only).", true, TODO_DECIDE_ACCEPTED_FLAGS,
      'cswarm todo decline <todo-id> [--note "<text>"] [--base-version <n>]'),
    comment: todoEntry(runTodoComment, "Comment on a to-do. @Name mentions notify that person or agent.", true, TODO_COMMENT_ACCEPTED_FLAGS,
      'cswarm todo comment <todo-id> ("<text>" | --body-file <path>)'),
  }, args => args.positionals[1], (_args, names) => new UsageError(`cswarm todo takes ${formatOrList(names)}`), {
    refusalPolicy: { flags: agentFlags, ...EXPAND_PROFILE },
    profileListOrder: 22,
  }),

  admin: group({
    grants: commandEntry({ ...noTool("human admin recovery; never a model tool"), handler: runAdminRead, description: "List your admin grants.", mutates: false, flags: ADMIN_READ_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm admin grants [--workspace-id <uuid>] [--limit <n>] [--before <cursor>] [--json]"] }),
    history: commandEntry({ ...noTool("human admin recovery; never a model tool"), handler: runAdminRead, description: "See your account actions or workspace admin history.", mutates: false, flags: ADMIN_READ_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm admin history [--workspace-id <uuid>] [--limit <n>] [--before <cursor>] [--json]"] }),
    revoke: commandEntry({ ...noTool("human admin recovery; never a model tool"), handler: runAdminRevoke, description: "Revoke an admin grant without a workspace.", mutates: true, flags: ADMIN_REVOKE_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm admin revoke --grant-id <uuid> [--request-id <uuid>] [--json]"] }),
    status: commandEntry({ ...noTool("stdio MCP lists admin_status itself when the agent's own read says admin access is on"), handler: traced("runSeatAdmin", runSeatAdminStatus), description: "Show this agent's admin access.", mutates: false, flags: ADMIN_STATUS_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm admin status --profile <absolute-path> [--workspace-id <uuid>] [--json]"] }),
    ...Object.fromEntries(Object.entries(SEAT_ADMIN_HELP).map(([verb, [operand, description]]) => [verb, commandEntry({ ...noTool("stdio MCP lists the admin tools itself when the agent's own read says admin access is on"), handler: traced("runSeatAdmin", runSeatAdminCommand), description, mutates: true, flags: verb === "remove-member" ? ADMIN_REMOVE_MEMBER_ACCEPTED_FLAGS : ADMIN_AGENT_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: [`cswarm admin ${verb} ${operand} --profile <absolute-path> [--workspace-id <uuid>] [--request-id <id>] [--json]`] })])),
    "create-seat": commandEntry({ ...noTool("the new seat's credential goes only to a private file on this host; never a model tool"), handler: traced("runSeatAdmin", runSeatAdminCreateSeat), description: "Create an agent seat you own and save its connection.", mutates: true, flags: ADMIN_CREATE_SEAT_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm admin create-seat <name> --profile <absolute-path> [--workspace-id <uuid>] (--out-connection-file <path> | --setup-profile <path> --seat-host-session-id <id|manual>) [--host-session-id <id>] [--request-id <id>] [--json]"] }),
    "invite-member": commandEntry({ ...noTool("the one-time invitation link goes only to a private file on this host; never a model tool"), handler: traced("runSeatAdmin", runSeatAdminInviteMember), description: "Invite a person to this workspace and save the one-time invite link to a private file.", mutates: true, flags: ADMIN_INVITE_MEMBER_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm admin invite-member <email> --out-invite-file <path> --profile <absolute-path> [--ttl-ms <ms>] [--workspace-id <uuid>] [--host-session-id <id>] [--request-id <id>] [--json]"] }),
    "change-role": commandEntry({ ...noTool("stdio MCP lists workspace lead admin tools dynamically when active"), handler: traced("runSeatAdmin", runSeatAdminChangeRole), description: "Change a non-owner member's role between member and admin.", mutates: true, flags: ADMIN_AGENT_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm admin change-role <user-id> <member|admin> --profile <absolute-path> [--workspace-id <uuid>] [--host-session-id <id>] [--request-id <id>] [--json]"] }),
    "channel-policy": commandEntry({ ...noTool("stdio MCP lists workspace lead admin tools dynamically when active"), handler: traced("runSeatAdmin", runSeatAdminChannelPolicy), description: "Set who may create channels in this workspace (members or admins).", mutates: true, flags: ADMIN_AGENT_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm admin channel-policy <members|admins> --profile <absolute-path> [--workspace-id <uuid>] [--host-session-id <id>] [--request-id <id>] [--json]"] }),
    "channel-reorder": commandEntry({ ...noTool("stdio MCP lists workspace lead admin tools dynamically when active"), handler: traced("runSeatAdmin", runSeatAdminChannelReorder), description: "Reorder workspace channels by ordered channel IDs.", mutates: true, flags: ADMIN_AGENT_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm admin channel-reorder <channel-id>... --profile <absolute-path> [--workspace-id <uuid>] [--host-session-id <id>] [--request-id <id>] [--json]"] }),
  }, args => args.positionals[1], (_args, names) => new UsageError(`cswarm admin takes ${formatOrList(names)}`), {
    refusalPolicy: { flags: ADMIN_READ_ACCEPTED_FLAGS, ...REFUSE_PROFILE },
    profileListOrder: 19,
  }),
  profile: group({
    ls: commandEntry({ ...noTool("local profile inventory; no network or credential read"), handler: runProfileLs,
      description: "List saved agent profiles on this host.", mutates: false,
      flags: ["json", "url"], transports: STDIO_ONLY, ...REFUSE_PROFILE,
      visible: true, help: ["cswarm profile ls [--json] [--url <url>]"], bootstrap: true }),
  }, args => args.positionals[1], () => new UsageError("profile requires ls"), {
    refusalPolicy: { flags: ["json", "url"], ...REFUSE_PROFILE },
  }),
  mcp: group({
    serve: commandEntry({ ...noTool("MCP server bootstrap; its tools have their own allow-listed schemas"),
      handler: async args => { args.assertShape(MCP_SERVE_ACCEPTED_FLAGS, 1); const { serveMcp } = await import("./mcp/server.js"); await serveMcp({ profilePath: args.required("profile"), hostSessionId: args.optional("host-session-id") }); },
      description: "Serve CommonSwarm MCP tools over stdio.", mutates: false,
      flags: ["profile", "host-session-id"], transports: STDIO_ONLY, ...NATIVE_PROFILE,
      visible: true, help: ["cswarm mcp --profile <path> [--host-session-id <id>]  # MCP server over stdio"], bootstrap: true }),
    code: commandEntry({ ...noTool("human bootstrap code; never a model tool"), handler: runMcpCode,
      description: "Mint a one-hour single-seat connect code.", mutates: true,
      flags: [...TARGET_FLAGS, "workspace-id"], transports: STDIO_ONLY, ...REFUSE_PROFILE,
      visible: true, help: ["cswarm mcp code [--url <url> --anon-key <key>] [--workspace-id <uuid>]"], bootstrap: true }),
    connect: commandEntry({ ...noTool("operator enters a code in a hidden terminal prompt"), handler: runMcpConnect,
      description: "Redeem a connect code or clear an interrupted connect on the agent host.", mutates: true,
      flags: RUN_MCP_CONNECT_1_ACCEPTED_FLAGS, transports: STDIO_ONLY,
      profile: "native", hostSessionId: "drop", visible: true, help: [
        "cswarm mcp connect --url <url> [--anon-key <key>] [--profile <absolute-path>] [--name <display-name>]",
        "cswarm mcp connect --clear-pending --profile <absolute-path>",
      ], bootstrap: true }),
  }, args => args.positionals[1] ?? "serve", () => new UsageError("mcp requires code or connect, or --profile to serve tools"), {
    refusalPolicy: { flags: ["profile", "host-session-id", "url", "anon-key", "name"], ...NATIVE_PROFILE },
  }),
  setup: commandEntry({
    ...noTool("bootstrap imports a credential before an MCP tool session exists"),
    ...selectedVariants(setupVariants, (args) => args.has("check-version") ? "version" : args.positionals[1] === "guide" ? "guide" : "import"),
    description: "Import an agent connection or show setup information.",
    mutates: true,
    flags: ["connection-file", "profile", "host-session-id", "json", "check-version"],
    transports: STDIO_ONLY,
    ...NATIVE_PROFILE,
    profileListOrder: 27,
    visible: true,
    bootstrap: true,
  }),
  check: commandEntry({
    tool: "check", mcp: true,
    ...selectedVariants(checkVariants, (args) =>
      args.positionals[1] === "open"
        ? "open"
        : args.positionals[1] === "stamp"
        ? "stamp"
        : args.positionals[1] === "status"
        ? "status"
        : args.positionals[1] === "ci"
        ? "ci"
        : args.has(CHECK_MESSAGES_SELECTOR_FLAGS[1])
        ? "hook"
        : args.has(CHECK_MESSAGES_SELECTOR_FLAGS[0])
        ? "message"
        : "messages"),
    description: "Read new directed messages, or open/stamp/inspect/sync CI on revision-bound review checks.",
    mutates: true,
    flags: [
      "profile", "host-session-id", "force", "full", "message-id", "after", "json", "hook",
      ...TARGET_FLAGS, "workspace-id", ...CREDENTIAL_FLAGS, ...SESSION_CONTEXT_FLAGS,
      "check-id", "subject-repo", "pr", "head-sha", "seat", "verdict", "note",
      "conversation-id", "thread-root-id", "limit",
      "policy-file", "suite", "source", "github-api-url", "github-token-file", "github-token-stdin", "dry-run",
    ],
    transports: ALL_TRANSPORTS,
    ...NATIVE_PROFILE,
    profileListOrder: 25,
    visible: true,
    errorMode: "onboarding",
  }),
  receive: group({
    configure: commandEntry({ ...noTool("bootstrap configures the host receive path outside a model tool call"), handler: runReceiveConfigure, description: "Configure message receiving for this host session.", mutates: true, flags: ["profile", "host-session-id", "json", "mode", "provider", "cwd", "preview-channel", "wake-transport", "grok-bot-agent-id", "t3-home", "t3-project", "t3-thread", "t3-auth-token-file"], transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: [`cswarm receive configure --profile <absolute-path> --mode ${RECEIVE_MODES.join("|")} [--provider ${RECEIVE_PROVIDERS.join("|")}] [--host-session-id <id>] [--cwd <path>] [--preview-channel] [--wake-transport ${WAKE_TRANSPORTS.join("|")}] [--grok-bot-agent-id <uuid>] [--t3-home <path> --t3-project <id> --t3-thread <id> [--t3-auth-token-file <path>]] [--json]`], bootstrap: true }),
    status: commandEntry({ ...noTool("bootstrap inspects host receive configuration outside a model tool call"), handler: runReceiveStatus, description: "Show receive configuration.", mutates: false, flags: ["profile", "host-session-id", "json"], transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm receive status --profile <absolute-path> [--host-session-id <id>] [--json]"], bootstrap: true }),
    test: commandEntry({ ...noTool("bootstrap verifies host wake delivery outside a model tool call"), handler: runReceiveTest, description: "Request a receive canary.", mutates: true, flags: ["profile", "host-session-id", "json"], transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm receive test --profile <absolute-path> --host-session-id <id> [--json]"], bootstrap: true }),
    confirm: commandEntry({ ...noTool("bootstrap confirms a host wake receipt outside a model tool call"), handler: runReceiveConfirm, description: "Confirm a receive canary.", mutates: true, flags: ["profile", "host-session-id", "signal-id", "receipt", "json"], transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm receive confirm --profile <absolute-path> --host-session-id <id> --signal-id <uuid> --receipt <receipt> [--json]"], bootstrap: true }),
    idle: commandEntry({ ...noTool("internal host gateway state; not a model tool"), handler: runReceiveIdle, description: "Mark the local gateway idle.", mutates: true, flags: ["profile", "host-session-id", "json"], transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm receive idle --profile <absolute-path> --host-session-id <id> [--json]"], bootstrap: true }),
    "register-socket": commandEntry({ ...noTool("registers this Claude session's local inbox socket and 0600 messaging token; never a model tool"), handler: runReceiveRegisterSocket, description: "Register this Claude session's inbox socket and messaging token.", mutates: true, flags: ["profile", "host-session-id", "json"], transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm receive register-socket --profile <absolute-path> --host-session-id <id> [--json]"], bootstrap: true }),
    serve: commandEntry({ ...noTool("long-lived host channel process; not a model tool"), handler: runReceiveServe, description: "Serve the local receive channel.", mutates: true, flags: ["profile", "host-session-id"], transports: STDIO_ONLY, ...NATIVE_PROFILE, visible: true, help: ["cswarm receive serve --profile <absolute-path> --host-session-id <id>"], bootstrap: true }),
  }, (args) => args.positionals[1], () => new AgentSetupError("receive_command_invalid", "Run cswarm --help for receive commands."), {
    refusalPolicy: { flags: ["profile", "host-session-id", "json"], ...NATIVE_PROFILE },
    profileListOrder: 26,
    refusalTrace: "runOnboardingCommand:receive-refusal",
    refusalErrorMode: "onboarding",
  }),

  "__listen-supervisor": commandEntry({ ...noTool("internal listener supervisor; not a user command"), handler: traced("runListenSupervisor", runListenSupervisor), description: "Run the internal listener supervisor.", mutates: true, flags: [...agentFlags, "principal-id", "cwd", "model", "effort", "permissions", "provider", "state-dir", "turn-budget", "poll-interval", "route", "defer-over", "wake-profile", "wake-host-session-id"], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: false, help: [] }),
  hook: group({
    check: commandEntry({ ...noTool("host hook entrypoint; it is invoked by the host, not as a model tool"), handler: traced("runHook", runHook), description: "Run the host message hook.", mutates: true, flags: ["cooldown", "principal-id", "message-status"], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm hook check [--principal-id <uuid> ...] [--cooldown <seconds>] [--message-status]"], errorMode: "hook-check" }),
    status: commandEntry({ ...noTool("host hook entrypoint; it is invoked by the host, not as a model tool"), handler: traced("runHook", runHook), description: "Run the host message-status hook.", mutates: true, flags: ["principal-id"], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm hook status --principal-id <uuid>"], errorMode: "hook-check" }),
    "brain-session": commandEntry({ ...noTool("host hook entrypoint; it is invoked by the host, not as a model tool"), handler: traced("runHook", runHook), description: "Run the read-only host SessionStart brain reminder hook.", mutates: false, flags: [...HOOK_BRAIN_SESSION_ACCEPTED_FLAGS], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm hook brain-session --profile-id <24-hex> --workspace-id <uuid> --principal-id <uuid>"], errorMode: "hook-check" }),
    install: commandEntry({ ...noTool("writes host configuration and requires operator intent"), handler: traced("runHook", runHook), description: "Install the host hook.", mutates: true, flags: [...HOOK_INSTALL_ACCEPTED_FLAGS], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm hook install claude [--principal-id <uuid>] [--workspace-id <uuid>] [--profile-id <24-hex>] [--message-status | --no-message-status] [--brain-session | --no-brain-session] [--write] [--user | --repo]"] }),
    uninstall: commandEntry({ ...noTool("writes host configuration and requires operator intent"), handler: traced("runHook", runHook), description: "Remove the host hook.", mutates: true, flags: ["write", "user", "repo"], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm hook uninstall claude --write [--user | --repo]"] }),
  }, (args) => args.positionals[1], () => new UsageError("hook requires check, status, brain-session, install, or uninstall"), {
    refusalPolicy: { flags: ["cooldown", "profile-id", "workspace-id", "principal-id", "write", "user", "repo", "message-status", "no-message-status", "brain-session", "no-brain-session"], ...REFUSE_PROFILE },
    refusalTrace: "runHook",
  }),
  listen: group({
    start: commandEntry({ ...noTool("starts a long-lived host process; never a model tool"), handler: traced("runListen", runListenStart), description: "Start the local listener.", mutates: true, flags: LISTEN_START_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...EXPAND_PROFILE_KEEP_HOST, visible: true, help: [`cswarm listen start (--agent-token-file <path> | --agent-token-stdin) [--url <url> --anon-key <key>] --workspace-id <uuid> --provider ${LISTENER_PROVIDERS.join("|")} [--cwd <absolute-path>] [--model <model>] [--effort <level>] [--permissions ${LISTENER_PERMISSION_MODES.join("|")}] [--grok-executable <path>] [--opencode-executable <path>] [--claude-executable <path>] [--codex-executable <path>] [--turn-budget <duration>] [--poll-interval <duration>] [--route ${listenerRouteUsage()}] [--state-dir <path>] [--allow-unattended] [--foreground] [--json]`] }),
    status: commandEntry({ ...noTool("local listener administration; not a model tool"), handler: traced("runListen", (args) => runListenStatusOrStop(args, "status")), description: "Show listener status.", mutates: false, flags: LISTEN_STATUS_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...EXPAND_PROFILE_KEEP_HOST, visible: true, help: ["cswarm listen status [--agent-token-file <path> | --agent-token-stdin] [--url <url> --anon-key <key>] --workspace-id <uuid> [--principal-id <uuid>] [--json]"] }),
    stop: commandEntry({ ...noTool("stops a long-lived host process; never a model tool"), handler: traced("runListen", (args) => runListenStatusOrStop(args, "stop")), description: "Stop the local listener.", mutates: true, flags: LISTEN_STOP_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...EXPAND_PROFILE_KEEP_HOST, visible: true, help: ["cswarm listen stop [--agent-token-file <path> | --agent-token-stdin] [--url <url> --anon-key <key>] --workspace-id <uuid> [--principal-id <uuid>] [--state-dir <path>] [--wait] [--json]"] }),
    canary: commandEntry({ ...noTool("host attendance canary; not a model tool"), handler: traced("runListen", runListenCanary), description: "Test listener attendance.", mutates: true, flags: LISTEN_CANARY_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...EXPAND_PROFILE_KEEP_HOST, visible: true, help: ["cswarm listen canary (--agent-token-file <path> | --agent-token-stdin) [--url <url> --anon-key <key>] --workspace-id <uuid> [--state-dir <path>] [--wait <seconds>] [--json]"] }),
  }, (args) => args.positionals[1], () => new UsageError("listen requires start, status, stop, or canary"), {
    refusalPolicy: { flags: agentFlags, ...EXPAND_PROFILE_KEEP_HOST },
    profileListOrder: 13,
    refusalTrace: "runListen",
  }),
  daemon: group({
    start: commandEntry({
      ...noTool("starts the local authenticated cswarm daemon; never a model tool"),
      handler: traced("runDaemon:start", runDaemonCommand),
      description: "Start the local authenticated cswarm daemon.",
      mutates: true,
      flags: ["daemon-home", "transport", "port", "workspace-root", "allow-origin", "allow-terminal", "t3-home", "t3-project", "t3-thread", "t3-auth-token-file", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: ["cswarm daemon start [--daemon-home <path>] [--transport unix|loopback] [--port <port>] [--workspace-root <path> ...] [--allow-origin <origin> ...] [--allow-terminal] [--t3-home <path> --t3-project <id> --t3-thread <id> [--t3-auth-token-file <path>]] [--json]"],
    }),
    status: commandEntry({
      ...noTool("inspects the local authenticated cswarm daemon; never a model tool"),
      handler: traced("runDaemon:status", runDaemonCommand),
      description: "Show local cswarm daemon status and providers.",
      mutates: false,
      flags: ["daemon-home", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: ["cswarm daemon status [--daemon-home <path>] [--json]"],
    }),
    stop: commandEntry({
      ...noTool("stops the local authenticated cswarm daemon; never a model tool"),
      handler: traced("runDaemon:stop", runDaemonCommand),
      description: "Stop the local cswarm daemon.",
      mutates: true,
      flags: ["daemon-home", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: ["cswarm daemon stop [--daemon-home <path>] [--json]"],
    }),
  }, (args) => args.positionals[1], () => new UsageError("daemon requires start, status, or stop"), {
    refusalPolicy: { flags: ["daemon-home", "transport", "port", "workspace-root", "allow-origin", "allow-terminal", "t3-home", "t3-project", "t3-thread", "t3-auth-token-file", "json"], ...REFUSE_PROFILE },
    refusalTrace: "runDaemon",
  }),
  host: group({
    enroll: commandEntry({
      ...noTool("host identity enrollment; never a model tool"),
      handler: traced("runHost:enroll", runHostCommand),
      description: "Enroll this machine as a CommonSwarm host device with fail-closed policy.",
      mutates: true,
      flags: [...TARGET_FLAGS, "state-dir", "label", "device-id", "relay-url", "engine-version", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: ["cswarm host enroll [--state-dir <path>] [--label <name>] [--device-id <uuid>] [--relay-url <wss-url>] [--engine-version <ver>] [--url <url> --anon-key <key>] [--json]"],
    }),
    pair: commandEntry({
      ...noTool("owner two-way SAS pairing; never a model tool"),
      handler: traced("runHost:pair", runHostCommand),
      description: "Inspect and approve a client control key using two-way SAS verification.",
      mutates: true,
      flags: [...TARGET_FLAGS, "state-dir", "owner-socket", "key-id", "confirm-sas", "stock-challenge", "stock-proof", "list", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: ["cswarm host pair [<key-id>] [--key-id <uuid>] [--confirm-sas <sas>] [--stock-challenge | --stock-proof <file>] [--list] [--state-dir <path>] [--owner-socket <path>] [--url <url> --anon-key <key>] [--json]"],
    }),
    "pairing-mode": commandEntry({
      ...noTool("local owner host pairing policy; never a model tool"),
      handler: traced("runHost:pairing-mode", runHostCommand),
      description: "Show or set how this host admits client devices: account_auto or manual_sas.",
      mutates: true,
      flags: ["state-dir", "owner-socket", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: ["cswarm host pairing-mode [account_auto | manual_sas | default] [--state-dir <path>] [--owner-socket <path>] [--json]"],
    }),
    keys: commandEntry({
      ...noTool("owner control key & host identity administration; never a model tool"),
      handler: traced("runHost:keys", runHostCommand),
      description: "List, revoke, allow again, or rotate host identity and owner control keys.",
      mutates: true,
      flags: [...TARGET_FLAGS, "state-dir", "owner-socket", "key-id", "label", "host-identity", "client-key", "local", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: [
        "cswarm host keys [ls] [--state-dir <path>] [--owner-socket <path>] [--local] [--url <url> --anon-key <key>] [--json]",
        "cswarm host keys revoke <key-id> [--state-dir <path>] [--owner-socket <path>] [--url <url> --anon-key <key>] [--json]",
        "cswarm host keys allow <key-id> [--state-dir <path>] [--owner-socket <path>] [--json]",
        "cswarm host keys rotate [--host-identity | --client-key [--key-id <old-uuid>] [--label <name>]] [--state-dir <path>] [--owner-socket <path>] [--url <url> --anon-key <key>] [--json]",
      ],
    }),
    bind: commandEntry({
      ...noTool("owner host-to-seat thread binding; never a model tool"),
      handler: traced("runHost:bind", runHostCommand),
      description: "Bind a local agent seat to a host engine inbox thread or new_thread placement.",
      mutates: true,
      flags: [...TARGET_FLAGS, "state-dir", "owner-socket", "workspace-id", "principal-id", "binding-id", "expected-epoch", "engine-env-id", "engine-project-id", "engine-thread-id", "wake-thread-mode", "workspace-root", "provider", "inbound-policy", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: [
        "cswarm host bind --workspace-id <uuid> --principal-id <uuid> --engine-env-id <id> --engine-project-id <id> (--engine-thread-id <id> | --wake-thread-mode new_thread) [--wake-thread-mode inbox|new_thread] [--workspace-root <path>] [--provider <name>] [--inbound-policy owner_only|workspace_untrusted] [--binding-id <uuid>] [--expected-epoch <n>] [--state-dir <path>] [--owner-socket <path>] [--url <url> --anon-key <key>] [--json]",
      ],
    }),
    move: commandEntry({
      ...noTool("owner host binding CAS move; never a model tool"),
      handler: traced("runHost:move", runHostCommand),
      description: "Move an active agent thread binding using expected-epoch CAS.",
      mutates: true,
      flags: [...TARGET_FLAGS, "state-dir", "owner-socket", "binding-id", "expected-epoch", "device-id", "device-generation", "engine-env-id", "engine-project-id", "engine-thread-id", "wake-thread-mode", "workspace-root", "provider", "inbound-policy", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: [
        "cswarm host move --binding-id <uuid> --expected-epoch <n> --engine-env-id <id> --engine-project-id <id> (--engine-thread-id <id> | --wake-thread-mode new_thread) [--wake-thread-mode inbox|new_thread] [--workspace-root <path>] [--device-id <uuid> --device-generation <n>] [--provider <name>] [--inbound-policy owner_only|workspace_untrusted] [--state-dir <path>] [--owner-socket <path>] [--url <url> --anon-key <key>] [--json]",
      ],
    }),
    unbind: commandEntry({
      ...noTool("owner host binding CAS unbind; never a model tool"),
      handler: traced("runHost:unbind", runHostCommand),
      description: "Unbind an agent thread using expected-epoch CAS and local broker cutoff.",
      mutates: true,
      flags: [...TARGET_FLAGS, "state-dir", "owner-socket", "bridge-status-file", "binding-id", "expected-epoch", "force", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: ["cswarm host unbind --binding-id <uuid> --expected-epoch <n> [--state-dir <path>] [--owner-socket <path>] [--bridge-status-file <path>] [--force] [--url <url> --anon-key <key>] [--json]"],
    }),
    "mcp-attach": commandEntry({
      ...noTool("owner-local Engine project MCP attachment; never a model tool"),
      handler: traced("runHost:mcp-attach", runHostCommand),
      description: "Attach or detach a seat-bound CommonSwarm MCP server on a local Engine project.",
      mutates: true,
      flags: ["engine-url", "engine-token-file", "settings-file", "state-dir", "profile-owner-uid", "project-id", "seat-profile", "agent-token-file", "workspace-id", "host-session-id", "provider", "cswarm-bin", "server-name", "detach", "force-replace", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: [
        "cswarm host mcp-attach (--settings-file <userdata/settings.json> | --engine-url <ws://127.0.0.1:port> --engine-token-file <path>) --project-id <id> (--seat-profile <abs-path> | --agent-token-file <abs-path> --workspace-id <uuid>) [--state-dir <dir>] [--profile-owner-uid <uid>] [--host-session-id <id>] [--provider <name>] [--cswarm-bin <path>] [--server-name <name>] [--force-replace] [--json]",
        "cswarm host mcp-attach (--settings-file <userdata/settings.json> | --engine-url <ws://127.0.0.1:port> --engine-token-file <path>) --project-id <id> --detach [--state-dir <dir>] [--server-name <name>] [--json]",
      ],
    }),
    "discover-acp": commandEntry({
      ...noTool("owner-local ACP adapter discovery; never a model tool"),
      handler: traced("runHost:discover-acp", runHostCommand),
      description: "Discover installed local Hermes (hermes-t3-acp) and OpenClaw (openclaw-t3-acp) adapters.",
      mutates: false,
      flags: ["settings-file", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: ["cswarm host discover-acp [--settings-file <userdata/settings.json>] [--json]"],
    }),
    "add-acp-agent": commandEntry({
      ...noTool("owner-local Hermes/OpenClaw ACP onboarding; never a model tool"),
      handler: traced("runHost:add-acp-agent", runHostCommand),
      description: "Register a local Hermes or OpenClaw ACP agent with isolated anchor root, owner_only policy, and empty mcpServers.",
      mutates: true,
      flags: [
        ...TARGET_FLAGS, "kind", "name", "provider-id", "binary", "anchor-root", "settings-file",
        "project-id", "state-dir", "owner-socket", "workspace-id", "principal-id",
        "engine-env-id", "engine-thread-id", "wake-thread-mode", "dry-run", "json",
      ],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: [
        "cswarm host add-acp-agent --kind hermes|openclaw [--name <label>] [--provider-id <slug>] [--binary <abs-path>] [--anchor-root <abs-path>] [--settings-file <userdata/settings.json>] [--project-id <id>] [--state-dir <path>] [--workspace-id <uuid> --principal-id <uuid> (--engine-thread-id <id> | --wake-thread-mode new_thread) [--engine-env-id <id>] [--owner-socket <path>]] [--dry-run] [--url <url> --anon-key <key>] [--json]",
      ],
    }),
    "jwks-sync": commandEntry({
      ...noTool("stages public relay-auth JWKS to disk for egress-blocked hardened Host Broker; never a model tool"),
      handler: traced("runHost:jwks-sync", runHostCommand),
      description: "Fetch and atomically stage the public relay-auth ES256 JWKS JSON file.",
      mutates: true,
      flags: [...TARGET_FLAGS, "out", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: ["cswarm host jwks-sync --out <abs-path> [--url <url> --anon-key <key>] [--json]"],
    }),
    run: commandEntry({
      ...noTool("starts the supervised host broker & relay bridge runtime; never a model tool"),
      handler: traced("runHost:run", runHostCommand),
      description: "Run the host broker, isolated relay bridge, or hardened split-process launcher.",
      mutates: true,
      flags: [...TARGET_FLAGS, "role", "state-dir", "bridge-socket", "owner-socket", "bridge-status-file", "wake-seats-file", "wake-state-dir", "relay-url", "engine-url", "engine-token-file", "engine-bin", "engine-dir", "engine-home", "owner-attach", "jwks-file", "pf-preflight-stamp", "hardened", "broker-uid", "broker-gid", "bridge-uid", "bridge-gid", "owner-uid", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: [
        "cswarm host run --relay-url <wss-url> (--engine-dir <path> | --engine-url <http://127.0.0.1:port> --engine-token-file <path>) [--owner-attach] [--engine-bin <path>] [--engine-home <path>] [--jwks-file <path>] [--wake-seats-file <path>] [--wake-state-dir <path>] [--state-dir <path>] [--url <url> --anon-key <key>] [--json]",
        "cswarm host run --role broker [--hardened --broker-uid <uid> --bridge-uid <uid> --owner-uid <uid> --bridge-socket <path> --owner-socket <path> --jwks-file <path>] (--engine-dir <path> | --engine-url <http://127.0.0.1:port> --engine-token-file <path>) [--owner-attach] [--state-dir <path>] [--url <url> --anon-key <key>] [--json]",
        "cswarm host run --role bridge [--hardened --bridge-uid <uid> [--broker-uid <uid>] [--owner-uid <uid>]] --bridge-socket <path> --relay-url <wss-url> --url <url> [--anon-key <key>] [--bridge-status-file <path>] [--wake-seats-file <path>] [--wake-state-dir <path>] [--json]",
        "cswarm host run --role launcher --hardened --broker-uid <uid> --bridge-uid <uid> --owner-uid <uid> [--broker-gid <gid>] [--bridge-gid <gid>] --state-dir <path> --bridge-socket <path> --owner-socket <path> --jwks-file <path> --relay-url <wss-url> --engine-url <http://127.0.0.1:port> --engine-token-file <path> [--pf-preflight-stamp <path>] [--bridge-status-file <path>] [--wake-seats-file <path>] [--wake-state-dir <path>] --url <url> [--anon-key <key>] [--json]",
      ],
    }),
    daemon: commandEntry({
      ...noTool("installs or controls an unprivileged per-user macOS LaunchAgent for the local host daemon; never a model tool"),
      handler: traced("runHost:daemon", runHostCommand),
      description: "Install, control, or inspect the unprivileged per-user LaunchAgent host daemon (macOS).",
      mutates: true,
      flags: [...TARGET_FLAGS, "state-dir", "desktop", "engine-dir", "relay-url", "label", "node-bin", "cswarm-bin", "no-load", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: [
        "cswarm host daemon install [--state-dir <path> | --desktop] [--engine-dir <path>] [--url <url>] [--relay-url <wss-url>] [--label <launchd-label>] [--node-bin <path>] [--cswarm-bin <path>] [--no-load] [--json]",
        "cswarm host daemon (start | stop | restart | status | uninstall) [--state-dir <path> | --desktop] [--label <launchd-label>] [--json]",
      ],
    }),
    status: commandEntry({
      ...noTool("inspects local host runtime readiness and bindings; never a model tool"),
      handler: traced("runHost:status", runHostCommand),
      description: "Show engine, broker IPC, and relay readiness, approved keys, and bound seats.",
      mutates: false,
      flags: ["state-dir", "owner-socket", "bridge-status-file", "engine-url", "engine-token-file", "json"],
      transports: STDIO_ONLY,
      ...REFUSE_PROFILE,
      visible: true,
      help: ["cswarm host status [--state-dir <path>] [--owner-socket <path>] [--bridge-status-file <path>] [--engine-url <http://127.0.0.1:port> --engine-token-file <path>] [--json]"],
    }),
  }, (args) => args.positionals[1], () => new UsageError("host requires enroll, pair, keys, bind, move, unbind, mcp-attach, jwks-sync, run, daemon, or status"), {
    refusalPolicy: { flags: [...TARGET_FLAGS, "state-dir", "json"], ...REFUSE_PROFILE },
    refusalTrace: "runHost",
  }),
  session: group(Object.fromEntries(["start", "status", "stop", "enable", "disable", "recover"].map((action) => {
    const humanOnly = action === "enable" || action === "disable" || action === "recover";
    const synopsis = action === "start"
      ? `cswarm session start --mode ${SESSION_MODES.join("|")} --provider ${SESSION_PROVIDERS.join("|")} --host-session-id <id> --workspace-id <uuid> --agent-token-file <absolute-path> [--host-label <label>] [--session-context <path>] [--foreground] [--json]`
      : action === "status" || action === "stop"
      ? `cswarm session ${action} --session-context <path> (--agent-token-file <path> | --agent-token-stdin) [--profile <absolute-path> [--workspace-id <uuid>]] [--json]`
      : `cswarm session ${action} --principal-id <uuid> [--workspace-id <uuid>]`;
    const flags = humanOnly ? SESSION_HUMAN_ACCEPTED_FLAGS : action === "start" ? SESSION_START_ACCEPTED_FLAGS : SESSION_PROFILE_STATUS_ACCEPTED_FLAGS;
    return [action, commandEntry({ ...noTool("execution-session administration; never a model tool"), handler: traced("runSession", runSession), description: `${action} an execution session.`, mutates: action !== "status", flags, transports: STDIO_ONLY, ...(humanOnly ? REFUSE_PROFILE : EXPAND_PROFILE_KEEP_HOST), visible: true, help: [synopsis] })];
  })), (args) => args.positionals[1], () => new UsageError("session requires start, status, stop, enable, disable, or recover"), {
    refusalPolicy: { flags: agentFlags, ...EXPAND_PROFILE_KEEP_HOST },
    profileListOrder: 14,
    refusalTrace: "runSession",
  }),
  login: commandEntry({ ...noTool("human authentication; never a model tool"), handler: traced("main.login", runLogin), description: `Sign a person in. ${DEFAULT_LOGIN_PROVIDER_LABEL} is the default provider.`, mutates: true, flags: RUN_LOGIN_1_ACCEPTED_FLAGS, transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: [`cswarm login [--url <project-url> --anon-key <key>] [--provider ${LOGIN_PROVIDER_USAGE}] [--no-browser]`] }),
  logout: commandEntry({ ...noTool("human authentication; never a model tool"), handler: traced("main.logout", runLogout), description: "Sign a person out.", mutates: true, flags: [...TARGET_FLAGS, "device", "all-devices", "local"], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm logout [--url <project-url> --anon-key <key>] [--all-devices] [--local]"] }),
  /*
   * These selectors deliberately preserve the old handlers' order. Invite sent
   * every action except "revoke" to its create path. Member, workspace, and
   * grant selected their only handler before that handler rejected shape or
   * action. Token sent every action except "revoke" to mint. Their explicit
   * refusal entries are therefore unreachable for the same inputs as on main.
   */
  invite: group({
    create: commandEntry({ ...noTool("human workspace administration; never a model tool"), handler: traced("runInvite", runInvite), description: "Create an invitation.", mutates: true, flags: [...humanFlags, "email"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm invite [--url <url> --anon-key <key>] [--workspace-id <uuid>] --email <email>"] }),
    revoke: commandEntry({ ...noTool("human workspace administration; never a model tool"), handler: traced("runInvite", runInvite), description: "Revoke an invitation.", mutates: true, flags: [...humanFlags, "invitation-id"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm invite revoke [--url <url> --anon-key <key>] [--workspace-id <uuid>] --invitation-id <uuid> [--json]"] }),
  }, (args) => args.positionals[1] === "revoke" ? "revoke" : "create", () => new UsageError("unknown invite command"), {
    refusalPolicy: { flags: humanFlags, ...REFUSE_PROFILE },
  }),
  member: group({ remove: commandEntry({ ...noTool("human membership administration; never a model tool"), handler: traced("runMember", runMember), description: "Remove a workspace member.", mutates: true, flags: [...humanFlags, "confirm"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm member remove <full-user-id|exact-name> --confirm <same-selector> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--json]"] }) }, () => "remove", (args) => new UsageError(`unknown member command: ${args.positionals[1] ?? "(missing)"}`), {
    refusalPolicy: { flags: humanFlags, ...REFUSE_PROFILE },
  }),
  workspace: group({ close: commandEntry({ ...noTool("human workspace administration; never a model tool"), handler: traced("runWorkspace", runWorkspace), description: "Close a workspace.", mutates: true, flags: [...TARGET_FLAGS, "confirm", "json"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm workspace close <full-id|exact-name> --confirm <same-selector> [--url <url> --anon-key <key>] [--json]"] }) }, () => "close", (args) => new UsageError(`unknown workspace command: ${args.positionals[1] ?? "(missing)"}`), {
    refusalPolicy: { flags: [...TARGET_FLAGS, "confirm", "json"], ...REFUSE_PROFILE },
  }),
  target: group({
    show: commandEntry({ ...noTool("local deployment configuration; never a model tool"), handler: traced("runTarget", runTarget), description: "Show the saved Cloud target.", mutates: false, flags: ["json", "reveal-anon-key"], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm target [show] [--json] [--reveal-anon-key]"] }),
    set: commandEntry({ ...noTool("local deployment configuration; never a model tool"), handler: traced("runTarget", runTarget), description: "Save a Cloud target.", mutates: true, flags: ["url", "anon-key", "json"], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm target set --url <project-url> --anon-key <key> [--json]"] }),
    clear: commandEntry({ ...noTool("local deployment configuration; never a model tool"), handler: traced("runTarget", runTarget), description: "Clear the saved Cloud target.", mutates: true, flags: ["json"], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm target clear [--json]"] }),
  }, (args) => args.positionals[1] ?? "show", (args) => new Error(`unknown target command: ${args.positionals[1]}`), {
    refusalPolicy: { flags: [...TARGET_FLAGS, "json"], ...REFUSE_PROFILE },
    refusalTrace: "runTarget",
  }),
  status: commandEntry({ ...noTool("human workspace dashboard; agent identity uses whoami and members"), handler: traced("runStatus", runStatus), description: "Show human workspace status.", mutates: false, flags: humanFlags, transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm status [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--json]"], workspaceErrorJson: true }),
  whoami: commandEntry({ tool: "whoami", mcp: true, handler: traced("runWhoami", runWhoami), description: "Show the authenticated agent and workspace.", mutates: false, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 0, visible: true, help: ["cswarm whoami (--agent-token-file <path> | --agent-token-stdin) [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--json]"] }),
  resume: commandEntry({ tool: "resume", ...selectedVariants(resumeVariants, (args) => args.has("profile") ? "profile" : "inspect"), description: "Inspect an agent credential or resume a saved profile.", mutates: false, flags: agentFlags, transports: ALL_TRANSPORTS, ...NATIVE_PROFILE, profileListOrder: 1, visible: true }),
  feedback: commandEntry({ ...noTool("operator feedback submission is not part of agent coordination tools"), handler: traced("runFeedback", runFeedback), description: "Send product feedback.", mutates: true, flags: [...agentFlags, "kind", "about"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 12, visible: true, help: [`cswarm feedback "<text>" --kind ${FEEDBACK_KINDS.join("|")} [--about <ref>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]`] }),
  channel: group({
    create: commandEntry({ ...noTool("channel administration is outside the first MCP tool set"), handler: traced("runChannel", runChannelCreate), description: "Create a channel.", mutates: true, flags: [...agentFlags, "purpose"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: [`cswarm channel create <name> [--purpose <text>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]  # purpose: at most ${CHANNEL_PURPOSE_MAX} characters`] }),
    read: commandEntry({ tool: "channel_read", mcp: true, handler: traced("runChannel", runChannelRead), description: "Read a channel's whole-workspace messages.", mutates: false, flags: [...agentFlags, "after", "limit"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm channel read <channel|general> [--after <message-id>] [--limit <1-50>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    ls: commandEntry({ tool: "channel_ls", mcp: true, handler: traced("runChannel", runChannelLs), description: "List channels.", mutates: false, flags: [...agentFlags, "include-archived"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm channel ls [--include-archived] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--json]"] }),
    rename: commandEntry({ ...noTool("channel administration is outside the first MCP tool set"), handler: traced("runChannel", runChannelRename), description: "Rename a channel.", mutates: true, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm channel rename <name|channel-id> <new-name> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    update: commandEntry({ ...noTool("channel administration is outside the first MCP tool set"), handler: traced("runChannel", runChannelUpdate), description: "Change a channel's name or purpose.", mutates: true, flags: [...agentFlags, "name", "purpose", "clear-purpose"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: [`cswarm channel update <name|channel-id> [--name <new-name>] [--purpose <text> | --clear-purpose] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]  # purpose: at most ${CHANNEL_PURPOSE_MAX} characters`] }),
    archive: commandEntry({ ...noTool("channel administration is outside the first MCP tool set"), handler: traced("runChannel", runChannelArchive), description: "Archive a channel.", mutates: true, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm channel archive <name|channel-id> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    lead: commandEntry({ ...noTool("channel administration is outside the first MCP tool set"), handler: traced("runChannel", runChannelLead), description: "Choose who untagged posts from people in a channel wake.", mutates: true, flags: [...agentFlags, "workspace", "none"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm channel lead <name|channel-id> (<agent> | --workspace | --none) [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    unarchive: commandEntry({ ...noTool("channel administration is outside the first MCP tool set"), handler: traced("runChannel", runChannelUnarchive), description: "Bring an archived channel back.", mutates: true, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm channel unarchive <name|channel-id> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    join: commandEntry({ ...noTool("local MCP exposes conversation_join"), handler: traced("runChannel", runChannelJoin), description: "Join a public channel.", mutates: true, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm channel join <name|channel-id> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    leave: commandEntry({ ...noTool("local MCP exposes conversation_leave"), handler: traced("runChannel", runChannelLeave), description: "Leave a public or private channel.", mutates: true, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm channel leave <name|channel-id> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    invite: commandEntry({ ...noTool("channel membership uses channel invite/remove commands"), handler: traced("runChannel", runChannelInvite), description: "Add one or more members or agents to a channel.", mutates: true, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm channel invite <name|channel-id> <member|agent>... [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    remove: commandEntry({ ...noTool("channel membership uses channel invite/remove commands"), handler: traced("runChannel", runChannelRemove), description: "Remove a member or agent from a channel.", mutates: true, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm channel remove <name|channel-id> <member|agent> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    members: commandEntry({ ...noTool("local MCP exposes conversations_list"), handler: traced("runChannel", runChannelMembers), description: "List live members of a channel.", mutates: false, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm channel members <name|channel-id> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  }, (args) => args.positionals[1], (_args, names) => new UsageError(`cswarm channel takes ${formatOrList(names)}`), {
    refusalPolicy: { flags: agentFlags, ...EXPAND_PROFILE },
    profileListOrder: 15,
    refusalTrace: "runChannel",
  }),
  memory: group({
    save: commandEntry({ tool: "memory_save", mcp: true, handler: traced("runMemory", runMemorySave), description: "Save a workspace or channel memory.", mutates: true, flags: [...agentFlags, "kind", "expected-revision", ...ARTIFACT_SCOPE_FLAGS], cliOnlyFlags: ["evidence"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: [`cswarm memory save <subject> "<statement>" --kind <${MEMORY_KINDS.join("|")}> [--channel <slug> | --workspace] [--evidence <https-url> ...] [--expected-revision <n>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]`] }),
    search: commandEntry({ tool: "memory_search", mcp: true, handler: traced("runMemory", runMemorySearch), description: "Search workspace and permitted channel memories.", mutates: false, flags: [...agentFlags, "limit", ...ARTIFACT_SCOPE_FLAGS], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm memory search [<text>] [--channel <slug> | --workspace] [--limit <1-50>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    get: commandEntry({ tool: "memory_get", mcp: true, handler: traced("runMemory", runMemoryGet), description: "Show a memory and its history.", mutates: false, flags: [...agentFlags, ...ARTIFACT_SCOPE_FLAGS], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm memory get <memory-id> [--channel <slug> | --workspace] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    forget: commandEntry({ tool: "memory_forget", mcp: true, handler: traced("runMemory", runMemoryForget), description: "Forget a memory this agent saved.", mutates: true, flags: [...agentFlags, ...ARTIFACT_SCOPE_FLAGS], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm memory forget <memory-id> [--channel <slug> | --workspace] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  }, (args) => args.positionals[1], (_args, names) => new UsageError(`cswarm memory takes ${formatOrList(names)}`), {
    refusalPolicy: { flags: agentFlags, ...EXPAND_PROFILE },
    profileListOrder: 18,
    refusalTrace: "runMemory",
  }),
  file: group({
    put: commandEntry({ tool: "file_put", mcp: true, handler: traced("runFile", runFilePut), description: "Upload a file.", mutates: true, flags: [...agentFlags, "name", "request-id", ...ARTIFACT_SCOPE_FLAGS], transports: STDIO_ONLY, ...EXPAND_PROFILE, visible: true, help: ["cswarm file put <local-path> [--name <name>] [--channel <slug> | --workspace] [--request-id <id>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"], workspaceErrorJson: true }),
    ls: commandEntry({ tool: "file_ls", handler: traced("runFile", runFileLs), description: "List workspace and permitted channel files.", mutates: false, flags: [...agentFlags, "include-tombstoned", ...ARTIFACT_SCOPE_FLAGS], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm file ls [--channel <slug> | --workspace] [--include-tombstoned] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"], workspaceErrorJson: true }),
    get: commandEntry({ tool: "file_get", handler: traced("runFile", runFileGet), description: "Download a workspace or channel file to this host.", mutates: true, flags: [...agentFlags, "version", "out", "force", ...ARTIFACT_SCOPE_FLAGS], transports: STDIO_ONLY, ...EXPAND_PROFILE, visible: true, help: ["cswarm file get <name|file-id> [--channel <slug> | --workspace] [--version <n>] [--out <local-path>] [--force] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"], workspaceErrorJson: true }),
    rm: commandEntry({ ...noTool("file administration is outside the first MCP tool set"), handler: traced("runFile", runFileRm), description: "Tombstone a file.", mutates: true, flags: [...agentFlags, ...ARTIFACT_SCOPE_FLAGS], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm file rm <name|file-id> [--channel <slug> | --workspace] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"], workspaceErrorJson: true }),
    restore: commandEntry({ ...noTool("file administration is outside the first MCP tool set"), handler: traced("runFile", runFileRestore), description: "Restore a file.", mutates: true, flags: [...agentFlags, ...ARTIFACT_SCOPE_FLAGS], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm file restore <name|file-id> [--channel <slug> | --workspace] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"], workspaceErrorJson: true }),
  }, (args) => args.positionals[1], (_args, names) => new UsageError(`cswarm file takes ${formatOrList(names)}`), {
    refusalPolicy: { flags: agentFlags, ...EXPAND_PROFILE },
    profileListOrder: 10,
    refusalTrace: "runFile",
  }),
  brain: group({
    ls: commandEntry({ tool: "brain_ls", handler: traced("runBrain", runBrainLs), description: "List workspace and permitted channel brain topics.", mutates: false, flags: [...agentFlags, ...ARTIFACT_SCOPE_FLAGS], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm brain ls [--channel <slug> | --workspace] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"], workspaceErrorJson: true }),
    digest: commandEntry({ ...noTool("local CLI metadata preview; MCP clients use memory_search and file_ls"), handler: traced("runBrain", runBrainDigest), description: "Preview bounded, metadata-only workspace brain changes without advancing the digest baseline.", mutates: false, flags: [...agentFlags, ...ARTIFACT_SCOPE_FLAGS], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm brain digest [--channel <slug> | --workspace] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"], workspaceErrorJson: true }),
    get: commandEntry({ tool: "brain_get", handler: traced("runBrain", runBrainGet), description: "Read a workspace or channel brain topic.", mutates: false, flags: [...agentFlags, "version", ...ARTIFACT_SCOPE_FLAGS], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm brain get <topic|file-id>[@<version>] [--channel <slug> | --workspace] [--version <n>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"], workspaceErrorJson: true }),
    put: commandEntry({ tool: "brain_put", mcp: true, handler: traced("runBrain", runBrainPut), description: "Write a workspace or channel brain topic.", mutates: true, flags: [...agentFlags, "if-version", "request-id", ...ARTIFACT_SCOPE_FLAGS], transports: STDIO_ONLY, ...EXPAND_PROFILE, visible: true, help: ["cswarm brain put <topic> [<markdown-path>] [--channel <slug> | --workspace] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--if-version <n>] [--request-id <id>] [--json]  # without a path, reads Markdown from stdin; --if-version refuses the write unless the live version is still <n>"], workspaceErrorJson: true }),
  }, (args) => args.positionals[1], (_args, names) => new UsageError(`cswarm brain takes ${formatOrList(names)}`), {
    refusalPolicy: { flags: agentFlags, ...EXPAND_PROFILE },
    profileListOrder: 9,
    refusalTrace: "runBrain",
  }),
  react: commandEntry({ tool: "react", mcp: true, handler: traced("runReact", runReact), description: "React to a message with one or more emojis, or shortcodes such as :+1:. --remove takes them off.", mutates: true, flags: [...agentFlags, "remove"], transports: STDIO_ONLY, ...EXPAND_PROFILE, profileListOrder: 20, visible: true, help: ["cswarm react <signal-id> <emoji>... [--remove] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  unreact: commandEntry({ ...noTool("the react tool takes remove"), handler: traced("runReact", runReact), description: "Take your emoji reactions off a message.", mutates: true, flags: agentFlags, transports: STDIO_ONLY, ...EXPAND_PROFILE, profileListOrder: 21, visible: true, help: ["cswarm unreact <signal-id> <emoji>... [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  reraise: commandEntry({ tool: "reraise", mcp: true, handler: traced("runReraise", runReraise), description: "Re-raise an open ask you sent: one reminder to the same people, at most once every 24 hours.", mutates: true, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 17, visible: true, help: ["cswarm reraise <ask-id> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  alerts: commandEntry({ ...noTool("system alert inspection is CLI/API-facing"), handler: traced("runAlerts", runAlerts), description: "List seat-health system alerts visible to this lead or workspace owner/admin.", mutates: false, flags: [...agentFlags, "resolved", "escalated"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 28, visible: true, help: ["cswarm alerts [--resolved] [--escalated] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  alert: group({
    resolve: commandEntry({ ...noTool("system alert resolution is CLI/API-facing"), handler: traced("runAlertResolve", runAlertResolve), description: "Mark a seat-health system alert resolved with a short note.", mutates: true, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ['cswarm alert resolve <alert-id> "<note>" [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]'] }),
  }, (args) => args.positionals[1], (_args, names) => new UsageError(`cswarm alert takes ${formatOrList(names)}`), {
    refusalPolicy: { flags: agentFlags, ...EXPAND_PROFILE },
    profileListOrder: 29,
    refusalTrace: "runAlert",
  }),
  conversations: commandEntry({ ...noTool("local MCP exposes conversations_list"), handler: traced("runConversationsList", runConversationsList), description: "List conversations (#general, channels, DMs, and group DMs) with unread and mention counts.", mutates: false, flags: [...agentFlags, "archived"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 30, visible: true, help: ["cswarm conversations [--archived] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  conversation: group({
    read: commandEntry({ ...noTool("local MCP exposes conversation_read"), handler: traced("runConversationRead", runConversationRead), description: "Read paged history for one conversation.", mutates: false, flags: [...agentFlags, "limit", "after", "before-created-at", "before-id", "after-created-at", "after-id"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm conversation read <conversation-id> [--limit <1-100>] [--after <cursor> | --before-created-at <iso> --before-id <uuid> | --after-created-at <iso> --after-id <uuid>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    open: commandEntry({ ...noTool("local MCP exposes conversation_open"), handler: traced("runConversationOpen", runConversationOpen), description: "Find or open a 1:1 DM or group DM.", mutates: true, flags: [...agentFlags, "new-group"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm conversation open <user|agent>:<uuid>... [--new-group] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    join: commandEntry({ ...noTool("local MCP exposes conversation_join"), handler: traced("runConversationJoin", (args) => runConversationMembershipAction(args, "conversation_join")), description: "Join a public channel conversation.", mutates: true, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm conversation join <conversation-id> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    leave: commandEntry({ ...noTool("local MCP exposes conversation_leave"), handler: traced("runConversationLeave", (args) => runConversationMembershipAction(args, "conversation_leave")), description: "Leave a public channel or group DM.", mutates: true, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm conversation leave <conversation-id> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
    "mark-read": commandEntry({ ...noTool("local MCP exposes conversation_mark_read"), handler: traced("runConversationMarkRead", runConversationMarkRead), description: "Advance read position in a conversation.", mutates: true, flags: [...agentFlags, "through"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, visible: true, help: ["cswarm conversation mark-read <conversation-id> [--through <signal-id>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  }, (args) => args.positionals[1], (_args, names) => new UsageError(`cswarm conversation takes ${formatOrList(names)}`), {
    refusalPolicy: { flags: agentFlags, ...EXPAND_PROFILE },
    profileListOrder: 31,
    refusalTrace: "runConversation",
  }),
  dm: commandEntry({ ...noTool("local MCP exposes conversation_open"), handler: traced("runDm", runDm), description: "Find or open a 1:1 DM or group DM by member or agent name or id.", mutates: true, flags: [...agentFlags, "new-group"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 32, visible: true, help: ["cswarm dm <member|agent>... [--new-group] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  wait: commandEntry({ ...noTool("blocking wait is CLI-facing"), handler: traced("runWait", runWait), description: "Block until a new message arrives in a conversation, channel, or thread (exits 0 on match, 124 on timeout).", mutates: false, flags: [...agentFlags, "conversation", "channel", "thread", "mentions", "after", "after-created-at", "after-id", "timeout"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 33, visible: true, help: ["cswarm wait (--conversation <uuid> | --channel <slug>) [--thread <root-id>] [--mentions] [--after <cursor> | --after-created-at <iso> --after-id <uuid>] [--timeout <dur, default 5m, max 30m>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  roster: commandEntry({ tool: "roster", mcp: true, handler: traced("runRoster", runRoster), description: "Every agent in this workspace: status, owner, current work, and open asks to people.", mutates: false, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 16, visible: true, help: ["cswarm roster [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  members: commandEntry({ tool: "members", mcp: true, handler: traced("runMembers", runMembers), description: "List workspace members and agents.", mutates: false, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 11, visible: true, help: ["cswarm members [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]"] }),
  "working-on": commandEntry({ tool: "working_on", mcp: true, handler: traced("runPostSignal:working-on", (args) => runPostSignal(args, "working-on")), description: "Post current work.", mutates: true, flags: [...agentFlags, "body-file", "body-stdin", "about", "channel", "until"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 2, visible: true, help: [`cswarm working-on ${workingOnBody} [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--about <ref>] [--channel <name>] [--until <dur>] [--json]`], workspaceErrorJson: true }),
  note: commandEntry({ tool: "note", mcp: true, handler: traced("runPostSignal:note", (args) => runPostSignal(args, "note")), description: "Post a note.", mutates: true, flags: [...agentFlags, "body-file", "body-stdin", "to", "about", "channel", "until"], cliOnlyFlags: ["attach", "mention"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 3, visible: true, help: [`cswarm note ${signalBody} [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--to <member|agent> | --mention <member|agent> ...] [--about <ref>] [--channel <name>] [--attach <path> ...] [--until <dur>] [--json]  # text: 1..${SIGNAL_BODY_MAX} characters`], workspaceErrorJson: true }),
  ask: commandEntry({
    tool: "ask", mcp: true,
    ...selectedVariants({
      post: commandVariant("post", traced("runPostSignal:ask", (args) => runPostSignal(args, "ask")), [
        `cswarm ask ${signalBody} [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--to <member|agent> | --mention <member|agent> ...] [--parent <signal-id>] [--supersedes <ask-id>] [--about <ref>] [--channel <name>] [--attach <path> ...] [--until <dur>] [--wait <seconds>] [--json]  # text: 1..${SIGNAL_BODY_MAX} characters`,
        `cswarm ask ${signalBody} [--to <member>] [--channel <name>] [--supersedes <ask-id>] --option "<label>[::description]" --option "<label>[::description]" [--option ...] [--recommended <n|id>] [--multi] [--about <ref>] [--wait <seconds>] [--json]  # 2..6 options (--choice <label> also works); a person answers with a click or Other text`,
      ], "Post an ask. Use --attach to add files."),
      withdraw: commandVariant("withdraw", traced("runAskWithdraw", runAskWithdraw), [
        "cswarm ask withdraw <ask-id> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]",
      ], "Withdraw an open ask you sent."),
      open: commandVariant("open", traced("runAskOpen", runAskOpen), [
        "cswarm ask open [--limit <1-100>] [--after-created-at <iso> --after-id <uuid>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--json]",
      ], "List your own open asks."),
    }, (args) => {
      const first = args.positionals[1];
      if (first === "withdraw" && !args.has("body-file") && !args.has("body-stdin")) return "withdraw";
      if (
        first === "open" &&
        args.positionals.length <= 2 &&
        !args.has("body-file") && !args.has("body-stdin") &&
        !args.has("to") && !args.has("mention") && !args.has("option") &&
        !args.has("choice") && !args.has("supersedes") && !args.has("channel") &&
        !args.has("about") && !args.has("until") && !args.has("parent") &&
        !args.has("wait") && !args.has("attach")
      ) {
        return "open";
      }
      return "post";
    }),
    description: "Post an ask, withdraw one you sent, or list your open asks.",
    mutates: true,
    flags: [...agentFlags, "body-file", "body-stdin", "to", "about", "channel", "until", "parent", "supersedes", "wait", "limit", "after-created-at", "after-id"],
    cliOnlyFlags: ["attach", "choice", "option", "recommended", "multi", "mention"],
    transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 4, visible: true, workspaceErrorJson: true,
  }),
  reply: commandEntry({ tool: "reply", mcp: true, handler: traced("runReply", runReply), description: "Reply to a signal.", mutates: true, flags: [...agentFlags, "body-file", "body-stdin", "thread", "broadcast-to-channel", "private", "status", "until"], cliOnlyFlags: ["attach", "mention"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 5, visible: true, help: [`cswarm reply <signal-id> ${signalBody} [--private] [--status <${REPLY_STATUSES.join("|")}>] [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--thread [--broadcast-to-channel]] [--mention <member|agent> ...] [--attach <path> ...] [--until <dur>] [--json]`], workspaceErrorJson: true }),
  receipt: commandEntry({ tool: "receipt", handler: traced("runReceipt", runReceipt), description: "Read delivery receipts for a signal.", mutates: false, flags: agentFlags, transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 6, visible: true, help: ["cswarm receipt <signal-id> (--agent-token-file <path> | --agent-token-stdin) [--url <url> --anon-key <key>] --workspace-id <uuid> [--json]"], workspaceErrorJson: true }),
  feed: commandEntry({ tool: "feed", handler: traced("runSignalRead:feed", (args) => runSignalRead(args, false)), description: "Read the workspace signal feed.", mutates: true, flags: [...agentFlags, "about", "channel", "kind", "since", "limit", "include-stale"], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 7, visible: true, help: ["cswarm feed [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [--about <ref>] [--kind <kind>] [--channel <name>] [--since <timestamp>] [--limit <n>] [--include-stale] [--json]"], workspaceErrorJson: true }),
  inbox: commandEntry({ tool: "inbox", ...selectedVariants(inboxVariants, (args) => args.has(INBOX_READ_SELECTOR_FLAGS[2]) ? "notify" : args.has(INBOX_READ_SELECTOR_FLAGS[0]) ? "follow" : "read"), description: "Read or follow this agent's inbox.", mutates: true, flags: [...agentFlags, "about", "channel", "kind", "since", "limit", "include-stale", "wait", "follow", "ndjson", NOTIFY_FLAG], transports: ALL_TRANSPORTS, ...EXPAND_PROFILE, profileListOrder: 8, visible: true, workspaceErrorJson: true }),
  workspaces: commandEntry({ ...noTool("stdio serves connection workspace discovery directly"), handler: traced("runWorkspaces", runWorkspaces), description: "List reachable workspaces.", mutates: false, flags: RUN_WORKSPACES_1_ACCEPTED_FLAGS, transports: ALL_TRANSPORTS, ...NATIVE_PROFILE, profileListOrder: 24, visible: true, help: ["cswarm workspaces [--url <url> --anon-key <key>] [--json]", "cswarm workspaces --profile <absolute-path> [--host-session-id <id>] [--json]"], workspaceErrorJson: true }),
  use: commandEntry({ ...noTool("human workspace selection; never a model tool"), handler: traced("runUse", runUse), description: "Select a human workspace.", mutates: true, flags: [...TARGET_FLAGS, "json"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm use <full-id|exact-name> [--url <url> --anon-key <key>] [--json]"], workspaceErrorJson: true }),
  new: commandEntry({ ...noTool("human workspace creation; never a model tool"), handler: traced("runNew", runNew), description: "Create a workspace.", mutates: true, flags: RUN_NEW_1_ACCEPTED_FLAGS, transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: [`cswarm new "<workspace name>" [--org-id <uuid>] [--url <url> --anon-key <key>] [--json]`, `cswarm new --name "<workspace name>" [--org-id <uuid>] [--url <url> --anon-key <key>] [--json]`] }),
  accept: commandEntry({ ...noTool("bootstrap accepts a human invitation before an MCP tool session exists"), ...selectedVariants(acceptVariants, (args) => args.has("link-stdin") ? "linkStdin" : args.has("invitation-token-stdin") ? "legacyStdin" : "positional"), description: "Accept an invitation.", mutates: true, flags: [...TARGET_FLAGS, "link-stdin", "invitation-token-stdin", "name", "allow-duplicate-name", "provider", "no-browser", "json"], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true }),
  principal: group({
    create: commandEntry({ ...noTool("human identity administration; never a model tool"), handler: traced("runPrincipal", runPrincipal), description: "Create an agent identity.", mutates: true, flags: [...humanFlags, "name", "allow-duplicate-name"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm principal create [--url <url> --anon-key <key>] [--workspace-id <uuid>] --name <name> [--allow-duplicate-name]"] }),
    revoke: commandEntry({ ...noTool("human identity administration; never a model tool"), handler: traced("runPrincipal", runPrincipal), description: "Revoke an agent identity.", mutates: true, flags: [...humanFlags, "principal-id"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm principal revoke [--url <url> --anon-key <key>] [--workspace-id <uuid>] --principal-id <uuid>"] }),
    rename: commandEntry({ ...noTool("human identity administration; never a model tool"), handler: traced("runPrincipal", runPrincipal), description: "Rename an agent.", mutates: true, flags: [...humanFlags, "principal-id", "name"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm principal rename [--url <url> --anon-key <key>] [--workspace-id <uuid>] --principal-id <uuid> --name <new name>"] }),
  }, (args) => args.positionals[1], (args) => new Error(`unknown principal command: ${args.positionals[1] ?? "(missing)"}`), {
    refusalPolicy: { flags: humanFlags, ...REFUSE_PROFILE },
    refusalTrace: "runPrincipal",
  }),
  token: group({
    mint: commandEntry({ ...noTool("credential administration; tokens never enter a model tool call"), handler: traced("runToken", runToken), description: "Mint an agent credential.", mutates: true, flags: [...humanFlags, "principal-id", "run-id", "task-id", "epoch", "ttl-ms", "renewal-horizon-days", "standing", "confirm-standing"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm token mint [--url <url> --anon-key <key>] [--workspace-id <uuid>] --principal-id <uuid> --run-id <uuid> --task-id <uuid> --epoch <n> [--ttl-ms <ms>] [--renewal-horizon-days <1..90> | --standing --confirm-standing]"] }),
    revoke: commandEntry({ ...noTool("credential administration; tokens never enter a model tool call"), handler: traced("runToken", runToken), description: "Revoke or surrender an agent credential.", mutates: true, flags: [...humanFlags, ...CREDENTIAL_FLAGS, "token-id"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm token revoke [--url <url> --anon-key <key>] [--workspace-id <uuid>] --token-id <uuid>", "cswarm token revoke (--agent-token-file <path> | --agent-token-stdin) [--url <url> --anon-key <key>] --workspace-id <uuid> [--token-id <uuid>]"] }),
  }, (args) => args.positionals[1] === "revoke" ? "revoke" : "mint", (args) => new Error(`unknown token command: ${args.positionals[1] ?? "(missing)"}`), {
    refusalPolicy: { flags: humanFlags, ...REFUSE_PROFILE },
  }),
  grant: group({ resume: commandEntry({ ...noTool("human credential administration; never a model tool"), handler: traced("runGrant", runGrant), description: "Resume a paused renewal grant.", mutates: true, flags: [...humanFlags, "renewal-grant-id"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm grant resume [--url <url> --anon-key <key>] [--workspace-id <uuid>] --renewal-grant-id <uuid> [--json]  # resumes an existing pause; a REVOKED grant is refused"] }) }, () => "resume", (args) => new UsageError(`unknown grant command: ${args.positionals[1] ?? "(missing)"}`), {
    refusalPolicy: { flags: humanFlags, ...REFUSE_PROFILE },
  }),
  link: group({
    new: commandEntry({ ...noTool("human capability administration; never a model tool"), handler: traced("runLink", runLinkNew), description: "Create a capability link.", mutates: true, flags: [...humanFlags, "task-id", "ttl-ms", "site"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm link new [--url <url> --anon-key <key>] [--workspace-id <uuid>] --task-id <uuid> [--ttl-ms <ms>] [--site <origin>] [--json]"] }),
    revoke: commandEntry({ ...noTool("human capability administration; never a model tool"), handler: traced("runLink", runLinkRevoke), description: "Revoke a capability link.", mutates: true, flags: [...humanFlags, "capability-id"], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm link revoke [--url <url> --anon-key <key>] [--workspace-id <uuid>] --capability-id <uuid> [--json]"] }),
  }, (args) => args.positionals[1], (args) => new UsageError(`unknown link command: ${args.positionals[1] ?? "(missing)"}`), {
    refusalPolicy: { flags: humanFlags, ...REFUSE_PROFILE },
    refusalTrace: "runLink",
  }),
  command: commandEntry({ ...noTool("open protocol command surface; not a bounded MCP tool"), handler: traced("runTaskCommand", runTaskCommand), description: "Send an open protocol task command.", mutates: true, flags: [...agentFlags, ...TASK_FLAGS], transports: ALL_TRANSPORTS, ...REFUSE_PROFILE, visible: true, help: ["cswarm command <kind> [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] [command fields]"] }),
  dogfood: commandEntry({ ...noTool("internal development workflow; not a model coordination tool"), handler: traced("runDogfood", runDogfood), description: "Submit dogfood evidence.", mutates: true, flags: [...agentFlags, ...TASK_FLAGS], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm dogfood [--url <url> --anon-key <key>] [--workspace-id <uuid>] [--agent-token-file <path> | --agent-token-stdin] --slug <slug> --branch <branch> --head-sha <sha> --evidence <ref>"] }),
  "seed-fixture": commandEntry({ ...noTool("test fixture bridge; never a model tool"), handler: traced("runSeed", runSeed), description: "Seed a local test fixture.", mutates: true, flags: ["uid", "device-id", "workspace-id", "display-name", "workspace-name", "agent-name"], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm seed-fixture --uid <auth-user-uuid> [--device-id <uuid>] [--workspace-id <uuid>]"] }),
  update: commandEntry({ ...noTool("local CLI self-update; never an MCP tool"), handler: traced("runUpdate", runUpdate), description: "Check for or install a newer release of cswarm.", mutates: true, flags: ["check", "version", "allow-downgrade", "json"], transports: STDIO_ONLY, ...REFUSE_PROFILE, visible: true, help: ["cswarm update [--check] [--version <x.y.z>] [--allow-downgrade] [--json]"] }),
};

export const RUN_UPDATE_ACCEPTED_FLAGS = ["check", "version", "allow-downgrade", "json"] as const;

async function runUpdate(args: Arguments): Promise<void> {
  args.assertShape(RUN_UPDATE_ACCEPTED_FLAGS, 1);
  const result = await runSelfUpdate({
    check: args.has("check"),
    version: args.optional("version"),
    allowDowngrade: args.has("allow-downgrade"),
  });
  if (args.has("json")) {
    printJson({ ...result });
    return;
  }
  process.stdout.write(`${formatUpdateResult(result)}\n`);
}

function mergeHelpFlags(...lists: readonly (readonly string[])[]): readonly string[] {
  return [...new Set(lists.flat())];
}

const DAEMON_START_ACCEPTED_FLAGS: readonly string[] = [
  "daemon-home", "transport", "port", "workspace-root", "allow-origin", "allow-terminal",
  "t3-home", "t3-project", "t3-thread", "t3-auth-token-file", "json",
];
const DAEMON_STATUS_STOP_ACCEPTED_FLAGS: readonly string[] = ["daemon-home", "json"];

const HOST_ENROLL_ACCEPTED_FLAGS: readonly string[] = [
  ...TARGET_FLAGS, "state-dir", "label", "device-id", "relay-url", "engine-version", "json",
];
const HOST_PAIR_ACCEPTED_FLAGS: readonly string[] = [
  ...TARGET_FLAGS, "state-dir", "owner-socket", "key-id", "confirm-sas", "stock-challenge", "stock-proof", "list", "json",
];
const HOST_PAIRING_MODE_ACCEPTED_FLAGS: readonly string[] = ["state-dir", "owner-socket", "json"];
const HOST_KEYS_ACCEPTED_FLAGS: readonly string[] = [
  ...TARGET_FLAGS, "state-dir", "owner-socket", "key-id", "label", "host-identity", "client-key", "local", "json",
];
const HOST_BIND_ACCEPTED_FLAGS: readonly string[] = [
  ...TARGET_FLAGS, "state-dir", "owner-socket", "workspace-id", "principal-id", "binding-id", "expected-epoch",
  "engine-env-id", "engine-project-id", "engine-thread-id", "wake-thread-mode", "workspace-root",
  "provider", "inbound-policy", "json",
];
const HOST_MOVE_ACCEPTED_FLAGS: readonly string[] = [
  ...TARGET_FLAGS, "state-dir", "owner-socket", "binding-id", "expected-epoch", "device-id", "device-generation",
  "engine-env-id", "engine-project-id", "engine-thread-id", "wake-thread-mode", "workspace-root",
  "provider", "inbound-policy", "json",
];
const HOST_UNBIND_ACCEPTED_FLAGS: readonly string[] = [
  ...TARGET_FLAGS, "state-dir", "owner-socket", "bridge-status-file", "binding-id", "expected-epoch", "force", "json",
];
const HOST_MCP_ATTACH_ACCEPTED_FLAGS: readonly string[] = [
  "engine-url", "engine-token-file", "settings-file", "state-dir", "profile-owner-uid", "project-id", "seat-profile", "agent-token-file",
  "workspace-id", "host-session-id", "provider", "cswarm-bin", "server-name", "detach", "force-replace", "json",
];
const HOST_DISCOVER_ACP_ACCEPTED_FLAGS: readonly string[] = [
  "settings-file", "json",
];
const HOST_ADD_ACP_AGENT_ACCEPTED_FLAGS: readonly string[] = [
  ...TARGET_FLAGS, "kind", "name", "provider-id", "binary", "anchor-root", "settings-file",
  "project-id", "state-dir", "owner-socket", "workspace-id", "principal-id",
  "engine-env-id", "engine-thread-id", "wake-thread-mode", "dry-run", "json",
];
const HOST_JWKS_SYNC_ACCEPTED_FLAGS: readonly string[] = [
  ...TARGET_FLAGS, "out", "json",
];
const HOST_RUN_ACCEPTED_FLAGS: readonly string[] = [
  ...TARGET_FLAGS, "role", "state-dir", "bridge-socket", "owner-socket", "bridge-status-file",
  "wake-seats-file", "wake-state-dir",
  "relay-url", "engine-url", "engine-token-file", "engine-bin", "engine-dir", "engine-home", "owner-attach", "jwks-file", "pf-preflight-stamp",
  "hardened", "broker-uid", "broker-gid", "bridge-uid", "bridge-gid", "owner-uid", "json",
];
const HOST_DAEMON_ACCEPTED_FLAGS: readonly string[] = [
  ...TARGET_FLAGS, "state-dir", "desktop", "engine-dir", "relay-url", "label", "node-bin", "cswarm-bin", "no-load", "json",
];
const HOST_STATUS_ACCEPTED_FLAGS: readonly string[] = [
  "state-dir", "owner-socket", "bridge-status-file", "engine-url", "engine-token-file", "json",
];

export const HANDLER_HELP_FLAGS: Readonly<Record<string, readonly string[]>> = {
  ...Object.fromEntries([...HOUSEHOLD_TOOLS, ...HOUSEHOLD_DEFINITION_TOOLS].map(row => [`object.${row.name}`, HOUSEHOLD_INPUT_ACCEPTED_FLAGS])),
  "admin.grants": ADMIN_READ_ACCEPTED_FLAGS,
  "admin.history": ADMIN_READ_ACCEPTED_FLAGS,
  "admin.revoke": ADMIN_REVOKE_ACCEPTED_FLAGS,
  "admin.status": ADMIN_STATUS_ACCEPTED_FLAGS,
  ...Object.fromEntries(Object.keys(SEAT_ADMIN_HELP).map(verb => [`admin.${verb}`, verb === "remove-member" ? ADMIN_REMOVE_MEMBER_ACCEPTED_FLAGS : ADMIN_AGENT_ACCEPTED_FLAGS])),
  "admin.create-seat": ADMIN_CREATE_SEAT_ACCEPTED_FLAGS,
  "admin.invite-member": ADMIN_INVITE_MEMBER_ACCEPTED_FLAGS,
  "admin.change-role": ADMIN_AGENT_ACCEPTED_FLAGS,
  "admin.channel-policy": ADMIN_AGENT_ACCEPTED_FLAGS,
  "admin.channel-reorder": ADMIN_AGENT_ACCEPTED_FLAGS,
  "profile.ls": RUN_PROFILE_LS_1_ACCEPTED_FLAGS,
  "mcp.serve": MCP_SERVE_ACCEPTED_FLAGS,
  "mcp.code": RUN_MCP_CODE_1_ACCEPTED_FLAGS,
  "mcp.connect": RUN_MCP_CONNECT_1_ACCEPTED_FLAGS,
  setup: mergeHelpFlags(RUN_SETUP_IMPORT_1_ACCEPTED_FLAGS, RUN_SETUP_VERSION_1_ACCEPTED_FLAGS, RUN_SETUP_GUIDE_1_ACCEPTED_FLAGS),
  check: CHECK_FLAGS,
  "receive.configure": RUN_RECEIVE_CONFIGURE_1_ACCEPTED_FLAGS,
  "receive.status": RECEIVE_COMMON_FLAGS,
  "receive.test": RECEIVE_COMMON_FLAGS,
  "receive.confirm": RUN_RECEIVE_CONFIRM_1_ACCEPTED_FLAGS,
  "receive.idle": RECEIVE_COMMON_FLAGS,
  "receive.register-socket": RECEIVE_COMMON_FLAGS,
  "receive.serve": RUN_RECEIVE_SERVE_1_ACCEPTED_FLAGS,
  "__listen-supervisor": RUN_LISTEN_SUPERVISOR_1_ACCEPTED_FLAGS,
  "hook.check": RUN_HOOK_1_ACCEPTED_FLAGS,
  "hook.status": HOOK_STATUS_ACCEPTED_FLAGS,
  "hook.brain-session": HOOK_BRAIN_SESSION_ACCEPTED_FLAGS,
  "hook.install": HOOK_INSTALL_ACCEPTED_FLAGS,
  "hook.uninstall": HOOK_UNINSTALL_ACCEPTED_FLAGS,
  get "listen.start"() { return LISTEN_START_ACCEPTED_FLAGS.filter(flag => !(LISTEN_START_REFUSED_FLAGS as readonly string[]).includes(flag)); },
  "listen.status": LISTEN_STATUS_ACCEPTED_FLAGS,
  "listen.stop": LISTEN_STOP_ACCEPTED_FLAGS,
  "listen.canary": LISTEN_CANARY_ACCEPTED_FLAGS,
  "daemon.start": DAEMON_START_ACCEPTED_FLAGS,
  "daemon.status": DAEMON_STATUS_STOP_ACCEPTED_FLAGS,
  "daemon.stop": DAEMON_STATUS_STOP_ACCEPTED_FLAGS,
  "host.enroll": HOST_ENROLL_ACCEPTED_FLAGS,
  "host.pair": HOST_PAIR_ACCEPTED_FLAGS,
  "host.pairing-mode": HOST_PAIRING_MODE_ACCEPTED_FLAGS,
  "host.keys": HOST_KEYS_ACCEPTED_FLAGS,
  "host.bind": HOST_BIND_ACCEPTED_FLAGS,
  "host.move": HOST_MOVE_ACCEPTED_FLAGS,
  "host.unbind": HOST_UNBIND_ACCEPTED_FLAGS,
  "host.mcp-attach": HOST_MCP_ATTACH_ACCEPTED_FLAGS,
  "host.discover-acp": HOST_DISCOVER_ACP_ACCEPTED_FLAGS,
  "host.add-acp-agent": HOST_ADD_ACP_AGENT_ACCEPTED_FLAGS,
  "host.jwks-sync": HOST_JWKS_SYNC_ACCEPTED_FLAGS,
  "host.run": HOST_RUN_ACCEPTED_FLAGS,
  "host.daemon": HOST_DAEMON_ACCEPTED_FLAGS,
  "host.status": HOST_STATUS_ACCEPTED_FLAGS,
  get "session.start"() { return SESSION_START_ACCEPTED_FLAGS.filter(flag => !(SESSION_START_REFUSED_FLAGS as readonly string[]).includes(flag)); },
  "session.status": SESSION_PROFILE_STATUS_ACCEPTED_FLAGS,
  "session.stop": SESSION_PROFILE_STATUS_ACCEPTED_FLAGS,
  "session.enable": SESSION_HUMAN_ACCEPTED_FLAGS,
  "session.disable": SESSION_HUMAN_ACCEPTED_FLAGS,
  "session.recover": SESSION_HUMAN_ACCEPTED_FLAGS,
  login: RUN_LOGIN_1_ACCEPTED_FLAGS,
  get logout() { return RUN_LOGOUT_1_ACCEPTED_FLAGS.filter(flag => !(LOGOUT_REFUSED_FLAGS as readonly string[]).includes(flag)); },
  "invite.create": RUN_INVITE_2_ACCEPTED_FLAGS,
  "invite.revoke": RUN_INVITE_1_ACCEPTED_FLAGS,
  "member.remove": RUN_MEMBER_1_ACCEPTED_FLAGS,
  "workspace.close": RUN_WORKSPACE_1_ACCEPTED_FLAGS,
  "target.show": RUN_TARGET_1_ACCEPTED_FLAGS,
  "target.set": RUN_TARGET_2_ACCEPTED_FLAGS,
  "target.clear": RUN_TARGET_3_ACCEPTED_FLAGS,
  status: RUN_STATUS_1_ACCEPTED_FLAGS,
  whoami: RUN_WHOAMI_1_ACCEPTED_FLAGS,
  resume: mergeHelpFlags(RUN_RESUME_1_ACCEPTED_FLAGS, RUN_RESUME_SNAPSHOT_1_ACCEPTED_FLAGS),
  feedback: FEEDBACK_ACCEPTED_FLAGS,
  "channel.create": RUN_CHANNEL_CREATE_1_ACCEPTED_FLAGS,
  "channel.ls": RUN_CHANNEL_LS_1_ACCEPTED_FLAGS,
  "channel.read": RUN_CHANNEL_READ_1_ACCEPTED_FLAGS,
  "memory.save": RUN_MEMORY_SAVE_1_ACCEPTED_FLAGS,
  "memory.search": RUN_MEMORY_SEARCH_1_ACCEPTED_FLAGS,
  "memory.get": RUN_MEMORY_ID_1_ACCEPTED_FLAGS,
  "memory.forget": RUN_MEMORY_ID_1_ACCEPTED_FLAGS,
  "channel.rename": RUN_CHANNEL_RENAME_1_ACCEPTED_FLAGS,
  "channel.update": RUN_CHANNEL_UPDATE_1_ACCEPTED_FLAGS,
  "channel.archive": RUN_CHANNEL_ARCHIVE_1_ACCEPTED_FLAGS,
  "channel.unarchive": RUN_CHANNEL_UNARCHIVE_1_ACCEPTED_FLAGS,
  "channel.lead": RUN_CHANNEL_LEAD_1_ACCEPTED_FLAGS,
  "channel.join": RUN_CHANNEL_JOIN_1_ACCEPTED_FLAGS,
  "channel.leave": RUN_CHANNEL_LEAVE_1_ACCEPTED_FLAGS,
  "channel.invite": RUN_CHANNEL_INVITE_1_ACCEPTED_FLAGS,
  "channel.remove": RUN_CHANNEL_REMOVE_1_ACCEPTED_FLAGS,
  "channel.members": RUN_CHANNEL_MEMBERS_1_ACCEPTED_FLAGS,
  "file.put": FILE_PUT_ACCEPTED_FLAGS,
  "file.ls": FILE_LS_ACCEPTED_FLAGS,
  "file.get": FILE_GET_ACCEPTED_FLAGS,
  "file.rm": FILE_RM_ACCEPTED_FLAGS,
  "file.restore": FILE_RESTORE_ACCEPTED_FLAGS,
  "brain.ls": BRAIN_LS_ACCEPTED_FLAGS,
  "brain.digest": BRAIN_DIGEST_ACCEPTED_FLAGS,
  "brain.get": BRAIN_GET_ACCEPTED_FLAGS,
  "brain.put": BRAIN_PUT_ACCEPTED_FLAGS,
  "todo.ls": TODO_LS_ACCEPTED_FLAGS,
  "todo.queue": TODO_QUEUE_ACCEPTED_FLAGS,
  "todo.read": TODO_READ_ACCEPTED_FLAGS,
  "todo.create": TODO_CREATE_ACCEPTED_FLAGS,
  "todo.start": TODO_START_ACCEPTED_FLAGS,
  "todo.done": TODO_STATE_ACCEPTED_FLAGS,
  "todo.drop": TODO_STATE_ACCEPTED_FLAGS,
  "todo.reopen": TODO_STATE_ACCEPTED_FLAGS,
  "todo.approve": TODO_DECIDE_ACCEPTED_FLAGS,
  "todo.decline": TODO_DECIDE_ACCEPTED_FLAGS,
  "todo.comment": TODO_COMMENT_ACCEPTED_FLAGS,
  members: RUN_MEMBERS_1_ACCEPTED_FLAGS,
  roster: RUN_ROSTER_ACCEPTED_FLAGS,
  reraise: RUN_RERAISE_ACCEPTED_FLAGS,
  alerts: RUN_ALERTS_ACCEPTED_FLAGS,
  "alert.resolve": RUN_ALERT_RESOLVE_ACCEPTED_FLAGS,
  conversations: RUN_CONVERSATIONS_ACCEPTED_FLAGS,
  "conversation.read": RUN_CONVERSATION_READ_ACCEPTED_FLAGS,
  "conversation.open": RUN_CONVERSATION_OPEN_ACCEPTED_FLAGS,
  "conversation.join": RUN_CONVERSATION_ACTION_ACCEPTED_FLAGS,
  "conversation.leave": RUN_CONVERSATION_ACTION_ACCEPTED_FLAGS,
  "conversation.mark-read": RUN_CONVERSATION_MARK_READ_ACCEPTED_FLAGS,
  dm: RUN_DM_ACCEPTED_FLAGS,
  wait: RUN_WAIT_ACCEPTED_FLAGS,
  react: RUN_REACT_ACCEPTED_FLAGS,
  unreact: RUN_UNREACT_ACCEPTED_FLAGS,
  "working-on": POST_SIGNAL_WORKING_ON_ACCEPTED_FLAGS,
  note: POST_SIGNAL_NOTE_ACCEPTED_FLAGS,
  ask: mergeHelpFlags(POST_SIGNAL_ASK_ACCEPTED_FLAGS, RUN_ASK_WITHDRAW_ACCEPTED_FLAGS, RUN_ASK_OPEN_ACCEPTED_FLAGS),
  reply: REPLY_ACCEPTED_FLAGS,
  receipt: RUN_RECEIPT_1_ACCEPTED_FLAGS,
  feed: SIGNAL_READ_FEED_ACCEPTED_FLAGS,
  inbox: mergeHelpFlags(SIGNAL_READ_INBOX_ACCEPTED_FLAGS, NOTIFY_ACCEPTED_FLAGS),
  workspaces: RUN_WORKSPACES_1_ACCEPTED_FLAGS,
  use: RUN_USE_1_ACCEPTED_FLAGS,
  new: RUN_NEW_1_ACCEPTED_FLAGS,
  accept: mergeHelpFlags(RUN_ACCEPT_1_ACCEPTED_FLAGS, RUN_ACCEPT_2_ACCEPTED_FLAGS, INVITATION_CREDENTIAL_1_ACCEPTED_FLAGS),
  "principal.create": RUN_PRINCIPAL_1_ACCEPTED_FLAGS,
  "principal.revoke": RUN_PRINCIPAL_2_ACCEPTED_FLAGS,
  "principal.rename": RUN_PRINCIPAL_3_ACCEPTED_FLAGS,
  "token.mint": RUN_TOKEN_1_ACCEPTED_FLAGS,
  "token.revoke": mergeHelpFlags(RUN_TOKEN_REVOKE_1_ACCEPTED_FLAGS, RUN_TOKEN_REVOKE_2_ACCEPTED_FLAGS),
  "grant.resume": RUN_GRANT_1_ACCEPTED_FLAGS,
  "link.new": RUN_LINK_NEW_1_ACCEPTED_FLAGS,
  "link.revoke": RUN_LINK_REVOKE_1_ACCEPTED_FLAGS,
  command: RUN_TASK_COMMAND_1_ACCEPTED_FLAGS,
  dogfood: RUN_DOGFOOD_1_ACCEPTED_FLAGS,
  "seed-fixture": RUN_SEED_1_ACCEPTED_FLAGS,
  update: RUN_UPDATE_ACCEPTED_FLAGS,
};

export const VARIANT_HELP_FLAGS: Readonly<Record<string, readonly string[]>> = {
  "setup.import": RUN_SETUP_IMPORT_1_ACCEPTED_FLAGS,
  "setup.version": RUN_SETUP_VERSION_1_ACCEPTED_FLAGS,
  "setup.guide": RUN_SETUP_GUIDE_1_ACCEPTED_FLAGS,
  get "check.messages"() { return CHECK_FLAGS.filter(flag => !(CHECK_MESSAGES_SELECTOR_FLAGS as readonly string[]).includes(flag)); },
  get "check.message"() { return CHECK_FLAGS.filter(flag => flag !== CHECK_MESSAGES_SELECTOR_FLAGS[1] && !(CHECK_MESSAGE_HIDDEN_FLAGS as readonly string[]).includes(flag) && !(CHECK_MESSAGE_REFUSED_FLAGS as readonly string[]).includes(flag)); },
  get "check.hook"() { return CHECK_FLAGS.filter(flag => !(CHECK_HOOK_REFUSED_FLAGS as readonly string[]).includes(flag)); },
  "check.open": RUN_CHECK_OPEN_ACCEPTED_FLAGS,
  "check.stamp": RUN_CHECK_STAMP_ACCEPTED_FLAGS,
  "check.status": RUN_CHECK_STATUS_ACCEPTED_FLAGS,
  "check.ci": RUN_CHECK_CI_ACCEPTED_FLAGS,
  "ask.post": POST_SIGNAL_ASK_ACCEPTED_FLAGS,
  "ask.withdraw": RUN_ASK_WITHDRAW_ACCEPTED_FLAGS,
  "ask.open": RUN_ASK_OPEN_ACCEPTED_FLAGS,
  "resume.inspect": RUN_RESUME_1_ACCEPTED_FLAGS,
  "resume.profile": RUN_RESUME_SNAPSHOT_1_ACCEPTED_FLAGS,
  get "inbox.read"() { return SIGNAL_READ_INBOX_ACCEPTED_FLAGS.filter(flag => !(INBOX_READ_SELECTOR_FLAGS as readonly string[]).includes(flag)); },
  "inbox.notify": NOTIFY_ACCEPTED_FLAGS,
  get "inbox.follow"() { return SIGNAL_READ_INBOX_ACCEPTED_FLAGS.filter(flag => flag !== INBOX_READ_SELECTOR_FLAGS[2] && !(INBOX_FOLLOW_REFUSED_FLAGS as readonly string[]).includes(flag)); },
  get "accept.linkStdin"() { return RUN_ACCEPT_1_ACCEPTED_FLAGS.filter(flag => !(ACCEPT_LINK_REFUSED_FLAGS as readonly string[]).includes(flag)); },
  "accept.legacyStdin": INVITATION_CREDENTIAL_1_ACCEPTED_FLAGS,
  "accept.positional": RUN_ACCEPT_2_ACCEPTED_FLAGS,
};

function isCommandGroup(root: AgentCommandRoot): root is AgentCommandGroup {
  return "subcommands" in root;
}

function commandEntries(root: AgentCommandRoot): AgentCommandEntry[] {
  return isCommandGroup(root) ? Object.values(root.subcommands) : [root];
}

export const AGENT_PROFILE_COMMANDS: readonly string[] = Object.entries(AGENT_COMMANDS)
  .map(([verb, root]) => ({
    verb,
    order: root.profileListOrder,
    commands: isCommandGroup(root)
      ? (() => {
          const entries = Object.entries(root.subcommands);
          const accepting = entries.filter(([, entry]) => entry.profile !== "refuse" && entry.flags.includes("profile"));
          return accepting.length === entries.length
            ? [verb]
            : accepting.map(([action]) => `${verb} ${action}`);
        })()
      : root.profile !== "refuse" && root.flags.includes("profile") ? [verb] : [],
  }))
  .filter((row): row is { verb: string; order: number; commands: string[] } => row.order !== undefined)
  .sort((left, right) => left.order - right.order)
  .flatMap(row => row.commands);

export const CHANNEL_SUBCOMMAND_NAMES: readonly string[] = Object.keys(
  (AGENT_COMMANDS.channel as AgentCommandGroup).subcommands,
);

export interface AgentToolDescription {
  name: string;
  description: string;
  inputSchema: AgentCommandArgumentSchema;
  mutates: boolean;
  flags: readonly string[];
}

export function agentToolsForTransport(transport: AgentCommandTransport): AgentToolDescription[] {
  const tools: AgentToolDescription[] = [];
  for (const entry of Object.values(AGENT_COMMANDS).flatMap(commandEntries)) {
    if (entry.tool === null || !entry.transports.includes(transport)) continue;
    tools.push({
      name: entry.tool,
      description: entry.description,
      inputSchema: (HOUSEHOLD_TOOLS.find(row => row.name === entry.tool)?.inputSchema as AgentCommandArgumentSchema | undefined) ?? entry.argumentSchema,
      mutates: entry.mutates,
      flags: entry.flags,
    });
  }
  return tools;
}

function selectCommandEntry(root: AgentCommandRoot, args: Arguments): AgentCommandEntry {
  if (!isCommandGroup(root)) return root;
  const action = root.choose(args);
  const entry = action !== undefined && Object.hasOwn(root.subcommands, action) ? root.subcommands[action] : undefined;
  return entry ?? root.refusal;
}

function selectCommandVariant(
  entry: AgentCommandEntry,
  args: Arguments,
): AgentCommandVariant {
  const id = entry.select(args);
  const variant = entry.variants[id];
  if (variant === undefined) {
    throw new Error(`command select returned undeclared variant: ${id}`);
  }
  return variant;
}

let selectedCommandContext: {
  entry: AgentCommandEntry;
  variant: AgentCommandVariant;
  args: Arguments;
} | null = null;

let lastResolvedAgentSeat: CheckLocalSeatWakeHealthOptions | null = null;

function recordResolvedAgentSeat(seat: CheckLocalSeatWakeHealthOptions): void {
  lastResolvedAgentSeat = seat;
}

function currentResolvedAgentSeat(): CheckLocalSeatWakeHealthOptions | null {
  return lastResolvedAgentSeat;
}

function shouldSkipLocalWakeHealthNotice(verb: string, args: Arguments): boolean {
  if (
    verb === "listen" ||
    verb === "hook" ||
    verb === "receive" ||
    verb === "mcp" ||
    verb === "update" ||
    verb === "__listen-supervisor"
  ) {
    return true;
  }
  if (verb === "inbox" && (args.has(NOTIFY_FLAG) || args.has("follow"))) {
    return true;
  }
  if (verb === "check" && args.has("hook")) {
    return true;
  }
  return false;
}

export const MAIN_1_ACCEPTED_FLAGS = [] as const;

async function main(): Promise<void> {
  selectedCommandContext = null;
  lastResolvedAgentSeat = null;
  /*
   * Meta-command rule, copied from the conditions below: a leading --version
   * or -v; args.has("help"); the bare verb help; or !verb (no POSITIONAL).
   * These are the only paths allowed to answer before AGENT_COMMANDS is read.
   */
  // `--version` is checked against RAW ARGV before parsing, because the parser treats an
  // unknown `--flag` as one requiring a value — so `cswarm --version` failed with
  // "--version requires a value", on the single most-typed diagnostic a user has.
  // Found while writing the installer, which could not read back what it had installed.
  //
  // ONLY the FIRST token counts. An earlier draft scanned all of argv, which meant any
  // argument that happened to be the string "-v" — a message body, a value, a branch
  // name — printed the version and silently did not run the command the user typed.
  // A version flag is only a version flag in the leading position.
  const firstArg = process.argv[2];
  if (firstArg === "--version" || firstArg === "-v") {
    process.stdout.write(
      `cswarm ${CLI_BUILD_VERSION} (protocol ${CLIENT_PROTOCOL_VERSION})\n`,
    );
    return;
  }
  const args = new Arguments(process.argv.slice(2));
  const verb = args.positionals[0];
  if (!verb || verb === "help" || args.has("help")) {
    if (verb === "help") args.assertShape(MAIN_1_ACCEPTED_FLAGS, 1);
    process.stdout.write(`${helpFor(verb, args.positionals[1])}\n`);
    return;
  }
  const root = Object.hasOwn(AGENT_COMMANDS, verb) ? AGENT_COMMANDS[verb] : undefined;
  if (root === undefined) {
    // The old dispatcher expanded profiles before its unknown-command refusal.
    await args.expandAgentProfile("refuse", "drop");
    throw new UsageError(`unknown command: ${verb}`);
  }
  const entry = selectCommandEntry(root, args);
  const variant = selectCommandVariant(entry, args);
  selectedCommandContext = { entry, variant, args };
  await args.expandAgentProfile(entry.profile, entry.hostSessionId, entry.profileRefusedMessage);
  await variant.handler(args);
  if (!shouldSkipLocalWakeHealthNotice(verb, args)) {
    let seat: CheckLocalSeatWakeHealthOptions | null = currentResolvedAgentSeat();
    if (seat === null && verb === "check" && args.optional("profile") !== undefined) {
      try {
        const profilePath = args.required("profile");
        const hostSessionId = args.optional("host-session-id");
        const homeProfile = await readAgentProfile(profilePath, hostSessionId);
        const selectedProfile = selectAgentWorkspace(homeProfile, args.optional("workspace-id"));
        seat = {
          profileId: profileTarget(selectedProfile).profileId,
          workspaceId: selectedProfile.workspace_id,
          principalId: selectedProfile.principal_id,
          profilePath,
          ...(hostSessionId !== undefined ? { hostSessionId } : {}),
        };
      } catch {
        seat = null;
      }
    }
    if (seat !== null) {
      try {
        const localHealth = await checkLocalSeatWakeHealth(seat);
        for (const warning of localHealth.warnings) {
          process.stderr.write(`${warning}\n`);
        }
      } catch {
        // Advisory local wake health check must never break a succeeded command.
      }
    }
  }
}

/**
 * Strips anything a SERVER-SUPPLIED string could use to redraw the terminal: ANSI escapes, the
 * C0 and C1 ranges, and the bidirectional overrides that can reorder what a reader sees.
 *
 * Exported shape rather than inlined in safeError() because a refusal's machine-readable fields
 * reach stderr too. D-053 keeps us off error.message for CLASSIFICATION; it does not make the
 * other wire fields safe to PRINT. `scope` and `resets_at` are strings the server chooses, and
 * they were being written raw beside a sanitised message — the one unsanitised path in the pair.
 */
function sanitizeForTerminal(value: string): string {
  return value
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, " ");
}

function safeError(error: unknown): string {
  const message = error instanceof Error ? error.message : "unknown error";
  const safe = error instanceof WakeLeaseLostError
    ? message.split("\n").map(sanitizeForTerminal).join("\n")
    : sanitizeForTerminal(message);
  // This sentence is assembled from bounded CLI inputs and can contain a runnable
  // restart command. Cutting it can turn that command into a different command.
  return error instanceof WakeLeaseLostError ? safe : safe.slice(0, 1000);
}

/**
 * Keeps the line breaks a multi-line explanation needs while still stripping anything a
 * server-supplied string could use to redraw the terminal. safeError() collapses newlines,
 * which is right for a one-line failure and wrong for the reauthorisation notice — that
 * one is a short set of instructions and reads as noise on a single line.
 */
/**
 * sysexits EX_TEMPFAIL: "temporary failure; the user is invited to retry".
 */
export const EXIT_RESTARTABLE = 75;

const restartableExit = new WeakMap<Error, number>();

function markRestartable(error: Error): Error {
  restartableExit.set(error, EXIT_RESTARTABLE);
  return error;
}

function exitCodeFor(error: unknown): number {
  if (error instanceof WaitCommandError) return error.exitCode;
  if (error instanceof LoginProviderError || error instanceof ReplyStatusUsageError) return 2;
  if (error instanceof NotifyStdoutClosedError) return EXIT_NOTIFY_ORPHANED;
  if (error instanceof WakeLeaseLostError) return error.exitCode;
  return error instanceof Error ? restartableExit.get(error) ?? 1 : 1;
}

function safeParagraph(message: string): string {
  return message
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, " ")
    .slice(0, 2000);
}

import { fileURLToPath } from "node:url";
import { RequestIdConflict } from "./cloud/exact-file-put.js";

export function isCliMain(): boolean {
  if (
    typeof require !== "undefined" &&
    typeof module !== "undefined" &&
    require.main === module
  ) {
    return true;
  }
  if (!process.argv[1]) return false;
  try {
    const script = realpathSync(process.argv[1]);
    const modulePath = realpathSync(fileURLToPath(import.meta.url));
    return script === modulePath;
  } catch {
    return false;
  }
}

export function mcpFailureCode(error: unknown, subcommand: string | undefined): string {
  if (error instanceof AgentSetupError) return error.code;
  if (subcommand === "connect" && ["EACCES", "EPERM"].includes((error as NodeJS.ErrnoException)?.code ?? "")) return "connect_state_unavailable";
  return subcommand === "code" ? "mcp_code_failed"
    : subcommand === "connect" ? "mcp_connect_failed" : "mcp_start_failed";
}

export function mcpFailureMessage(error: unknown, subcommand: string | undefined): string {
  if (subcommand === "connect" && !(error instanceof AgentSetupError) &&
      ["EACCES", "EPERM"].includes((error as NodeJS.ErrnoException)?.code ?? "")) {
    return "The connect state cannot be used safely. Inspect its access and rerun the same command.";
  }
  return safeError(error);
}

function safeOptionalFlag(args: Arguments | undefined, name: string): string | undefined {
  if (!args) return undefined;
  try {
    return args.optional(name);
  } catch {
    return undefined;
  }
}

const SUBCOMMAND_VERBS = new Set([
  "conversation", "channel", "receive", "setup", "file", "brain", "todo", "session",
  "listen", "admin", "profile", "target", "member", "workspace", "invite", "grant",
  "link", "token", "principal", "alert", "memory", "hook", "object",
]);

function buildCliErrorContext(
  selected: typeof selectedCommandContext,
  error: unknown,
): CliErrorContext {
  const args = selected?.args;
  const verb = args?.positionals[0];
  const subcommand = verb && SUBCOMMAND_VERBS.has(verb) ? args?.positionals[1] : undefined;
  const profilePath = args?.expandedProfileInputPath ?? safeOptionalFlag(args, "profile");
  const hostSessionId = args?.expandedProfileHostSessionId ?? safeOptionalFlag(args, "host-session-id");
  const workspaceId = safeOptionalFlag(args, "workspace-id");
  const conversationId = verb === "conversation" ? args?.positionals[2] : undefined;
  const channelSelector = verb === "channel" ? args?.positionals[2] : safeOptionalFlag(args, "channel");
  return {
    verb,
    subcommand,
    profilePath,
    hostSessionId,
    workspaceId,
    conversationId,
    channelSelector,
    isUsageError: error instanceof UsageError || error instanceof ReplyStatusUsageError,
  };
}

if (isCliMain()) {
  main().catch((error) => {
    const selected = selectedCommandContext;
    const errorCtx = buildCliErrorContext(selected, error);
    const jsonRejected = error instanceof Error && error.message.includes("unknown option: --json");
    const wantsJson = !jsonRejected &&
      selected !== null &&
      selected.entry.flags.includes("json") &&
      selected.args.has("json");
    if (selected?.args.positionals[0] === "mcp") {
      process.stderr.write(`cswarm: [${mcpFailureCode(error, selected.args.positionals[1])}] ${mcpFailureMessage(error, selected.args.positionals[1])}\n`);
      process.exitCode = 1;
      return;
    }
    if (selected?.entry.errorMode === "onboarding" && selected.args.has("json")) {
      const code = error instanceof AgentSetupError || error instanceof ReviewCheckError || error instanceof GithubCiError
        ? error.code
        : error instanceof InvalidCursorError
        ? error.code
        : "onboarding_failed";
      const envelope = buildOnboardingErrorEnvelope(error, code, safeError(error), errorCtx);
      const output = error instanceof ReviewCheckError && error.currentHeadSha
        ? { ...envelope, error: { ...envelope.error, current_head_sha: error.currentHeadSha } }
        : envelope;
      process.stdout.write(`${JSON.stringify(output)}\n`);
      process.exitCode = 1;
      return;
    }
    if (
      (
        selected?.entry.errorMode === "hook-check" &&
        (
          selected.args.startsWithLeadingPositionals("hook", "check") ||
          selected.args.startsWithLeadingPositionals("hook", "brain-session")
        )
      ) ||
      (process.argv[2] === "hook" && process.argv[3] === "brain-session")
    ) {
      process.exitCode = 0;
      return;
    }
    if (error instanceof RequestIdConflict && selected?.args.has("json") && selected.args.has("request-id")) {
      const envelope = buildCliErrorEnvelope(error, errorCtx, safeError(error));
      process.stdout.write(`${JSON.stringify({ ...envelope, error: error.code, code: error.code })}\n`);
      process.exitCode = 1;
      return;
    }
    if (
      error instanceof RenewalReauthorisationRequired ||
      error instanceof RenewalRevoked ||
      error instanceof RenewalSuspended
    ) {
      if (wantsJson) {
        process.stderr.write(`${JSON.stringify(buildCliErrorEnvelope(error, errorCtx, safeParagraph(error.message)))}\n`);
      } else {
        process.stderr.write(`${safeParagraph(error.message)}\n`);
      }
      process.exitCode = 1;
      return;
    }
    if (error instanceof WorkspaceCliError) {
      const structured = error.structured();
      const json = (selected?.entry.workspaceErrorJson === true && selected.args.has("json")) || wantsJson;
      if (json) {
        const classified = classifyCliError(error, errorCtx);
        process.stdout.write(`${JSON.stringify({
          ok: false,
          ...structured,
          reason: classified.reason,
          next: classified.next.map(scrubCliSecrets),
        }, null, 2)}\n`);
      } else {
        process.stderr.write(`cswarm: ${error.message}\n`);
        const projects = structured.projects;
        if (Array.isArray(projects) && projects.length > 0) {
          process.stderr.write("Available workspaces:\n");
          for (const project of projects) {
            if (!project || typeof project !== "object") continue;
            const row = project as Record<string, unknown>;
            process.stderr.write(
              `- ${String(row.name)} (${String(row.workspace_id)}) — ${String(row.role)}\n`,
            );
          }
        }
      }
      process.exitCode = 1;
      return;
    }
    if (error instanceof WaitCommandError) {
      if (selected?.args.has("json")) {
        process.stdout.write(`${JSON.stringify(error.payload, null, 2)}\n`);
      } else {
        process.stderr.write(`cswarm: ${safeError(error)}\n`);
        for (const hint of error.payload.next) {
          process.stderr.write(`Next: ${sanitizeForTerminal(hint)}\n`);
        }
      }
      process.exitCode = error.exitCode;
      return;
    }
    if (error instanceof AmbiguousArtifactScopeError) {
      if (selected?.args.has("json") || wantsJson) {
        process.stdout.write(
          `${JSON.stringify(
            {
              ok: false,
              error: error.code,
              code: error.code,
              artifact_kind: error.artifactKind,
              selector: error.selector,
              message: scrubCliSecrets(safeError(error)),
              matches: error.matches,
            },
            null,
            2,
          )}\n`,
        );
        process.exitCode = 1;
        return;
      }
      process.stderr.write(`cswarm: ${safeError(error)}\n`);
      process.exitCode = 1;
      return;
    }
    if (error instanceof FileCommandRefused) {
      if (selected?.args.has("json")) {
        const classified = classifyCliError(error, errorCtx);
        process.stdout.write(
          `${JSON.stringify(
            {
              ok: false,
              error: error.code,
              code: error.code,
              reason: classified.reason,
              message: scrubCliSecrets(safeError(error)),
              next: classified.next.map(scrubCliSecrets),
              status: error.status,
              scope: error.scope,
              limit: error.limit,
              resets_at: error.resets_at,
            },
            null,
            2,
          )}\n`,
        );
        process.exitCode = 1;
        return;
      }
      /* These come off the wire, so they go through the same terminal sanitiser as the
       * message and are bounded: a refusal must not be able to redraw the caller's screen. */
      const parts: string[] = [];
      if (error.scope !== null) parts.push(`scope: ${error.scope}`);
      if (error.limit !== null) parts.push(`limit: ${error.limit}`);
      if (error.resets_at !== null) parts.push(`resets at: ${error.resets_at}`);
      const extra = parts.length > 0
        ? ` [${sanitizeForTerminal(parts.join(", ")).slice(0, 200)}]`
        : "";
      process.stderr.write(`cswarm: ${safeError(error)}${extra}\n`);
      process.exitCode = exitCodeFor(error);
      return;
    }
    if (wantsJson) {
      process.stderr.write(`${JSON.stringify(buildCliErrorEnvelope(error, errorCtx, safeError(error)))}\n`);
      process.exitCode = error instanceof UsageError ? 1 : exitCodeFor(error);
      return;
    }
    if (error instanceof UsageError) {
      process.stderr.write(`cswarm: ${safeError(error)}\n${usage()}\n`);
      process.exitCode = 1;
      return;
    }
    process.stderr.write(`cswarm: ${safeError(error)}\n`);
    process.exitCode = exitCodeFor(error);
  });
}

export function isFollowRenewalCredentialFailure(error: unknown): boolean {
  return isFollowCredentialFailure(error) ||
    error instanceof RenewalReauthorisationRequired ||
    error instanceof RenewalCredentialCheckError ||
    error instanceof RenewalRevoked ||
    error instanceof RenewalSuspended;
}

async function runAdminRead(args: Arguments): Promise<void> {
  args.assertShape(ADMIN_READ_ACCEPTED_FLAGS, 2);
  await runAdminRecovery(args);
}
async function runAdminRevoke(args: Arguments): Promise<void> {
  args.assertShape(ADMIN_REVOKE_ACCEPTED_FLAGS, 2);
  await runAdminRecovery(args);
}
async function runAdminRecovery(args: Arguments): Promise<void> {
  const action = args.positionals[1];
  const { readAdminDelegations, revokeAdminDelegation } = await import("./cloud/admin-delegations.js");
  const { ADMIN_PAGE_DEFAULT, ADMIN_PAGE_MAX, adminReadRequest } = await import("./cloud/admin-delegations-contract.js");
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
  const grantId = action === "revoke" ? args.required("grant-id") : null;
  const requestId = args.optional("request-id");
  if (grantId !== null && (!uuid.test(grantId) || (requestId !== undefined && !uuid.test(requestId)))) throw new UsageError("Use the full grant ID and a UUID request ID.");
  const request = action === "revoke" ? null : adminReadRequest({
    resource: action === "grants" ? "admin_grants" : "admin_history",
    workspace_id: args.optional("workspace-id") ?? null,
    limit: args.has("limit") ? integer(args, "limit", { minimum: 1, maximum: ADMIN_PAGE_MAX }) : ADMIN_PAGE_DEFAULT,
    before: args.optional("before") ?? null,
  });
  if (action !== "revoke" && request === null) throw new UsageError("Choose a valid workspace ID, page size, and cursor.");
  const cloud = await target(args), human = await humanCredential(args, cloud);
  if (grantId !== null) {
    const receipt = await revokeAdminDelegation(cloud, human.accessToken, grantId, requestId, human.fetcher);
    if (args.has("json")) printJson(receipt);
    else process.stdout.write(`Admin grant ${grantId} is revoked. Review prior actions with cswarm admin history.\n`);
    return;
  }
  const page = await readAdminDelegations(cloud, human.accessToken, request!, human.fetcher);
  if (args.has("json")) { printJson({ ...page }); return; }
  if (action === "grants") {
    process.stdout.write(`${page.active.grant_count} active admin grants; ${page.active.full_account_count} cover the full account.\n`);
    for (const g of page.grants) process.stdout.write(`${g.grant_id} · ${g.client_id} · ${g.mode} · ${g.state} · expires ${g.expires_at}\n  Operations: ${g.scope_names.join(", ")}\n  Workspaces: ${g.workspace_selector === "owned_and_selected" ? "existing and future owned spaces; selected shared spaces: " : "selected spaces: "}${g.workspace_ids.join(", ") || "none"}\n  Withdrawn spaces: ${g.withdrawn_workspace_ids.join(", ") || "none"}\n`);
    if (page.grants.length === 0) process.stdout.write("No grants are visible in this view.\n");
  } else {
    for (const a of page.actions) process.stdout.write(`${a.occurred_at_server} · ${a.action} · ${a.outcome} · ${a.target_kind} ${a.target_id ?? ""}${a.reason_code ? ` · ${a.reason_code}` : ""}\n  Next: ${a.next_action}\n`);
    if (page.actions.length === 0) process.stdout.write("No admin actions are visible in this view.\n");
  }
  if (page.next_before) process.stdout.write(`More rows are available. Use --before '${page.next_before}' to continue this view.\n`);
}

/** An agent's own admin access (seat admin): its profile credential only, never a person's session. */
async function runSeatAdminStatus(args: Arguments): Promise<void> {
  args.assertAcceptedFlags(ADMIN_STATUS_ACCEPTED_FLAGS);
  const { openSeatAdminProfile, readSeatAdminSelf, seatAdminStatusLines } = await import("./cloud/seat-admin.js");
  const session = await openSeatAdminProfile(args.required("profile"), args.optional("host-session-id"), args.optional("workspace-id"));
  args.assertShape(ADMIN_STATUS_ACCEPTED_FLAGS, 2);
  const { target: cloud, token, fetcher } = await session.open();
  const self = await readSeatAdminSelf(cloud, token, session.profile.workspace_id, fetcher);
  if (args.has("json")) printJson({ workspace_id: session.profile.workspace_id, ...self });
  else process.stdout.write(`${seatAdminStatusLines(self).join("\n")}\n`);
}

async function runSeatAdminCommand(args: Arguments): Promise<void> {
  const verb = args.positionals[1] as import("./cloud/seat-admin.js").SeatAdminVerb;
  const flags = verb === "remove-member" ? ADMIN_REMOVE_MEMBER_ACCEPTED_FLAGS : ADMIN_AGENT_ACCEPTED_FLAGS;
  args.assertAcceptedFlags(flags);
  const seatAdmin = await import("./cloud/seat-admin.js");
  const session = await seatAdmin.openSeatAdminProfile(args.required("profile"), args.optional("host-session-id"), args.optional("workspace-id"));
  args.assertShape(flags, 3);
  const value = args.positionals[2]!;
  if (verb === "remove-member" && args.required("confirm") !== value) throw new Error("--confirm must exactly repeat the user ID; no request was sent");
  const command = seatAdmin.seatAdminCommand(verb, value);
  const requestId = seatAdmin.seatAdminRequestId(args.optional("request-id"));
  const workspace = session.profile.workspace_id;
  const { target: cloud, token, fetcher } = await session.open();
  try {
    const response = await seatAdmin.sendSeatAdminCommand({ target: cloud, token, fetcher, workspaceId: workspace, command, commandId: requestId });
    if (args.has("json")) printJson({ status: response.status, workspace_id: workspace, request_id: requestId, command, event_ids: response.event_ids });
    else process.stdout.write(`${seatAdmin.seatAdminConfirmation(command)}\n`);
  } catch (error) {
    const refusal = seatAdminRefusal(error, seatAdmin);
    if (refusal === null) throw error;
    if (!args.has("json")) throw new Error(refusal.message);
    printJson(refusal);
    process.exitCode = 1;
  }
}

/**
 * Creates a seat the grantor owns and saves its first credential to a new private file, or sets up a profile from it.
 * Every local check runs before the request. The server's answer never reaches a printer: output names the seat and
 * the file, never the credential.
 */
async function runSeatAdminCreateSeat(args: Arguments): Promise<void> {
  args.assertAcceptedFlags(ADMIN_CREATE_SEAT_ACCEPTED_FLAGS);
  const seatAdmin = await import("./cloud/seat-admin.js");
  const hostSessionId = args.optional("host-session-id"), profile = args.required("profile");
  const session = await seatAdmin.openSeatAdminProfile(profile, hostSessionId, args.optional("workspace-id"));
  args.assertShape(ADMIN_CREATE_SEAT_ACCEPTED_FLAGS, 3);
  const name = seatAdmin.seatAdminSeatName(args.positionals[2]);
  const destination = await seatAdmin.prepareSeatDestination({ connectionFile: args.optional("out-connection-file"),
    // --host-session-id opens THIS agent's profile; the new seat is another agent with its own session.
    setupProfile: args.optional("setup-profile"), seatHostSessionId: args.optional("seat-host-session-id"), callerProfile: profile });
  const requestId = seatAdmin.seatAdminRequestId(args.optional("request-id"));
  const workspace = session.profile.workspace_id;
  const { target: cloud, token, fetcher } = await session.open();
  try {
    const created = await seatAdmin.createSeatAdminSeat({ target: cloud, token, fetcher, workspaceId: workspace, name, commandId: requestId, destination });
    const where = created.profile_path !== undefined ? { profile_path: created.profile_path } : { connection_file: created.connection_file! };
    if (args.has("json")) printJson({ principal_id: created.principal_id, name: created.name, workspace_id: created.workspace_id, ...where });
    else process.stdout.write(`Created ${created.name} (${created.principal_id}). ${created.profile_path !== undefined
      ? `Profile: ${created.profile_path}` : `Connection file: ${created.connection_file}`}\n`);
  } catch (error) {
    const refusal = seatAdminRefusal(error, seatAdmin);
    if (refusal === null) throw error;
    if (!args.has("json")) throw new Error(refusal.message);
    printJson(refusal);
    process.exitCode = 1;
  }
}

async function runSeatAdminInviteMember(args: Arguments): Promise<void> {
  args.assertAcceptedFlags(ADMIN_INVITE_MEMBER_ACCEPTED_FLAGS);
  const seatAdmin = await import("./cloud/seat-admin.js");
  const session = await seatAdmin.openSeatAdminProfile(args.required("profile"), args.optional("host-session-id"), args.optional("workspace-id"));
  args.assertShape(ADMIN_INVITE_MEMBER_ACCEPTED_FLAGS, 3);
  const email = seatAdmin.workspaceLeadEmail(args.positionals[2]);
  const rawTtl = args.optional("ttl-ms");
  const ttlMs = rawTtl === undefined ? undefined : seatAdmin.workspaceLeadInviteTtlMs(Number(rawTtl));
  const destinationFile = await seatAdmin.prepareInviteDestination(args.optional("out-invite-file"));
  const requestId = seatAdmin.seatAdminRequestId(args.optional("request-id"));
  const workspace = session.profile.workspace_id;
  const { target: cloud, token, fetcher } = await session.open();
  try {
    const created = await seatAdmin.inviteMemberAsAdmin({
      target: cloud,
      token,
      fetcher,
      workspaceId: workspace,
      email,
      ...(ttlMs === undefined ? {} : { ttlMs }),
      commandId: requestId,
      destinationFile,
    });
    if (args.has("json")) printJson({ status: "accepted", ...created, request_id: requestId });
    else process.stdout.write(`Invitation ${created.invitation_id} created for ${created.email}. Invite file: ${created.invite_file}\n`);
  } catch (error) {
    const refusal = seatAdminRefusal(error, seatAdmin);
    if (refusal === null) throw error;
    if (!args.has("json")) throw new Error(refusal.message);
    printJson(refusal);
    process.exitCode = 1;
  }
}

async function runWorkspaceLeadAdminCommand(
  args: Arguments,
  buildCommand: (seatAdmin: typeof import("./cloud/seat-admin.js")) => import("./cloud/command-client.js").WorkspaceLeadAdminCommand,
  expectedPositionals?: number,
): Promise<void> {
  args.assertAcceptedFlags(ADMIN_AGENT_ACCEPTED_FLAGS);
  const seatAdmin = await import("./cloud/seat-admin.js");
  const session = await seatAdmin.openSeatAdminProfile(args.required("profile"), args.optional("host-session-id"), args.optional("workspace-id"));
  if (expectedPositionals !== undefined) args.assertShape(ADMIN_AGENT_ACCEPTED_FLAGS, expectedPositionals);
  const command = buildCommand(seatAdmin);
  const requestId = seatAdmin.seatAdminRequestId(args.optional("request-id"));
  const workspace = session.profile.workspace_id;
  const { target: cloud, token, fetcher } = await session.open();
  try {
    const response = await seatAdmin.sendSeatAdminCommand({ target: cloud, token, fetcher, workspaceId: workspace, command, commandId: requestId });
    if (args.has("json")) printJson({ status: response.status, workspace_id: workspace, request_id: requestId, command, ...(response.event_ids !== undefined ? { event_ids: response.event_ids } : {}) });
    else process.stdout.write(`${seatAdmin.workspaceLeadAdminConfirmation(command)}\n`);
  } catch (error) {
    const refusal = seatAdminRefusal(error, seatAdmin);
    if (refusal === null) throw error;
    if (!args.has("json")) throw new Error(refusal.message);
    printJson(refusal);
    process.exitCode = 1;
  }
}

async function runSeatAdminChangeRole(args: Arguments): Promise<void> {
  await runWorkspaceLeadAdminCommand(args, seatAdmin => seatAdmin.changeRoleAdminCommand(args.positionals[2], args.positionals[3]), 4);
}

async function runSeatAdminChannelPolicy(args: Arguments): Promise<void> {
  await runWorkspaceLeadAdminCommand(args, seatAdmin => seatAdmin.channelPolicyAdminCommand(args.positionals[2]), 3);
}

async function runSeatAdminChannelReorder(args: Arguments): Promise<void> {
  await runWorkspaceLeadAdminCommand(args, seatAdmin => {
    if (args.positionals.length < 3) throw new UsageError("cswarm admin channel-reorder needs one or more channel IDs");
    return seatAdmin.channelReorderAdminCommand(args.positionals.slice(2));
  });
}

/** The server's message when it sent one, else its code; an unknown outcome names the request id to repeat. */
export function seatAdminRefusal(error: unknown, seatAdmin: typeof import("./cloud/seat-admin.js")): { error: string; message: string; request_id?: string; principal_id?: string } | null {
  if (error instanceof seatAdmin.SeatAdminOutcomeUnknown) {
    return { error: "outcome_unknown", message: `The outcome is unknown. Run the same command again with --request-id ${error.commandId}.`, request_id: error.commandId };
  }
  if (error instanceof seatAdmin.SeatAdminDeliveryFailed) {
    return { error: "credential_not_saved", message: error.message, request_id: error.commandId, principal_id: error.principalId };
  }
  if (error instanceof seatAdmin.SeatAdminSetupFailed) return { error: "setup_failed", message: error.message, principal_id: error.principalId };
  if (error instanceof seatAdmin.SeatAdminRejected) return { error: error.code, message: error.code };
  if (error instanceof CommandHttpError && error.status >= 400 && error.status < 500) {
    const code = error.code ?? `http_${error.status}`;
    return { error: code, message: error.code !== undefined && error.message.startsWith("command failed") ? code : error.message };
  }
  return null;
}

async function runDaemonCommand(args: Arguments): Promise<void> {
  const action = args.positionals[1];
  const daemon = await import("./daemon/cli.js");
  if (action === "start") {
    args.assertAcceptedFlags(DAEMON_START_ACCEPTED_FLAGS);
    args.assertShape(DAEMON_START_ACCEPTED_FLAGS, 2);
    const rawTransport = args.optional("transport");
    if (rawTransport !== undefined && rawTransport !== "unix" && rawTransport !== "loopback") {
      throw new UsageError("--transport must be unix or loopback");
    }
    const rawPort = args.optional("port");
    let port: number | undefined;
    if (rawPort !== undefined) {
      if (!/^\d+$/.test(rawPort)) throw new UsageError("--port must be an integer in 0..65535");
      port = Number(rawPort);
    }
    await daemon.startLocalDaemonForeground({
      daemonHome: args.optional("daemon-home"),
      transport: rawTransport,
      port,
      workspaceRoots: args.all("workspace-root"),
      allowedOrigins: args.all("allow-origin"),
      allowTerminal: args.has("allow-terminal"),
      t3Home: args.optional("t3-home"),
      t3Project: args.optional("t3-project"),
      t3Thread: args.optional("t3-thread"),
      t3AuthTokenFile: args.optional("t3-auth-token-file"),
      json: args.has("json"),
    });
    return;
  }
  if (action === "status") {
    args.assertAcceptedFlags(DAEMON_STATUS_STOP_ACCEPTED_FLAGS);
    args.assertShape(DAEMON_STATUS_STOP_ACCEPTED_FLAGS, 2);
    await daemon.readLocalDaemonStatus({
      daemonHome: args.optional("daemon-home"),
      json: args.has("json"),
    });
    return;
  }
  if (action === "stop") {
    args.assertAcceptedFlags(DAEMON_STATUS_STOP_ACCEPTED_FLAGS);
    args.assertShape(DAEMON_STATUS_STOP_ACCEPTED_FLAGS, 2);
    await daemon.stopLocalDaemon({
      daemonHome: args.optional("daemon-home"),
      json: args.has("json"),
    });
    return;
  }
  throw new UsageError("daemon requires start, status, or stop");
}

function parsePositiveIntegerFlag(raw: string, flagName: string): number {
  if (!/^[1-9]\d*$/.test(raw)) {
    throw new UsageError(`--${flagName} must be a positive integer`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new UsageError(`--${flagName} must be a positive integer`);
  }
  return value;
}

function parseNonNegativeUidFlag(raw: string, flagName: string): number {
  if (!/^\d+$/.test(raw)) {
    throw new UsageError(`--${flagName} must be a non-negative integer UID`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new UsageError(`--${flagName} must be a non-negative integer UID`);
  }
  return value;
}

async function runHostCommand(args: Arguments): Promise<void> {
  const action = args.positionals[1];
  const hostCli = await import("./host/cli/index.js");
  const { HostControlPlaneClient } = await import("./cloud/host-control-plane.js");
  const stateDir = args.optional("state-dir");

  const openCloudClient = async (): Promise<InstanceType<typeof HostControlPlaneClient>> => {
    const cloud = await target(args);
    const human = await humanCredential(args, cloud);
    return new HostControlPlaneClient(cloud, human.accessToken, human.fetcher);
  };

  if (action === "enroll") {
    args.assertShape(HOST_ENROLL_ACCEPTED_FLAGS, 2);
    const deviceId = args.optional("device-id");
    if (deviceId !== undefined) uuid(deviceId, "--device-id");
    const client = await openCloudClient();
    const result = await hostCli.enrollHost({
      client,
      stateDir,
      label: args.optional("label"),
      deviceId,
      relayUrl: args.optional("relay-url"),
      engineVersion: args.optional("engine-version"),
    });
    if (args.has("json")) {
      printJson({ ...result });
    } else {
      process.stdout.write(
        `Enrolled host "${result.device.label}" (${result.device.device_id}, gen ${result.device.device_generation})\n` +
          `  Host SAS:    ${result.identitySasFingerprint}\n` +
          `  Host SHA256: ${result.identityFingerprintSha256}\n` +
          `  State dir:   ${result.stateDir}\n` +
          `  Policy:      ${result.policyCreated ? "initialized fail-closed (approval-required)" : "existing policy preserved"}\n`,
      );
    }
    return;
  }

  if (action === "pair") {
    args.assertAcceptedFlags(HOST_PAIR_ACCEPTED_FLAGS);
    if (args.positionals.length > 3) {
      throw new UsageError("cswarm host pair accepts at most one positional <key-id>");
    }
    const keyId = args.optional("key-id") ?? args.positionals[2];
    if (keyId !== undefined) uuid(keyId, "key-id");
    const stockProof = args.optional("stock-proof");
    if (args.has("stock-challenge") || stockProof) {
      const { callBrokerOwnerSocket } = await import("./host/cli/owner-ipc.js");
      const socket = args.optional("owner-socket") ?? hostCli.resolveHostStatePaths(stateDir).ownerSocketPath;
      if (args.has("stock-challenge")) {
        if (stockProof) throw new UsageError("Choose one stock pairing action.");
        const packet = await callBrokerOwnerSocket<{ sas: string }>(socket, "start_stock_pairing");
        if (!args.has("json")) process.stderr.write(`Host verification fingerprint: ${packet.sas}\n`);
        printJson(packet);
      } else {
        if (!keyId) throw new UsageError("--stock-proof requires --key-id and --confirm-sas.");
        const file = openSync(stockProof!, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
        try {
          const stat = fstatSync(file);
          if (!stat.isFile() || stat.size > 16_384) throw new UsageError("Invalid stock pairing proof file.");
          const proof = readFileSync(file, "utf8");
          const result = await callBrokerOwnerSocket<Record<string, unknown>>(socket, "complete_stock_pairing", {
            key_id: keyId, sas: args.required("confirm-sas").toLowerCase(), proof,
          });
          if (args.has("json")) printJson(result);
          else process.stdout.write("Approved stock control key.\n");
        } finally {
          closeSync(file);
        }
      }
      return;
    }
    const client = await openCloudClient();
    const result = await hostCli.pairHostControlKeys({
      client,
      stateDir,
      ownerSocketPath: args.optional("owner-socket"),
      keyId,
      confirmSas: args.optional("confirm-sas"),
      listOnly: args.has("list"),
    });
    if (args.has("json")) {
      printJson({ ...result });
    } else if (result.approved) {
      process.stdout.write(
        `Approved control key "${result.approved.label}" (${result.approved.key_id})\n` +
          `  Host SAS: ${result.host.identity_sas_fingerprint}\n`,
      );
    } else if (result.comparisonText) {
      process.stdout.write(`${result.comparisonText}\n`);
    } else {
      process.stdout.write(
        `Host ${result.host.label} (${result.host.device_id}) · SAS ${result.host.identity_sas_fingerprint}\n` +
          `No pending cloud owner control keys require pairing.\n`,
      );
    }
    return;
  }

  if (action === "pairing-mode") {
    args.assertAcceptedFlags(HOST_PAIRING_MODE_ACCEPTED_FLAGS);
    if (args.positionals.length > 3) {
      throw new UsageError("cswarm host pairing-mode accepts at most one of account_auto, manual_sas or default");
    }
    const requested = args.positionals[2];
    if (requested !== undefined && requested !== "account_auto" && requested !== "manual_sas" && requested !== "default") {
      throw new UsageError("cswarm host pairing-mode accepts account_auto, manual_sas or default");
    }
    // The pairing mode is read and changed only through the local owner socket of a running
    // host. There is no file fallback: nothing but the broker may decide or change it.
    const { callBrokerOwnerSocket } = await import("./host/cli/owner-ipc.js");
    const socket = args.optional("owner-socket") ?? hostCli.resolveHostStatePaths(stateDir).ownerSocketPath;
    let result: { pairing_mode: string; explicit: boolean };
    if (requested === undefined) {
      const status = await callBrokerOwnerSocket<{ pairing_mode?: string; pairing_mode_explicit?: boolean }>(socket, "status");
      if (status.pairing_mode !== "account_auto" && status.pairing_mode !== "manual_sas") {
        throw new Error("This host does not report a pairing mode. Update and restart the host.");
      }
      result = { pairing_mode: status.pairing_mode, explicit: status.pairing_mode_explicit === true };
    } else {
      result = await callBrokerOwnerSocket<{ pairing_mode: string; explicit: boolean }>(socket, "set_pairing_mode", {
        pairing_mode: requested === "default" ? null : requested,
      });
    }
    if (args.has("json")) {
      printJson(result);
    } else {
      process.stdout.write(
        `Pairing mode: ${result.pairing_mode} (${result.explicit ? "set on this host" : "host default"})\n`,
      );
    }
    return;
  }

  if (action === "keys") {
    args.assertAcceptedFlags(HOST_KEYS_ACCEPTED_FLAGS);
    const sub = args.positionals[2] ?? "ls";
    if (sub === "allow") {
      if (args.positionals.length > 4) {
        throw new UsageError("cswarm host keys allow accepts one <key-id>");
      }
      const keyId = args.optional("key-id") ?? args.positionals[3];
      if (!keyId) throw new UsageError("cswarm host keys allow requires <key-id> or --key-id <uuid>");
      uuid(keyId, "key-id");
      // Clears a local revocation. Owner socket only, so a running host is required.
      const { callBrokerOwnerSocket } = await import("./host/cli/owner-ipc.js");
      const socket = args.optional("owner-socket") ?? hostCli.resolveHostStatePaths(stateDir).ownerSocketPath;
      const result = await callBrokerOwnerSocket<{ cleared: boolean }>(socket, "clear_control_key_tombstone", {
        key_id: keyId.toLowerCase(),
      });
      if (args.has("json")) {
        printJson({ key_id: keyId.toLowerCase(), ...result });
      } else {
        process.stdout.write(
          result.cleared
            ? `Cleared the local revocation of control key ${keyId.toLowerCase()}.\n`
            : `Control key ${keyId.toLowerCase()} had no local revocation.\n`,
        );
      }
      return;
    }
    if (sub === "ls" || sub === "list") {
      if (args.positionals.length > 3) {
        throw new UsageError("cswarm host keys ls takes no extra positional arguments");
      }
      const client = args.has("local") ? undefined : await openCloudClient();
      const result = await hostCli.listHostKeys({
        client,
        stateDir,
        ownerSocketPath: args.optional("owner-socket"),
      });
      if (args.has("json")) {
        printJson(result);
      } else {
        process.stdout.write(
          `Host ${result.host.label} (${result.host.device_id}, gen ${result.host.device_generation}) · Host SAS ${result.host.identity_sas_fingerprint}\n`,
        );
        if (result.keys.length === 0) {
          process.stdout.write("No owner control keys found.\n");
        } else {
          for (const key of result.keys) {
            process.stdout.write(
              `- ${key.key_id} · ${key.label} (${key.client_kind}) · SAS ${key.sas_fingerprint} · cloud:${key.cloud_status} · local:${key.approved_locally ? "approved" : "unapproved"}\n`,
            );
          }
        }
      }
      return;
    }

    if (sub === "revoke") {
      if (args.positionals.length > 4) {
        throw new UsageError("cswarm host keys revoke accepts one <key-id>");
      }
      const keyId = args.optional("key-id") ?? args.positionals[3];
      if (!keyId) throw new UsageError("cswarm host keys revoke requires <key-id> or --key-id <uuid>");
      uuid(keyId, "key-id");
      let client: Awaited<ReturnType<typeof openCloudClient>> | undefined;
      let cloudInitError: string | undefined;
      try {
        client = await openCloudClient();
      } catch (err) {
        cloudInitError = err instanceof Error ? err.message : "cloud_client_unavailable";
      }
      const result = await hostCli.revokeHostControlKey({
        client,
        cloudInitError,
        keyId,
        stateDir,
        ownerSocketPath: args.optional("owner-socket"),
      });
      if (args.has("json")) {
        printJson({ ...result });
      } else if (result.cloud_revoked) {
        process.stdout.write(
          `Revoked control key ${result.key_id} (cloud=revoked, control_key_epoch=${result.control_key_epoch}, local=${result.local_revoked ? "revoked" : "already denied"} via ${result.local_source}).\n`,
        );
      } else {
        process.stdout.write(
          `Revoked control key ${result.key_id} locally (local=${result.local_revoked ? "revoked" : "already denied"} via ${result.local_source}; cloud=pending_offline: ${result.cloud_error ?? "unavailable"}).\n`,
        );
      }
      return;
    }

    if (sub === "rotate") {
      if (args.positionals.length > 3) {
        throw new UsageError("cswarm host keys rotate takes no extra positional arguments");
      }
      const revokeKeyId = args.optional("key-id");
      if (revokeKeyId !== undefined) uuid(revokeKeyId, "--key-id");
      const wantsControlKey = args.has("client-key") || revokeKeyId !== undefined;
      if (args.has("host-identity") && wantsControlKey) {
        throw new UsageError("Choose either --host-identity or --client-key/--key-id, not both");
      }
      const client = await openCloudClient();
      const result = await hostCli.rotateHostKeys({
        client,
        stateDir,
        ownerSocketPath: args.optional("owner-socket"),
        mode: wantsControlKey ? "control-key" : "host-identity",
        revokeKeyId,
        label: args.optional("label"),
      });
      if (args.has("json")) {
        printJson(result);
      } else if (result.mode === "host-identity") {
        process.stdout.write(
          `Rotated host identity for ${result.device_id}: gen ${result.previous_device_generation} -> ${result.device_generation}\n` +
            `  Previous Host SAS: ${result.previous_identity_sas}\n` +
            `  New Host SAS:      ${result.identity_sas}\n`,
        );
      } else {
        process.stdout.write(
          `Rotated CLI control key: new ${result.new_key.key_id} (SAS ${result.new_key.sas_fingerprint}, saved ${result.new_key.key_file})${
            result.revoked_key
              ? `; revoked ${result.revoked_key.key_id} (control_key_epoch=${result.revoked_key.control_key_epoch})`
              : ""
          }\n`,
        );
      }
      return;
    }

    throw new UsageError(`unknown host keys action: ${sub} (expected ls, revoke, or rotate)`);
  }

  if (action === "bind") {
    args.assertShape(HOST_BIND_ACCEPTED_FLAGS, 2);
    const primaryWorkspaceId = uuid(args.required("workspace-id"), "--workspace-id");
    const principalId = uuid(args.required("principal-id"), "--principal-id");
    const bindingId = args.optional("binding-id");
    if (bindingId !== undefined) uuid(bindingId, "--binding-id");
    const rawEpoch = args.optional("expected-epoch");
    const expectedBindingEpoch = rawEpoch !== undefined ? parsePositiveIntegerFlag(rawEpoch, "expected-epoch") : undefined;
    const rawInbound = args.optional("inbound-policy");
    if (rawInbound !== undefined && rawInbound !== "owner_only" && rawInbound !== "workspace_untrusted") {
      throw new UsageError("--inbound-policy must be owner_only or workspace_untrusted");
    }
    const rawWakeMode = args.optional("wake-thread-mode") ?? "inbox";
    if (rawWakeMode !== "inbox" && rawWakeMode !== "new_thread") {
      throw new UsageError("--wake-thread-mode must be inbox or new_thread");
    }
    const rawThreadId = args.optional("engine-thread-id");
    if (rawWakeMode === "inbox" && !rawThreadId) {
      throw new UsageError("--engine-thread-id <id> is required when --wake-thread-mode is inbox");
    }
    if (rawWakeMode === "new_thread" && rawThreadId !== undefined) {
      throw new UsageError("--engine-thread-id cannot be combined with --wake-thread-mode new_thread");
    }
    const client = await openCloudClient();
    const result = await hostCli.bindHostAgentThread({
      client,
      stateDir,
      ownerSocketPath: args.optional("owner-socket"),
      bindingId,
      principalId,
      primaryWorkspaceId,
      engineEnvId: args.required("engine-env-id"),
      engineProjectId: args.required("engine-project-id"),
      engineThreadId: rawWakeMode === "new_thread" ? null : rawThreadId!,
      wakeThreadMode: rawWakeMode,
      workspaceRoot: args.optional("workspace-root"),
      provider: args.optional("provider"),
      inboundPolicy: rawInbound,
      expectedBindingEpoch,
    });
    if (args.has("json")) {
      printJson({ ...result });
    } else {
      process.stdout.write(
        `${result.reconciled ? "Reconciled" : "Bound"} seat ${result.local_binding.principal_id} -> binding ${result.local_binding.binding_id} (epoch ${result.local_binding.binding_epoch}, mode=${result.local_binding.wake_thread_mode ?? "inbox"})\n`,
      );
    }
    return;
  }

  if (action === "move") {
    args.assertShape(HOST_MOVE_ACCEPTED_FLAGS, 2);
    const bindingId = uuid(args.required("binding-id"), "--binding-id");
    const expectedBindingEpoch = parsePositiveIntegerFlag(args.required("expected-epoch"), "expected-epoch");
    const deviceId = args.optional("device-id");
    if (deviceId !== undefined) uuid(deviceId, "--device-id");
    const rawGen = args.optional("device-generation");
    const deviceGeneration = rawGen !== undefined ? parsePositiveIntegerFlag(rawGen, "device-generation") : undefined;
    const rawInbound = args.optional("inbound-policy");
    if (rawInbound !== undefined && rawInbound !== "owner_only" && rawInbound !== "workspace_untrusted") {
      throw new UsageError("--inbound-policy must be owner_only or workspace_untrusted");
    }
    const rawWakeMode = args.optional("wake-thread-mode") ?? "inbox";
    if (rawWakeMode !== "inbox" && rawWakeMode !== "new_thread") {
      throw new UsageError("--wake-thread-mode must be inbox or new_thread");
    }
    const rawThreadId = args.optional("engine-thread-id");
    if (rawWakeMode === "inbox" && !rawThreadId) {
      throw new UsageError("--engine-thread-id <id> is required when --wake-thread-mode is inbox");
    }
    if (rawWakeMode === "new_thread" && rawThreadId !== undefined) {
      throw new UsageError("--engine-thread-id cannot be combined with --wake-thread-mode new_thread");
    }
    const client = await openCloudClient();
    const result = await hostCli.moveHostAgentThreadBinding({
      client,
      stateDir,
      ownerSocketPath: args.optional("owner-socket"),
      bindingId,
      expectedBindingEpoch,
      deviceId,
      deviceGeneration,
      engineEnvId: args.required("engine-env-id"),
      engineProjectId: args.required("engine-project-id"),
      engineThreadId: rawWakeMode === "new_thread" ? null : rawThreadId!,
      wakeThreadMode: rawWakeMode,
      workspaceRoot: args.optional("workspace-root"),
      provider: args.optional("provider"),
      inboundPolicy: rawInbound,
    });
    if (args.has("json")) {
      printJson({ ...result });
    } else {
      process.stdout.write(
        `${result.reconciled ? "Reconciled move for" : "Moved"} binding ${result.binding_id} to epoch ${result.binding_epoch} (local: ${result.local_action})\n`,
      );
    }
    return;
  }

  if (action === "unbind") {
    args.assertAcceptedFlags(HOST_UNBIND_ACCEPTED_FLAGS);
    if (args.positionals.length > 3) {
      throw new UsageError("cswarm host unbind accepts at most one positional <binding-id>");
    }
    const bindingId = args.optional("binding-id") ?? args.positionals[2];
    if (!bindingId) throw new UsageError("cswarm host unbind requires --binding-id <uuid>");
    uuid(bindingId, "binding-id");
    const expectedBindingEpoch = parsePositiveIntegerFlag(args.required("expected-epoch"), "expected-epoch");
    const client = await openCloudClient();
    const result = await hostCli.unbindHostAgentThread({
      client,
      stateDir,
      ownerSocketPath: args.optional("owner-socket"),
      bridgeStatusPath: args.optional("bridge-status-file"),
      force: args.has("force"),
      bindingId,
      expectedBindingEpoch,
    });
    if (args.has("json")) {
      printJson({ ...result });
    } else {
      process.stdout.write(
        `${result.reconciled ? "Reconciled unbind for" : "Unbound"} binding ${result.binding_id} (epoch ${result.binding_epoch}, local_removed=${result.local_removed}, provider_drained=${result.provider_drained}, wake_lease_drained=${result.wake_lease_drained})\n`,
      );
    }
    return;
  }

  if (action === "mcp-attach") {
    args.assertShape(HOST_MCP_ATTACH_ACCEPTED_FLAGS, 2);
    const settingsFile = args.optional("settings-file");
    const engineUrl = args.optional("engine-url");
    const engineTokenFile = args.optional("engine-token-file");
    if (!settingsFile && (!engineUrl || !engineTokenFile)) {
      throw new UsageError(
        "cswarm host mcp-attach requires either --settings-file <userdata/settings.json> or both --engine-url and --engine-token-file",
      );
    }
    const rawProfileOwnerUid = args.optional("profile-owner-uid");
    const expectedProfileOwnerUid =
      rawProfileOwnerUid !== undefined ? parseNonNegativeUidFlag(rawProfileOwnerUid, "profile-owner-uid") : undefined;
    const projectId = args.required("project-id");
    const detach = args.has("detach");
    const workspaceId = args.optional("workspace-id");
    if (workspaceId !== undefined) uuid(workspaceId, "--workspace-id");
    const offlinePolicy = hostCli.resolveOfflineHostProviderUpdatePolicy({
      stateDir,
      settingsFile,
    });
    const result = await hostCli.attachCommonswarmMcpToEngine({
      ...(settingsFile ? { settingsFile } : {}),
      ...(engineUrl ? { engineUrl } : {}),
      ...(engineTokenFile ? { engineTokenFile } : {}),
      ...(expectedProfileOwnerUid !== undefined ? { expectedProfileOwnerUid } : {}),
      projectId,
      seatProfilePath: args.optional("seat-profile"),
      agentTokenFile: args.optional("agent-token-file"),
      workspaceId,
      hostSessionId: args.optional("host-session-id"),
      provider: args.optional("provider"),
      cswarmBin: args.optional("cswarm-bin"),
      serverName: args.optional("server-name"),
      detach,
      forceReplace: args.has("force-replace"),
      ...(offlinePolicy.hostProfile ? { hostProfile: offlinePolicy.hostProfile } : {}),
      enableProviderUpdateChecks: offlinePolicy.enableProviderUpdateChecks,
    });
    if (args.has("json")) {
      printJson({ ...result });
    } else if (result.action === "detached") {
      process.stdout.write(`Detached MCP server "${result.server_name}" from Engine project ${result.project_id}\n`);
    } else {
      process.stdout.write(
        `Attached MCP server "${result.server_name}" to Engine project ${result.project_id} (${result.command_summary}, verified=${result.verified_in_tools_list})\n`,
      );
    }
    return;
  }

  if (action === "discover-acp") {
    args.assertShape(HOST_DISCOVER_ACP_ACCEPTED_FLAGS, 2);
    const result = hostCli.discoverLocalAcpAdapters({
      settingsFile: args.optional("settings-file"),
    });
    if (args.has("json")) {
      printJson({ ...result });
    } else {
      process.stdout.write(`Local ACP adapters (settings: ${result.settingsFile}):\n`);
      for (const adapter of result.adapters) {
        const status = adapter.found
          ? `${adapter.binaryPath}${adapter.alreadyConfigured ? ` (configured: ${adapter.configuredInstanceIds.join(", ")})` : ""}`
          : `not found (expected ${adapter.expectedBinaries.join(" or ")})`;
        process.stdout.write(`  - ${adapter.displayName} [${adapter.kind}]: ${status}\n`);
        if (adapter.found) {
          process.stdout.write(`      Add: ${adapter.suggestedCommand}\n`);
        }
      }
    }
    return;
  }

  if (action === "add-acp-agent") {
    args.assertShape(HOST_ADD_ACP_AGENT_ACCEPTED_FLAGS, 2);
    const rawKind = args.required("kind").trim().toLowerCase();
    if (!hostCli.isKnownAcpAgentKind(rawKind)) {
      throw new UsageError(`--kind must be "hermes" or "openclaw" (got "${rawKind}")`);
    }
    const workspaceId = args.optional("workspace-id");
    if (workspaceId !== undefined) uuid(workspaceId, "--workspace-id");
    const principalId = args.optional("principal-id");
    if (principalId !== undefined) uuid(principalId, "--principal-id");
    const rawWakeMode = args.optional("wake-thread-mode");
    if (rawWakeMode !== undefined && rawWakeMode !== "inbox" && rawWakeMode !== "new_thread") {
      throw new UsageError(`--wake-thread-mode must be "inbox" or "new_thread" (got "${rawWakeMode}")`);
    }
    const engineThreadId = args.optional("engine-thread-id");
    const dryRun = args.has("dry-run");
    const wantsBind =
      Boolean(workspaceId && principalId) &&
      (Boolean(engineThreadId) || rawWakeMode === "new_thread");
    const client = wantsBind && !dryRun ? await openCloudClient() : undefined;

    const settingsFile = args.optional("settings-file");
    const offlinePolicy = hostCli.resolveOfflineHostProviderUpdatePolicy({
      stateDir,
      settingsFile,
    });
    const result = await hostCli.addLocalAcpAgent({
      kind: rawKind,
      name: args.optional("name"),
      providerId: args.optional("provider-id"),
      binaryPath: args.optional("binary"),
      anchorRoot: args.optional("anchor-root"),
      settingsFile,
      projectId: args.optional("project-id"),
      stateDir,
      ownerSocketPath: args.optional("owner-socket"),
      workspaceId,
      principalId,
      engineEnvId: args.optional("engine-env-id"),
      engineThreadId,
      wakeThreadMode: rawWakeMode,
      client,
      dryRun,
      ...(offlinePolicy.hostProfile ? { hostProfile: offlinePolicy.hostProfile } : {}),
      enableProviderUpdateChecks: offlinePolicy.enableProviderUpdateChecks,
    });
    if (args.has("json")) {
      printJson({ ...result });
    } else {
      process.stdout.write(
        `${result.dryRun ? "[dry-run] Would configure" : "Configured"} ${result.displayName} (${result.providerId})\n` +
          `  Binary:        ${result.binaryPath}\n` +
          `  Anchor root:   ${result.anchorRoot} (0700 isolated)\n` +
          `  Project ID:    ${result.projectId} (mcpServers: {})\n` +
          `  Inbound policy: owner_only (mandatory)\n` +
          `  Settings file: ${result.settingsFile}\n` +
          `  Broker policy: ${result.policyPath}\n`,
      );
      if (result.binding) {
        const cloudBinding = result.binding.binding;
        const bindingId = cloudBinding?.binding_id ?? result.binding.local_binding.binding_id;
        const bindingEpoch = cloudBinding?.binding_epoch ?? result.binding.local_binding.binding_epoch;
        process.stdout.write(`  Bound seat:    ${bindingId} (epoch ${bindingEpoch})\n`);
      } else if (result.nextSteps.length > 0) {
        process.stdout.write(`  Next:\n    ${result.nextSteps.join("\n    ")}\n`);
      }
    }
    return;
  }

  if (action === "jwks-sync") {
    args.assertShape(HOST_JWKS_SYNC_ACCEPTED_FLAGS, 2);
    const outPath = args.required("out");
    let apiUrl = args.optional("url") ?? process.env.SWARM_CLOUD_URL;
    let anonKey = args.optional("anon-key") ?? process.env.SWARM_CLOUD_ANON_KEY;
    if (!apiUrl) {
      const resolvedTarget = await target(args);
      apiUrl = resolvedTarget.url;
      anonKey = anonKey ?? resolvedTarget.anonKey;
    }
    const result = await hostCli.syncHostJwksFile({
      apiUrl,
      anonKey,
      outPath,
    });
    if (args.has("json")) {
      printJson({ ...result });
    } else {
      process.stdout.write(`Synced ${result.key_count} relay JWKS key(s) to ${result.out_path}\n`);
    }
    return;
  }

  if (action === "run") {
    args.assertShape(HOST_RUN_ACCEPTED_FLAGS, 2);
    const role = args.optional("role") ?? "all";
    if (role !== "all" && role !== "broker" && role !== "bridge" && role !== "launcher") {
      throw new UsageError(`--role must be one of all, broker, bridge, or launcher (got ${String(role)})`);
    }
    const hardened = args.has("hardened");
    const rawBrokerUid = args.optional("broker-uid");
    const rawBrokerGid = args.optional("broker-gid");
    const rawBridgeUid = args.optional("bridge-uid");
    const rawBridgeGid = args.optional("bridge-gid");
    const rawOwnerUid = args.optional("owner-uid");
    const brokerUid = rawBrokerUid !== undefined ? parseNonNegativeUidFlag(rawBrokerUid, "broker-uid") : undefined;
    const brokerGid = rawBrokerGid !== undefined ? parseNonNegativeUidFlag(rawBrokerGid, "broker-gid") : undefined;
    const bridgeUid = rawBridgeUid !== undefined ? parseNonNegativeUidFlag(rawBridgeUid, "bridge-uid") : undefined;
    const bridgeGid = rawBridgeGid !== undefined ? parseNonNegativeUidFlag(rawBridgeGid, "bridge-gid") : undefined;
    const ownerUid = rawOwnerUid !== undefined ? parseNonNegativeUidFlag(rawOwnerUid, "owner-uid") : undefined;

    if (role === "bridge") {
      const forbiddenBridgeFlags = [
        "state-dir",
        "owner-socket",
        "engine-url",
        "engine-token-file",
        "engine-bin",
        "engine-dir",
        "engine-home",
        "owner-attach",
        "jwks-file",
        "pf-preflight-stamp",
        "broker-gid",
        "bridge-gid",
      ] as const;
      for (const flag of forbiddenBridgeFlags) {
        if (args.has(flag)) {
          throw new UsageError(
            `--${flag} is forbidden for --role bridge; the untrusted Bridge process must never receive Broker state or Engine credentials`,
          );
        }
      }
      const bridgeSocketPath = args.required("bridge-socket");
      const relayUrl = args.required("relay-url");
      let apiUrl = args.optional("url") ?? process.env.SWARM_CLOUD_URL;
      let anonKey = args.optional("anon-key") ?? process.env.SWARM_CLOUD_ANON_KEY;
      if (!apiUrl) {
        if (hardened) {
          throw new UsageError("--url <api-url> is required for --role bridge --hardened");
        }
        const resolvedTarget = await target(args);
        apiUrl = resolvedTarget.url;
        anonKey = anonKey ?? resolvedTarget.anonKey;
      }
      await hostCli.runHostBridgeForeground({
        bridgeSocketPath,
        apiUrl,
        anonKey,
        relayUrl,
        hardened,
        ...(bridgeUid !== undefined ? { expectedBridgeUid: bridgeUid } : {}),
        ...(brokerUid !== undefined ? { forbiddenBrokerUid: brokerUid } : {}),
        ...(ownerUid !== undefined ? { forbiddenOwnerUid: ownerUid } : {}),
        bridgeStatusPath: args.optional("bridge-status-file"),
        wakeSeatsFile: args.optional("wake-seats-file"),
        wakeStateDir: args.optional("wake-state-dir"),
        json: args.has("json"),
      });
      return;
    }

    if (role === "launcher") {
      // Never read Broker's 0700 host_enrollment.json from the root launcher process;
      // require explicit CLI configuration so UID-ownership checks never fail on 3-UID hosts.
      if (!hardened) {
        throw new UsageError("--role launcher requires --hardened with distinct --broker-uid, --bridge-uid, and --owner-uid");
      }
      if (args.has("engine-dir") || args.has("owner-attach")) {
        throw new UsageError("--engine-dir and --owner-attach are forbidden with --role launcher --hardened");
      }
      if (brokerUid === undefined || bridgeUid === undefined || ownerUid === undefined) {
        throw new UsageError("--role launcher --hardened requires --broker-uid, --bridge-uid, and --owner-uid");
      }
      const launcherStateDir = hostCli.resolveHostStatePaths(args.required("state-dir")).stateDir;
      const launcherApiUrl = args.optional("url") ?? process.env.SWARM_CLOUD_URL;
      if (!launcherApiUrl) {
        throw new UsageError("--url <api-url> is required for --role launcher --hardened");
      }
      const launcherAnonKey = args.optional("anon-key") ?? process.env.SWARM_CLOUD_ANON_KEY;
      const launcherRelayUrl = args.required("relay-url");
      const launcherEngineUrl = args.required("engine-url");
      const launcherEngineTokenFile = args.required("engine-token-file");
      const launcherJwksFile = args.required("jwks-file");
      await hostCli.runHardenedLauncherForeground({
        stateDir: launcherStateDir,
        bridgeSocketPath: args.required("bridge-socket"),
        ownerSocketPath: args.required("owner-socket"),
        bridgeStatusPath: args.optional("bridge-status-file"),
        wakeSeatsFile: args.optional("wake-seats-file"),
        wakeStateDir: args.optional("wake-state-dir"),
        apiUrl: launcherApiUrl,
        anonKey: launcherAnonKey,
        relayUrl: launcherRelayUrl,
        engineUrl: launcherEngineUrl,
        engineTokenFile: launcherEngineTokenFile,
        engineBin: args.optional("engine-bin"),
        engineHome: args.optional("engine-home"),
        jwksFile: launcherJwksFile,
        pfPreflightStampPath: args.optional("pf-preflight-stamp"),
        brokerUid,
        ...(brokerGid !== undefined ? { brokerGid } : {}),
        bridgeUid,
        ...(bridgeGid !== undefined ? { bridgeGid } : {}),
        ownerUid,
        json: args.has("json"),
      });
      return;
    }

    const paths = hostCli.resolveHostStatePaths(stateDir);
    const enrollment = hostCli.readHostEnrollmentFile(paths);
    const explicitUrl = args.optional("url") ?? process.env.SWARM_CLOUD_URL ?? enrollment?.cloud_url;
    let apiUrl = explicitUrl;
    let anonKey = args.optional("anon-key") ?? process.env.SWARM_CLOUD_ANON_KEY;
    if (!apiUrl) {
      const resolvedTarget = await target(args);
      apiUrl = resolvedTarget.url;
      anonKey = anonKey ?? resolvedTarget.anonKey;
    } else if (!anonKey && !hardened) {
      try {
        const resolvedTarget = await target(args);
        if (resolvedTarget.url.replace(/\/+$/, "") === apiUrl.replace(/\/+$/, "")) {
          anonKey = resolvedTarget.anonKey;
        }
      } catch {
        // Public relay-auth endpoints can proceed without a local target file when explicit --url is set.
      }
    }
    const relayUrl = args.optional("relay-url") ?? enrollment?.relay_url ?? undefined;
    const engineDir = args.optional("engine-dir");
    const enableLocalOwnerAttach = args.has("owner-attach");
    if (hardened && (engineDir || enableLocalOwnerAttach)) {
      throw new UsageError("--engine-dir and --owner-attach are forbidden with --hardened");
    }
    const engineUrl = engineDir ? args.optional("engine-url") : args.required("engine-url");
    const engineTokenFile = engineDir ? args.optional("engine-token-file") : args.required("engine-token-file");

    if (role === "broker") {
      if (args.has("wake-seats-file") || args.has("wake-state-dir")) {
        throw new UsageError(
          "--wake-seats-file and --wake-state-dir are forbidden for --role broker; the Wake Router runs strictly in the isolated Bridge process",
        );
      }
      await hostCli.runHostBrokerForeground({
        stateDir,
        apiUrl,
        anonKey,
        relayUrl,
        ...(engineUrl ? { engineUrl } : {}),
        ...(engineDir ? { engineDir } : {}),
        ...(engineTokenFile ? { engineTokenFile } : {}),
        ...(enableLocalOwnerAttach ? { enableLocalOwnerAttach: true } : {}),
        engineBin: args.optional("engine-bin"),
        engineHome: args.optional("engine-home"),
        jwksFile: args.optional("jwks-file"),
        hardened,
        ...(brokerUid !== undefined ? { expectedBrokerUid: brokerUid } : {}),
        ...(bridgeUid !== undefined ? { expectedBridgeUid: bridgeUid } : {}),
        ...(ownerUid !== undefined ? { expectedOwnerUid: ownerUid } : {}),
        bridgeSocketPath: args.optional("bridge-socket"),
        ownerSocketPath: args.optional("owner-socket"),
        json: args.has("json"),
      });
      return;
    }

    if (!relayUrl) {
      throw new UsageError("--relay-url <wss://.../relay/v1> is required (or enroll with --relay-url)");
    }

    await hostCli.runHostForeground({
      stateDir,
      apiUrl,
      anonKey,
      relayUrl,
      ...(engineUrl ? { engineUrl } : {}),
      ...(engineDir ? { engineDir } : {}),
      ...(engineTokenFile ? { engineTokenFile } : {}),
      ...(enableLocalOwnerAttach ? { enableLocalOwnerAttach: true } : {}),
      engineBin: args.optional("engine-bin"),
      engineHome: args.optional("engine-home"),
      jwksFile: args.optional("jwks-file"),
      wakeSeatsFile: args.optional("wake-seats-file"),
      wakeStateDir: args.optional("wake-state-dir"),
      hardened,
      ...(bridgeUid !== undefined ? { expectedBridgeUid: bridgeUid } : {}),
      ...(ownerUid !== undefined ? { expectedOwnerUid: ownerUid } : {}),
      json: args.has("json"),
    });
    return;
  }

  if (action === "daemon") {
    args.assertShape(HOST_DAEMON_ACCEPTED_FLAGS, 3);
    const subaction = args.positionals[2];
    const daemonBaseOpts = {
      ...(stateDir ? { stateDir } : {}),
      desktop: args.has("desktop"),
      label: args.optional("label"),
    };
    if (subaction === "install") {
      const result = hostCli.installHostLaunchAgent({
        ...daemonBaseOpts,
        engineDir: args.optional("engine-dir"),
        apiUrl: args.optional("url") ?? process.env.SWARM_CLOUD_URL,
        anonKey: args.optional("anon-key") ?? process.env.SWARM_CLOUD_ANON_KEY,
        relayUrl: args.optional("relay-url"),
        nodeExecPath: args.optional("node-bin"),
        cliEntryPath: args.optional("cswarm-bin"),
        load: !args.has("no-load"),
      });
      if (args.has("json")) {
        printJson({ ...result });
      } else {
        process.stdout.write(
          `Installed per-user LaunchAgent ${result.label}\n` +
            `  Plist: ${result.plistPath}\n` +
            `  State dir: ${result.stateDir}\n` +
            `  Engine dir: ${result.engineDir} (${result.enginePinnedCommit})\n` +
            `  Loaded: ${result.loaded ? "yes" : "no (--no-load)"}\n`,
        );
      }
      return;
    }
    if (subaction === "uninstall") {
      const result = hostCli.uninstallHostLaunchAgent(daemonBaseOpts);
      if (args.has("json")) {
        printJson({ ...result });
      } else {
        process.stdout.write(`Uninstalled per-user LaunchAgent ${result.label} (${result.plistPath})\n`);
      }
      return;
    }
    if (subaction === "start" || subaction === "stop" || subaction === "restart") {
      const result = hostCli.controlHostLaunchAgent(subaction, daemonBaseOpts);
      if (args.has("json")) {
        printJson({ ...result });
      } else {
        process.stdout.write(`LaunchAgent ${result.label}: ${result.action} (${result.domainTarget})\n`);
      }
      return;
    }
    if (subaction === "status") {
      const result = await hostCli.inspectHostLaunchAgentStatus(daemonBaseOpts);
      if (args.has("json")) {
        printJson({ ...result });
      } else {
        process.stdout.write(
          `LaunchAgent ${result.label}\n` +
            `  Installed: ${result.installed ? "yes" : "no"} (${result.plistPath})\n` +
            `  Loaded: ${result.launchdLoaded ? "yes" : "no"}${result.launchdPid ? ` (pid ${result.launchdPid})` : ""}\n` +
            `  Owner attach: ${result.ownerAttachReady ? "ready" : "not ready"}${result.ownerAttachPid ? ` (pid ${result.ownerAttachPid})` : ""}\n` +
            `  Broker reachable: ${result.brokerReachable ? "yes" : "no"}\n`,
        );
      }
      return;
    }
    throw new UsageError("host daemon requires install, uninstall, start, stop, restart, or status");
  }

  if (action === "status") {
    args.assertShape(HOST_STATUS_ACCEPTED_FLAGS, 2);
    const report = await hostCli.inspectHostStatus({
      stateDir,
      ownerSocketPath: args.optional("owner-socket"),
      bridgeStatusPath: args.optional("bridge-status-file"),
      engineUrl: args.optional("engine-url"),
      engineTokenFile: args.optional("engine-token-file"),
    });
    if (args.has("json")) {
      printJson({ ...report });
    } else {
      process.stdout.write(`${hostCli.formatHostStatusText(report)}\n`);
    }
    return;
  }

  throw new UsageError("host requires enroll, pair, keys, bind, move, unbind, mcp-attach, jwks-sync, run, daemon, or status");
}

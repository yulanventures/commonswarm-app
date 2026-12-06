/**
 * Development-only interactive preview fixture for local iOS Simulator / Android Emulator
 * verification. Strictly gated behind `__DEV__` AND explicit `EXPO_PUBLIC_MOBILE_PREVIEW_FIXTURE=1`,
 * and unconditionally disabled when `NODE_ENV === "production"` or `!isDev`.
 *
 * Pure JS/TS: zero `node:*`, zero `Buffer`, zero real credentials or network calls.
 */
import type {
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  GoTrueAuthPort,
  PinnedAccountContext,
  ShellSessionTokens,
  SubscriptionHandle,
  TransportCommandRequest,
  TransportReadRequest,
} from "../../../../packages/contracts/src/index.ts";
import {
  resolveControlKeyScope,
  type HostDeviceDescriptor,
  type HostDeviceShellStore,
  type HostDeviceShellStoreState,
  type HostScheduledTask,
  type HostScheduledTaskUpsertInput,
} from "../../../../packages/session-client/src/index.ts";
import { MOBILE_KEYCHAIN_ACCESSIBILITY } from "../constants.ts";
import { MobileHost } from "../mobile-host.ts";
import type { MobileWebBrowserPort } from "../mobile-auth.ts";
import type { MobileSecureStoreOptions, MobileSecureStorePort } from "../secure-storage.ts";

export function shouldEnablePreviewFixture(
  isDev: boolean,
  env: Readonly<Record<string, string | undefined>> | null | undefined,
): boolean {
  if (!isDev) return false;
  if (!env) return false;
  if (env.NODE_ENV === "production") return false;
  return env.EXPO_PUBLIC_MOBILE_PREVIEW_FIXTURE === "1";
}

function encodePreviewJwt(payload: Record<string, unknown>): string {
  const toBase64Url = (input: string): string => {
    const bytes = new TextEncoder().encode(input);
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i]!;
      const b = bytes[i + 1] ?? 0;
      const c = bytes[i + 2] ?? 0;
      out += chars[a >> 2];
      out += chars[((a & 3) << 4) | (b >> 4)];
      out += i + 1 < bytes.length ? chars[((b & 15) << 2) | (c >> 6)] : "=";
      out += i + 2 < bytes.length ? chars[c & 63] : "=";
    }
    return out.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  };
  return `${toBase64Url(JSON.stringify({ alg: "HS256", typ: "JWT" }))}.${toBase64Url(JSON.stringify(payload))}.preview`;
}

const PREVIEW_OWNER_ID = "00000000-0000-4000-8000-0000000000a1";
const PREVIEW_MAYA_ID = "60000000-0000-4000-8000-000000000002";
const PREVIEW_AGENT_LEAD_ID = "50000000-0000-4000-8000-000000000001";
const PREVIEW_AGENT_OPS_ID = "50000000-0000-4000-8000-000000000002";

const PREVIEW_WS_CORE = "10000000-0000-4000-8000-000000000001";
const PREVIEW_WS_OPS = "10000000-0000-4000-8000-000000000002";

const CH_GENERAL = "20000000-0000-4000-8000-000000000001";
const CH_MOBILE = "20000000-0000-4000-8000-000000000002";
const CH_RELEASES = "20000000-0000-4000-8000-000000000003";
const CH_DESIGN = "20000000-0000-4000-8000-000000000004";

const DM_LEAD = "30000000-0000-4000-8000-000000000001";
const DM_OPS = "30000000-0000-4000-8000-000000000002";
const DM_MAYA = "30000000-0000-4000-8000-000000000003";

const FILE_BRAIN_ARCH = "40000000-0000-4000-8000-000000000001";
const FILE_BRAIN_RELEASE = "40000000-0000-4000-8000-000000000002";
const FILE_BRAIN_PAIRING = "40000000-0000-4000-8000-000000000003";
const FILE_NOTES = "40000000-0000-4000-8000-000000000004";
const FILE_DIAGRAM = "40000000-0000-4000-8000-000000000005";
const FILE_SHOT = "40000000-0000-4000-8000-000000000006";

const BRAIN_BODIES: Readonly<Record<string, string>> = {
  [FILE_BRAIN_ARCH]: [
    "# Mobile Shell Architecture",
    "",
    "CommonSwarm Mobile runs on Expo 58 and React Native 0.88 with shared workspace state from `WorkspaceController`.",
    "",
    "## Navigation",
    "- Phone uses a five-tab bar with native stacks and translucent blur.",
    "- iPad expands into a split workspace with a persistent left sidebar.",
    "",
    "> Credentials stay inside OS Keychain and Android Keystore via `AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`.",
    "",
    "See release-checklist and host-pairing for shipping and control key setup.",
    "",
    "```bash",
    "pnpm --dir shell --filter @commonswarm/shell-mobile run typecheck",
    "```",
  ].join("\n"),
  [FILE_BRAIN_RELEASE]: [
    "# Release Checklist",
    "",
    "1. Run trademark hygiene and OSS export stage verification.",
    "2. Verify signed-out OAuth and fail-closed keystore recovery.",
    "3. Confirm iPhone and iPad simulator captures across every surface.",
    "",
    "Related: mobile-shell",
  ].join("\n"),
  [FILE_BRAIN_PAIRING]: [
    "# Host Pairing Guide",
    "",
    "Enroll a non-extractable P-256 control key in Hardware Keychain, then pin each host using its SAS fingerprint.",
    "",
    "```bash",
    "cswarm host status",
    "```",
    "",
    "Related: mobile-shell",
  ].join("\n"),
  [FILE_NOTES]: [
    "CommonSwarm Mobile Slice 1 Notes",
    "- Native tabs, native stacks, iPad split layout",
    "- Alloy dark and light design tokens",
    "- Interactive Channels, Threads, Messages, Waiting, Brain, Files, Roster",
  ].join("\n"),
};

function createPreviewSecureStore(): MobileSecureStorePort {
  const store = new Map<string, string>();
  return {
    isAvailable: () => true,
    isAvailableAsync: async () => true,
    getItem(key: string, opts: MobileSecureStoreOptions): string | null {
      if (opts.keychainAccessible !== MOBILE_KEYCHAIN_ACCESSIBILITY) {
        throw new Error("Invalid accessibility level");
      }
      return store.get(key) ?? null;
    },
    setItem(key: string, value: string, opts: MobileSecureStoreOptions): void {
      if (opts.keychainAccessible !== MOBILE_KEYCHAIN_ACCESSIBILITY) {
        throw new Error("Invalid accessibility level");
      }
      store.set(key, value);
    },
    deleteItem(key: string): void {
      store.delete(key);
    },
  };
}

class PreviewTransport implements EnvironmentTransportPort {
  private seq = 100;
  private readonly channels: Array<Record<string, unknown>> = [
    { conversation_id: CH_GENERAL, kind: "general", slug: "general", joined: true, unread_count: 0 },
    { conversation_id: CH_MOBILE, kind: "public_channel", slug: "mobile-shell", joined: true, unread_count: 2 },
    { conversation_id: CH_RELEASES, kind: "public_channel", slug: "releases", joined: true, unread_count: 0 },
    { conversation_id: CH_DESIGN, kind: "private_channel", slug: "design-review", joined: true, unread_count: 1 },
  ];

  private readonly dms: Array<Record<string, unknown>> = [
    {
      conversation_id: DM_LEAD,
      kind: "dm",
      unread_count: 1,
      last_message_at: new Date(Date.now() - 4 * 60_000).toISOString(),
      members: [
        { kind: "user", id: PREVIEW_OWNER_ID, name: "The Owner" },
        { kind: "agent", id: PREVIEW_AGENT_LEAD_ID, name: "Swarm Lead" },
      ],
    },
    {
      conversation_id: DM_OPS,
      kind: "dm",
      unread_count: 0,
      last_message_at: new Date(Date.now() - 32 * 60_000).toISOString(),
      members: [
        { kind: "user", id: PREVIEW_OWNER_ID, name: "The Owner" },
        { kind: "agent", id: PREVIEW_AGENT_OPS_ID, name: "Ops Runner" },
      ],
    },
    {
      conversation_id: DM_MAYA,
      kind: "dm",
      unread_count: 0,
      last_message_at: new Date(Date.now() - 2 * 3600_000).toISOString(),
      members: [
        { kind: "user", id: PREVIEW_OWNER_ID, name: "The Owner" },
        { kind: "user", id: PREVIEW_MAYA_ID, name: "Maya Chen" },
      ],
    },
  ];

  private readonly signalsByConversation: Record<string, Array<Record<string, unknown>>> = {
    [CH_GENERAL]: [
      {
        id: "70000000-0000-4000-8000-000000000001",
        from: PREVIEW_AGENT_LEAD_ID,
        from_kind: "agent",
        signal_kind: "note",
        body: "Mobile Slice 1 native shell is ready for simulator review. Reference mobile-shell for navigation and token details.",
        created_at: new Date(Date.now() - 18 * 60_000).toISOString(),
        reactions: [
          {
            emoji: "\u2705",
            count: 2,
            actors: [
              { kind: "user", id: PREVIEW_OWNER_ID },
              { kind: "user", id: PREVIEW_MAYA_ID },
            ],
          },
        ],
      },
      {
        id: "70000000-0000-4000-8000-000000000002",
        from: PREVIEW_MAYA_ID,
        from_kind: "user",
        signal_kind: "note",
        thread_root_id: "70000000-0000-4000-8000-000000000001",
        body: "Alloy dark surfaces and hairline spacing feel super crisp on iPhone 17 Pro.",
        created_at: new Date(Date.now() - 14 * 60_000).toISOString(),
      },
      {
        id: "70000000-0000-4000-8000-000000000003",
        from: PREVIEW_AGENT_OPS_ID,
        from_kind: "agent",
        signal_kind: "note",
        thread_root_id: "70000000-0000-4000-8000-000000000001",
        body: "All 22 security tests and trademark hygiene checks passed with zero violations.",
        created_at: new Date(Date.now() - 9 * 60_000).toISOString(),
      },
      {
        id: "70000000-0000-4000-8000-000000000004",
        from: PREVIEW_MAYA_ID,
        from_kind: "user",
        signal_kind: "note",
        body: "Updated release-checklist with TestFlight prebuild steps.",
        created_at: new Date(Date.now() - 4 * 60_000).toISOString(),
      },
    ],
    [CH_MOBILE]: [
      {
        id: "70000000-0000-4000-8000-000000000010",
        from: PREVIEW_AGENT_LEAD_ID,
        from_kind: "agent",
        signal_kind: "note",
        body: "LegendList, native stacks, SF Symbols, and Reanimated swipe actions are wired directly to WorkspaceController.",
        created_at: new Date(Date.now() - 7 * 60_000).toISOString(),
      },
      {
        id: "70000000-0000-4000-8000-000000000011",
        from: PREVIEW_OWNER_ID,
        from_kind: "user",
        signal_kind: "note",
        thread_root_id: "70000000-0000-4000-8000-000000000010",
        body: "Confirmed swipe-to-reply and Brain link taps open cleanly.",
        created_at: new Date(Date.now() - 3 * 60_000).toISOString(),
      },
    ],
    [CH_RELEASES]: [
      {
        id: "70000000-0000-4000-8000-000000000020",
        from: PREVIEW_AGENT_OPS_ID,
        from_kind: "agent",
        signal_kind: "note",
        body: "Desktop v0.3.7 is live on commonswarm.com/download and /app.",
        created_at: new Date(Date.now() - 45 * 60_000).toISOString(),
      },
    ],
    [DM_LEAD]: [
      {
        id: "70000000-0000-4000-8000-000000000030",
        from: PREVIEW_AGENT_LEAD_ID,
        from_kind: "agent",
        signal_kind: "note",
        body: "Ready for Slice 2 agent thread and native composer once Slice 1 lands.",
        created_at: new Date(Date.now() - 4 * 60_000).toISOString(),
      },
    ],
    [DM_MAYA]: [
      {
        id: "70000000-0000-4000-8000-000000000040",
        from: PREVIEW_MAYA_ID,
        from_kind: "user",
        signal_kind: "note",
        body: "Can you check the Files untrusted-content notice on iOS?",
        created_at: new Date(Date.now() - 90 * 60_000).toISOString(),
      },
    ],
  };

  private waitingAsks: Array<Record<string, unknown>> = [
    {
      signal_id: "80000000-0000-4000-8000-000000000001",
      from: { kind: "agent", id: PREVIEW_AGENT_LEAD_ID, name: "Swarm Lead" },
      body: "Ship Slice 1 to internal TestFlight after security review PASS?",
      created_at: new Date(Date.now() - 12 * 60_000).toISOString(),
      until: new Date(Date.now() + 24 * 3600_000).toISOString(),
      conversation_id: CH_MOBILE,
      conversation_kind: "public_channel",
      reraised: null,
    },
  ];

  private todos: Array<Record<string, unknown>> = [
    {
      todo_id: "90000000-0000-4000-8000-000000000001",
      version: 2,
      kind: "approval",
      title: "Approve iOS TestFlight build 0.3.8",
      notes: "All 22 security checks and iPhone simulator captures verified.",
      state: "open",
      origin_placement: "channel",
      origin_channel_id: CH_RELEASES,
      state_at: new Date(Date.now() - 15 * 60_000).toISOString(),
    },
    {
      todo_id: "90000000-0000-4000-8000-000000000002",
      version: 1,
      kind: "task",
      title: "Verify iPad split-view layout",
      notes: "Check sidebar width at 1024pt landscape and 768pt portrait.",
      state: "doing",
      origin_placement: "workspace",
      state_at: new Date(Date.now() - 40 * 60_000).toISOString(),
    },
  ];

  getCapabilities(): EnvironmentCapabilities {
    return {
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    };
  }

  async connect(): Promise<void> {}
  async disconnect(): Promise<void> {}

  async read<T = Record<string, unknown>>(
    _pinned: PinnedAccountContext,
    req: TransportReadRequest,
  ): Promise<T> {
    if (req.resource === "workspaces") {
      return {
        workspaces: [
          { workspace_id: PREVIEW_WS_CORE, name: "CommonSwarm Core", role: "owner", org_id: "org-1" },
          { workspace_id: PREVIEW_WS_OPS, name: "Release Ops", role: "owner", org_id: "org-1" },
        ],
      } as T;
    }

    if (req.resource === "conversations") {
      return {
        conversations: [...this.channels, ...this.dms],
      } as T;
    }

    if (req.resource === "conversation_history") {
      const convId = String(
        (req.payload as Record<string, unknown> | undefined)?.conversation_id ?? CH_GENERAL,
      );
      const rows = this.signalsByConversation[convId] ?? [];
      return {
        messages: rows,
        has_more: false,
      } as T;
    }

    if (req.resource === "signal_reactions") {
      return { reactions: [] } as T;
    }

    if (req.resource === "roster") {
      return {
        agents: [
          {
            principal_id: PREVIEW_AGENT_LEAD_ID,
            name: "Swarm Lead",
            owner_user_id: PREVIEW_OWNER_ID,
            transport: "local",
            model: "gemini-4-neon",
          },
          {
            principal_id: PREVIEW_AGENT_OPS_ID,
            name: "Ops Runner",
            owner_user_id: PREVIEW_OWNER_ID,
            transport: "hosted_mcp",
            model: "gpt-6.2-sol",
          },
        ],
      } as T;
    }

    if (req.resource === "members") {
      return {
        members: [
          { user_id: PREVIEW_OWNER_ID, display_name: "The Owner", role: "owner" },
          { user_id: PREVIEW_MAYA_ID, display_name: "Maya Chen", role: "admin" },
        ],
      } as T;
    }

    if (req.resource === "files") {
      return {
        files: [
          {
            file_id: FILE_BRAIN_ARCH,
            name: "brain--mobile-shell.md",
            content_type: "text/markdown",
            size_bytes: BRAIN_BODIES[FILE_BRAIN_ARCH]!.length,
            current_version: 3,
            uploaded_by_name: "Swarm Lead",
            uploaded_by_kind: "agent",
            committed_at: new Date(Date.now() - 25 * 60_000).toISOString(),
            scope: "workspace",
          },
          {
            file_id: FILE_BRAIN_RELEASE,
            name: "brain--release-checklist.md",
            content_type: "text/markdown",
            size_bytes: BRAIN_BODIES[FILE_BRAIN_RELEASE]!.length,
            current_version: 2,
            uploaded_by_name: "Maya Chen",
            uploaded_by_kind: "user",
            committed_at: new Date(Date.now() - 55 * 60_000).toISOString(),
            scope: "workspace",
          },
          {
            file_id: FILE_BRAIN_PAIRING,
            name: "brain--host-pairing.md",
            content_type: "text/markdown",
            size_bytes: BRAIN_BODIES[FILE_BRAIN_PAIRING]!.length,
            current_version: 1,
            uploaded_by_name: "Ops Runner",
            uploaded_by_kind: "agent",
            committed_at: new Date(Date.now() - 3 * 3600_000).toISOString(),
            scope: "workspace",
          },
          {
            file_id: FILE_NOTES,
            name: "release-notes.md",
            content_type: "text/markdown",
            size_bytes: BRAIN_BODIES[FILE_NOTES]!.length,
            current_version: 1,
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            uploaded_by_name: "Swarm Lead",
            uploaded_by_kind: "agent",
            committed_at: new Date(Date.now() - 10 * 60_000).toISOString(),
            scope: "workspace",
          },
          {
            file_id: FILE_DIAGRAM,
            name: "mobile-architecture.svg",
            content_type: "image/svg+xml",
            size_bytes: 18_420,
            current_version: 1,
            sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            uploaded_by_name: "Maya Chen",
            uploaded_by_kind: "user",
            committed_at: new Date(Date.now() - 80 * 60_000).toISOString(),
            scope: "workspace",
          },
          {
            file_id: FILE_SHOT,
            name: "iphone-capture.png",
            content_type: "image/png",
            size_bytes: 214_500,
            current_version: 1,
            sha256: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
            uploaded_by_name: "Ops Runner",
            uploaded_by_kind: "agent",
            committed_at: new Date(Date.now() - 140 * 60_000).toISOString(),
            scope: "workspace",
          },
        ],
      } as T;
    }

    if (req.resource === "decision_queue") {
      return {
        queue: {
          workspace_id: PREVIEW_WS_CORE,
          generated_at: new Date().toISOString(),
          total: this.waitingAsks.length,
          truncated: false,
          asks: this.waitingAsks,
        },
      } as T;
    }

    if (req.resource === "ask_choices") {
      return {
        asks: [
          {
            signalId: "80000000-0000-4000-8000-000000000001",
            multi: false,
            options: [
              { id: "internal", label: "Internal TestFlight" },
              { id: "hold", label: "Hold for Slice 2" },
            ],
            answer: null,
          },
        ],
      } as T;
    }

    if (req.resource === "waiting_todos") {
      const openRows = this.todos
        .filter((t) => t.state === "open" || t.state === "doing")
        .map((t) => ({
          todo_id: t.todo_id,
          version: t.version,
          kind: t.kind,
          title: t.title,
          reason: t.kind === "approval" ? "request" : "assigned",
          agent_id: null,
          state: t.state,
          due_on: null,
          state_at: t.state_at,
          placement: t.origin_placement,
          channel_id: t.origin_channel_id ?? null,
          notes_truncated: false,
        }));
      return {
        queue: {
          workspace_id: PREVIEW_WS_CORE,
          generated_at: new Date().toISOString(),
          total: openRows.length,
          truncated: false,
          todos: openRows,
        },
      } as T;
    }

    if (req.resource === "household" && req.payload?.tool === "todo_list") {
      return { todos: this.todos } as T;
    }

    if (req.resource === "home_overview") {
      return { overview: null } as T;
    }

    return { items: [] } as T;
  }

  async command<T = Record<string, unknown>>(
    _pinned: PinnedAccountContext,
    req: TransportCommandRequest,
  ): Promise<T> {
    this.seq += 1;
    const cmd = req.command;
    if (cmd.kind === "post_signal") {
      const targetConv = String(cmd.conversation_id ?? CH_GENERAL);
      const id = `70000000-0000-4000-8000-${String(this.seq).padStart(12, "0")}`;
      const row: Record<string, unknown> = {
        id,
        from: PREVIEW_OWNER_ID,
        from_kind: "user",
        signal_kind: "note",
        body: String(cmd.body ?? ""),
        created_at: new Date().toISOString(),
        ...(cmd.thread_root_id ? { thread_root_id: cmd.thread_root_id } : {}),
      };
      this.signalsByConversation[targetConv] = [
        ...(this.signalsByConversation[targetConv] ?? []),
        row,
      ];
      if (cmd.in_reply_to) {
        const target = String(cmd.in_reply_to).toLowerCase();
        this.waitingAsks = this.waitingAsks.filter(
          (a) => String(a.signal_id).toLowerCase() !== target,
        );
      }
      return { signal_id: id, signal: row } as T;
    }

    if (cmd.kind === "answer_choice" || cmd.kind === "answer_ask_choice") {
      const target = String(cmd.signal_id ?? "").toLowerCase();
      this.waitingAsks = this.waitingAsks.filter(
        (a) => String(a.signal_id).toLowerCase() !== target,
      );
      return { status: "committed" } as T;
    }

    if (cmd.kind === "create_channel") {
      const id = `20000000-0000-4000-8000-${String(this.seq).padStart(12, "0")}`;
      const slug = String(cmd.name ?? "new-channel");
      const next = {
        conversation_id: id,
        kind: cmd.is_private ? "private_channel" : "public_channel",
        slug,
        joined: true,
        unread_count: 0,
      };
      this.channels.push(next);
      return { channel: next } as T;
    }

    if (cmd.kind === "household_todo_decide") {
      const todoId = String(cmd.todo_id ?? "");
      let updated: Record<string, unknown> | null = null;
      this.todos = this.todos.map((t) => {
        if (t.todo_id === todoId) {
          updated = { ...t, state: "done", version: Number(t.version) + 1 };
          return updated;
        }
        return t;
      });
      return { status: "committed", value: updated } as T;
    }

    if (cmd.kind === "household_tool") {
      const args = (cmd.arguments ?? {}) as Record<string, unknown>;
      let updated: Record<string, unknown> | null = null;
      if (cmd.tool === "todo_set_state") {
        this.todos = this.todos.map((t) => {
          if (t.todo_id === args.todo_id) {
            updated = { ...t, state: args.state, version: Number(t.version) + 1 };
            return updated;
          }
          return t;
        });
      } else if (cmd.tool === "todo_create") {
        updated = {
          todo_id: `90000000-0000-4000-8000-${String(this.seq).padStart(12, "0")}`,
          version: 1,
          kind: "task",
          title: String(args.title ?? "Task"),
          notes: String(args.notes ?? ""),
          state: "open",
          origin_placement: "workspace",
          state_at: new Date().toISOString(),
        };
        this.todos = [updated, ...this.todos];
      }
      return { status: "committed", value: updated } as T;
    }

    if (cmd.kind === "file_download_url") {
      const fileId = String(cmd.file_id ?? "");
      return {
        download_path: `/storage/v1/object/sign/preview/${encodeURIComponent(fileId)}`,
      } as T;
    }

    return { status: "committed" } as T;
  }

  async downloadStorageBytes(
    _pinned: PinnedAccountContext,
    req: { readonly workspaceId: string; readonly downloadPath: string },
  ): Promise<Blob> {
    const fileId = decodeURIComponent(req.downloadPath.split("/").pop() ?? "");
    const content = BRAIN_BODIES[fileId] ?? "# Preview\n";
    return new Blob([content], { type: "text/markdown" });
  }

  async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
    return { unsubscribe() {} };
  }
}

const PREVIEW_HOST_MAC_ID = "91000000-0000-4000-8000-000000000001";
const PREVIEW_HOST_LINUX_ID = "91000000-0000-4000-8000-000000000002";
const PREVIEW_HOST_MAC_ED25519 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const PREVIEW_HOST_LINUX_ED25519 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const PREVIEW_HOST_X25519 = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const PREVIEW_HOST_SIG = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw==";

function createPreviewHostShellStore(device: HostDeviceDescriptor): HostDeviceShellStore {
  const listeners = new Set<() => void>();
  let seq = 10;
  let schedules: HostScheduledTask[] = [
    {
      id: "sched-nightly-ci",
      title: "Nightly test suite & hygiene audit",
      prompt: "Run unit tests, typechecks, and trademark hygiene check on main.",
      enabled: true,
      schedule: { type: "fixed_time", cadence: "daily", hour: 2, minute: 0 },
      projectId: "proj-commonswarm",
      threadId: "thr-main",
      threadMode: "fresh_session",
      workspaceStrategy: { type: "root" },
      modelSelection: { provider: "codex", model: "gpt-6.2", runtimeMode: "approval-required" },
      runtimeMode: "approval-required",
      interactionMode: "default",
      createdAt: new Date(Date.now() - 10 * 86_400_000).toISOString(),
      updatedAt: new Date(Date.now() - 3600_000).toISOString(),
      nextRunAt: new Date(Date.now() + 6 * 3600_000).toISOString(),
      lastRunAt: new Date(Date.now() - 18 * 3600_000).toISOString(),
      lastRunStatus: "succeeded",
      lastRunError: null,
      runCount: 14,
      blockedByPolicy: null,
      isReadOnlyWebhook: false,
    },
    {
      id: "sched-pr-triage",
      title: "Open PR checks & review triage",
      prompt: "Summarize failing CI checks and unresolved review comments across open PRs.",
      enabled: true,
      schedule: { type: "interval", everyMs: 60 * 60_000 },
      projectId: "proj-commonswarm",
      threadId: null,
      threadMode: "new_thread",
      workspaceStrategy: { type: "root" },
      modelSelection: { provider: "gemini", model: "gemini-4-neon", runtimeMode: "auto-accept-edits" },
      runtimeMode: "auto-accept-edits",
      interactionMode: "default",
      createdAt: new Date(Date.now() - 5 * 86_400_000).toISOString(),
      updatedAt: new Date(Date.now() - 1800_000).toISOString(),
      nextRunAt: new Date(Date.now() + 24 * 60_000).toISOString(),
      lastRunAt: new Date(Date.now() - 36 * 60_000).toISOString(),
      lastRunStatus: "succeeded",
      lastRunError: null,
      runCount: 42,
      blockedByPolicy: null,
      isReadOnlyWebhook: false,
    },
    {
      id: "sched-release-notes",
      title: "Weekly release notes draft",
      prompt: "Draft changelog notes for merged pull requests since the last release tag.",
      enabled: false,
      schedule: { type: "fixed_time", cadence: "weekly", weekdays: [5], hour: 16, minute: 0 },
      projectId: "proj-commonswarm",
      threadId: null,
      threadMode: "new_thread",
      workspaceStrategy: { type: "root" },
      modelSelection: { provider: "codex", model: "gpt-6.2", runtimeMode: "approval-required" },
      runtimeMode: "approval-required",
      interactionMode: "default",
      createdAt: new Date(Date.now() - 21 * 86_400_000).toISOString(),
      updatedAt: new Date(Date.now() - 3 * 86_400_000).toISOString(),
      nextRunAt: null,
      lastRunAt: new Date(Date.now() - 7 * 86_400_000).toISOString(),
      lastRunStatus: "never",
      lastRunError: null,
      runCount: 3,
      blockedByPolicy: null,
      isReadOnlyWebhook: false,
    },
  ];

  const buildSnapshot = (): HostDeviceShellStoreState => ({
    device,
    mode: "live_owner",
    connected: true,
    hostOnline: true,
    lastSeenAt: new Date().toISOString(),
    clockSkewMs: 0,
    shellSequence: seq,
    shellSnapshot: null,
    projects: [
      {
        projectId: "proj-commonswarm",
        title: "commonswarm",
        workspaceRoot: "/workspace/commonswarm",
        defaultBranch: "main",
        defaultModelSelection: { provider: "codex", model: "gpt-6.2", runtimeMode: "approval-required" },
      },
    ],
    threads: [
      {
        threadId: "thr-main",
        projectId: "proj-commonswarm",
        title: "Mobile Slice 3 implementation",
        kind: "worktree",
        runState: "working",
        activeRunId: "run-1",
        branch: "feat/mobile-slice3",
        worktreePath: "/tmp/cs-mobile-slice3",
        parentThreadId: null,
        rootThreadId: "thr-main",
        hasPendingRequest: false,
        pinned: true,
        settled: false,
        createdAt: new Date(Date.now() - 3600_000).toISOString(),
        updatedAt: new Date().toISOString(),
        isInbox: false,
        boundBindingId: null,
        boundPrincipalId: null,
        modelSelection: { provider: "codex", model: "gpt-6.2", runtimeMode: "approval-required" },
      },
      {
        threadId: "thr-review",
        projectId: "proj-commonswarm",
        title: "Release checklist audit",
        kind: "thread",
        runState: "ready",
        activeRunId: null,
        branch: "main",
        worktreePath: null,
        parentThreadId: null,
        rootThreadId: "thr-review",
        hasPendingRequest: false,
        pinned: false,
        settled: false,
        createdAt: new Date(Date.now() - 7200_000).toISOString(),
        updatedAt: new Date(Date.now() - 15 * 60_000).toISOString(),
        isInbox: true,
        boundBindingId: null,
        boundPrincipalId: null,
        modelSelection: { provider: "gemini", model: "gemini-4-neon", runtimeMode: "auto-accept-edits" },
      },
    ],
    schedules: [...schedules],
    schedulesTimeZone: "America/Chicago",
    schedulesLoaded: true,
    activeThreadId: "thr-main",
    activeThreadSeq: seq,
    activeThreadProjection: null,
    activeRunId: null,
    runState: "ready",
    modelSelection: { provider: "codex", model: "gpt-6.2", runtimeMode: "approval-required" },
    items: [],
    toolActivities: [],
    diffHunks: [],
    pendingApprovals: [],
    pendingUserInputs: [],
    pendingSecrets: [],
    queuedTurns: [],
    offlineQueue: [],
    subagents: [],
    linkedPrs: [],
    hasMoreOnHost: false,
    lastError: null,
  });

  let snapshot = buildSnapshot();
  const emit = () => {
    seq += 1;
    snapshot = buildSnapshot();
    for (const l of listeners) l();
  };

  const fakeAck = {
    commandId: "preview-cmd",
    ok: true,
    result: { serverTime: new Date().toISOString() },
  };

  return {
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    getSnapshot: () => snapshot,
    getRelayClient: () => ({ getState: () => "connected" }),
    connect: async () => snapshot,
    destroy: () => {
      listeners.clear();
    },
    refreshSchedules: async () => {
      emit();
      return schedules;
    },
    toggleSchedule: async (id: string, enabled: boolean) => {
      schedules = schedules.map((s) =>
        s.id === id
          ? {
              ...s,
              enabled,
              nextRunAt: enabled ? new Date(Date.now() + 3600_000).toISOString() : null,
            }
          : s,
      );
      emit();
      return fakeAck;
    },
    runScheduleNow: async (id: string) => {
      schedules = schedules.map((s) =>
        s.id === id
          ? {
              ...s,
              lastRunAt: new Date().toISOString(),
              lastRunStatus: "running",
              runCount: s.runCount + 1,
            }
          : s,
      );
      emit();
      return fakeAck;
    },
    deleteSchedule: async (id: string) => {
      schedules = schedules.filter((s) => s.id !== id);
      emit();
      return fakeAck;
    },
    upsertSchedule: async (input: HostScheduledTaskUpsertInput) => {
      const nowIso = new Date().toISOString();
      if (input.id) {
        schedules = schedules.map((s) =>
          s.id === input.id
            ? { ...s, title: input.title, prompt: input.prompt, schedule: input.schedule, updatedAt: nowIso }
            : s,
        );
      } else {
        schedules = [
          {
            id: `sched-${seq + 1}`,
            title: input.title,
            prompt: input.prompt,
            enabled: input.enabled,
            schedule: input.schedule,
            projectId: input.projectId,
            threadId: input.threadId ?? null,
            threadMode: input.threadMode ?? "new_thread",
            workspaceStrategy: input.workspaceStrategy,
            modelSelection: {
              ...input.modelSelection,
              runtimeMode: input.runtimeMode ?? "approval-required",
            },
            runtimeMode: input.runtimeMode ?? "approval-required",
            interactionMode: input.interactionMode ?? "default",
            createdAt: nowIso,
            updatedAt: nowIso,
            nextRunAt: new Date(Date.now() + 3600_000).toISOString(),
            lastRunAt: null,
            lastRunStatus: "never",
            lastRunError: null,
            runCount: 0,
            blockedByPolicy: null,
            isReadOnlyWebhook: false,
          },
          ...schedules,
        ];
      }
      emit();
      return fakeAck;
    },
    readOrchestration: async () => ({
      commandId: "preview-probe",
      ack: fakeAck,
    }),
  } as unknown as HostDeviceShellStore;
}

export async function createPreviewMobileHost(): Promise<MobileHost> {
  const apiUrl = "https://api.commonswarm.com";
  const anonKey = encodePreviewJwt({ role: "anon", ref: "commonswarm-preview" });
  const accessToken = encodePreviewJwt({ sub: PREVIEW_OWNER_ID, session_id: "preview-session" });

  const nowMs = Date.now();
  const previewDeviceRows = [
    {
      device_id: PREVIEW_HOST_MAC_ID,
      device_generation: 1,
      owner_user_id: PREVIEW_OWNER_ID,
      label: "Mac mini Studio",
      identity_pubkey_ed25519: PREVIEW_HOST_MAC_ED25519,
      secret_box_pubkey_x25519: PREVIEW_HOST_X25519,
      secret_box_pubkey_sig: PREVIEW_HOST_SIG,
      control_key_epoch: 1,
      last_seen_at: new Date(nowMs - 25_000).toISOString(),
      capabilities: {
        providers: ["codex", "gemini", "antigravity"],
        providerUsage: [
          {
            driver: "codex",
            instanceId: "codex",
            installed: true,
            enabled: true,
            version: "0.42.1",
            latestVersion: "0.42.1",
            advisory: "current",
            updateStatus: null,
            meterStatus: null,
            windows: [
              {
                kind: "session",
                usedPercent: 28,
                resetsAt: new Date(nowMs + 3 * 3600_000 + 15 * 60_000).toISOString(),
              },
              {
                kind: "weekly",
                usedPercent: 64,
                resetsAt: new Date(nowMs + 4 * 86_400_000 + 5 * 3600_000).toISOString(),
              },
            ],
          },
          {
            driver: "antigravity",
            instanceId: "antigravity",
            installed: true,
            enabled: true,
            version: "1.5.15",
            latestVersion: "1.5.16",
            advisory: "behind_latest",
            updateStatus: null,
            meterStatus: null,
            windows: [
              {
                kind: "session",
                usedPercent: 18,
                resetsAt: new Date(nowMs + 4 * 3600_000 + 40 * 60_000).toISOString(),
              },
            ],
          },
          {
            driver: "gemini",
            instanceId: "gemini",
            installed: true,
            enabled: true,
            version: "2.1.0",
            latestVersion: "2.1.0",
            advisory: "current",
            updateStatus: null,
            meterStatus: "access_required",
            windows: [],
          },
        ],
      },
    },
    {
      device_id: PREVIEW_HOST_LINUX_ID,
      device_generation: 1,
      owner_user_id: PREVIEW_OWNER_ID,
      label: "Linux Build Box",
      identity_pubkey_ed25519: PREVIEW_HOST_LINUX_ED25519,
      secret_box_pubkey_x25519: PREVIEW_HOST_X25519,
      secret_box_pubkey_sig: PREVIEW_HOST_SIG,
      control_key_epoch: 1,
      last_seen_at: new Date(nowMs - 45 * 60_000).toISOString(),
      capabilities: {
        providers: ["codex"],
      },
    },
  ];

  // Pure in-memory fetch stub for preview host directory (zero network traffic).
  const previewAgentDmFetch = (async (input: Parameters<typeof globalThis.fetch>[0]) => {
    const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (urlStr.includes("/rest/v1/rpc/my_host_devices")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ devices: previewDeviceRows }),
        text: async () => JSON.stringify({ devices: previewDeviceRows }),
      } as unknown as Response;
    }
    if (urlStr.includes("/rest/v1/rpc/my_agent_thread_bindings")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ bindings: [] }),
        text: async () => JSON.stringify({ bindings: [] }),
      } as unknown as Response;
    }
    return {
      ok: true,
      status: 200,
      json: async () => ({}),
      text: async () => "{}",
    } as unknown as Response;
  }) as typeof globalThis.fetch;

  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", apiUrl);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("code_challenge_method", "S256");
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode(): Promise<ShellSessionTokens> {
      return {
        accessToken,
        refreshToken: "preview-refresh-token",
        expiresAt: Math.floor(Date.now() / 1000) + 7200,
        user: { id: PREVIEW_OWNER_ID, email: "owner@commonswarm.dev", displayName: "The Owner" },
      };
    },
    async verifyUser() {
      return { id: PREVIEW_OWNER_ID, email: "owner@commonswarm.dev", displayName: "The Owner" };
    },
    async refreshSession() {
      return {
        accessToken,
        refreshToken: "preview-refresh-token",
        expiresAt: Math.floor(Date.now() / 1000) + 7200,
        user: { id: PREVIEW_OWNER_ID, email: "owner@commonswarm.dev", displayName: "The Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };

  const webBrowser: MobileWebBrowserPort = {
    async openAuthSessionAsync(url, redirectUrl) {
      const state = new URL(url).searchParams.get("state") ?? "";
      return {
        type: "success",
        url: `${redirectUrl}?code=preview-code&state=${encodeURIComponent(state)}`,
      };
    },
  };

  const host = new MobileHost({
    config: { apiUrl, anonKey },
    secureStore: createPreviewSecureStore(),
    webBrowser,
    goTrue,
    transport: new PreviewTransport(),
    agentDmFetch: previewAgentDmFetch,
  });

  await host.initialize();
  await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  await host.controller.loadAccountOverview();
  await host.selectWorkspace(PREVIEW_WS_CORE);

  // Pre-pin the preview Mac mini host in the ephemeral in-memory SecureStore (zero OS Keychain writes).
  const scope = resolveControlKeyScope(apiUrl, PREVIEW_OWNER_ID);
  await host.controlKeys.putPinnedHost(scope, {
    deviceId: PREVIEW_HOST_MAC_ID,
    deviceGeneration: 1,
    identityPubEd25519: PREVIEW_HOST_MAC_ED25519,
    identityFingerprintSha256: "a4f921c89e3b0000000000000000000000000000000000000000000000000000",
    identitySasFingerprint: "A4F9-21C8-9E3B",
    pinnedAt: new Date(nowMs - 86_400_000).toISOString(),
  });

  // Wire a pure in-memory preview HostDeviceShellStore for Schedules & Usage Simulator verification.
  const previewShellStores = new Map<string, HostDeviceShellStore>();
  host.agentDms.getHostShellStore = (deviceId: string) =>
    previewShellStores.get(deviceId.toLowerCase()) ?? null;
  host.agentDms.acquireHostShell = (device: HostDeviceDescriptor) => {
    const key = device.deviceId.toLowerCase();
    let existing = previewShellStores.get(key);
    if (!existing) {
      existing = createPreviewHostShellStore(device);
      previewShellStores.set(key, existing);
    }
    return existing;
  };
  host.agentDms.releaseHostShell = () => {};

  return host;
}

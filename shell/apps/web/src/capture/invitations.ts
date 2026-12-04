/**
 * Capture only: the real invitation review over a scripted server.
 *
 * What is mounted is the app's own code path, unchanged: the shared controller, the shared
 * client, and the binding to one account. Only the network is replaced, by a function that
 * answers the way the edge does where that needs no database: it checks the envelope by the
 * edge's rule for this kind, parses the command with the server's parser and decides with the
 * server's decision function. So a capture cannot pass on a request the server would refuse.
 *
 * `?invite=` picks what the server does: `unknown` loses the first join result, `changed`
 * changes the workspace after the review, `slow` takes a second and a half to answer a join,
 * `listfail` fails the list read, `none` has no invitations.
 */
import {
  HOUSEHOLD_JOIN_CONSENT_VERSION,
  HOUSEHOLD_JOIN_DISCLOSURE,
  decideHumanInvite,
  parseHumanInviteCommand,
  type HumanInviteFacts,
} from "../../../../../src/protocol/household-invitations.ts";
import {
  accountInvitationApi,
  createInvitationReviewStore,
  type InvitationReviewHost,
} from "../../../../packages/runtime/src/index.ts";

declare global {
  interface Window {
    /** Every invitation request the app sent, in order: what it was and its request id. */
    __captureInvitationRequests?: Array<{ readonly action: string; readonly id: string; readonly command: unknown }>;
    /** What the scripted server sends as its disclosure and its workspace, for comparing with the screen. */
    __captureInvitationFacts?: { readonly disclosure: string; readonly workspaceId: string; readonly consentVersion: string };
  }
}

const VIEWER = { userId: "u-maya", loginId: "login-maya" };
const INVITATION = "7f3a1c52-9b6e-4d10-8a42-5c1e0f9d2b71";
const WORKSPACE = "c2d8e410-6a3f-4b7c-9e15-0d4a8b6f3c29";
const REQUEST_ID = /^[A-Za-z0-9_-]{8,72}$/;

export function captureInvitations(scenario: string | null): InvitationReviewHost {
  const requests: NonNullable<Window["__captureInvitationRequests"]> = [];
  window.__captureInvitationRequests = requests;
  window.__captureInvitationFacts = { disclosure: HOUSEHOLD_JOIN_DISCLOSURE, workspaceId: WORKSPACE, consentVersion: HOUSEHOLD_JOIN_CONSENT_VERSION };
  let open = scenario !== "none";
  let digest = "a".repeat(64);
  let lostResults = scenario === "unknown" ? 1 : 0;
  let ids = 0;

  const facts = (): HumanInviteFacts => ({
    human: true, identity_verified: true, recipient_matches: true, invitation_kind: "member", role: "member", personal_boundary: false,
    inviter_can_invite: true, parent_live: true, now: Date.now(), expires_at: Date.parse("2026-12-07T00:00:00Z"), revoked_at: open ? null : Date.now(),
    accepted_at: null, accepted_by: null, user_id: VIEWER.userId, member_live: false, preview_digest: digest,
    membership_revoked_at: null, invitation_created_at: Date.parse("2026-11-20T00:00:00Z"),
  });
  const later = <T,>(value: T, ms = 80) => new Promise<T>((done) => window.setTimeout(() => done(value), ms));

  const fetcher = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = new URL(String(input)).pathname;
    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    if (path === "/functions/v1/read") {
      if (scenario === "listfail") return later(Response.json({ error: "internal_error" }, { status: 500 }));
      return later(Response.json({
        invitations: open ? [{ invitation_id: INVITATION, workspace_name: "Pinecrest", inviter_display_name: "Dev Raman", expires_at: "2026-12-07T00:00:00Z" }] : [],
      }));
    }
    // supabase/functions/command/index.ts, the household_invitation branch.
    if (typeof body.command_id !== "string" || !REQUEST_ID.test(body.command_id) || typeof body.client_version !== "string" || body.workspace_id !== undefined || body.stream !== undefined) {
      return later(Response.json({ error: "invalid_request" }, { status: 400 }));
    }
    const command = parseHumanInviteCommand(body.command);
    if (!command) return later(Response.json({ error: "invalid_request" }, { status: 400 }));
    requests.push({ action: command.action, id: body.command_id, command: body.command });
    if (command.action === "accept" && lostResults > 0) {
      lostResults -= 1;
      return later(Response.json({ error: "internal_error" }, { status: 500 }));
    }
    const decision = decideHumanInvite(command, facts());
    if (decision.status === "refused") return later(Response.json({ error: "refused", reason: decision.reason }, { status: 409 }));
    if (decision.status === "preview") {
      const answer = Response.json({
        status: "preview", workspace_id: WORKSPACE, workspace_name: "Pinecrest", invitation_id: INVITATION,
        audience: [{ display_name: "Dev Raman", role: "owner" }, { display_name: "Priya Nair", role: "member" }, { display_name: "Sam Ortiz", role: "member" }],
        disclosure: HOUSEHOLD_JOIN_DISCLOSURE, expires_at: facts().expires_at, preview_digest: digest, consent_version: HOUSEHOLD_JOIN_CONSENT_VERSION,
      });
      // The workspace changes right after it is shown, so the digest reviewed is no longer the one joined on.
      if (scenario === "changed") digest = "b".repeat(64);
      return later(answer, 160);
    }
    open = false;
    if (decision.status === "decline" || decision.status === "already_declined") return later(Response.json({ status: "declined" }));
    return later(Response.json({ status: "joined", workspace_id: WORKSPACE, workspace_name: "Pinecrest", content_role: "content_role" in command ? command.content_role : null, agents_provisioned_by_join: false }), scenario === "slow" ? 1500 : 80);
  }) as typeof fetch;

  const pinned = { ...VIEWER, workspaceId: null, viewGeneration: 0, isCurrent: () => true };
  const store = createInvitationReviewStore(
    accountInvitationApi({
      apiUrl: "https://capture.invalid",
      anonKey: "capture",
      clientVersion: "0.1.0",
      account: VIEWER,
      session: { pin: () => pinned, getAccessToken: async () => "capture-token" },
      uuid: () => `00000000-0000-4000-8000-${String((ids += 1)).padStart(12, "0")}`,
      fetcher,
    }),
    VIEWER.userId,
  );
  void store.load();
  return { ...store, destroy: () => {} };
}

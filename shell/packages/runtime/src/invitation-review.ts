/**
 * Reviewing an invitation addressed to the signed-in person, in this app.
 *
 * The steps (the list, one open review, the join with its consent, the decline) are the
 * repository's shared controller, the same one the site runs, over the shared client. Nothing
 * here decides anything about consent. This file does two things:
 *
 * 1. It binds the client to ONE signed-in account. Every request pins whoever is active at that
 *    moment and is refused unless it is that account, and the pin travels with the request: it
 *    is checked again immediately before the request is sent. A request prepared as one person
 *    can never be sent as another. A different account gets a different client and controller.
 * 2. It turns the controller's render callback into a store a screen can subscribe to.
 *
 * The envelope is the one the edge takes for this kind: a request id, the client version and
 * the command, with no workspace and no stream.
 */
import { humanInvitationClient } from "../../../../src/cloud/human-invitation-transport.ts";
import { createHumanInviteController, type HumanInviteView } from "../../../../src/cloud/human-invite-controller.ts";
import type { PinnedAccountContext } from "../../contracts/src/index.ts";

export type InvitationApi = ReturnType<typeof humanInvitationClient>;
export type InvitationView = HumanInviteView;
export type InvitationAccessRole = "reader" | "editor";

/** The name the shared controller recognises as "the session could not be checked". */
class AuthRecoveryRequired extends Error {
  override readonly name = "AuthRecoveryRequired";
  constructor() {
    super("CommonSwarm could not check your sign-in.");
  }
}

/** The request was authenticated, and then the app's signed-in context changed before it could be sent. */
class RequestOutlived extends Error {
  constructor() {
    super("This was not sent: the signed-in session changed first. Try again.");
  }
}

class AccountChanged extends Error {
  constructor() {
    super("Your active account changed. Review the invitation again as the account you want to use.");
  }
}

export interface InvitationAccount {
  readonly userId: string;
  readonly loginId: string;
}

export interface InvitationSession {
  /** Whoever is active now, pinned, or null when nobody is signed in. */
  pin(): PinnedAccountContext | null;
  getAccessToken(pinned: PinnedAccountContext): Promise<string>;
  /** A request found the session expired, so the app can ask for sign-in. */
  onSessionExpired?(): void;
}

export interface AccountInvitationApiOptions {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly clientVersion: string;
  readonly account: InvitationAccount;
  readonly session: InvitationSession;
  /** A random id; the request id is this with a prefix. */
  readonly uuid: () => string;
  readonly fetcher?: typeof fetch;
}

/** A session that cannot be used is an expired one, except a context that merely moved on. */
function sessionIsGone(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (error.name === "CloudAuthExpiredError") return true;
  return error.name === "ShellAuthError" && (error as { code?: unknown }).code !== "stale_context";
}

/** The shared invitation client, sending only as `account`. */
export function accountInvitationApi(options: AccountInvitationApiOptions): InvitationApi {
  const { account, session } = options;
  const send = options.fetcher ?? ((input: RequestInfo | URL, init?: RequestInit) => globalThis.fetch(input, init));
  const sameAccount = (pinned: PinnedAccountContext | null): pinned is PinnedAccountContext =>
    pinned !== null && pinned.userId === account.userId && pinned.loginId === account.loginId;

  /*
   * A REQUEST BELONGS TO THE SESSION IT WAS AUTHENTICATED WITH, from the token lookup to the
   * answer. A request takes time, and the person may switch account, sign out, or move on while
   * it is in hand. So the pin taken when it was authenticated travels with that one request (the
   * shared client carries it as the request's own hooks; nothing is looked up by token):
   *
   *   - immediately before it is sent, with nothing awaited in between, the pin must still be
   *     current, or the request does not leave;
   *   - when its token lookup fails or its answer is a 401, the app is told the session expired
   *     only while that same pin is still current. Otherwise the answer is about a session that
   *     is no longer the one in use, and marking the current one expired would be wrong.
   */
  const reportExpired = (pinned: PinnedAccountContext) => {
    if (pinned.isCurrent()) session.onSessionExpired?.();
  };

  return humanInvitationClient({
    url: options.apiUrl.replace(/\/+$/, ""),
    anonKey: options.anonKey,
    requestId: () => `join_${options.uuid()}`,
    commandEnvelope: (commandId, command) => ({ command_id: commandId, client_version: options.clientVersion, command }),
    authenticate: async () => {
      const pinned = session.pin();
      if (!sameAccount(pinned)) throw new AccountChanged();
      let token: string;
      try {
        token = await session.getAccessToken(pinned);
      } catch (error) {
        if (!sessionIsGone(error)) throw error;
        reportExpired(pinned);
        throw new AuthRecoveryRequired();
      }
      return {
        credential: token,
        beforeSend: () => {
          if (!pinned.isCurrent()) throw new RequestOutlived();
        },
        afterResponse: (response) => {
          if (response.status !== 401) return;
          reportExpired(pinned);
          throw new AuthRecoveryRequired();
        },
      };
    },
    fetcher: send as typeof fetch,
  });
}

export interface InvitationReview {
  getView(): InvitationView;
  subscribe(listener: () => void): () => void;
  /** Join, with the access chosen and the tick given. Does nothing without both. */
  accept(role: string, consent: boolean): Promise<void>;
}

export interface LinkReview extends InvitationReview {
  review(): Promise<void>;
}

export interface InvitationReviewStore extends InvitationReview {
  /** Read the invitations waiting for this person. */
  load(): Promise<void>;
  /** Open one for review: who is there, what will be seen. Clears any choice made before. */
  review(invitationId: string): Promise<void>;
  /** A private review for one pasted link. Discard it when the review closes. */
  forLink(token: string): LinkReview | null;
  decline(invitationId: string): Promise<void>;
}

const NOBODY: InvitationView = Object.freeze({
  account: null,
  invitations: [],
  preview: null,
  joined: false,
  message: "",
  busy: false,
  confirmed_role: null,
  failed: false,
  recoveryPending: false,
}) as InvitationView;

/** The shared controller for one account, as a store. */
export function createInvitationReviewStore(api: InvitationApi, accountUserId: string | null): InvitationReviewStore {
  let view: InvitationView = NOBODY;
  const listeners = new Set<() => void>();
  const controller = createHumanInviteController(api, (next) => {
    view = next;
    for (const listener of listeners) listener();
  });
  controller.setAccount(accountUserId);
  return {
    getView: () => view,
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    load: () => controller.load(),
    review: (invitationId) => controller.review(invitationId),
    forLink(token) {
      // The shared inbox controller addresses invitations by id. Bind its two review
      // calls to the same link reference, keeping the capability out of the view.
      const invitation = { source: "link", token } as const;
      const link = createInvitationReviewStore({
        ...api,
        preview: () => api.preview(invitation),
        prepareAcceptance: (_, preview, role) => api.prepareAcceptance(invitation, preview, role),
      }, accountUserId);
      return {
        subscribe: link.subscribe,
        getView: link.getView,
        review: () => link.review("link"),
        accept: link.accept,
      };
    },
    accept: (role, consent) => controller.accept(role, consent),
    decline: (invitationId) => controller.decline(invitationId),
  };
}

export interface InvitationReviewHost extends InvitationReviewStore {
  /** Stop following account changes. */
  destroy(): void;
}

/**
 * One review store for whoever is signed in, replaced when that changes. The old account's
 * store is dropped whole: its rows, its open review and any request it had prepared go with it,
 * and its client can no longer authenticate.
 */
export function createInvitationReviewHost(options: {
  readonly activeAccount: () => InvitationAccount | null;
  readonly onAccountsChange: (listener: () => void) => () => void;
  readonly apiFor: (account: InvitationAccount) => InvitationApi;
}): InvitationReviewHost {
  const listeners = new Set<() => void>();
  const emit = () => {
    for (const listener of listeners) listener();
  };
  let key = "";
  let store: InvitationReviewStore | null = null;
  let unsubscribeStore: (() => void) | null = null;

  const follow = () => {
    const account = options.activeAccount();
    const nextKey = account ? `${account.loginId}\u0000${account.userId}` : "";
    if (nextKey === key) return;
    key = nextKey;
    unsubscribeStore?.();
    store = account ? createInvitationReviewStore(options.apiFor(account), account.userId) : null;
    unsubscribeStore = store ? store.subscribe(emit) : null;
    emit();
    void store?.load();
  };
  const stopFollowing = options.onAccountsChange(follow);
  follow();

  return {
    getView: () => store?.getView() ?? NOBODY,
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    load: async () => store?.load(),
    review: async (invitationId) => store?.review(invitationId),
    forLink: (token) => store?.forLink(token) ?? null,
    accept: async (role, consent) => store?.accept(role, consent),
    decline: async (invitationId) => store?.decline(invitationId),
    destroy() {
      stopFollowing();
      unsubscribeStore?.();
      listeners.clear();
    },
  };
}

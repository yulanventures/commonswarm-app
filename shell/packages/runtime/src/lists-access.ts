/**
 * Lists & docs access: what the to-do page says when the list is refused, and confirming one's
 * own access (docs/slices/slice-3.md, part 5).
 *
 * The words are the site's own (`src/protocol/household-access.ts`, shared). The server judges
 * every request; nothing here grants anything.
 *
 * What a person's to-do read answers, read on the server: `content_consent_required` when Lists &
 * docs is set up here and the person has not confirmed their own access; `workspace_access_refused`
 * for every other case it refuses: Lists & docs not turned on yet, the workspace archived, the
 * person removed, or Lists & docs kept by someone else as "Just me". The read cannot tell those
 * apart, so the page says only what is true of all of them.
 */
import { accessRefusalMessage, householdConfirmLabel } from "../../../../src/protocol/household-access.ts";
import { CONTENT_ROLE_COPY, CONTENT_ROLES } from "../../../../src/protocol/household-access-copy.ts";
import type { HouseholdContentRole } from "../../../../src/protocol/household-object-policy.ts";

export { CONTENT_ROLE_COPY, CONTENT_ROLES, type HouseholdContentRole };

/** The page's title for a refused to-do list, by the server's reason. */
export function listsRefusalTitle(reason: string): string {
  if (reason === "content_consent_required") return "Your access to Lists & docs is not confirmed for this workspace";
  // Also sent when Lists & docs is not on yet, or kept as "Just me": true of every case it covers.
  if (reason === "workspace_access_refused") return "Lists & docs is not open to you in this workspace";
  if (reason === "owner_confirmation_required") return "The owner has not turned on Lists & docs for this workspace";
  return "To-dos are not available in this workspace";
}

/**
 * What the page offers for a refused to-do list.
 * - `confirm`: Lists & docs is set up here and the person's own access is not confirmed.
 * - `turn-on`: the person is the workspace's owner, the workspace is not archived, and the read is
 *   refused in a way that turning Lists & docs on may answer. The read cannot tell "not on yet" from
 *   someone's "Just me", so the command's own answer says which. In an archived workspace the
 *   command would only refuse.
 * - null: nothing this app can do. `owner` is null when the person's role is not known.
 */
export function listsAccessOffer(reason: string | null, owner: boolean | null, archived = false): "confirm" | "turn-on" | null {
  if (reason === "content_consent_required") return "confirm";
  if (reason === "workspace_access_refused" && owner === true && !archived) return "turn-on";
  return null;
}

/**
 * The command, for both: it confirms one's own access where Lists & docs is set up, and the first
 * time an owner sends it, it turns Lists & docs on. Always "shared" ("Me and people I invite"):
 * this app does not offer "Just me", which is permanent and stops invitations (the lead and the
 * security check, 2026-12-01); the site still does. Once set, the server refuses any other.
 */
export function listsAccessCommand(role: HouseholdContentRole): { readonly kind: "household_permissions"; readonly purpose: "shared"; readonly content_role: HouseholdContentRole } {
  return { kind: "household_permissions", purpose: "shared", content_role: role };
}

/** The button, in the site's words: it names what will be sent. An owner turning it on sees who it is for. */
export function listsAccessLabel(offer: "confirm" | "turn-on", role: HouseholdContentRole | null): string {
  return householdConfirmLabel(offer === "turn-on", { purpose: "shared", role });
}

/**
 * Said in the owner's dialog before anything is sent, apart from the choice of the owner's own
 * access: turning on fixes who can use Lists & docs here, and the server refuses any other setting
 * afterwards (the security check, 2026-12-01).
 */
export const LISTS_TURN_ON_SETTING = "This sets Lists & docs here for you and people you invite. It cannot be changed to Just me later.";

/** The dialog's title. */
export function listsAccessTitle(offer: "confirm" | "turn-on"): string {
  return offer === "turn-on" ? "Turn on Lists & docs" : "Confirm your access to Lists & docs";
}

/**
 * What the command answered. It answers HTTP 200 with `status: "committed"` or with
 * `status: "refused"` and a reason. Anything else is not an answer this app can read, and is
 * thrown so it is treated as an outcome nobody knows.
 */
export function listsAccessAnswer(body: unknown): { readonly committed: true } | { readonly committed: false; readonly reason: string } {
  const b = body !== null && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
  if (b.status === "committed") return { committed: true };
  if (b.status === "refused" && typeof b.reason === "string" && b.reason) return { committed: false, reason: b.reason };
  throw new TypeError("The Lists & docs answer was not one this app can read.");
}

/**
 * The sentence for a refusal, as the site says it, with one exception. `workspace_boundary_mismatch`
 * reaches this app only when Lists & docs here was set up as "Just me" (it always sends "Me and
 * people I invite"). The site's sentence for it asks the person to choose the other option, which
 * this app does not offer, so it says who can use it instead: the site's words for a member, and
 * the plain fact for an owner, who may not be the person who set it up.
 */
export function listsAccessRefusalMessage(reason: string, owner: boolean): string {
  if (reason === "workspace_boundary_mismatch") {
    return owner
      ? "Only the person who set up Lists & docs here can use it. Nothing was changed."
      : "Only the owner can use Lists & docs in this workspace. Nothing was changed.";
  }
  return accessRefusalMessage(reason);
}

/** Said when nobody knows whether the access was confirmed. */
export const LISTS_ACCESS_UNKNOWN = "The result is unknown.";

/**
 * A request that did not come back with an answer this app can read. A refusal the transport
 * itself raised (session ended, too many changes, out of date, a malformed request) is decided:
 * nothing was confirmed. Anything else is an outcome nobody knows.
 */
export function listsAccessFailure(error: unknown): { readonly decided: boolean; readonly message: string } {
  const e = error !== null && typeof error === "object" ? (error as Record<string, unknown>) : {};
  const status = typeof e.status === "number" ? e.status : 0;
  if (status === 401) return { decided: true, message: accessRefusalMessage("human_confirmation_required") };
  if (status === 429) return { decided: true, message: "Too many changes just now. Try again later." };
  if (status === 426) return { decided: true, message: "This version of the app is out of date. Reload it, then confirm." };
  if (status === 400 || status === 403) return { decided: true, message: accessRefusalMessage(typeof e.code === "string" ? e.code : "") };
  return { decided: false, message: LISTS_ACCESS_UNKNOWN };
}

/** Said after a refusal that followed an outcome nobody knew, when the list reads back refused: what is true now, nothing about the earlier request. */
export const LISTS_ACCESS_REFUSED_NOT_CONFIRMED = "The server refused this request. Your access is not confirmed.";

const refusalReason = (error: unknown): string | null => {
  const e = error !== null && typeof error === "object" ? (error as { name?: unknown; reason?: unknown }) : {};
  return e.name === "HouseholdRefusedError" && typeof e.reason === "string" ? e.reason : null;
};

/** Whether the to-do list is worth reading back: when something is not known, this answer or an earlier one of the same opening. */
export function listsAccessNeedsReadBack(error: unknown, afterUnknown: boolean): boolean {
  return afterUnknown || (refusalReason(error) === null && !listsAccessFailure(error).decided);
}

/**
 * What the dialog does after a request that did not come back committed. The same rule as a
 * removal's and an add's: the to-do list reading back as a list means the access is confirmed now;
 * a first refusal is said in the site's words; once an outcome of this opening was not known,
 * "Nothing was changed" is not said again, only what the read-back shows is true now.
 */
export function settleListsAccess(
  error: unknown,
  afterUnknown: boolean,
  seen: "confirmed" | "not_confirmed" | null,
  owner: boolean,
): { readonly done: true } | { readonly done: false; readonly message: string; readonly unknown: boolean } {
  if (seen === "confirmed") return { done: true };
  const reason = refusalReason(error);
  const failure = listsAccessFailure(error);
  const decided = reason !== null || failure.decided;
  if (!decided) return { done: false, message: LISTS_ACCESS_UNKNOWN, unknown: true };
  if (!afterUnknown) return { done: false, message: reason !== null ? listsAccessRefusalMessage(reason, owner) : failure.message, unknown: false };
  if (seen === "not_confirmed") return { done: false, message: LISTS_ACCESS_REFUSED_NOT_CONFIRMED, unknown: false };
  return { done: false, message: LISTS_ACCESS_UNKNOWN, unknown: true };
}

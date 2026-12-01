/**
 * THE ACCESS A PERSON JOINS A SHARED WORKSPACE WITH, and the sentence shown for each. One copy
 * for every client that asks the question (the site and the new app): the choice is part of the
 * consent to join, so its words must not differ from one screen to another.
 */
import { HOUSEHOLD_CONTENT_ROLES, type HouseholdContentRole } from "./household-object-policy.js";

export const CONTENT_ROLES: readonly HouseholdContentRole[] = HOUSEHOLD_CONTENT_ROLES;

export const CONTENT_ROLE_COPY: Readonly<Record<HouseholdContentRole, { label: string; detail: string }>> = Object.freeze({
  editor: { label: "Editor", detail: "Add and change lists, docs and their files." },
  reader: { label: "Reader", detail: "See lists, docs and their files." },
});

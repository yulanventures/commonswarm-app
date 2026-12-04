/**
 * WHO A MESSAGE CAN NAME: the roster as tag targets, with labels that tell two of the same name
 * apart. One function for every client with a mention picker (the site and the new app), so a
 * name offered in one is the name the other would offer, and the label typed from one resolves
 * in the other. The parser that reads those names is ./mention-address.ts.
 */
import { identityDisplayLabels, type IdentityRecord } from "./identity-label.js";
import { isTaggable, type MentionTarget } from "./mention-address.js";

/**
 * Longest name first, so "@Dana Rivera" is never read as "@Dana" plus stray text.
 * Entries without a name cannot be tagged and are dropped.
 */
export function mentionTargets(
  agents: ReadonlyArray<{ name?: string | null; principalId: string }>,
  members: ReadonlyArray<{ name?: string | null; userId: string }>,
): MentionTarget[] {
  const records: IdentityRecord[] = [
    ...agents.map((agent) => ({ id: agent.principalId, name: agent.name ?? "" })),
    ...members.map((member) => ({ id: member.userId, name: member.name ?? "" })),
  ];
  const labels = identityDisplayLabels(records);
  return [
    ...agents.map((agent, index) => {
      const name = agent.name ?? "";
      return {
        entity: { kind: "agent" as const, id: agent.principalId },
        name,
        label: labels[index]!,
      };
    }),
    ...members.map((member, index) => {
      const name = member.name ?? "";
      return {
        entity: { kind: "person" as const, id: member.userId },
        name,
        label: labels[agents.length + index]!,
      };
    }),
  ]
    .filter((target) => isTaggable(target.name))
    .sort((left, right) =>
      right.label.length - left.label.length || right.name.length - left.name.length
    );
}

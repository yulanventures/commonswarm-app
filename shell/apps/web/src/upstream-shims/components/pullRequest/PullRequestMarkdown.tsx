/**
 * CSP-safe, fail-closed CommonSwarm stand-in for upstream `components/pullRequest/PullRequestMarkdown.tsx`.
 * Routes review-guide prose and notes through CommonSwarm's sanitized hast markdown pipeline
 * (zero raw HTML, strict http/https/mailto scheme allowlist, zero local file leakage).
 */
import type { EnvironmentId } from "../../../../../../packages/upstream-orchestration/src/index.ts";
import { Markdown } from "../../../chat/Markdown.tsx";
import type { MarkdownContext } from "../../../chat/markdown-pipeline.ts";

const EMPTY_MARKDOWN_CONTEXT: MarkdownContext = { brainTopics: [] };
const NOOP_TOPIC = () => {};

export function PullRequestMarkdown({
  text,
  className,
}: {
  readonly text: string;
  readonly cwd?: string;
  readonly environmentId?: EnvironmentId;
  readonly lineBreaks?: boolean;
  readonly className?: string;
}) {
  return (
    <Markdown
      text={text}
      context={EMPTY_MARKDOWN_CONTEXT}
      onOpenTopic={NOOP_TOPIC}
      className={className}
    />
  );
}

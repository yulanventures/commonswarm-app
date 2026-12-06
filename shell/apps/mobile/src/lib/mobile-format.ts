/**
 * Pure TypeScript formatting, adaptive layout, Brain markdown block parsing,
 * and surface view-model helpers for CommonSwarm Mobile.
 *
 * Pure JS/TS only: zero `react-native`, `expo`, `node:*`, or `Buffer` imports
 * so every helper is directly testable under Node (`node --import tsx --test`).
 */
import {
  brainLinkSegments,
  type BrainLinkSegment,
  type BrainTopicSummary,
  type ChannelRecord,
  type ConversationRecord,
  type SignalRecord,
  type WorkspaceFileRecord,
} from "../../../../packages/contracts/src/index.ts";

export type MobileAdaptiveMode = "phone" | "tablet";

export interface MobileShellLayout {
  readonly mode: MobileAdaptiveMode;
  readonly isTablet: boolean;
  readonly sidebarWidth: number;
  readonly contentMaxWidth: number;
}

export const MOBILE_TABLET_BREAKPOINT = 768;

export function deriveMobileShellLayout(width: number): MobileShellLayout {
  if (Number.isFinite(width) && width >= MOBILE_TABLET_BREAKPOINT) {
    const sidebarWidth = width >= 1024 ? 312 : 280;
    return {
      mode: "tablet",
      isTablet: true,
      sidebarWidth,
      contentMaxWidth: 760,
    };
  }
  return {
    mode: "phone",
    isTablet: false,
    sidebarWidth: 0,
    contentMaxWidth: width > 0 ? width : 390,
  };
}

export function formatInitials(name: string): string {
  const cleaned = name.trim().replace(/^[@#]+/, "");
  if (!cleaned) return "?";
  const parts = cleaned.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0]![0] ?? ""}${parts[1]![0] ?? ""}`.toUpperCase();
  }
  return cleaned.slice(0, 2).toUpperCase();
}

export function formatCompactTimestamp(iso: string | null | undefined, nowMs = Date.now()): string {
  if (!iso) return "";
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return "";
  const diffSec = Math.max(0, Math.floor((nowMs - parsed) / 1000));
  if (diffSec < 45) return "now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 7) return `${diffDay}d`;
  const d = new Date(parsed);
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  return `${months[d.getMonth()]} ${d.getDate()}`;
}

export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb < 10 ? kb.toFixed(1) : Math.round(kb)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb < 10 ? mb.toFixed(1) : Math.round(mb)} MB`;
  return `${(mb / 1024).toFixed(1)} GB`;
}

export function filterChannels(
  channels: readonly ChannelRecord[],
  query: string,
): readonly ChannelRecord[] {
  const q = query.trim().toLowerCase();
  const sorted = [...channels].sort((a, b) => {
    if (a.isGeneral !== b.isGeneral) return a.isGeneral ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
  if (!q) return sorted;
  return sorted.filter((c) => c.name.toLowerCase().includes(q));
}

export function filterConversations(
  conversations: readonly ConversationRecord[],
  query: string,
): readonly ConversationRecord[] {
  const q = query.trim().toLowerCase();
  const filtered = q
    ? conversations.filter((c) => c.title.toLowerCase().includes(q))
    : [...conversations];
  return filtered.sort((a, b) => {
    const aTime = a.lastActivityAt ? Date.parse(a.lastActivityAt) : 0;
    const bTime = b.lastActivityAt ? Date.parse(b.lastActivityAt) : 0;
    if (aTime !== bTime) return bTime - aTime;
    return a.title.localeCompare(b.title);
  });
}

export function filterBrainTopics(
  topics: readonly BrainTopicSummary[],
  query: string,
): readonly BrainTopicSummary[] {
  const q = query.trim().toLowerCase();
  const filtered = q
    ? topics.filter(
        (t) =>
          t.topic.toLowerCase().includes(q) ||
          t.title.toLowerCase().includes(q) ||
          (t.channelSlug ?? "").toLowerCase().includes(q),
      )
    : [...topics];
  return filtered.sort((a, b) => a.title.localeCompare(b.title));
}

export function filterWorkspaceFiles(
  files: readonly WorkspaceFileRecord[],
  query: string,
): readonly WorkspaceFileRecord[] {
  const q = query.trim().toLowerCase();
  const filtered = q
    ? files.filter(
        (f) =>
          f.name.toLowerCase().includes(q) ||
          f.contentType.toLowerCase().includes(q) ||
          (f.uploadedBy ?? "").toLowerCase().includes(q),
      )
    : [...files];
  return filtered.sort((a, b) => {
    const aTime = a.uploadedAt ? Date.parse(a.uploadedAt) : 0;
    const bTime = b.uploadedAt ? Date.parse(b.uploadedAt) : 0;
    if (aTime !== bTime) return bTime - aTime;
    return a.name.localeCompare(b.name);
  });
}

export function selectChannelRootSignals(signals: readonly SignalRecord[]): readonly SignalRecord[] {
  return signals.filter((s) => !s.parentSignalId || s.parentSignalId === s.id);
}

export function selectThreadReplies(
  signals: readonly SignalRecord[],
  rootId: string,
): readonly SignalRecord[] {
  return signals.filter((s) => s.parentSignalId === rootId && s.id !== rootId);
}

export type MarkdownBlock =
  | { readonly kind: "heading"; readonly level: 1 | 2 | 3; readonly text: string }
  | { readonly kind: "code"; readonly language: string; readonly code: string }
  | { readonly kind: "quote"; readonly text: string }
  | { readonly kind: "list_item"; readonly bullet: string; readonly text: string }
  | { readonly kind: "paragraph"; readonly text: string };

/**
 * Lightweight, deterministic block parser for Brain markdown pages and message prose.
 * Preserves fenced code blocks, headings, quotes, list items, and paragraphs so native
 * Text/View components render clean structured typography without a WebView.
 */
export function parseMarkdownBlocks(markdown: string): readonly MarkdownBlock[] {
  const normalized = markdown.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  const blocks: MarkdownBlock[] = [];

  let i = 0;
  let paragraphLines: string[] = [];

  const flushParagraph = () => {
    if (paragraphLines.length === 0) return;
    const text = paragraphLines.join("\n").trim();
    paragraphLines = [];
    if (text.length > 0) {
      blocks.push({ kind: "paragraph", text });
    }
  };

  while (i < lines.length) {
    const line = lines[i] ?? "";
    const trimmed = line.trim();

    if (trimmed.startsWith("```")) {
      flushParagraph();
      const language = trimmed.slice(3).trim();
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !(lines[i] ?? "").trim().startsWith("```")) {
        codeLines.push(lines[i] ?? "");
        i += 1;
      }
      blocks.push({ kind: "code", language, code: codeLines.join("\n") });
      i += 1;
      continue;
    }

    if (trimmed.length === 0) {
      flushParagraph();
      i += 1;
      continue;
    }

    const headingMatch = trimmed.match(/^(#{1,3})\s+(.+)$/);
    if (headingMatch) {
      flushParagraph();
      const level = headingMatch[1]!.length as 1 | 2 | 3;
      blocks.push({ kind: "heading", level, text: headingMatch[2]!.trim() });
      i += 1;
      continue;
    }

    const quoteMatch = trimmed.match(/^>\s?(.*)$/);
    if (quoteMatch) {
      flushParagraph();
      const quoteLines = [quoteMatch[1]!];
      i += 1;
      while (i < lines.length) {
        const nextQuote = (lines[i] ?? "").trim().match(/^>\s?(.*)$/);
        if (!nextQuote) break;
        quoteLines.push(nextQuote[1]!);
        i += 1;
      }
      blocks.push({ kind: "quote", text: quoteLines.join("\n").trim() });
      continue;
    }

    const bulletMatch = line.match(/^\s*([-*+]|\d+\.)\s+(.+)$/);
    if (bulletMatch) {
      flushParagraph();
      const marker = bulletMatch[1]!;
      const bullet = /^\d+\.$/.test(marker) ? marker : "\u2022";
      blocks.push({ kind: "list_item", bullet, text: bulletMatch[2]!.trim() });
      i += 1;
      continue;
    }

    paragraphLines.push(line);
    i += 1;
  }

  flushParagraph();
  return blocks;
}

export function splitBrainTextSegments(
  text: string,
  knownTopics: readonly string[],
): readonly BrainLinkSegment[] {
  return brainLinkSegments(text, knownTopics);
}

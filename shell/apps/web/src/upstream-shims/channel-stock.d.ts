// The company typecheck uses the stock components' narrow React contracts.
import type { ClipboardEvent, ComponentProps, DragEvent, ReactElement, ReactNode, Ref, RefObject } from "react";
import type { Components } from "hast-util-to-jsx-runtime";
import type { Root } from "hast";
import type { WordsHastOptions } from "./markdown/wordsHast.ts";

export interface ComposerPromptEditorHandle {
  focus(): void;
  focusAt(cursor: number): void;
  readSelectionRange(): { start: number; end: number };
}

export interface ComposerPromptEditorProps {
  readonly draftKey: string;
  readonly literalText: true;
  readonly value: string;
  readonly cursor: number;
  readonly disabled: boolean;
  readonly contextRecords: ReadonlyMap<string, never>;
  readonly skills: readonly [];
  readonly placeholder: string;
  readonly ariaLabel: string;
  readonly className: string;
  readonly placeholderClassName: string;
  readonly suggestionListId: string | undefined;
  readonly activeSuggestionId: string | undefined;
  readonly editorRef: RefObject<ComposerPromptEditorHandle | null>;
  readonly onPaste: (
    event: ClipboardEvent<HTMLElement>,
    readClipboard: (plainTextOnly: true) => { text: string },
  ) => void;
  readonly onCommandKeyDown: (key: string, event: KeyboardEvent) => boolean;
  readonly onChange: (
    value: string,
    cursor: number,
    expandedCursor: number,
    suppressTrigger: boolean,
    contextIds: string[],
    textChanged: boolean,
  ) => void;
}

export function ComposerPromptEditorTiptap(props: ComposerPromptEditorProps): ReactElement;
export const EMPTY_COMPOSER_CONTEXT_RECORDS: ReadonlyMap<string, never>;

export function splitTransferredFiles(data: DataTransfer): {
  files: File[];
  folders: File[];
  unreadyImages: number;
};
export function makeWorkspaceFileDropHandlers(host: {
  setDragActive: (active: boolean) => void;
  addFiles: (files: File[]) => void;
  addFolders: (files: File[]) => void;
}): Record<"onDragEnter" | "onDragOver" | "onDragLeave" | "onDrop", (event: DragEvent<HTMLFormElement>) => void>;

export function createMarkdownRenderer(options: {
  markdown: WordsHastOptions;
  components: Partial<Components>;
  urlTransform: (url: string) => string;
}): {
  parse(text: string): { tree: Root };
  element(entry: { tree: Root }): ReactElement;
  remember(text: string, entry: { tree: Root }): void;
};
export function MarkdownCodeBlock(props: {
  code: string;
  language: string;
  fenceTitle: null;
  theme: "light" | "dark";
  isStreaming: boolean;
  children: ReactNode;
}): ReactElement;
export function useRenderedAppearance(): "light" | "dark";
export interface ZoomableImageHandle {
  pan(key: string): boolean;
}
export function ZoomableImage(props: {
  src: string;
  name: string;
  mimeType?: string;
  onError: () => void;
  ref?: Ref<ZoomableImageHandle>;
}): ReactElement;
export function AttachmentImage(props: ComponentProps<"img"> & { name: string }): ReactElement;
export function FileSurfaceAction(props: {
  label: string;
  onPress: () => void;
  disabled?: boolean;
  children: ReactNode;
}): ReactElement;

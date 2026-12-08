// Scoped fork of the pinned editor's literal-text mode. See shell/UPSTREAM_PIN.json.
import { Extension, type Editor as TiptapEditor, type JSONContent } from "@tiptap/core";
import { Paragraph } from "@tiptap/extension-paragraph";
import StarterKit from "@tiptap/starter-kit";
import { EditorContent, useEditor } from "@tiptap/react";
import { useEffect, useImperativeHandle, useLayoutEffect, useRef, type ClipboardEventHandler, type Ref } from "react";
import { ComposerTextDirectionExtension, COMPOSER_UNDO_GROUP_DELAY, groupUndoByChangeKind, type ComposerChangeKind } from "../../kit/index.ts";

const ComposerUndoGroupingExtension = Extension.create<
  Record<string, never>,
  { previous: ComposerChangeKind | null }
>({
  name: "composer-undo-grouping",
  addStorage() {
    return { previous: null };
  },
  dispatchTransaction({ transaction, next }) {
    this.storage.previous = groupUndoByChangeKind(transaction, this.storage.previous);
    next(transaction);
  },
});

// Module scope keeps extension identity stable; Tiptap hooks read config through this.
const extensions = [
  StarterKit.configure({
    blockquote: false,
    bulletList: false,
    codeBlock: false,
    heading: false,
    horizontalRule: false,
    listItem: false,
    link: false,
    orderedList: false,
    underline: false,
    dropcursor: false,
    gapcursor: false,
    trailingNode: false,
    code: false,
    listKeymap: false,
    undoRedo: { newGroupDelay: COMPOSER_UNDO_GROUP_DELAY },
    italic: false,
    bold: false,
    strike: false,
    paragraph: false,
  }),
  // Ctrl/Cmd+click would node-select and outline the whole line (Wispr Flow holds Ctrl to dictate).
  Paragraph.extend({ selectable: false }),
  ComposerUndoGroupingExtension,
  ComposerTextDirectionExtension,
];

function installSteadyIdleCaret(editor: TiptapEditor) {
  if (typeof CSS === "undefined" || !CSS.supports?.("caret-animation", "manual")) return;
  const { view } = editor;
  const controller = new AbortController();
  const idleDelayMs = 15_000;
  let timer: number | undefined;
  let activeUntil = 0;

  const clearIdle = () => {
    window.clearTimeout(timer);
    timer = undefined;
    view.dom.removeAttribute("data-idle-caret");
  };

  const settle = () => {
    const remaining = activeUntil - performance.now();
    if (remaining > 0) {
      timer = window.setTimeout(settle, remaining);
      return;
    }
    timer = undefined;
    if (view.hasFocus() && !view.composing) {
      view.dom.setAttribute("data-idle-caret", "");
    }
  };

  const wake = () => {
    activeUntil = performance.now() + idleDelayMs;
    if (timer !== undefined) return;
    view.dom.removeAttribute("data-idle-caret");
    timer = window.setTimeout(settle, idleDelayMs);
  };

  const onSelectionUpdate = () => {
    if (view.hasFocus()) wake();
  };

  for (const eventType of [
    "focus",
    "keydown",
    "pointerdown",
    "beforeinput",
    "compositionstart",
    "compositionend",
  ]) {
    view.dom.addEventListener(eventType, wake, { signal: controller.signal });
  }
  view.dom.addEventListener("blur", clearIdle, { signal: controller.signal });
  editor.on("selectionUpdate", onSelectionUpdate);
  if (view.hasFocus()) wake();

  return () => {
    controller.abort();
    editor.off("selectionUpdate", onSelectionUpdate);
    clearIdle();
  };
}

function docFromText(value: string): JSONContent {
  return { type: "doc", content: value.split("\n").map(line => ({
    type: "paragraph", ...(line ? { content: [{ type: "text", text: line }] } : {}),
  })) };
}

export function ComposerPromptEditorTiptap(props: {
  value: string;
  disabled: boolean;
  placeholder: string;
  ariaLabel: string;
  draftKey: string;
  editorRef: Ref<{ focus(): void }>;
  onChange(text: string): void;
  onKeyDown(event: KeyboardEvent): boolean;
  onPaste: ClipboardEventHandler<HTMLDivElement>;
}) {
  const latest = useRef(props);
  useLayoutEffect(() => { latest.current = props; });
  const editor = useEditor({
    extensions, content: docFromText(props.value), editable: !props.disabled, enablePasteRules: false,
    editorProps: {
      attributes: { "data-testid": "composer-editor", "data-slot": "composer-input", role: "textbox",
        "aria-multiline": "true", "aria-label": props.ariaLabel, "aria-placeholder": props.placeholder,
        "data-destination-key": props.draftKey, class: "composer-tiptap data-idle-caret:[caret-animation:manual] overflow-y-auto whitespace-pre-wrap wrap-break-word" },
      handleKeyDown(view, event) {
        if (view.composing || event.isComposing || event.keyCode === 229) return false;
        return latest.current.onKeyDown(event);
      },
    },
    onUpdate: ({ editor }) => {
      latest.current.onChange(editor.state.doc.textBetween(0, editor.state.doc.content.size, "\n", "\n"));
    },
  }, [props.draftKey]);
  useEffect(() => {
    if (editor) return installSteadyIdleCaret(editor);
  }, [editor]);
  useImperativeHandle(props.editorRef, () => ({ focus: () => { editor?.commands.focus(); } }), [editor]);
  useLayoutEffect(() => {
    if (!editor) return;
    editor.setEditable(!props.disabled, false);
    editor.view.dom.setAttribute("aria-label", props.ariaLabel);
    editor.view.dom.setAttribute("aria-placeholder", props.placeholder);
    const doc = editor.state.doc;
    if (doc.textBetween(0, doc.content.size, "\n", "\n") !== props.value) {
      editor.commands.setContent(docFromText(props.value), { emitUpdate: false });
    }
  }, [editor, props.disabled, props.value, props.ariaLabel, props.placeholder]);
  return <div className="relative grid grid-cols-[minmax(0,1fr)]" onPasteCapture={props.onPaste}>
    <EditorContent editor={editor} className="col-start-1 row-start-1" />
    {!props.value && <div aria-hidden="true" data-slot="agent-prompt-placeholder"
      dir="auto" className="pointer-events-none col-start-1 row-start-1 text-start">{props.placeholder}</div>}
  </div>;
}

// Scoped fork of the pinned editor's literal-text mode. See shell/UPSTREAM_PIN.json.
import { Extension, type JSONContent } from "@tiptap/core";
import { Paragraph } from "@tiptap/extension-paragraph";
import StarterKit from "@tiptap/starter-kit";
import { EditorContent, useEditor } from "@tiptap/react";
import { useImperativeHandle, useLayoutEffect, useRef, type ClipboardEventHandler, type Ref } from "react";
import { ComposerTextDirectionExtension } from "./composer-text-direction.ts";
import { COMPOSER_UNDO_GROUP_DELAY, groupUndoByChangeKind, type ComposerChangeKind } from "./composer-undo-grouping.ts";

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
        "data-destination-key": props.draftKey, class: "composer-tiptap overflow-y-auto whitespace-pre-wrap wrap-break-word" },
      handleKeyDown(view, event) {
        if (view.composing || event.isComposing || event.keyCode === 229) return false;
        return latest.current.onKeyDown(event);
      },
    },
    onUpdate: ({ editor }) => {
      latest.current.onChange(editor.state.doc.textBetween(0, editor.state.doc.content.size, "\n", "\n"));
    },
  }, [props.draftKey]);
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
      className="pointer-events-none col-start-1 row-start-1">{props.placeholder}</div>}
  </div>;
}

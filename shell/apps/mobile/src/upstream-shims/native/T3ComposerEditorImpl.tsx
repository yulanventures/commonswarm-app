import React, { useImperativeHandle, useRef } from "react";
import { TextInput, View, type TextInputInstance } from "react-native";

import { useAppearancePreferences } from "../features/settings/appearance/AppearancePreferencesProvider";
import { useScaledTextRole } from "../features/settings/appearance/useScaledTextRole";
import type { ComposerEditorProps } from "~upstream/native/T3ComposerEditor.types";

/**
 * Pure React Native `<TextInput>` implementation of the stock mobile composer editor.
 * Keeps `T3ComposerEditor.ios.tsx` and `T3ComposerEditor.native.tsx` pointing to a distinct
 * file (avoiding platform self-re-export loops) while giving stock agent threads full live
 * typing, selection, multiline growth, focus/blur, and submit support on iOS and Android.
 */
export function ComposerEditor({
  ref,
  value,
  skills: _skills,
  models: _models,
  context: _context,
  clipboardFragment: _clipboardFragment,
  onPasteContext: _onPasteContext,
  selection,
  placeholder,
  autoFocus,
  editable = true,
  readOnly = false,
  scrollEnabled,
  autoCorrect = true,
  spellCheck = true,
  multiline = true,
  contentInsetVertical = 0,
  singleLineCentered: _singleLineCentered,
  style,
  textStyle,
  onChangeText,
  readResetGeneration: _readResetGeneration,
  onSelectionChange,
  onPasteImages: _onPasteImages,
  onPasteImagesPending: _onPasteImagesPending,
  onContextPress: _onContextPress,
  onPasteText: _onPasteText,
  onFocus,
  onBlur,
  onContentSizeChange,
  enterBehavior,
  submitTitle: _submitTitle,
  alternateSubmitTitle: _alternateSubmitTitle,
  onSubmit,
}: ComposerEditorProps) {
  const inputRef = useRef<TextInputInstance>(null);
  const bodyText = useScaledTextRole("body");
  const fontFamily = useAppearancePreferences().fontFamilies.regular;

  useImperativeHandle(
    ref,
    () => ({
      focus: () => {
        inputRef.current?.focus();
      },
      blur: () => {
        inputRef.current?.blur();
      },
      setSelection: (nextSelection) => {
        inputRef.current?.setSelection(nextSelection.start, nextSelection.end);
      },
      flushPendingInput: async () => {},
    }),
    [],
  );

  return (
    <View style={[{ minHeight: 0, flexShrink: 1 }, style]}>
      <TextInput
        ref={inputRef}
        value={value}
        placeholder={placeholder}
        placeholderTextColor="#777e88"
        autoFocus={autoFocus}
        editable={editable && !readOnly}
        scrollEnabled={scrollEnabled}
        autoCorrect={autoCorrect}
        spellCheck={spellCheck}
        multiline={multiline}
        selection={selection}
        onChangeText={onChangeText}
        onSelectionChange={(event) => onSelectionChange?.(event.nativeEvent.selection)}
        onContentSizeChange={(event) => onContentSizeChange?.(event.nativeEvent.contentSize)}
        onFocus={() => onFocus?.()}
        onBlur={() => onBlur?.()}
        onSubmitEditing={() => {
          if (!multiline || enterBehavior === "send") {
            onSubmit?.(false);
          }
        }}
        returnKeyType={multiline ? "default" : "send"}
        textAlignVertical={multiline ? "top" : "center"}
        style={[
          {
            flex: 1,
            minHeight: Math.max(24, bodyText.lineHeight ?? 22),
            color: "#f0f0ed",
            fontFamily,
            fontSize: bodyText.fontSize ?? 15,
            lineHeight: bodyText.lineHeight ?? 22,
            paddingVertical: contentInsetVertical,
          },
          textStyle,
        ]}
      />
    </View>
  );
}

export type {
  ComposerEditorHandle,
  ComposerEditorProps,
  ComposerEditorSelection,
  ComposerTextPaste,
} from "~upstream/native/T3ComposerEditor.types";

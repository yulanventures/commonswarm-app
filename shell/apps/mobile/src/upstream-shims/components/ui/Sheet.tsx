import React, { type ReactNode } from "react";
import { Modal, Pressable, View } from "react-native";

export interface SheetProps {
  readonly open?: boolean;
  readonly visible?: boolean;
  readonly onOpenChange?: (open: boolean) => void;
  readonly onDismiss?: () => void;
  readonly children?: ReactNode;
  readonly [key: string]: unknown;
}

export function Sheet({ open, visible, onOpenChange, onDismiss, children }: SheetProps) {
  const isShown = open ?? visible ?? false;
  if (!isShown) return null;
  const close = () => {
    onOpenChange?.(false);
    onDismiss?.();
  };
  return (
    <Modal visible transparent animationType="slide" onRequestClose={close}>
      <Pressable
        onPress={close}
        style={{ flex: 1, backgroundColor: "rgba(8, 9, 12, 0.72)", justifyContent: "flex-end" }}
      >
        <Pressable
          onPress={(e) => e.stopPropagation()}
          style={{
            backgroundColor: "#111317",
            borderTopLeftRadius: 16,
            borderTopRightRadius: 16,
            borderTopWidth: 1,
            borderColor: "#292c31",
            maxHeight: "90%",
            overflow: "hidden",
          }}
        >
          <View>{children}</View>
        </Pressable>
      </Pressable>
    </Modal>
  );
}

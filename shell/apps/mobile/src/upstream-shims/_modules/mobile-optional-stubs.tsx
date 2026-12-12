/**
 * Lean Slice 1A fallbacks for optional native/media packages deferred past initial stock boot.
 * Stripped security surfaces (Clerk, Expo Observe, Expo Updates, Expo Widgets) are NEVER
 * routed here and remain strictly denied by `mobile-source-security.mjs`.
 */
import React from "react";
import { View } from "react-native";

const noop = () => {};
const asyncNoop = async () => undefined;
const asyncFalse = async () => false;
const asyncNull = async () => null;
const noopSub = () => ({ remove: noop });

// expo-notifications / expo-quick-actions / expo-sensors / expo-keep-awake / expo-audio / expo-speech / expo-sharing / expo-camera / expo-image-picker / expo-document-picker / expo-video
export const addNotificationReceivedListener = noopSub;
export const addNotificationResponseReceivedListener = noopSub;
export const getLastNotificationResponseAsync = asyncNull;
export const setNotificationHandler = noop;
export const getPermissionsAsync = async () => ({ status: "denied", granted: false, canAskAgain: false });
export const requestPermissionsAsync = async () => ({ status: "denied", granted: false, canAskAgain: false });
export const getDevicePushTokenAsync = asyncNull;
export const getExpoPushTokenAsync = asyncNull;
export const scheduleNotificationAsync = asyncNoop;
export const dismissNotificationAsync = asyncNoop;
export const dismissAllNotificationsAsync = asyncNoop;
export const cancelScheduledNotificationAsync = asyncNoop;
export const setNotificationChannelAsync = asyncNoop;
export const setBadgeCountAsync = asyncFalse;
export const AndroidImportance = { DEFAULT: 3, HIGH: 4, MAX: 5, LOW: 2, MIN: 1 };

export const setItems = asyncNoop;
export const addListener = noopSub;
export const initial = null;
export const isSupported = () => false;

export const activateKeepAwakeAsync = asyncNoop;
export const deactivateKeepAwake = asyncNoop;
export const useKeepAwake = noop;

export const isAvailableAsync = asyncFalse;
export const shareAsync = asyncNoop;

export const speak = noop;
export const stop = asyncNoop;
export const isSpeakingAsync = asyncFalse;
export const getAvailableVoicesAsync = async () => [];

export const getDocumentAsync = async () => ({ canceled: true, assets: null });
export const launchImageLibraryAsync = async () => ({ canceled: true, assets: null });
export const launchCameraAsync = async () => ({ canceled: true, assets: null });
export const requestMediaLibraryPermissionsAsync = async () => ({ granted: false, status: "denied" });
export const requestCameraPermissionsAsync = async () => ({ granted: false, status: "denied" });
export const MediaTypeOptions = { All: "All", Images: "Images", Videos: "Videos" };

export const manipulateAsync = async (uri: string) => ({ uri, width: 0, height: 0 });
export const SaveFormat = { JPEG: "jpeg", PNG: "png", WEBP: "webp" };

export const setAudioModeAsync = asyncNoop;
export const requestRecordingPermissionsAsync = async () => ({ granted: false, status: "denied" });
export const useAudioPlayer = () => ({ play: noop, pause: noop, seekTo: asyncNoop, replace: noop, remove: noop });
export const useAudioPlayerStatus = () => ({ playing: false, currentTime: 0, duration: 0, didJustFinish: false });
export const useAudioRecorder = () => ({ prepareToRecordAsync: asyncNoop, record: noop, stop: asyncNoop, uri: null });
export const RecordingPresets = { HIGH_QUALITY: {}, LOW_QUALITY: {} };

export const useVideoPlayer = () => ({ play: noop, pause: noop, release: noop, loop: false, muted: false });
export function VideoView({ style, children }: { readonly style?: unknown; readonly children?: React.ReactNode }) {
  return <View style={style as never}>{children}</View>;
}

export function CameraView({ style, children }: { readonly style?: unknown; readonly children?: React.ReactNode }) {
  return <View style={style as never}>{children}</View>;
}
export function useCameraPermissions() {
  return [{ granted: false, status: "denied", canAskAgain: false }, async () => ({ granted: false, status: "denied" })] as const;
}

export const Accelerometer = {
  setUpdateInterval: noop,
  addListener: noopSub,
  isAvailableAsync: asyncFalse,
};

// expo-paste-input
export function TextInputWrapper({
  style,
  children,
}: {
  readonly style?: unknown;
  readonly children?: React.ReactNode;
  readonly onPaste?: (event: unknown) => void;
}) {
  return <View style={style as never}>{children}</View>;
}

// react-native-webview / react-native-image-viewing / react-native-pdf-jsi / react-native-nitro-modules
export function WebView({ style }: { readonly style?: unknown }) {
  return <View style={style as never} />;
}

export function Pdf({ style }: { readonly style?: unknown }) {
  return <View style={style as never} />;
}

export function ImageView() {
  return null;
}

export const NitroModules = {
  hasHybridObject: () => false,
  createHybridObject: () => null,
};

// @material/material-color-utilities
export const argbFromHex = () => 0;
export const hexFromArgb = () => "#0b0c0f";
export const Hct = { fromInt: () => ({ hue: 0, chroma: 0, tone: 0 }) };
export const SchemeTonalSpot = class {};
export const themeFromSourceColor = () => ({ schemes: { light: {}, dark: {} }, palettes: {} });

// Virtual upstream mobile stream/highlight/source-text stubs
export const DEVICE_STREAM_SCRIPT = "";
export const PREVIEW_STREAM_SCRIPT = "";
export const createNativeHighlighter = () => null;
export const highlightCodeNative = () => null;
export function NativeSourceTextView({ style }: { readonly style?: unknown }) {
  return <View style={style as never} />;
}

// @zip.js/zip.js stub for encrypted-zip viewer on Hermes
export const ERR_ENCRYPTED = "File contains encrypted entry";
export const ERR_INVALID_PASSWORD = "Invalid password";
export class Uint8ArrayReader {
  constructor(_data?: Uint8Array) {}
}
export class Uint8ArrayWriter {
  async getData(): Promise<Uint8Array> {
    return new Uint8Array(0);
  }
}
export class ZipReader {
  constructor(_reader?: unknown) {}
  async getEntries(): Promise<readonly unknown[]> {
    return [];
  }
  async close(): Promise<void> {}
}
export function configure(_opts?: unknown): void {}

export default {
  WebView,
  Pdf,
  ImageView,
  VideoView,
  CameraView,
  NitroModules,
};

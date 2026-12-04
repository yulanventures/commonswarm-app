/**
 * Mobile shell constants, bundle/scheme identifiers, keychain policy, and
 * CommonSwarm kylon visual palette tokens (Milestone A3).
 */
export const MOBILE_BUNDLE_ID = "com.commonswarm.app";
export const MOBILE_CUSTOM_SCHEME = "commonswarm";
export const MOBILE_UNIVERSAL_LINK_ORIGIN = "https://commonswarm.com";
export const MOBILE_CLAIMED_HTTPS_CALLBACK_URL = `${MOBILE_UNIVERSAL_LINK_ORIGIN}/auth/callback`;
export const MOBILE_CUSTOM_CALLBACK_URL = `${MOBILE_CUSTOM_SCHEME}://auth/callback`;

/**
 * Mandatory iOS Keychain / Android Keystore accessibility level (blueprint §3.2):
 * accessible after first device unlock, strictly bound to this physical device
 * (never synced via iCloud Keychain or cloud backup).
 */
export const MOBILE_KEYCHAIN_ACCESSIBILITY = "AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY" as const;

export const MOBILE_ALLOWED_DEEP_LINK_PATHS = Object.freeze(
  new Set<string>(["/auth/callback", "/invite", "/app"]),
);

export const MOBILE_SURFACES = Object.freeze([
  "channels",
  "dms",
  "brain",
  "roster",
  "todos",
  "files",
  "invitations",
] as const);

export type MobileSurfaceId = (typeof MOBILE_SURFACES)[number];

export interface MobileThemePalette {
  readonly canvas: string;
  readonly subtle: string;
  readonly raised: string;
  readonly rail: string;
  readonly selected: string;
  readonly border: string;
  readonly ink: string;
  readonly secondary: string;
  readonly muted: string;
  readonly accent: string;
  readonly onAccent: string;
  readonly focusRing: string;
  readonly working: string;
  readonly workingSurface: string;
  readonly workingInk: string;
  readonly needsYou: string;
  readonly needsYouSurface: string;
  readonly needsYouInk: string;
  readonly approvalSurface: string;
  readonly approvalBorder: string;
  readonly danger: string;
  readonly dangerSurface: string;
  readonly dangerInk: string;
  readonly offline: string;
  readonly link: string;
}

export const MOBILE_THEME_TOKENS = Object.freeze({
  light: Object.freeze({
    canvas: "#ffffff",
    subtle: "#f5f5f2",
    raised: "#fafaf8",
    rail: "#f5f5f2",
    selected: "#eeefea",
    border: "#e9e7e2",
    ink: "#282720",
    secondary: "#655e53",
    muted: "#716b60",
    accent: "#697344",
    accentHover: "#535d33",
    onAccent: "#ffffff",
    focusRing: "#176548",
    working: "#18794e",
    workingSurface: "#e6f6ee",
    workingInk: "#115e3b",
    needsYou: "#c7511f",
    needsYouSurface: "#fff2e8",
    needsYouInk: "#9a3412",
    approvalSurface: "#fff9f2",
    approvalBorder: "#e8c4a0",
    danger: "#b42318",
    dangerSurface: "#fef3f2",
    dangerInk: "#912018",
    offline: "#6b707a",
    link: "#1d5fa7",
  }),
  dark: Object.freeze({
    canvas: "#181a18",
    subtle: "#222521",
    raised: "#1f221e",
    selected: "#30352e",
    rail: "#14161b",
    border: "#343831",
    ink: "#eeeee7",
    secondary: "#b3afa4",
    muted: "#b3afa4",
    accent: "#697344",
    accentEdge: "#b2bb85",
    onAccent: "#ffffff",
    focusRing: "#9bc6ab",
    working: "#3dd68c",
    workingSurface: "#12281e",
    workingInk: "#9bf0c6",
    needsYou: "#ff8a4c",
    needsYouSurface: "#2e1d10",
    needsYouInk: "#ffb07a",
    approvalSurface: "#1e1914",
    approvalBorder: "#4a3320",
    danger: "#f97066",
    dangerSurface: "#2c1618",
    dangerInk: "#fda29b",
    offline: "#6b707a",
    link: "#8fb8ff",
  }),
});

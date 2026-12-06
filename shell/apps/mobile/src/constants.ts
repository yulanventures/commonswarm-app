/**
 * Mobile shell constants, bundle/scheme identifiers, keychain policy, and
 * CommonSwarm Alloy visual palette tokens aligned to shell/style.md.
 */
export const MOBILE_BUNDLE_ID = "com.commonswarm.app";
export const MOBILE_CUSTOM_SCHEME = "commonswarm";
export const MOBILE_UNIVERSAL_LINK_ORIGIN = "https://commonswarm.com";
export const MOBILE_CLAIMED_HTTPS_CALLBACK_URL = `${MOBILE_UNIVERSAL_LINK_ORIGIN}/auth/callback`;
export const MOBILE_CUSTOM_CALLBACK_URL = `${MOBILE_CUSTOM_SCHEME}://auth/callback`;

/**
 * Mandatory iOS Keychain / Android Keystore accessibility level:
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
  readonly elevated: string;
  readonly rail: string;
  readonly selected: string;
  readonly hairline: string;
  readonly border: string;
  readonly ink: string;
  readonly body: string;
  readonly prose: string;
  readonly secondary: string;
  readonly muted: string;
  readonly accent: string;
  readonly accentSurface: string;
  readonly accentInk: string;
  readonly onAccent: string;
  readonly sky: string;
  readonly skySurface: string;
  readonly skyInk: string;
  readonly onSky: string;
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
  readonly chevron: string;
}

export const MOBILE_AVATAR_PALETTE = Object.freeze([
  Object.freeze({ bg: "#242138", ink: "#C8C2E6", lightBg: "#ECEAF8", lightInk: "#433878" }),
  Object.freeze({ bg: "#1D2812", ink: "#C3D985", lightBg: "#EBF4DF", lightInk: "#365314" }),
  Object.freeze({ bg: "#18243A", ink: "#C6D8FA", lightBg: "#E6EFFC", lightInk: "#1E40AF" }),
  Object.freeze({ bg: "#2C2014", ink: "#E3D5C2", lightBg: "#F7EDE0", lightInk: "#7C4A1D" }),
  Object.freeze({ bg: "#252932", ink: "#DFE3E9", lightBg: "#EBEEF2", lightInk: "#334155" }),
  Object.freeze({ bg: "#2E1F2A", ink: "#E3C2D6", lightBg: "#F6E9F1", lightInk: "#702459" }),
]);

export const MOBILE_THEME_TOKENS = Object.freeze({
  light: Object.freeze({
    canvas: "#FAF9F6",
    subtle: "#EEEDE8",
    raised: "#FFFFFF",
    elevated: "#F5F4F0",
    rail: "#F3F2EE",
    selected: "#E5E3DC",
    hairline: "#E6E3DC",
    border: "#D7D4CC",
    ink: "#16171A",
    body: "#25272D",
    prose: "#343740",
    secondary: "#52555E",
    muted: "#71757F",
    accent: "#526619",
    accentHover: "#425312",
    accentSurface: "#ECF2D8",
    accentInk: "#3C4D0F",
    onAccent: "#FFFFFF",
    sky: "#2563EB",
    skySurface: "#E8F0FE",
    skyInk: "#1D4ED8",
    onSky: "#FFFFFF",
    focusRing: "#526619",
    working: "#18794E",
    workingSurface: "#E6F6EE",
    workingInk: "#115E3B",
    needsYou: "#B45309",
    needsYouSurface: "#FFF2E8",
    needsYouInk: "#9A3412",
    approvalSurface: "#FFF9F2",
    approvalBorder: "#E8C4A0",
    danger: "#C2302A",
    dangerSurface: "#FEF2F2",
    dangerInk: "#991B1B",
    offline: "#71757F",
    link: "#1D5FA7",
    chevron: "#9CA0AA",
  }),
  dark: Object.freeze({
    canvas: "#0B0C0F",
    subtle: "#1C2027",
    raised: "#111317",
    elevated: "#14171C",
    rail: "#0B0C0F",
    selected: "#252932",
    hairline: "#22252A",
    border: "#292C31",
    ink: "#F0F0ED",
    body: "#E6E8EC",
    prose: "#C5CCD6",
    secondary: "#B4BAC4",
    muted: "#969BA5",
    accent: "#D6F25C",
    accentEdge: "#C3D985",
    accentSurface: "#19200C",
    accentInk: "#C3D985",
    onAccent: "#151B0A",
    sky: "#8AB2FF",
    skySurface: "#121B2E",
    skyInk: "#8AA2D5",
    onSky: "#10182A",
    focusRing: "#D6F25C",
    working: "#80963A",
    workingSurface: "#161E0D",
    workingInk: "#C3D985",
    needsYou: "#CEBAA2",
    needsYouSurface: "#24170D",
    needsYouInk: "#E3D5C2",
    approvalSurface: "#17120E",
    approvalBorder: "#503B28",
    danger: "#D9483F",
    dangerSurface: "#2A1214",
    dangerInk: "#F5A6A0",
    offline: "#777E88",
    link: "#8AA2D5",
    chevron: "#676D77",
  }),
});

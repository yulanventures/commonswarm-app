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

export const MOBILE_THEME_TOKENS = Object.freeze({
  light: Object.freeze({
    canvas: "#ffffff",
    rail: "#f5f5f2",
    selected: "#eeefea",
    border: "#e9e7e2",
    ink: "#282720",
    secondary: "#655e53",
    muted: "#716b60",
    accent: "#697344",
    accentHover: "#535d33",
    focusRing: "#176548",
  }),
  dark: Object.freeze({
    canvas: "#181a18",
    subtle: "#222521",
    selected: "#30352e",
    rail: "#14161b",
    border: "#343831",
    ink: "#eeeee7",
    muted: "#b3afa4",
    accent: "#697344",
    accentEdge: "#b2bb85",
    focusRing: "#9bc6ab",
  }),
});

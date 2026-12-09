const IS_DEV = Boolean(((import.meta.env ?? {}) as { readonly DEV?: boolean }).DEV);

export const HOSTED_APP_CHANNEL = null as "latest" | "nightly" | null;
export const HOSTED_APP_CHANNEL_LABEL = null;
export const APP_BASE_NAME = "CommonSwarm";
export const APP_STAGE_LABEL = IS_DEV ? "Dev" : "Beta";
export const APP_DISPLAY_NAME = IS_DEV ? "CommonSwarm (Dev)" : APP_BASE_NAME;
export const APP_VERSION = typeof __COMMONSWARM_APP_VERSION__ === "string" ? __COMMONSWARM_APP_VERSION__ : "0.0.0";
export const DESKTOP_DOWNLOAD_URL = "https://commonswarm.com/download";
export const MOBILE_APP_URL = DESKTOP_DOWNLOAD_URL;

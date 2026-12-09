export type HostedAppChannel = "latest" | "nightly";
export function configuredHostedAppUrl(): string { return window.location.origin; }
export function isHostedStaticApp(url = new URL(window.location.href)): boolean {
  return url.protocol === "app:" || url.protocol === "https:" || url.protocol === "http:";
}
export function hasHostedPairingRequest(_url?: URL): boolean { return false; }

export function buildHostedPairingUrl(_options: object): string { return "/pair"; }
export function buildHostedChannelSelectionUrl(_options: object): string { return "/"; }

export function readHostedPairingRequest(_url?: URL): { host: string; label: string; token: string } | null {
  return null;
}

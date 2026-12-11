export interface CloudPublicConfig {
  readonly relay: { readonly url: string | null };
}

export function hasCloudPublicConfig(): boolean {
  return false;
}

export function resolveCloudPublicConfig(): CloudPublicConfig {
  return { relay: { url: null } };
}

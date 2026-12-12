/**
 * Remote device sources (SSH, Expo and Simlock hosts) stay closed on CommonSwarm: the stock bridge
 * pins every device call to the local host, so their editors would only fail.
 */
export function DeviceSourcesSettings(_props: Record<string, unknown>) {
  return null;
}

import { readStockMarker } from "../../lib/stock-ipc";

export async function readDesktopPrimaryBearerToken(): Promise<string | null> {
  return readStockMarker();
}

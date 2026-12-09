import { layerRemoteHttpClient } from "@stock/client-runtime/rpc";
import { stockFetch } from "../../lib/stock-ipc";

export const layerForCurrentOrigin = () => layerRemoteHttpClient(stockFetch);
export const layer = layerForCurrentOrigin();

import * as Layer from "effect/Layer";
import * as Socket from "effect/socket/Socket";

import { stockSocket } from "../lib/stock-transport";

// Fail-closed remote-only stock WebSocket constructor (zero fallback to ambient WebSocket).
export const layer: Layer.Layer<Socket.WebSocketConstructor> = Layer.succeed(
  Socket.WebSocketConstructor,
  (url, options) =>
    stockSocket(
      url,
      options as Parameters<typeof stockSocket>[1],
    ) as unknown as Socket.WebSocketLike,
);

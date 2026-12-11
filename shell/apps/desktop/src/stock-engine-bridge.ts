import {
  StockEngineBridge as ScopedEngineBridge,
  type StockBridgeOptions as ScopedEngineOptions,
} from "../../../../src/host/broker/stock-engine-bridge.js";
import type { KeybindingRule } from "../../../packages/upstream-orchestration/src/generated/contracts/keybindings.ts";
import { assertTrustedIpcSender } from "./ipc-guard.ts";
import { editStockKeybindings, stockKeybindingsResult } from "./stock-keybindings.ts";

export type {
  StockAccountContext,
  StockCaller,
  StockEngineLease,
  StockSocket,
  StockSocketEvent,
  StockWindow,
} from "../../../../src/host/broker/stock-engine-bridge.js";

export class StockEngineBridge extends ScopedEngineBridge {
  constructor(options: Omit<ScopedEngineOptions, "assertSender" | "keybindings">) {
    super({
      ...options,
      assertSender: (event, frame) => assertTrustedIpcSender(event, frame, options.origins),
      keybindings: {
        edit: (current, method, raw) => editStockKeybindings(current as readonly KeybindingRule[], method, raw),
        result: (current) => stockKeybindingsResult(current as readonly KeybindingRule[]),
      },
    });
  }
}

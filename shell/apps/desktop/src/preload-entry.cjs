"use strict";

const { exposeDesktopPreloadBridge } = require("./upstream-shims/preload.ts");

exposeDesktopPreloadBridge(require("electron"));

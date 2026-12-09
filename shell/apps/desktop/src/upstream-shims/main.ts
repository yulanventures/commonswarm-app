import { handleStdioError } from "../../upstream/src/app/stdioErrors.ts";

for (const stream of [process.stdout, process.stderr]) {
  stream.on("error", handleStdioError);
}

export { launchElectronDesktop } from "../electron-entry.ts";

import { runEmbeddedHostWorker } from "./embedded-worker.js";

runEmbeddedHostWorker().catch(error => {
  process.stderr.write(`CommonSwarm embedded host worker failed: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});

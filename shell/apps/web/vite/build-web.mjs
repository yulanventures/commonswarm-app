import { execFileSync } from "node:child_process";

const capture = process.env.SHELL_CAPTURE === "1";
const args = process.argv.slice(2);
const typecheck = args.includes("--typecheck");
const serve = args.includes("--dev");

function run(binary, params) {
  execFileSync(binary, params, { stdio: "inherit" });
}

run(process.execPath, ["../../scripts/build-upstream-orchestration.mjs"]);
if (!capture) {
  run(process.execPath, ["vite/stock-routes.mjs"]);
  run(process.execPath, ["../../scripts/upstream-mirror.mjs", "verify"]);
}
if (!serve) run("tsc", capture ? ["--noEmit"] : ["-p", "tsconfig.stock.generated.json"]);
if (typecheck) process.exit(0);
run("vite", serve ? [] : ["build"]);
if (!serve && !capture) run(process.execPath, ["../../scripts/check-built-output.mjs", "dist"]);

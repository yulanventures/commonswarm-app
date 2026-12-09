import { execFileSync } from "node:child_process";

const stock = process.env.SHELL_STOCK_ENTRY === "1";
const args = process.argv.slice(2);
const typecheck = args.includes("--typecheck");
const serve = args.includes("--dev");

function run(binary, params) {
  execFileSync(binary, params, { stdio: "inherit" });
}

run(process.execPath, ["../../scripts/build-upstream-orchestration.mjs"]);
if (stock) {
  run(process.execPath, ["vite/stock-routes.mjs"]);
  run(process.execPath, ["../../scripts/upstream-mirror.mjs", "verify"]);
}
if (!serve) run("tsc", stock ? ["-p", "tsconfig.stock.generated.json"] : ["--noEmit"]);
if (typecheck) process.exit(0);
run("vite", serve ? [] : ["build"]);
if (!serve) run(process.execPath, ["../../scripts/check-built-output.mjs", stock ? "dist-stock" : "dist"]);

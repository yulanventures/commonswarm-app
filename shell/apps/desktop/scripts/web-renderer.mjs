import { execFileSync } from "node:child_process";
import { cp, mkdir, rm } from "node:fs/promises";
import { join, resolve } from "node:path";

const shellRoot = resolve(import.meta.dirname, "../../..");
const webRoot = resolve(shellRoot, "apps/web");

export function buildDesktopRenderer(env) {
  for (const stock of ["0", "1"]) {
    execFileSync("pnpm", ["--filter", "@commonswarm/shell-web", "run", "build"], {
      cwd: shellRoot,
      stdio: "inherit",
      env: { ...env, SHELL_STOCK_ENTRY: stock, PUBLIC_BASE_PATH: "/", SHELL_CAPTURE: "0" },
    });
  }
}

export async function stageDesktopRenderer(target, prebuilt) {
  await rm(target, { recursive: true, force: true });
  if (prebuilt) {
    await cp(prebuilt, target, { recursive: true });
    return;
  }
  const legacy = join(webRoot, "dist");
  await cp(join(webRoot, "dist-stock"), target, { recursive: true });
  await cp(join(legacy, "assets"), join(target, "assets"), { recursive: true });
  await mkdir(join(target, "legacy"));
  await cp(join(legacy, "index.html"), join(target, "legacy/index.html"));
}

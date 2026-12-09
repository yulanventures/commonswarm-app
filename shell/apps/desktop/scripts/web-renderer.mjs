import { execFileSync } from "node:child_process";
import { cp, rm } from "node:fs/promises";
import { join, resolve } from "node:path";

const shellRoot = resolve(import.meta.dirname, "../../..");
const webRoot = resolve(shellRoot, "apps/web");

export function buildDesktopRenderer(env) {
  execFileSync("pnpm", ["--filter", "@commonswarm/shell-web", "run", "build"], {
    cwd: shellRoot,
    stdio: "inherit",
    env: { ...env, PUBLIC_BASE_PATH: "/", SHELL_CAPTURE: "0" },
  });
}

export async function stageDesktopRenderer(target, prebuilt) {
  await rm(target, { recursive: true, force: true });
  if (prebuilt) {
    await cp(prebuilt, target, { recursive: true });
    return;
  }
  await cp(join(webRoot, "dist"), target, { recursive: true });
}

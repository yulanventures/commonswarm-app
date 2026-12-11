import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import * as channels from "../apps/desktop/upstream/src/ipc/channels.ts";
import {
  CLI_ARTIFACT_MANIFEST_FILENAME,
  CSWARM_LAUNCHER_MARKER,
  CSWARM_PATH_MARKER,
  DesktopCliCommandManager,
  renderCswarmLauncherScript,
  type CliCommandStatLike,
} from "../apps/desktop/src/cli-command.ts";
import { DESKTOP_APP_ORIGIN } from "../apps/desktop/src/constants.ts";
import type { IpcEventLike } from "../apps/desktop/src/ipc-guard.ts";
import { registerStockDesktopBridge } from "../apps/desktop/src/upstream-shims/stock-desktop.ts";
import { createStockDesktopApi } from "../apps/desktop/src/upstream-shims/stock-preload.ts";
import { auditPackedDesktopBundle } from "../apps/desktop/scripts/after-pack.mjs";
import { stageBundledCliArtifact } from "../apps/desktop/scripts/stage-cli.mjs";

const SAMPLE_CLI_SCRIPT = `#!/usr/bin/env node\nconsole.log("cswarm 0.1.test");\n`;

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function makeTempRoot(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  chmodSync(dir, 0o755);
  return dir;
}

function makeStagedCliFixture(rootDir: string, content = SAMPLE_CLI_SCRIPT): {
  readonly cliDir: string;
  readonly cliPath: string;
  readonly sha256: string;
} {
  const cliDir = join(rootDir, "resources-cli");
  mkdirSync(cliDir, { recursive: true, mode: 0o755 });
  chmodSync(cliDir, 0o755);
  const cliPath = join(cliDir, "cswarm");
  writeFileSync(cliPath, content, { mode: 0o755 });
  chmodSync(cliPath, 0o755);
  const sha = sha256Hex(content);
  writeFileSync(
    join(cliDir, CLI_ARTIFACT_MANIFEST_FILENAME),
    `${JSON.stringify({ schemaVersion: 1, artifact: "cswarm", sha256: sha, files: { cswarm: sha } }, null, 2)}\n`,
    { mode: 0o644 },
  );
  return { cliDir, cliPath, sha256: sha };
}

function makeReleaseCliSource(rootDir: string, content = SAMPLE_CLI_SCRIPT): {
  readonly srcDir: string;
  readonly sha256: string;
} {
  const srcDir = join(rootDir, "dist-release");
  mkdirSync(srcDir, { recursive: true, mode: 0o755 });
  chmodSync(srcDir, 0o755);
  writeFileSync(join(srcDir, "cswarm"), content, { mode: 0o755 });
  chmodSync(join(srcDir, "cswarm"), 0o755);
  const sha = sha256Hex(content);
  writeFileSync(join(srcDir, "cswarm.sha256"), `${sha}  cswarm\n`, { mode: 0o644 });
  return { srcDir, sha256: sha };
}

function makeBridgeHarness(cliCommand: DesktopCliCommandManager) {
  const handlers = new Map<string, (event: IpcEventLike, ...args: unknown[]) => Promise<unknown>>();
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const shell = { mainFrame };
  const trustedOrigins = new Set([DESKTOP_APP_ORIGIN]);

  registerStockDesktopBridge({
    handle: (ch, handler) => {
      handlers.set(ch, handler);
    },
    getShell: () => shell,
    origins: trustedOrigins,
    dispatch: async () => ({ ok: true, data: null }),
    updater: {
      getUpdateState: () => ({
        enabled: false,
        status: "disabled",
        channel: "latest",
        currentVersion: "0.3.27",
        availableVersion: null,
        downloadedVersion: null,
        downloadPercent: null,
        checkedAt: null,
        message: null,
        errorContext: null,
        canRetry: false,
        nativeUpdaterSupported: false,
        canAutoInstall: false,
        releaseTag: null,
        releaseUrl: null,
        downloadUrl: null,
        assetName: null,
        zipAssetName: null,
      }),
      checkForUpdates: async () => ({ status: "disabled", availableVersion: null }),
      downloadUpdate: async () => ({ accepted: false, completed: false, state: {} as never }),
      installUpdate: async () => ({ accepted: false, completed: false, state: {} as never }),
    },
    cliCommand,
    revealWindow: () => {},
    pickFolder: async () => null,
  });

  const invokeFrom = (event: IpcEventLike, ch: string, ...args: unknown[]) => {
    const handler = handlers.get(ch);
    assert.ok(handler, `expected IPC handler registered for ${ch}`);
    return handler(event, ...args);
  };

  const preload = createStockDesktopApi(
    {
      invoke: (ch, ...args) => invokeFrom({ sender: shell, senderFrame: mainFrame }, ch, ...args),
      on: () => {},
      removeListener: () => {},
    },
    {
      customFrontendEnabled: false,
      config: null,
      branding: {
        baseName: "CommonSwarm",
        displayName: "CommonSwarm",
        version: "0.3.27",
        environment: "production",
        channel: "latest",
      },
      relayTelemetryEnabled: false,
      platform: process.platform,
      languages: ["en-US"],
      getZoomFactor: () => 1,
    },
  );

  return { handlers, shell, mainFrame, invokeFrom, preload };
}

test("CLI_COMMAND_* IPC channels enforce assertShellIpcSender (origin, subframe, sender) and 0 arguments", async (t) => {
  const root = makeTempRoot("cs-cli-ipc-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home");
  mkdirSync(home, { mode: 0o755 });
  const { cliDir } = makeStagedCliFixture(root);

  const manager = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
  });
  const { shell, mainFrame, invokeFrom, preload } = makeBridgeHarness(manager);

  const allCliChannels = [
    channels.CLI_COMMAND_GET_STATE_CHANNEL,
    channels.CLI_COMMAND_INSTALL_CHANNEL,
    channels.CLI_COMMAND_UNINSTALL_CHANNEL,
    channels.CLI_COMMAND_ADD_TO_PATH_CHANNEL,
  ] as const;

  for (const ch of allCliChannels) {
    // Foreign origin rejected
    await assert.rejects(
      () => invokeFrom({ sender: shell, senderFrame: { url: "https://evil.example/index.html" } }, ch),
      /untrusted|refused/i,
      `${ch} must reject foreign origin`,
    );

    // Subframe (distinct frame object with same URL) rejected
    await assert.rejects(
      () => invokeFrom({ sender: shell, senderFrame: { url: `${DESKTOP_APP_ORIGIN}/index.html` } }, ch),
      /mainFrame|refused/i,
      `${ch} must reject subframe`,
    );

    // Wrong sender object rejected
    await assert.rejects(
      () => invokeFrom({ sender: { mainFrame }, senderFrame: mainFrame }, ch),
      /shell window|refused/i,
      `${ch} must reject foreign sender`,
    );

    // Extra arguments rejected
    await assert.rejects(
      () => invokeFrom({ sender: shell, senderFrame: mainFrame }, ch, { extra: true }),
      /Unexpected Desktop bridge arguments/i,
      `${ch} must reject extra arguments`,
    );
  }

  // Trusted preload invocation works end-to-end
  const state = await preload.cliCommand.getState();
  assert.equal(state.supported, true);
  assert.equal(state.installedPath, null);
  assert.equal(state.onPath, false);
});

test("happy path: getState, install into ~/.local/bin/cswarm, idempotent addToPath, execute, and uninstall", async (t) => {
  const root = makeTempRoot("cs-cli-local-bin-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home");
  mkdirSync(home, { mode: 0o755 });
  chmodSync(home, 0o755);
  const { cliDir } = makeStagedCliFixture(root);

  const manager = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
  });
  const { preload } = makeBridgeHarness(manager);

  const initial = await preload.cliCommand.getState();
  assert.equal(initial.supported, true);
  assert.equal(initial.installedPath, null);
  assert.equal(initial.onPath, false);
  assert.equal(initial.shadowedBy, undefined);
  assert.equal(initial.pathSetup, undefined);
  assert.ok(initial.launcherPath?.endsWith("/resources-cli/cswarm"));

  // Shell rc must NOT be created or modified on getState or install
  const zshrcPath = join(home, ".zshrc");
  assert.equal(existsSync(zshrcPath), false);

  const afterInstall = await preload.cliCommand.install();
  const canonicalHome = realpathSync(home);
  const expectedInstalled = join(canonicalHome, ".local", "bin", "cswarm");
  assert.equal(afterInstall.supported, true);
  assert.equal(afterInstall.installedPath, expectedInstalled);
  assert.equal(afterInstall.onPath, false);
  assert.deepEqual(afterInstall.pathSetup, { file: "~/.zshrc", added: false });
  assert.equal(existsSync(zshrcPath), false, "install must never edit shell profile automatically");

  // Installed launcher is a 0755 regular file with CommonSwarm marker and actually executes
  const st = lstatSync(expectedInstalled);
  assert.equal(st.isFile(), true);
  assert.equal(st.isSymbolicLink(), false);
  assert.equal(st.mode & 0o777, 0o755);
  const content = readFileSync(expectedInstalled, "utf8");
  assert.ok(content.includes(CSWARM_LAUNCHER_MARKER));

  const output = execFileSync(expectedInstalled, ["--version"], { encoding: "utf8" }).trim();
  assert.equal(output, "cswarm 0.1.test");

  // Explicit addToPath appends one clearly marked block
  const afterPath = await preload.cliCommand.addToPath();
  assert.deepEqual(afterPath.pathSetup, { file: "~/.zshrc", added: true });
  const rcOnce = readFileSync(zshrcPath, "utf8");
  assert.ok(rcOnce.includes(CSWARM_PATH_MARKER));
  assert.ok(rcOnce.includes('export PATH="$PATH:$HOME/.local/bin"'));

  // Second addToPath is idempotent (does not duplicate block)
  const afterPathTwice = await preload.cliCommand.addToPath();
  assert.deepEqual(afterPathTwice.pathSetup, { file: "~/.zshrc", added: true });
  const rcTwice = readFileSync(zshrcPath, "utf8");
  assert.equal(rcTwice, rcOnce);
  assert.equal(rcTwice.split(CSWARM_PATH_MARKER).length - 1, 1);

  // Uninstall removes only our launcher
  const afterUninstall = await preload.cliCommand.uninstall();
  assert.equal(afterUninstall.installedPath, null);
  assert.equal(existsSync(expectedInstalled), false);
});

test("happy path: installs into ~/bin/cswarm when ~/bin is on PATH and rejects addToPath when already on PATH", async (t) => {
  const root = makeTempRoot("cs-cli-home-bin-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home");
  const homeBin = join(home, "bin");
  mkdirSync(homeBin, { recursive: true, mode: 0o755 });
  chmodSync(home, 0o755);
  chmodSync(homeBin, 0o755);
  const { cliDir } = makeStagedCliFixture(root);

  const manager = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: `${homeBin}:/usr/bin:/bin`, SHELL: "/bin/zsh" },
  });

  const installed = await manager.install();
  const canonicalHome = realpathSync(home);
  assert.equal(installed.installedPath, join(canonicalHome, "bin", "cswarm"));
  assert.equal(installed.onPath, true);
  assert.equal(installed.pathSetup, undefined);

  await assert.rejects(() => manager.addToPath(), /already on PATH/i);

  const removed = await manager.uninstall();
  assert.equal(removed.installedPath, null);
  assert.equal(existsSync(join(homeBin, "cswarm")), false);
});

test("refuses to overwrite foreign cswarm, reports shadowedBy, and uninstall refuses to delete foreign cswarm", async (t) => {
  const root = makeTempRoot("cs-cli-foreign-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home");
  const localBin = join(home, ".local", "bin");
  const otherBin = join(root, "other-bin");
  mkdirSync(localBin, { recursive: true, mode: 0o755 });
  mkdirSync(otherBin, { recursive: true, mode: 0o755 });
  chmodSync(home, 0o755);
  chmodSync(join(home, ".local"), 0o755);
  chmodSync(localBin, 0o755);
  const { cliDir } = makeStagedCliFixture(root);

  // Case 1: Foreign cswarm earlier on PATH reports shadowedBy and blocks install
  const foreignOnPath = join(otherBin, "cswarm");
  writeFileSync(foreignOnPath, "#!/bin/sh\necho foreign\n", { mode: 0o755 });
  chmodSync(foreignOnPath, 0o755);

  const shadowedManager = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: `${otherBin}:/usr/bin:/bin`, SHELL: "/bin/zsh" },
  });
  const shadowedState = await shadowedManager.getState();
  assert.equal(shadowedState.shadowedBy, foreignOnPath);
  assert.equal(shadowedState.onPath, false);
  await assert.rejects(() => shadowedManager.install(), /runs first/i);
  assert.equal(existsSync(join(localBin, "cswarm")), false);

  // Case 2: Foreign cswarm directly at ~/.local/bin/cswarm (off PATH) is never overwritten or deleted
  const foreignLocal = join(localBin, "cswarm");
  const foreignBody = "#!/bin/sh\necho keep-me\n";
  writeFileSync(foreignLocal, foreignBody, { mode: 0o755 });
  chmodSync(foreignLocal, 0o755);

  const localConflictManager = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
  });
  await assert.rejects(() => localConflictManager.install(), /Refusing to overwrite/i);
  assert.equal(readFileSync(foreignLocal, "utf8"), foreignBody);

  await assert.rejects(() => localConflictManager.uninstall(), /Refusing to remove foreign cswarm/i);
  assert.equal(readFileSync(foreignLocal, "utf8"), foreignBody);

  // Case 3: Foreign symlink at ~/.local/bin/cswarm is never overwritten or deleted
  rmSync(foreignLocal);
  symlinkSync(foreignOnPath, foreignLocal);
  await assert.rejects(() => localConflictManager.install(), /Refusing to overwrite/i);
  await assert.rejects(() => localConflictManager.uninstall(), /Refusing to remove foreign cswarm/i);
  assert.equal(lstatSync(foreignLocal).isSymbolicLink(), true);
});

test("refuses symlinked, non-owned, group-writable (0775), and world-writable (0777) bin/home/ancestor dirs and shell rc files", async (t) => {
  const root = makeTempRoot("cs-cli-perms-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const { cliDir } = makeStagedCliFixture(root);

  // 1. Symlinked ~/.local/bin refused
  {
    const home = join(root, "home-symlink-bin");
    const target = join(root, "decoy-bin");
    mkdirSync(join(home, ".local"), { recursive: true, mode: 0o755 });
    mkdirSync(target, { mode: 0o755 });
    symlinkSync(target, join(home, ".local", "bin"));
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      homeDir: home,
      env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
    });
    await assert.rejects(() => manager.install(), /symlink/i);
  }

  // 2. Group-writable (0775) and world-writable (0777) ~/.local/bin refused
  for (const badMode of [0o775, 0o777]) {
    const home = join(root, `home-mode-${badMode.toString(8)}`);
    const localBin = join(home, ".local", "bin");
    mkdirSync(localBin, { recursive: true, mode: 0o755 });
    chmodSync(home, 0o755);
    chmodSync(join(home, ".local"), 0o755);
    chmodSync(localBin, badMode);
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      homeDir: home,
      env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
    });
    await assert.rejects(() => manager.install(), /group- or world-writable/i);
  }

  // 3. Group-writable (0775) ancestor dir above HOME refused
  {
    const badParent = join(root, "group-writable-parent");
    const home = join(badParent, "home");
    mkdirSync(home, { recursive: true, mode: 0o755 });
    chmodSync(badParent, 0o775);
    chmodSync(home, 0o755);
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      homeDir: home,
      env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
    });
    await assert.rejects(() => manager.install(), /group- or world-writable/i);
  }

  // 4. Non-owned bin dir, HOME, and shell rc refused (via injected lstatFn)
  {
    const home = join(root, "home-non-owned");
    const localBin = join(home, ".local", "bin");
    mkdirSync(localBin, { recursive: true, mode: 0o755 });
    chmodSync(home, 0o755);
    chmodSync(join(home, ".local"), 0o755);
    chmodSync(localBin, 0o755);
    const canonicalBin = realpathSync(localBin);
    const fakeNonOwned = (p: string): CliCommandStatLike => {
      const st = lstatSync(p);
      if (p === canonicalBin || p === localBin) {
        return {
          uid: 99999,
          mode: st.mode,
          size: st.size,
          isSymbolicLink: () => st.isSymbolicLink(),
          isDirectory: () => st.isDirectory(),
          isFile: () => st.isFile(),
        };
      }
      return st;
    };
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      homeDir: home,
      env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
      lstatFn: fakeNonOwned,
    });
    await assert.rejects(() => manager.install(), /owned by the current user/i);
  }

  // 5. Symlinked, group-writable, world-writable, and non-owned shell rc files refused by addToPath
  {
    const home = join(root, "home-bad-rc");
    mkdirSync(home, { mode: 0o755 });
    chmodSync(home, 0o755);
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      homeDir: home,
      env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
    });
    await manager.install();

    // Symlinked .zshrc
    const outsideTarget = join(root, "outside-rc");
    writeFileSync(outsideTarget, "# outside\n", { mode: 0o644 });
    const zshrc = join(home, ".zshrc");
    symlinkSync(outsideTarget, zshrc);
    await assert.rejects(() => manager.addToPath(), /symlink/i);
    assert.equal(readFileSync(outsideTarget, "utf8"), "# outside\n");

    // Group-writable .zshrc
    rmSync(zshrc);
    writeFileSync(zshrc, "# ok\n", { mode: 0o664 });
    chmodSync(zshrc, 0o664);
    await assert.rejects(() => manager.addToPath(), /group- or world-writable/i);

    // Non-owned .zshrc
    chmodSync(zshrc, 0o644);
    const canonicalZshrc = realpathSync(zshrc);
    const nonOwnedRcManager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      homeDir: home,
      env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
      lstatFn: (p) => {
        const st = lstatSync(p);
        if (p === canonicalZshrc || p === zshrc) {
          return {
            uid: 99999,
            mode: st.mode,
            size: st.size,
            isSymbolicLink: () => st.isSymbolicLink(),
            isDirectory: () => st.isDirectory(),
            isFile: () => st.isFile(),
          };
        }
        return st;
      },
    });
    await assert.rejects(() => nonOwnedRcManager.addToPath(), /owned by the current user/i);
  }
});

test("supports bash (.bashrc on linux, .profile on darwin) and fish config.fish profiles", async (t) => {
  const root = makeTempRoot("cs-cli-shells-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const { cliDir } = makeStagedCliFixture(root);

  // Linux bash -> ~/.bashrc
  {
    const home = join(root, "home-bash-linux");
    mkdirSync(home, { mode: 0o755 });
    chmodSync(home, 0o755);
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      platform: "linux",
      homeDir: home,
      env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/bash" },
    });
    await manager.install();
    const res = await manager.addToPath();
    assert.deepEqual(res.pathSetup, { file: "~/.bashrc", added: true });
    assert.ok(readFileSync(join(home, ".bashrc"), "utf8").includes('export PATH="$PATH:$HOME/.local/bin"'));
  }

  // Fish -> ~/.config/fish/config.fish
  {
    const home = join(root, "home-fish");
    mkdirSync(home, { mode: 0o755 });
    chmodSync(home, 0o755);
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      platform: "darwin",
      homeDir: home,
      env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/opt/homebrew/bin/fish" },
    });
    await manager.install();
    const res = await manager.addToPath();
    assert.deepEqual(res.pathSetup, { file: "~/.config/fish/config.fish", added: true });
    assert.ok(
      readFileSync(join(home, ".config", "fish", "config.fish"), "utf8").includes(
        "fish_add_path --append --path $HOME/.local/bin",
      ),
    );
  }

  // Fish with XDG_CONFIG_HOME inside $HOME creates $XDG_CONFIG_HOME/fish/config.fish (never ~/fish)
  {
    const home = join(root, "home-fish-xdg");
    const customXdg = join(home, "custom-xdg");
    mkdirSync(home, { mode: 0o755 });
    chmodSync(home, 0o755);
    mkdirSync(customXdg, { mode: 0o755 });
    chmodSync(customXdg, 0o755);
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      platform: "darwin",
      homeDir: home,
      env: { HOME: home, XDG_CONFIG_HOME: customXdg, PATH: "/usr/bin:/bin", SHELL: "/opt/homebrew/bin/fish" },
    });
    await manager.install();
    const res = await manager.addToPath();
    assert.deepEqual(res.pathSetup, { file: `${realpathSync(customXdg)}/fish/config.fish`, added: true });
    assert.ok(
      readFileSync(join(customXdg, "fish", "config.fish"), "utf8").includes(
        "fish_add_path --append --path $HOME/.local/bin",
      ),
    );
    assert.equal(existsSync(join(home, "fish")), false);
  }
});

test("bundled CLI verification fails closed on manifest mismatch, group/world-writable binary, or symlink binary", async (t) => {
  const root = makeTempRoot("cs-cli-bundle-verify-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home");
  mkdirSync(home, { mode: 0o755 });
  chmodSync(home, 0o755);

  // Tampered binary (SHA-256 mismatch) -> supported: false
  {
    const sub = join(root, "tampered");
    const { cliDir, cliPath } = makeStagedCliFixture(sub);
    writeFileSync(cliPath, `${SAMPLE_CLI_SCRIPT}// tampered\n`, { mode: 0o755 });
    chmodSync(cliPath, 0o755);
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      homeDir: home,
      env: { HOME: home, PATH: "/usr/bin:/bin" },
    });
    assert.equal((await manager.getState()).supported, false);
    await assert.rejects(() => manager.install(), /unavailable/i);
  }

  // Group-writable bundled binary (0775) -> supported: false
  {
    const sub = join(root, "writable-bin");
    const { cliDir, cliPath } = makeStagedCliFixture(sub);
    chmodSync(cliPath, 0o775);
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      homeDir: home,
      env: { HOME: home, PATH: "/usr/bin:/bin" },
    });
    assert.equal((await manager.getState()).supported, false);
  }

  // Symlink bundled binary -> supported: false
  {
    const sub = join(root, "symlink-bin");
    const { cliDir, cliPath } = makeStagedCliFixture(sub);
    const realTarget = join(sub, "real-cswarm");
    writeFileSync(realTarget, SAMPLE_CLI_SCRIPT, { mode: 0o755 });
    rmSync(cliPath);
    symlinkSync(realTarget, cliPath);
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      homeDir: home,
      env: { HOME: home, PATH: "/usr/bin:/bin" },
    });
    assert.equal((await manager.getState()).supported, false);
  }
});

test("stage-cli.mjs stages valid cswarm + manifest, rejects checksum mismatch, missing shebang, and symlink source, and passes after-pack audit", async (t) => {
  const root = makeTempRoot("cs-stage-cli-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  // 1. Happy path + DesktopCliCommandManager verification + after-pack audit
  const { srcDir, sha256 } = makeReleaseCliSource(root);
  const stagedDir = join(root, "staged-cli");
  const staged = await stageBundledCliArtifact({ cliDir: srcDir, targetDir: stagedDir });
  assert.equal(staged.sha256, sha256);
  assert.equal(lstatSync(join(stagedDir, "cswarm")).mode & 0o777, 0o755);
  const manifest = JSON.parse(readFileSync(join(stagedDir, CLI_ARTIFACT_MANIFEST_FILENAME), "utf8"));
  assert.equal(manifest.schemaVersion, 1);
  assert.equal(manifest.files.cswarm, sha256);

  const home = join(root, "home");
  mkdirSync(home, { mode: 0o755 });
  chmodSync(home, 0o755);
  const manager = new DesktopCliCommandManager({
    cliDir: stagedDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin" },
  });
  assert.equal((await manager.getState()).supported, true);

  // after-pack audit passes cleanly on staged resources/cli and rejects tampering
  const packedDir = join(root, "packed");
  mkdirSync(join(packedDir, "resources", "cli"), { recursive: true, mode: 0o755 });
  writeFileSync(join(packedDir, "resources", "cli", "cswarm"), readFileSync(join(stagedDir, "cswarm")), { mode: 0o755 });
  writeFileSync(
    join(packedDir, "resources", "cli", CLI_ARTIFACT_MANIFEST_FILENAME),
    readFileSync(join(stagedDir, CLI_ARTIFACT_MANIFEST_FILENAME)),
  );
  const auditOk = await auditPackedDesktopBundle(packedDir, { requirePublicConfig: false, requireRuntimeEntries: false });
  assert.equal(auditOk.cliDirsAudited, 1);

  writeFileSync(join(packedDir, "resources", "cli", "cswarm"), `${SAMPLE_CLI_SCRIPT}// tampered\n`);
  await assert.rejects(
    () => auditPackedDesktopBundle(packedDir, { requirePublicConfig: false, requireRuntimeEntries: false }),
    /cli_digest_mismatch/,
  );

  // 2. Rejects checksum mismatch
  {
    const badShaDir = join(root, "bad-sha");
    makeReleaseCliSource(badShaDir);
    writeFileSync(join(badShaDir, "dist-release", "cswarm.sha256"), `${"0".repeat(64)}  cswarm\n`);
    await assert.rejects(
      () => stageBundledCliArtifact({ cliDir: join(badShaDir, "dist-release"), targetDir: join(root, "out-bad-sha") }),
      /SHA-256 mismatch/i,
    );
  }

  // 3. Rejects missing shebang
  {
    const noShebangDir = join(root, "no-shebang");
    makeReleaseCliSource(noShebangDir, 'console.log("no shebang");\n');
    await assert.rejects(
      () =>
        stageBundledCliArtifact({
          cliDir: join(noShebangDir, "dist-release"),
          targetDir: join(root, "out-no-shebang"),
        }),
      /shebang/i,
    );
  }

  // 4. Rejects symlink cswarm source
  {
    const symDir = join(root, "symlink-src");
    makeReleaseCliSource(symDir);
    const realFile = join(symDir, "real-cswarm");
    writeFileSync(realFile, SAMPLE_CLI_SCRIPT, { mode: 0o755 });
    rmSync(join(symDir, "dist-release", "cswarm"));
    symlinkSync(realFile, join(symDir, "dist-release", "cswarm"));
    await assert.rejects(
      () => stageBundledCliArtifact({ cliDir: join(symDir, "dist-release"), targetDir: join(root, "out-sym") }),
      /non-symlink/i,
    );
  }

  // 5. Rejects symlink cliDir source
  {
    const symRoot = join(root, "symlink-dir");
    symlinkSync(srcDir, symRoot);
    await assert.rejects(
      () => stageBundledCliArtifact({ cliDir: symRoot, targetDir: join(root, "out-sym-dir") }),
      /non-symlink/i,
    );
  }

  // 6. Rejects symlink cswarm.sha256 source
  {
    const symShaDir = join(root, "symlink-sha");
    makeReleaseCliSource(symShaDir);
    const realSha = join(symShaDir, "real.sha256");
    writeFileSync(realSha, readFileSync(join(symShaDir, "dist-release", "cswarm.sha256")));
    rmSync(join(symShaDir, "dist-release", "cswarm.sha256"));
    symlinkSync(realSha, join(symShaDir, "dist-release", "cswarm.sha256"));
    await assert.rejects(
      () => stageBundledCliArtifact({ cliDir: join(symShaDir, "dist-release"), targetDir: join(root, "out-sym-sha") }),
      /non-symlink/i,
    );
  }

  // 7. Rejects group/world-writable source directory, binary, and checksum file
  for (const mode of [0o775, 0o777]) {
    const writableDirRoot = join(root, `writable-dir-${mode.toString(8)}`);
    makeReleaseCliSource(writableDirRoot);
    chmodSync(join(writableDirRoot, "dist-release"), mode);
    await assert.rejects(
      () =>
        stageBundledCliArtifact({
          cliDir: join(writableDirRoot, "dist-release"),
          targetDir: join(root, `out-writable-dir-${mode.toString(8)}`),
        }),
      /group- or world-writable/i,
    );

    const writableBinRoot = join(root, `writable-bin-${mode.toString(8)}`);
    makeReleaseCliSource(writableBinRoot);
    chmodSync(join(writableBinRoot, "dist-release", "cswarm"), mode);
    await assert.rejects(
      () =>
        stageBundledCliArtifact({
          cliDir: join(writableBinRoot, "dist-release"),
          targetDir: join(root, `out-writable-bin-${mode.toString(8)}`),
        }),
      /group- or world-writable/i,
    );
  }
  {
    const writableShaRoot = join(root, "writable-sha");
    makeReleaseCliSource(writableShaRoot);
    chmodSync(join(writableShaRoot, "dist-release", "cswarm.sha256"), 0o664);
    await assert.rejects(
      () =>
        stageBundledCliArtifact({
          cliDir: join(writableShaRoot, "dist-release"),
          targetDir: join(root, "out-writable-sha"),
        }),
      /group- or world-writable/i,
    );
  }
});

test("ambiguous PATH entries (leading empty, dot, relative) fail closed and directory names are never trimmed", async (t) => {
  const root = makeTempRoot("cs-cli-path-ambiguous-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const { cliDir } = makeStagedCliFixture(root);
  const home = join(root, "home");
  mkdirSync(home, { mode: 0o755 });
  chmodSync(home, 0o755);

  const localBin = join(home, ".local", "bin");
  for (const [label, pathValue] of [
    ["leading empty", `:${localBin}:/usr/bin`],
    ["embedded empty", `/usr/bin::${localBin}`],
    ["dot entry", `.:${localBin}:/usr/bin`],
    ["relative entry", `rel/bin:${localBin}:/usr/bin`],
  ] as const) {
    const manager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      homeDir: home,
      env: { HOME: home, PATH: pathValue, SHELL: "/bin/zsh" },
    });
    const state = await manager.getState();
    assert.equal(state.onPath, false, `${label}: must not report onPath`);
    assert.match(state.shadowedBy ?? "", /ambiguous PATH entry/i, `${label}: must report ambiguous PATH`);
    assert.equal(state.pathSetup, undefined, `${label}: must not offer pathSetup`);
    await assert.rejects(() => manager.install(), (err: unknown) => {
      assert.equal((err as { code?: string }).code, "ambiguous_path", label);
      return true;
    });
  }

  // Install cleanly on a non-ambiguous PATH, then verify addToPath refuses ambiguous PATH entries too.
  const cleanManager = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
  });
  await cleanManager.install();
  for (const pathValue of [":/usr/bin", ".:/usr/bin", "relative/bin:/usr/bin"]) {
    const ambiguousManager = new DesktopCliCommandManager({
      cliDir,
      isPackaged: true,
      homeDir: home,
      env: { HOME: home, PATH: pathValue, SHELL: "/bin/zsh" },
    });
    const state = await ambiguousManager.getState();
    assert.equal(state.onPath, false);
    assert.match(state.shadowedBy ?? "", /ambiguous PATH entry/i);
    assert.equal(state.pathSetup, undefined);
    await assert.rejects(() => ambiguousManager.addToPath(), (err: unknown) => {
      assert.equal((err as { code?: string }).code, "ambiguous_path");
      return true;
    });
  }

  // A directory name with a trailing space in PATH must not be trimmed into matching ~/.local/bin.
  const spacedManager = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: `${localBin} :/usr/bin`, SHELL: "/bin/zsh" },
  });
  const spacedState = await spacedManager.getState();
  assert.equal(spacedState.onPath, false, "trailing-space PATH entry must not be trimmed to match ~/.local/bin");
});

test("modified-marker wrappers are treated as foreign and concurrent replacements during install/uninstall fail closed", async (t) => {
  const root = makeTempRoot("cs-cli-exact-wrapper-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const { cliDir, cliPath } = makeStagedCliFixture(root);
  const home = join(root, "home");
  const localBin = join(home, ".local", "bin");
  mkdirSync(localBin, { recursive: true, mode: 0o755 });
  chmodSync(home, 0o755);
  chmodSync(join(home, ".local"), 0o755);
  chmodSync(localBin, 0o755);

  // 1. Modified-marker wrapper (valid marker header, extra injected line) is refused by getState, install, and uninstall.
  const targetPath = join(localBin, "cswarm");
  const tampered = `${renderCswarmLauncherScript(realpathSync(cliPath))}echo injected\n`;
  writeFileSync(targetPath, tampered, { mode: 0o755 });
  chmodSync(targetPath, 0o755);

  const manager = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
  });
  assert.equal((await manager.getState()).installedPath, null);
  await assert.rejects(() => manager.install(), (err: unknown) => {
    assert.equal((err as { code?: string }).code, "foreign_cli_present");
    return true;
  });
  await assert.rejects(() => manager.uninstall(), (err: unknown) => {
    assert.equal((err as { code?: string }).code, "foreign_cli_present");
    return true;
  });
  assert.equal(readFileSync(targetPath, "utf8"), tampered, "tampered wrapper remains untouched");

  // 2. Concurrent replacement during install update fails closed and preserves the foreign file.
  rmSync(targetPath);
  await manager.install();
  const foreignScript = "#!/bin/sh\necho foreign-replacement\n";
  const racingInstall = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
    beforeCommitReplaceFn: (path) => {
      rmSync(path);
      writeFileSync(path, foreignScript, { mode: 0o755 });
      chmodSync(path, 0o755);
    },
  });
  await assert.rejects(() => racingInstall.install(), (err: unknown) => {
    assert.equal((err as { code?: string }).code, "foreign_cli_present");
    return true;
  });
  assert.equal(readFileSync(targetPath, "utf8"), foreignScript, "foreign file swapped during install must survive");

  // 3. Concurrent replacement during uninstall fails closed and preserves the foreign file.
  rmSync(targetPath);
  await manager.install();
  const racingUninstall = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
    beforeUnlinkFn: (path) => {
      rmSync(path);
      writeFileSync(path, foreignScript, { mode: 0o755 });
      chmodSync(path, 0o755);
    },
  });
  await assert.rejects(() => racingUninstall.uninstall(), (err: unknown) => {
    assert.equal((err as { code?: string }).code, "foreign_cli_present");
    assert.match((err as Error).message, /restored to /i);
    return true;
  });
  assert.equal(readFileSync(targetPath, "utf8"), foreignScript, "foreign file swapped during uninstall must survive");
});

test("withDirLock rejects second and third contenders without unlinking the active holder's lock", async (t) => {
  const root = makeTempRoot("cs-cli-dir-lock-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const { cliDir } = makeStagedCliFixture(root);
  const home = join(root, "home");
  const localBin = join(home, ".local", "bin");
  mkdirSync(localBin, { recursive: true, mode: 0o755 });
  chmodSync(home, 0o755);
  chmodSync(join(home, ".local"), 0o755);
  chmodSync(localBin, 0o755);

  let releaseHolder!: () => void;
  let holderAcquired!: (lockPath: string) => void;
  const holderEntered = new Promise<string>((resolve) => {
    holderAcquired = resolve;
  });
  const holderGate = new Promise<void>((resolve) => {
    releaseHolder = resolve;
  });

  const contender1 = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
    onLockAcquiredFn: async (lockPath) => {
      holderAcquired(lockPath);
      await holderGate;
    },
  });
  const contender2 = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
  });
  const contender3 = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
  });

  const holderPromise = contender1.install();
  const lockPath = await holderEntered;
  assert.equal(existsSync(lockPath), true, "holder must have created lock file");
  const holderLockStat = lstatSync(lockPath);

  // Second contender fails with cli_busy and MUST NOT delete contender 1's lock file.
  await assert.rejects(() => contender2.install(), (err: unknown) => {
    assert.equal((err as { code?: string }).code, "cli_busy");
    return true;
  });
  assert.equal(existsSync(lockPath), true, "rejected second contender must not unlink active holder lock");
  assert.equal(lstatSync(lockPath).ino, holderLockStat.ino, "active holder lock inode must remain intact");

  // Third contender must STILL be rejected with cli_busy while contender 1 holds the lock.
  await assert.rejects(() => contender3.install(), (err: unknown) => {
    assert.equal((err as { code?: string }).code, "cli_busy");
    return true;
  });
  assert.equal(existsSync(lockPath), true, "third contender must also leave holder lock intact");

  // Release contender 1 -> succeeds and removes its own lock file.
  releaseHolder();
  const result = await holderPromise;
  assert.equal(result.installedPath, join(realpathSync(home), ".local", "bin", "cswarm"));
  assert.equal(existsSync(lockPath), false, "holder must remove its own lock file on completion");
});

test("quarantine preserves and reports displaced foreign content on double-swap and post-quarantine races", async (t) => {
  const root = makeTempRoot("cs-cli-quarantine-race-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const { cliDir } = makeStagedCliFixture(root);
  const home = join(root, "home");
  const localBin = join(home, ".local", "bin");
  mkdirSync(localBin, { recursive: true, mode: 0o755 });
  chmodSync(home, 0o755);
  chmodSync(join(home, ".local"), 0o755);
  chmodSync(localBin, 0o755);

  const targetPath = join(localBin, "cswarm");
  const baseManager = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
  });

  // 1. Double-swap race during install: foreign A swaps in before quarantine, and foreign B appears
  //    at targetPath before restore -> B remains untouched at targetPath AND A is preserved and reported.
  await baseManager.install();
  const foreignA = "#!/bin/sh\necho foreign-A-precious\n";
  const foreignB = "#!/bin/sh\necho foreign-B-untouched\n";
  let installPreservedMsg = "";
  const doubleSwapInstall = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
    beforeCommitReplaceFn: (path) => {
      rmSync(path);
      writeFileSync(path, foreignA, { mode: 0o755 });
      chmodSync(path, 0o755);
    },
    beforeRestoreDisplacedFn: (path) => {
      writeFileSync(path, foreignB, { mode: 0o755 });
      chmodSync(path, 0o755);
    },
  });
  await assert.rejects(() => doubleSwapInstall.install(), (err: unknown) => {
    assert.equal((err as { code?: string }).code, "foreign_cli_present");
    installPreservedMsg = (err as Error).message;
    return true;
  });
  assert.equal(readFileSync(targetPath, "utf8"), foreignB, "foreign B at targetPath must not be overwritten");
  const installMatch = installPreservedMsg.match(/preserved at (.+)\.$/);
  assert.ok(installMatch?.[1], `error must report preserved path, got: ${installPreservedMsg}`);
  assert.equal(readFileSync(installMatch[1], "utf8"), foreignA, "displaced foreign A must be preserved intact");

  // 2. Double-swap race during uninstall: foreign A swapped in before quarantine, foreign B appears before restore.
  rmSync(targetPath);
  await baseManager.install();
  let uninstallPreservedMsg = "";
  const doubleSwapUninstall = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
    beforeUnlinkFn: (path) => {
      rmSync(path);
      writeFileSync(path, foreignA, { mode: 0o755 });
      chmodSync(path, 0o755);
    },
    beforeRestoreDisplacedFn: (path) => {
      writeFileSync(path, foreignB, { mode: 0o755 });
      chmodSync(path, 0o755);
    },
  });
  await assert.rejects(() => doubleSwapUninstall.uninstall(), (err: unknown) => {
    assert.equal((err as { code?: string }).code, "foreign_cli_present");
    uninstallPreservedMsg = (err as Error).message;
    return true;
  });
  assert.equal(readFileSync(targetPath, "utf8"), foreignB, "foreign B at targetPath must survive uninstall race");
  const uninstallMatch = uninstallPreservedMsg.match(/preserved at (.+)\.$/);
  assert.ok(uninstallMatch?.[1], `error must report preserved path, got: ${uninstallPreservedMsg}`);
  assert.equal(readFileSync(uninstallMatch[1], "utf8"), foreignA, "displaced foreign A must survive uninstall race");

  // 3. Post-quarantine publish race: our verified wrapper is quarantined, then a new foreign file appears
  //    at targetPath before linkSync -> non-clobbering linkSync fails EEXIST and leaves foreign file intact.
  rmSync(targetPath);
  await baseManager.install();
  const foreignC = "#!/bin/sh\necho foreign-C-post-quarantine\n";
  const postQuarantineInstall = new DesktopCliCommandManager({
    cliDir,
    isPackaged: true,
    homeDir: home,
    env: { HOME: home, PATH: "/usr/bin:/bin", SHELL: "/bin/zsh" },
    afterQuarantineFn: (path) => {
      writeFileSync(path, foreignC, { mode: 0o755 });
      chmodSync(path, 0o755);
    },
  });
  await assert.rejects(() => postQuarantineInstall.install(), (err: unknown) => {
    assert.equal((err as { code?: string }).code, "foreign_cli_present");
    return true;
  });
  assert.equal(readFileSync(targetPath, "utf8"), foreignC, "post-quarantine foreign file must not be clobbered");
});

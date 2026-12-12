#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const shellRoot = fileURLToPath(new URL("../", import.meta.url));
const inventoryPath = "../src/host/broker/stock-protocol-inventory.ts";
const inventoryPrefix = "export default ";
const inventorySuffix = ";\n";
const mirrorContracts = "packages/upstream-orchestration/upstream/contracts";
const kinds = ["http", "rpc", "event", "subscription"];
// `local_owner_write` and `local_owner_stream` are served only by the Desktop owner session for the
// local owner: provider setup, issue tracker connections, source control sign-in, MCP sign-in and
// the ACP registry. Every other reader compares for an exact `scoped_*` value, so they stay denied there.
const dispositions = new Set([
  "denied", "unavailable", "scoped_read", "scoped_write", "scoped_stream", "host_only",
  "local_owner_write", "local_owner_stream",
]);
const localOwnerOnly = new Map([
  ["local_owner_write", new Set([
    "provider.auth.cancel", "provider.auth.complete", "provider.auth.logout", "provider.auth.removeMethod",
    "provider.auth.respond", "provider.auth.start", "provider.install.cancel", "provider.install.remove",
    "provider.install.start", "server.reclaimDatabaseSpace", "server.refreshUsageRates",
    "server.retryResourceTelemetry", "server.runStorageCleanup", "server.signalProcess", "server.updateProvider",
    "issueTrackers.bindProject", "issueTrackers.connect",
    "sourceControl.signInCancel", "sourceControl.signInStart", "sourceControl.signInWait",
    "mcpGateway.signIn.complete", "mcpGateway.signIn.start", "mcpGateway.signOut",
    "provider.mcpSignIn.complete", "provider.mcpSignIn.start", "tools.agentMcpServers",
    "server.acceptAcpRegistryUrlAuth", "server.disableAcpRegistryProvider", "server.logoutAcpRegistry",
    "server.prepareAcpRegistryAgent", "server.setAcpRegistryProvider", "server.uninstallAcpRegistryManagedBinary",
    "device.action", "device.close", "device.configure", "device.open", "device.shutdown",
    "peerLinks.answerRequest", "peerLinks.link", "peerLinks.unlink",
    "threadHandoff.adopt", "threadHandoff.cancel", "threadHandoff.start",
  ])],
  ["local_owner_stream", new Set([
    "provider.auth.subscribe", "provider.install.subscribe",
    "server.getDatabaseStorage", "server.getStorageCleanupReport", "subscribeResourceTelemetry",
    "subscribeDeviceState",
  ])],
]);
const neverAdmitted = [
  "server.updateServer", "server.updateServerWithProgress", "server.getNpmRelease", "server.commitDesktopUpdate",
];
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const sort = (keys) => [...keys].sort();
const sourceFiles = (root) => readdirSync(root, { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile() && entry.name.endsWith(".ts") &&
    !/(?:^|[/.-])(?:test|testkit|fixtures|bench)(?:[/.-]|$)/.test(join(entry.parentPath, entry.name)))
  .map((entry) => join(entry.parentPath, entry.name)).sort();

function readContractSources(root) {
  return new Map(sourceFiles(root).map((file) => [relative(root, file), readFileSync(file, "utf8")]));
}

function readServerSources(upstream) {
  return new Map([
    ...readContractSources(join(upstream, "apps/server/src")),
    ...[...readContractSources(join(upstream, "packages/shared/src"))].map(([file, source]) => [`shared/${file}`, source]),
  ]);
}

// Every shell app pins the same TypeScript, but a filtered install has only some apps:
// the site build installs only Web. Desktop stays first so full installs are unchanged.
const TYPESCRIPT_HOSTS = ["../apps/desktop/package.json", "../apps/web/package.json", "../apps/mobile/package.json"];

export function loadTypeScript(hosts = TYPESCRIPT_HOSTS) {
  for (const host of hosts) {
    try {
      return createRequire(new URL(host, import.meta.url))("typescript");
    } catch (error) {
      if (error?.code !== "MODULE_NOT_FOUND") throw error;
    }
  }
  throw new Error(`The stock protocol inventory needs typescript, but no shell app has it installed (${hosts.join(", ")}).`);
}

export function extractSurface(contracts, server = new Map()) {
  const ts = loadTypeScript();
  const surface = Object.fromEntries(kinds.map((kind) => [kind, new Set()]));
  const serverRoutes = new Set();
  const values = new Map();
  const files = [];
  for (const [inputs, isServer] of [[contracts, false], [server, true]]) {
    for (const [name, content] of inputs) {
      const file = ts.createSourceFile(name, content, ts.ScriptTarget.Latest, true);
      files.push({ file, isServer });
      const collect = (node) => {
        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
          const name = node.name.text;
          const value = node.initializer;
          if (ts.isStringLiteralLike(value) || ts.isTemplateExpression(value)) values.set(name, value);
          if (name.endsWith("WS_METHODS")) {
            const object = ts.isAsExpression(value) ? value.expression : value;
            if (!ts.isObjectLiteralExpression(object)) throw new Error(`Unknown RPC registry: ${name}`);
            for (const prop of object.properties) {
              if (!ts.isPropertyAssignment(prop) || !ts.isStringLiteralLike(prop.initializer)) {
                throw new Error(`Unknown RPC declaration in ${name}`);
              }
              values.set(`${name}.${prop.name.getText(file)}`, prop.initializer);
              surface.rpc.add(prop.initializer.text);
            }
          }
        }
        ts.forEachChild(node, collect);
      };
      collect(file);
    }
  }
  const literal = (node, depth = 0) => {
    if (!node || depth > 8) throw new Error("Protocol route or method must have a static name");
    if (ts.isStringLiteralLike(node)) return node.text;
    if (ts.isTemplateExpression(node)) {
      return node.head.text + node.templateSpans.map((span) =>
        literal(span.expression, depth + 1) + span.literal.text).join("");
    }
    const key = node.getText();
    const value = values.get(key) ?? (ts.isPropertyAccessExpression(node) ? values.get(node.name.text) : undefined);
    if (value) return literal(value, depth + 1);
    throw new Error(`Review unresolved protocol expression ${key}`);
  };
  for (const { file, isServer } of files) {
    const visit = (node) => {
      if (ts.isCallExpression(node)) {
        const name = node.expression.getText(file);
        const [first, second] = node.arguments;
        if (name.startsWith("HttpApiEndpoint.") && /^(get|post|put|patch|del|delete|options|head|all)$/.test(name.split(".")[1])) {
          const verb = name.split(".")[1].toUpperCase().replace(/^DEL$/, "DELETE");
          surface.http.add(`${verb} ${literal(second)}`);
        } else if (isServer && (name === "HttpRouter.add" || name === "router.add")) {
          serverRoutes.add(`${literal(first)} ${literal(second)}`);
        } else if (name === "Rpc.make") {
          const method = literal(first);
          surface.rpc.add(method);
          if (second && ts.isObjectLiteralExpression(second) && second.properties.some(
            (prop) => ts.isPropertyAssignment(prop) && prop.name.getText(file) === "stream" &&
              prop.initializer.kind === ts.SyntaxKind.TrueKeyword,
          )) surface.subscription.add(method);
        } else if (!isServer && name === "Schema.TaggedStruct" && first && ts.isStringLiteralLike(first)) {
          surface.event.add(`${file.fileName}:${first.text}`);
        }
      }
      if (!isServer && ts.isPropertyAssignment(node) && /^(type|kind|_tag)$/.test(node.name.getText(file))) {
        const value = node.initializer;
        if (ts.isCallExpression(value) && /^Schema\.Literals?$/.test(value.expression.getText(file))) {
          const first = value.arguments[0];
          for (const variant of first && ts.isArrayLiteralExpression(first) ? first.elements : [first]) {
            if (variant && ts.isStringLiteralLike(variant)) surface.event.add(`${file.fileName}:${variant.text}`);
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(file);
  }
  return { surface, serverRoutes: sort(serverRoutes) };
}

export function assertClassified(surface, classifications) {
  const problems = [];
  for (const kind of kinds) {
    for (const entry of sort(surface[kind])) {
      if (!Object.hasOwn(classifications[kind], entry)) problems.push(`unclassified ${kind}: ${entry}`);
      else if (!dispositions.has(classifications[kind][entry])) problems.push(`invalid disposition for ${kind}: ${entry}`);
    }
    for (const [entry, disposition] of Object.entries(classifications[kind])) {
      const allowed = localOwnerOnly.get(disposition);
      if (allowed && ((kind !== "rpc" && kind !== "subscription") || !allowed.has(entry))) {
        problems.push(`local owner disposition is not reviewed for ${kind}: ${entry}`);
      }
      if (neverAdmitted.includes(entry) && disposition !== "unavailable") {
        problems.push(`host update surface must stay unavailable for ${kind}: ${entry}`);
      }
    }
    for (const entry of Object.keys(classifications[kind])) {
      if (!surface[kind].has(entry)) problems.push(`stale ${kind}: ${entry}`);
    }
  }
  if (problems.length) throw new Error(problems.join("\n"));
}

export function verifyInventory(root = shellRoot, upstream) {
  const source = readFileSync(join(root, inventoryPath), "utf8");
  if (!source.startsWith(inventoryPrefix) || !source.endsWith(inventorySuffix)) {
    throw new Error("Expected the stock inventory to export a plain JSON object.");
  }
  const inventory = JSON.parse(source.slice(inventoryPrefix.length, -inventorySuffix.length));
  const { pinnedCommit } = JSON.parse(readFileSync(join(root, "UPSTREAM_MIRROR.json"), "utf8"));
  if (inventory.version !== 1 || inventory.pinnedCommit !== pinnedCommit) {
    throw new Error("Stock protocol pin changed. Review and regenerate the inventory from the pinned server and contracts.");
  }
  const contracts = readContractSources(join(root, mirrorContracts));
  const { surface } = extractSurface(contracts);
  if (upstream) {
    const git = (...args) => execFileSync("git", ["-C", upstream, ...args], { encoding: "utf8" }).trim();
    if (git("rev-parse", "HEAD") !== pinnedCommit ||
        git("status", "--porcelain", "--", "apps/server/src", "packages/contracts/src")) {
      throw new Error("Stock inventory requires a clean upstream checkout at the mirror pin.");
    }
    const serverTree = git("rev-parse", "HEAD:apps/server/src");
    const { serverRoutes } = extractSurface(contracts, readServerSources(upstream));
    if (serverTree !== inventory.serverTree || JSON.stringify(serverRoutes) !== JSON.stringify(inventory.serverRoutes)) {
      throw new Error("Stock server protocol source changed. Review new routes and server-only protocol before updating the inventory.");
    }
  }
  for (const route of inventory.serverRoutes) surface.http.add(route);
  assertClassified(surface, inventory.classifications);
  if (hash(JSON.stringify([...contracts])) !== inventory.contractsDigest) {
    throw new Error("Stock contracts changed. Review the protocol shapes and refresh the inventory digest.");
  }
  return Object.fromEntries(kinds.map((kind) => [kind, surface[kind].size]));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [flag, upstream] = process.argv.slice(2);
  if (flag === "--inspect" && upstream) {
    const contracts = readContractSources(join(shellRoot, mirrorContracts));
    const { surface, serverRoutes } = extractSurface(contracts, readServerSources(upstream));
    for (const route of serverRoutes) surface.http.add(route);
    const git = (...args) => execFileSync("git", ["-C", upstream, ...args], { encoding: "utf8" }).trim();
    // This output is a review ledger. Every entry still needs an explicit disposition.
    process.stdout.write(inventoryPrefix + JSON.stringify({
      version: 1,
      pinnedCommit: git("rev-parse", "HEAD"),
      serverTree: git("rev-parse", "HEAD:apps/server/src"),
      contractsDigest: hash(JSON.stringify([...contracts])),
      serverRoutes,
      classifications: Object.fromEntries(kinds.map((kind) =>
        [kind, Object.fromEntries(sort(surface[kind]).map((entry) => [entry, "REVIEW"]))])),
    }, null, 2) + inventorySuffix);
  } else {
    if (flag && (flag !== "--from" || !upstream)) throw new Error("Use --from or --inspect with a pinned checkout.");
    const counts = verifyInventory(shellRoot, upstream);
    console.log(`stock protocol inventory ok: ${Object.entries(counts).map(([key, count]) => `${count} ${key}`).join(", ")}`);
  }
}

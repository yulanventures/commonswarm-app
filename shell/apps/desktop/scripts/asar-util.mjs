/**
 * Zero-dependency Chromium/Electron ASAR Pickle reader & writer for `shell/apps/desktop`.
 *
 * Used by `scripts/after-pack.mjs` to inspect every entry inside packed `.asar` archives
 * (never blindly skipping `app.asar`) and by `scripts/package-unsigned.mjs` to assemble a
 * reproducible unsigned `resources/app.asar` staging artifact.
 */
import { lstat, readdir, readFile, realpath, writeFile } from "node:fs/promises";
import { join, posix, sep } from "node:path";

function align4(n) {
  return (n + 3) & ~3;
}

/**
 * Parse a Chromium/Electron `.asar` buffer and enumerate every file/link entry fail-closed.
 */
export function parseAsarBuffer(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.byteLength < 16) {
    throw new Error("ASAR archive is truncated (< 16 bytes).");
  }
  const sizePicklePayload = buffer.readUInt32LE(0);
  const headerSize = buffer.readUInt32LE(4);
  if (sizePicklePayload !== 4 || headerSize < 8) {
    throw new Error("ASAR size pickle header is invalid.");
  }
  const dataOffset = 8 + headerSize;
  if (dataOffset > buffer.byteLength) {
    throw new Error("ASAR header extends past end of file.");
  }
  const headerPicklePayload = buffer.readUInt32LE(8);
  const jsonByteLen = buffer.readUInt32LE(12);
  if (headerPicklePayload > headerSize - 4 || 4 + jsonByteLen > headerPicklePayload || 16 + jsonByteLen > dataOffset) {
    throw new Error("ASAR JSON header length is out of bounds.");
  }

  let header;
  try {
    header = JSON.parse(buffer.subarray(16, 16 + jsonByteLen).toString("utf8"));
  } catch {
    throw new Error("ASAR header is malformed JSON.");
  }
  if (!header || typeof header !== "object" || !header.files || typeof header.files !== "object" || Array.isArray(header.files)) {
    throw new Error("ASAR header missing root files map.");
  }

  const entries = [];

  function walkNode(filesMap, prefix) {
    for (const [name, node] of Object.entries(filesMap)) {
      if (
        typeof name !== "string" ||
        name.length === 0 ||
        name === "." ||
        name === ".." ||
        name.includes("/") ||
        name.includes("\\") ||
        name.includes("\0")
      ) {
        throw new Error(`ASAR contains invalid entry name: ${String(name)}`);
      }
      if (!node || typeof node !== "object" || Array.isArray(node)) {
        throw new Error(`ASAR entry is malformed: ${name}`);
      }
      const entryPath = prefix ? `${prefix}/${name}` : name;

      if (typeof node.link === "string") {
        const linkTarget = node.link;
        if (linkTarget.startsWith("/") || linkTarget.startsWith("\\")) {
          throw new Error(`ASAR link escapes archive root: ${entryPath} -> ${linkTarget}`);
        }
        const normalized = posix.normalize(posix.join(prefix || ".", linkTarget));
        if (normalized === ".." || normalized.startsWith("../")) {
          throw new Error(`ASAR link escapes archive root: ${entryPath} -> ${linkTarget}`);
        }
        entries.push({ kind: "link", name, path: entryPath, link: linkTarget });
        continue;
      }

      if (node.files !== undefined) {
        if (!node.files || typeof node.files !== "object" || Array.isArray(node.files)) {
          throw new Error(`ASAR directory entry is malformed: ${entryPath}`);
        }
        walkNode(node.files, entryPath);
        continue;
      }

      const size = node.size;
      if (typeof size !== "number" || !Number.isSafeInteger(size) || size < 0) {
        throw new Error(`ASAR file entry has invalid size: ${entryPath}`);
      }
      if (node.unpacked === true) {
        entries.push({ kind: "unpacked", name, path: entryPath, size });
        continue;
      }
      if (typeof node.offset !== "string" || !/^\d+$/.test(node.offset)) {
        throw new Error(`ASAR file entry has invalid offset: ${entryPath}`);
      }
      const offsetNum = Number(node.offset);
      const start = dataOffset + offsetNum;
      const end = start + size;
      if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < dataOffset || end > buffer.byteLength) {
        throw new Error(`ASAR file entry bounds exceed archive size: ${entryPath}`);
      }
      entries.push({
        kind: "file",
        name,
        path: entryPath,
        size,
        readBytes: () => buffer.subarray(start, end),
      });
    }
  }

  walkNode(header.files, "");
  return { header, entries };
}

/**
 * Create a Chromium/Electron-compatible `.asar` binary from an in-memory map of
 * relative POSIX paths -> Buffer | string (deterministic key order).
 */
export function buildAsarBufferFromFiles(fileMap) {
  const rootFiles = {};
  const chunks = [];
  let currentOffset = 0;

  const sortedPaths = Object.keys(fileMap).sort();
  for (const relPath of sortedPaths) {
    const parts = relPath.split("/").filter((p) => p.length > 0);
    if (parts.length === 0 || parts.some((p) => p === "." || p === "..")) {
      throw new Error(`Invalid ASAR file path: ${relPath}`);
    }
    const raw = fileMap[relPath];
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(String(raw), "utf8");

    let cursor = rootFiles;
    for (let i = 0; i < parts.length - 1; i += 1) {
      const segment = parts[i];
      if (!cursor[segment]) {
        cursor[segment] = { files: {} };
      }
      cursor = cursor[segment].files;
    }
    const leaf = parts[parts.length - 1];
    cursor[leaf] = {
      size: buf.byteLength,
      offset: String(currentOffset),
    };
    chunks.push(buf);
    currentOffset += buf.byteLength;
  }

  const jsonBuf = Buffer.from(JSON.stringify({ files: rootFiles }), "utf8");
  const paddedJsonLen = align4(jsonBuf.byteLength);
  const headerPicklePayloadSize = 4 + paddedJsonLen;
  const headerSize = 4 + headerPicklePayloadSize;

  const headerBuf = Buffer.alloc(8 + headerSize);
  headerBuf.writeUInt32LE(4, 0);
  headerBuf.writeUInt32LE(headerSize, 4);
  headerBuf.writeUInt32LE(headerPicklePayloadSize, 8);
  headerBuf.writeUInt32LE(jsonBuf.byteLength, 12);
  jsonBuf.copy(headerBuf, 16);

  return Buffer.concat([headerBuf, ...chunks]);
}

/**
 * Pack an on-disk directory into a valid `.asar` archive (refusing symlinks escaping sourceDir).
 */
export async function packDirectoryToAsar(sourceDir, outFilePath) {
  const canonicalRoot = await realpath(sourceDir);
  const fileMap = {};

  async function walk(dir, relPrefix) {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const fullPath = join(dir, entry.name);
      const st = await lstat(fullPath);
      if (st.isSymbolicLink()) {
        const resolved = await realpath(fullPath).catch(() => null);
        if (!resolved || (resolved !== canonicalRoot && !resolved.startsWith(`${canonicalRoot}${sep}`))) {
          throw new Error(`Refused to pack symlink escaping source root: ${entry.name}`);
        }
        continue;
      }
      const nextRel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      if (st.isDirectory()) {
        await walk(fullPath, nextRel);
      } else if (st.isFile()) {
        fileMap[nextRel] = await readFile(fullPath);
      }
    }
  }

  await walk(canonicalRoot, "");
  const asarBuf = buildAsarBufferFromFiles(fileMap);
  await writeFile(outFilePath, asarBuf);
  return { fileCount: Object.keys(fileMap).length, byteLength: asarBuf.byteLength };
}

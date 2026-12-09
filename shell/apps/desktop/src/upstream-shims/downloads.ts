import { randomUUID } from "node:crypto";
import { CHAT_ATTACHMENT_MAX_BYTES, FILE_CONTENT_WARNING, resolveSafeStorageUrl, type PinnedAccountContext } from "../../../../packages/contracts/src/index.ts";
import { fileDownloadUrlCommand, isWorkspaceFileUuid, type ShellConnectionManager } from "../../../../packages/runtime/src/index.ts";
import { assertStrictPayloadObject, DesktopIpcSecurityError, type IpcFrameLike } from "../ipc-guard.ts";
import { handleQuarantinedDownload, type DownloadItemLike } from "../window-security.ts";

export { FILE_CONTENT_WARNING as DOWNLOAD_WARNING };

export const ATTACHMENT_PROTOCOL_PREFIX = "app://commonswarm/_desktop-attachments/";

interface DownloadWindow {
  readonly mainFrame: IpcFrameLike;
  downloadURL?(url: string): void;
}

interface AttachmentDownload {
  readonly frame: IpcFrameLike;
  readonly shell: DownloadWindow;
  readonly isCurrent: () => boolean;
  readonly filename: string;
  readonly expiresAt: number;
  bytes: Uint8Array<ArrayBuffer> | null;
}

export class ShellDownloads {
  private readonly pending = new Map<string, AttachmentDownload>();
  private preparing = false;

  constructor(private readonly connection: ShellConnectionManager, private readonly apiUrl: string) {}

  async save(
    shell: DownloadWindow,
    context: PinnedAccountContext,
    payload: unknown,
    isShellCurrent: () => boolean,
    confirm: () => Promise<boolean>,
  ): Promise<boolean> {
    const { fileId, versionN, filename } = assertStrictPayloadObject(payload, new Set(["fileId", "versionN", "filename"]), "download:save");
    if (typeof fileId !== "string" || !isWorkspaceFileUuid(fileId) ||
        (versionN !== null && versionN !== undefined && (typeof versionN !== "number" || !Number.isSafeInteger(versionN) || versionN < 1)) ||
        typeof filename !== "string" || filename.length > 512) {
      throw new DesktopIpcSecurityError("invalid_payload", "Invalid attachment download.");
    }
    const workspaceId = context.workspaceId;
    const isCurrent = () => isShellCurrent() && context.isCurrent(workspaceId);
    if (!workspaceId || !shell.downloadURL || !isCurrent() || this.preparing) return false;
    this.preparing = true;
    try {
      for (const [key, download] of this.pending) {
        if (download.expiresAt <= Date.now() || !download.isCurrent()) this.pending.delete(key);
      }
      if (this.pending.size >= 4) return false;
      const data = await this.connection.command<Record<string, unknown>>(context, {
        commandId: randomUUID(),
        workspaceId,
        command: fileDownloadUrlCommand({ fileId: fileId.toLowerCase(), versionN }),
      });
      if (!isCurrent() || !await confirm() || !isCurrent()) return false;
      let bytes: Uint8Array<ArrayBuffer>;
      if (typeof data.download_path === "string") {
        resolveSafeStorageUrl(this.apiUrl, data.download_path);
        const file = await this.connection.downloadStorageBytes(context, {
          workspaceId,
          downloadPath: data.download_path,
          maxBytes: CHAT_ATTACHMENT_MAX_BYTES,
        });
        if (file.size > CHAT_ATTACHMENT_MAX_BYTES) throw new Error("Attachment exceeds the download size limit.");
        bytes = new Uint8Array(await file.arrayBuffer());
      } else if (typeof data.content_b64 === "string" && data.content_b64.length <= Math.ceil(CHAT_ATTACHMENT_MAX_BYTES / 3) * 4) {
        bytes = Uint8Array.from(Buffer.from(data.content_b64, "base64"));
      } else {
        throw new Error("The file service did not return a valid attachment.");
      }
      if (bytes.byteLength > CHAT_ATTACHMENT_MAX_BYTES) throw new Error("Attachment exceeds the download size limit.");
      if (!isCurrent()) return false;
      const url = ATTACHMENT_PROTOCOL_PREFIX + randomUUID();
      const download = { shell, frame: shell.mainFrame, isCurrent, filename, expiresAt: Date.now() + 30_000, bytes };
      this.pending.set(url, download);
      const timer = setTimeout(() => this.pending.delete(url), 30_000);
      timer.unref();
      try {
        shell.downloadURL(url);
      } catch (error) {
        this.pending.delete(url);
        throw error;
      }
      return true;
    } finally {
      this.preparing = false;
    }
  }

  read(url: string, method: string): Response {
    const download = this.pending.get(url);
    if (method !== "GET" || !download?.bytes || !download.isCurrent() || download.expiresAt <= Date.now()) {
      return new Response(null, { status: 404 });
    }
    const bytes = download.bytes;
    download.bytes = null;
    return new Response(bytes, { headers: {
      "Content-Type": "application/octet-stream",
      "Content-Disposition": "attachment",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    } });
  }

  accept(shell: DownloadWindow, item: DownloadItemLike, downloadsDir: string): boolean {
    const chain = item.getURLChain();
    if (chain.length !== 1) return false;
    const download = this.pending.get(chain[0]!);
    if (!download || download.shell !== shell || download.frame !== shell.mainFrame ||
        download.bytes !== null || !download.isCurrent() || download.expiresAt <= Date.now()) return false;
    this.pending.delete(chain[0]!);
    handleQuarantinedDownload(item, downloadsDir, download.filename || item.getFilename());
    return true;
  }

  clear(): void {
    this.pending.clear();
  }
}

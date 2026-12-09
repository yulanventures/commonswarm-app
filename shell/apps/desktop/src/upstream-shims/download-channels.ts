export const ATTACHMENT_DOWNLOAD_CHANNEL = "commonswarm:download:save";

export interface DesktopAttachmentRequest {
  readonly fileId: string;
  readonly versionN?: number | null;
  readonly filename: string;
}

import { localFileUrl as stockLocalFileUrl } from "~upstream/components/files/archiveImageUrl";

export { archiveImageUrl } from "~upstream/components/files/archiveImageUrl";

export function localFileUrl(file: Blob, name: string) {
  // The native PDF iframe is unsandboxed. Its blob type must be independent of upload metadata.
  const preview = /\.pdf$/i.test(name) && file.type !== "application/pdf"
    ? file.slice(0, file.size, "application/pdf")
    : file;
  return stockLocalFileUrl(preview, name);
}

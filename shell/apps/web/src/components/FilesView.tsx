import { FILE_CONTENT_WARNING, type WorkspaceFileRecord } from "../../../../packages/contracts/src/index.ts";

export interface FilesViewProps {
  readonly files: readonly WorkspaceFileRecord[];
  readonly onRefresh: () => Promise<void>;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * Workspace file browser.
 * Preserves FILE_CONTENT_WARNING: declared content_type and file bytes are untrusted;
 * never renders inline HTML/SVG bytes.
 */
export function FilesView({ files, onRefresh }: FilesViewProps) {
  return (
    <div className="cs-stage">
      <header className="cs-topbar">
        <span className="cs-topbar-title">Files</span>
        <button type="button" className="cs-btn" onClick={() => void onRefresh()}>
          Refresh
        </button>
      </header>

      <div className="cs-banner cs-banner-warn" role="note">
        <span>{FILE_CONTENT_WARNING}</span>
      </div>

      <div className="cs-pane">
        <table className="cs-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Declared type</th>
              <th>Size</th>
              <th>Uploaded</th>
              <th>Download</th>
            </tr>
          </thead>
          <tbody>
            {files.map((file) => (
              <tr key={file.fileId}>
                <td>
                  <strong>{file.name}</strong>
                  {file.sha256 ? <div className="cs-mono cs-meta">{file.sha256.slice(0, 12)}</div> : null}
                </td>
                <td className="cs-mono">{file.contentType}</td>
                <td className="cs-mono">{formatBytes(file.sizeBytes)}</td>
                <td className="cs-meta">{file.uploadedAt ?? "—"}</td>
                <td>
                  {file.downloadUrl ? (
                    <a
                      className="cs-btn"
                      href={file.downloadUrl}
                      download={file.name}
                      rel="noopener noreferrer"
                    >
                      Download
                    </a>
                  ) : (
                    <span className="cs-meta">—</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

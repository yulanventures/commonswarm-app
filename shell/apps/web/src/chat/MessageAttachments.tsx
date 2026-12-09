import { DownloadIcon, FileIcon, ImageIcon } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { AttachmentImage } from "../upstream-shims/channel-stock.js";
import {
  FILE_CONTENT_WARNING,
  canPreviewChatAttachment,
  chatImagePreviewFailure,
  type SignalAttachmentRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  formatAttachmentBytes,
  type AttachmentMediaResult,
} from "../../../../packages/runtime/src/index.ts";
import { startDesktopAttachmentDownload, resolveAttachmentPreviewSrc, triggerAttachmentDownload } from "./attachment-media.ts";
import { loadBoundedAttachmentPreview } from "./attachment-preview-queue.ts";
import { ImageLightbox, type LightboxImageItem } from "./ImageLightbox.tsx";

const PREVIEW_RETRY_DELAY_MS = 1_500;
const PREVIEW_INTERSECTION_MARGIN = "200px 0px";

export type LoadAttachmentBlob = (
  attachment: SignalAttachmentRecord & {
    readonly purpose?: "preview" | "download";
    readonly forceFresh?: boolean;
  },
  signal?: AbortSignal,
) => Promise<AttachmentMediaResult>;

async function downloadAttachment(attachment: SignalAttachmentRecord, load: LoadAttachmentBlob): Promise<void> {
  const desktop = startDesktopAttachmentDownload({
    fileId: attachment.fileId, versionN: attachment.versionN, filename: attachment.name,
  });
  if (desktop) {
    await desktop;
    return;
  }
  const media = await load({ ...attachment, purpose: "download", forceFresh: true });
  triggerAttachmentDownload(media, attachment.name);
}

function ImageAttachmentTile({
  attachment,
  onLoadAttachment,
  onReadyChange,
  onExpand,
}: {
  readonly attachment: SignalAttachmentRecord;
  readonly onLoadAttachment?: LoadAttachmentBlob;
  readonly onReadyChange: (id: string, entry: LightboxImageItem | null) => void;
  readonly onExpand: (id: string) => void;
}) {
  const id = `${attachment.fileId}:${attachment.versionN}`;
  const loaderRef = useRef(onLoadAttachment);
  loaderRef.current = onLoadAttachment;
  const readyChangeRef = useRef(onReadyChange);
  readyChangeRef.current = onReadyChange;
  const hasLoader = Boolean(onLoadAttachment);

  const [state, setState] = useState<
    | { readonly status: "loading" }
    | { readonly status: "ready"; readonly url: string }
    | { readonly status: "unavailable" }
  >({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [inView, setInView] = useState(() => typeof IntersectionObserver === "undefined");
  const placeholderRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (inView) return;
    if (typeof IntersectionObserver === "undefined") {
      setInView(true);
      return;
    }
    const node = placeholderRef.current;
    if (!node) return;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setInView(true);
          observer.disconnect();
        }
      },
      { rootMargin: PREVIEW_INTERSECTION_MARGIN },
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [inView, id]);

  useEffect(() => {
    const load = loaderRef.current;
    if (!load) {
      readyChangeRef.current(id, null);
      setState({ status: "unavailable" });
      return;
    }
    if (!inView) {
      return;
    }
    const controller = new AbortController();
    let revokePreview: (() => void) | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    setState({ status: "loading" });
    void loadBoundedAttachmentPreview(
      load,
      {
        fileId: attachment.fileId,
        versionN: attachment.versionN,
        name: attachment.name,
        contentType: attachment.contentType,
        sizeBytes: attachment.sizeBytes,
        purpose: "preview",
        forceFresh: attempt > 0,
      },
      controller.signal,
    )
      .then((media) => {
        if (controller.signal.aborted) return;
        const resolved = resolveAttachmentPreviewSrc(media);
        if (!resolved) {
          throw new Error("No preview media returned.");
        }
        revokePreview = resolved.revoke;
        readyChangeRef.current(id, {
          id,
          name: attachment.name,
          src: resolved.src,
          onDownload: () => {
            const current = loaderRef.current;
            if (current && !controller.signal.aborted) void downloadAttachment(attachment, current).catch(() => {});
          },
        });
        setState({ status: "ready", url: resolved.src });
      })
      .catch(() => {
        if (controller.signal.aborted) return;
        readyChangeRef.current(id, null);
        if (chatImagePreviewFailure(attempt) === "retry") {
          retryTimer = setTimeout(() => {
            if (!controller.signal.aborted) setAttempt((n) => n + 1);
          }, PREVIEW_RETRY_DELAY_MS);
        } else {
          setState({ status: "unavailable" });
        }
      });
    return () => {
      controller.abort();
      if (retryTimer !== null) clearTimeout(retryTimer);
      readyChangeRef.current(id, null);
      revokePreview?.();
    };
  }, [id, attachment.fileId, attachment.versionN, attachment.name, attachment.contentType, attachment.sizeBytes, hasLoader, attempt, inView]);

  if (state.status === "ready") {
    return (
      <button
        type="button"
        data-slot="message-image-btn"
        aria-label={`Preview ${attachment.name}`}
        onClick={() => onExpand(id)}
      >
        <AttachmentImage
          name="Image"
          data-slot="message-image"
          src={state.url}
          alt={attachment.name}
          loading="lazy"
          referrerPolicy="no-referrer"
          onError={() => {
            readyChangeRef.current(id, null);
            if (chatImagePreviewFailure(attempt) === "retry") {
              setAttempt((n) => n + 1);
            } else {
              setState({ status: "unavailable" });
            }
          }}
        />
      </button>
    );
  }

  if (state.status === "loading") {
    return (
      <div ref={placeholderRef} data-slot="message-image-placeholder" aria-label={`Loading ${attachment.name}`}>
        <ImageIcon className="size-4 text-ink-muted" aria-hidden="true" />
        <span className="truncate">{attachment.name}</span>
      </div>
    );
  }

  return <FileAttachmentCard attachment={attachment} onLoadAttachment={onLoadAttachment} />;
}

function FileAttachmentCard({
  attachment,
  onLoadAttachment,
}: {
  readonly attachment: SignalAttachmentRecord;
  readonly onLoadAttachment?: LoadAttachmentBlob;
}) {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);

  const download = async () => {
    if (!onLoadAttachment || busy) return;
    setBusy(true);
    setFailed(false);
    try {
      await downloadAttachment(attachment, onLoadAttachment);
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <button
      type="button"
      data-slot="message-file-card"
      title={FILE_CONTENT_WARNING}
      disabled={!onLoadAttachment || busy}
      onClick={() => void download()}
    >
      <FileIcon className="size-4 shrink-0 text-ink-muted" aria-hidden="true" />
      <span data-slot="message-file-name">{attachment.name}</span>
      <span data-slot="message-file-meta">
        {busy ? "Downloading…" : failed ? "Download failed" : formatAttachmentBytes(attachment.sizeBytes)}
      </span>
      <DownloadIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
    </button>
  );
}

/**
 * Renders file and safe raster image attachments below a message body.
 * Inline previews are limited strictly to PNG, JPEG, GIF, and WebP within 25 MiB (never SVG/HTML).
 */
export function MessageAttachments({
  attachments,
  onLoadAttachment,
}: {
  readonly attachments: readonly SignalAttachmentRecord[];
  readonly onLoadAttachment?: LoadAttachmentBlob;
}) {
  const readyRef = useRef<Map<string, LightboxImageItem>>(new Map());
  const [lightbox, setLightbox] = useState<{ readonly images: readonly LightboxImageItem[]; readonly index: number } | null>(null);

  const images = useMemo(
    () => attachments.filter((a) => canPreviewChatAttachment(a.contentType.trim().toLowerCase(), a.sizeBytes)),
    [attachments],
  );
  const files = useMemo(
    () => attachments.filter((a) => !canPreviewChatAttachment(a.contentType.trim().toLowerCase(), a.sizeBytes)),
    [attachments],
  );

  if (attachments.length === 0) return null;

  const handleReadyChange = (id: string, entry: LightboxImageItem | null) => {
    if (entry) readyRef.current.set(id, entry);
    else readyRef.current.delete(id);
  };

  const openLightbox = (clickedId: string) => {
    const gallery: LightboxImageItem[] = [];
    for (const attachment of images) {
      const id = `${attachment.fileId}:${attachment.versionN}`;
      const entry = readyRef.current.get(id);
      if (entry) gallery.push(entry);
    }
    if (gallery.length === 0) return;
    const index = Math.max(0, gallery.findIndex((item) => item.id === clickedId));
    setLightbox({ images: gallery, index });
  };

  return (
    <div data-slot="message-attachments">
      {images.length > 0 ? (
        <div data-slot="message-image-grid">
          {images.map((attachment) => (
            <ImageAttachmentTile
              key={`${attachment.fileId}:${attachment.versionN}`}
              attachment={attachment}
              {...(onLoadAttachment ? { onLoadAttachment } : {})}
              onReadyChange={handleReadyChange}
              onExpand={openLightbox}
            />
          ))}
        </div>
      ) : null}
      {files.length > 0 ? (
        <div data-slot="message-file-list">
          {files.map((attachment) => (
            <FileAttachmentCard
              key={`${attachment.fileId}:${attachment.versionN}`}
              attachment={attachment}
              {...(onLoadAttachment ? { onLoadAttachment } : {})}
            />
          ))}
        </div>
      ) : null}
      {lightbox && lightbox.images.every((item) => images.some((image) => `${image.fileId}:${image.versionN}` === item.id)) ? (
        <ImageLightbox
          images={lightbox.images}
          initialIndex={lightbox.index}
          onClose={() => setLightbox(null)}
        />
      ) : null}
    </div>
  );
}

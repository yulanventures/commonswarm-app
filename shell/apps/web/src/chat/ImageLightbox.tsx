import { ChevronLeftIcon, ChevronRightIcon, DownloadIcon, XIcon } from "lucide-react";
import { useRef, useState } from "react";
import { FILE_CONTENT_WARNING } from "../../../../packages/contracts/src/index.ts";
import { FileSurfaceAction, ZoomableImage, type ZoomableImageHandle } from "../upstream-shims/channel-stock.js";
import { Button, Dialog, DialogPopup, DialogTitle } from "../kit/index.ts";

export interface LightboxImageItem {
  readonly id: string;
  readonly name: string;
  readonly src: string;
  readonly onDownload?: () => void;
}

export interface ImageLightboxProps {
  readonly images: readonly LightboxImageItem[];
  readonly initialIndex: number;
  readonly onClose: () => void;
}

/** Scoped gallery for raster sources already admitted by the attachment loader. */
export function ImageLightbox({ images, initialIndex, onClose }: ImageLightboxProps) {
  const [index, setIndex] = useState(initialIndex);
  const [unavailable, setUnavailable] = useState<string | null>(null);
  const zoom = useRef<ZoomableImageHandle>(null);
  const current = images[index] ?? images[0];
  if (!current) return null;

  const move = (step: number) => setIndex((index) => (index + step + images.length) % images.length);
  return (
    <Dialog open onOpenChange={(open) => { if (!open) onClose(); }}>
      <DialogPopup
        variant="media"
        bottomStickOnMobile={false}
        data-lightbox=""
        showCloseButton={false}
        className="[--media-width:78vw] [--media-height:76vh]"
        onKeyDown={(event) => {
          if (event.defaultPrevented || images.length < 2 || !["ArrowLeft", "ArrowRight"].includes(event.key)) return;
          event.preventDefault();
          if (!zoom.current?.pan(event.key)) move(event.key === "ArrowLeft" ? -1 : 1);
        }}
      >
        <DialogTitle className="sr-only">Image preview</DialogTitle>
        <div data-slot="lightbox-stage">
          <div data-slot="lightbox-top">
            <span data-slot="lightbox-caption" aria-live="polite">
              {current.name}{images.length > 1 ? ` (${index + 1}/${images.length})` : ""}
            </span>
            <div data-slot="lightbox-actions">
              {current.onDownload ? (
                <span title={FILE_CONTENT_WARNING}>
                  <FileSurfaceAction label={`Download ${current.name}`} onPress={current.onDownload}>
                    <DownloadIcon />
                  </FileSurfaceAction>
                </span>
              ) : null}
              <FileSurfaceAction label="Close preview" onPress={onClose}><XIcon /></FileSurfaceAction>
            </div>
          </div>
          <div data-slot="lightbox-media">
            {images.length > 1 && (
              <Button tone="secondary" size="sm" iconOnly aria-label="Previous image" onClick={() => move(-1)}>
                <ChevronLeftIcon />
              </Button>
            )}
            {unavailable === current.src ? (
              <p role="status">Image unavailable</p>
            ) : (
              <ZoomableImage key={current.src} ref={zoom} src={current.src} name="Image" onError={() => setUnavailable(current.src)} />
            )}
            {images.length > 1 && (
              <Button tone="secondary" size="sm" iconOnly aria-label="Next image" onClick={() => move(1)}>
                <ChevronRightIcon />
              </Button>
            )}
          </div>
        </div>
      </DialogPopup>
    </Dialog>
  );
}

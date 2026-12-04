import { ChevronLeftIcon, ChevronRightIcon, DownloadIcon, XIcon } from "lucide-react";
import { useEffect, useState } from "react";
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

/**
 * Full-size image preview modal modeled on upstream ExpandedImageDialog.
 * Supports keyboard Left/Right navigation, Escape to close, and optional safe download.
 */
export function ImageLightbox({ images, initialIndex, onClose }: ImageLightboxProps) {
  const [index, setIndex] = useState(() => Math.max(0, Math.min(initialIndex, images.length - 1)));
  const current = images[index] ?? images[0];

  useEffect(() => {
    if (images.length <= 1) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "ArrowLeft") {
        event.preventDefault();
        setIndex((i) => (i - 1 + images.length) % images.length);
      } else if (event.key === "ArrowRight") {
        event.preventDefault();
        setIndex((i) => (i + 1) % images.length);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [images.length]);

  if (!current) return null;

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogPopup variant="media" bottomStickOnMobile={false} data-lightbox="" showCloseButton={false}>
        <DialogTitle className="sr-only">{current.name}</DialogTitle>
        <div data-slot="lightbox-stage">
          <div data-slot="lightbox-top">
            <span data-slot="lightbox-caption">
              {current.name}
              {images.length > 1 ? ` (${index + 1}/${images.length})` : ""}
            </span>
            <div data-slot="lightbox-actions">
              {current.onDownload ? (
                <Button tone="secondary" size="xs" iconOnly aria-label={`Download ${current.name}`} onClick={current.onDownload}>
                  <DownloadIcon />
                </Button>
              ) : null}
              <Button tone="secondary" size="xs" iconOnly aria-label="Close preview" onClick={onClose}>
                <XIcon />
              </Button>
            </div>
          </div>

          <div data-slot="lightbox-media">
            {images.length > 1 ? (
              <Button
                tone="secondary"
                size="sm"
                iconOnly
                aria-label="Previous image"
                onClick={() => setIndex((i) => (i - 1 + images.length) % images.length)}
              >
                <ChevronLeftIcon />
              </Button>
            ) : null}
            <img data-slot="lightbox-img" src={current.src} alt={current.name} referrerPolicy="no-referrer" />
            {images.length > 1 ? (
              <Button
                tone="secondary"
                size="sm"
                iconOnly
                aria-label="Next image"
                onClick={() => setIndex((i) => (i + 1) % images.length)}
              >
                <ChevronRightIcon />
              </Button>
            ) : null}
          </div>
        </div>
      </DialogPopup>
    </Dialog>
  );
}

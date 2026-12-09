export async function loadHeicDecoder(): Promise<{ heicTo: (input: { blob: Blob; type: "bitmap" }) => Promise<ImageBitmap> }> {
  throw new Error("HEIC preview unavailable.");
}

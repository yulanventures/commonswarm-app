/**
 * Initialize unified CommonSwarm `/app` surface and dark/light appearance before React mounts.
 * Defaults to dark (`data-theme="dark"` + `.dark` class) without editing `index.html`, keeping
 * the release validator's `<html lang="en">` check intact while honoring saved light preference.
 */
import { initAppTheme } from "./theme/appearance.ts";

initAppTheme();

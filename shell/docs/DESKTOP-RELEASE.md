# CommonSwarm Desktop macOS Release Assets

CommonSwarm Desktop releases are published on the public repository `yulanventures/commonswarm-app` under tags named `desktop-v<X.Y.Z>` (where `<X.Y.Z>` comes from `shell/apps/desktop/package.json`).

## Required macOS Artifacts

`shell/apps/desktop/electron-builder.config.mjs` builds both `.dmg` installers and `-mac.zip` Squirrel.Mac auto-update archives for Apple Silicon (`arm64`) and Intel (`x64`). Every `desktop-v<X.Y.Z>` release must include all four archives plus `SHA256SUMS.txt`:

- `CommonSwarm-<X.Y.Z>-arm64.dmg`
- `CommonSwarm-<X.Y.Z>.dmg`
- `CommonSwarm-<X.Y.Z>-arm64-mac.zip`
- `CommonSwarm-<X.Y.Z>-mac.zip`
- `SHA256SUMS.txt`

The in-app macOS updater (`shell/apps/desktop/src/desktop-updates.ts`) strictly requires the exact `-mac.zip` filename for the target architecture and verifies its SHA-256 digest against GitHub Release metadata and `SHA256SUMS.txt` before handing the archive to Squirrel.Mac.

## Generating `SHA256SUMS.txt` and Publishing

Run from the `electron-builder` output directory containing all four archives (`VER=<X.Y.Z>`):

```bash
VER="$(node -p "require('./shell/apps/desktop/package.json').version")"
(
  cd "$RELEASE_OUT_DIR"
  shasum -a 256 \
    "CommonSwarm-${VER}-arm64.dmg" \
    "CommonSwarm-${VER}.dmg" \
    "CommonSwarm-${VER}-arm64-mac.zip" \
    "CommonSwarm-${VER}-mac.zip" \
    > SHA256SUMS.txt
  shasum -a 256 -c SHA256SUMS.txt
)

gh release create "desktop-v${VER}" \
  --repo yulanventures/commonswarm-app \
  --title "CommonSwarm Desktop v${VER}" \
  "$RELEASE_OUT_DIR/CommonSwarm-${VER}-arm64.dmg" \
  "$RELEASE_OUT_DIR/CommonSwarm-${VER}.dmg" \
  "$RELEASE_OUT_DIR/CommonSwarm-${VER}-arm64-mac.zip" \
  "$RELEASE_OUT_DIR/CommonSwarm-${VER}-mac.zip" \
  "$RELEASE_OUT_DIR/SHA256SUMS.txt"
```

## Signing and In-App Auto-Update Prerequisite

- Manual `.dmg` downloads work for any published release.
- In-app Mac binary self-updates via Squirrel.Mac require BOTH the currently installed app and the downloaded `-mac.zip` bundle to be signed with the same Apple Developer ID Application certificate (`CS_DESKTOP_SIGN=1 CS_DESKTOP_NOTARIZE=1`, `TeamIdentifier` set).
- On ad-hoc-signed builds (`Signature=adhoc`, `TeamIdentifier=not set`), CommonSwarm Desktop automatically detects the ad-hoc signature and falls back to the allowlisted `.dmg` Download link rather than attempting an update macOS will reject.

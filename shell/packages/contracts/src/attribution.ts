/**
 * Single reviewed plain-text open-source attribution constant for in-app About / Credits
 * surfaces (shell architecture specification §2.1). Contains zero logos, wordmarks, or domains.
 */
export const SHELL_OPEN_SOURCE_ATTRIBUTION = Object.freeze({
  upstreamRepository: "pingdotgg/t3code",
  upstreamPinnedCommit: "2a3ba0c7b76c95857715f72f166f24ba1d4ea13b",
  upstreamLicense: "MIT",
  upstreamCopyright: "Copyright (c) 2026 T3 Tools Inc.",
  statement:
    "CommonSwarm's multi-platform shell is built selectively on MIT-licensed UI and CLI source foundations from pingdotgg/t3code (pinned at 2a3ba0c7b76c95857715f72f166f24ba1d4ea13b). CommonSwarm is an independent product and is not affiliated with, endorsed by, or maintained by T3 Tools, Inc.",
});

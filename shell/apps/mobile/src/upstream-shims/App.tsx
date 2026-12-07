/**
 * CommonSwarm Mobile root shim replacing upstream `apps/mobile/src/App.tsx`.
 *
 * CommonSwarm owns the mobile entry shell to enforce non-synced device-only native control keys,
 * opt-in `MobileLocalVaultV2`, strict `contextFenceKey` account/workspace isolation, fail-closed
 * E2EE relay (`cs-relay-v1`), `https:`-only external deep-link validation, and the 5-tab team
 * navigation (Channels, Messages, Waiting, Brain, Workspace Hub), with zero third-party auth SDKs
 * or hosted relay dependencies.
 */
export { MobileApp, MobileApp as default, type MobileAppProps } from "../App.tsx";

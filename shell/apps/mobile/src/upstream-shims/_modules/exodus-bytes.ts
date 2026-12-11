/**
 * Lightweight shim for `@exodus/bytes/encoding.js` delegating to Hermes/Web standard `TextDecoder`.
 */
export const TextDecoder = globalThis.TextDecoder;
export const TextEncoder = globalThis.TextEncoder;

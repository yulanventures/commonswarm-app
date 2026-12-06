/**
 * Browser-safe shared Post-Quantum Cryptography (PQC) module for `@commonswarm/session-client`.
 *
 * Re-exports the single browser/mobile/desktop/broker/edge-portable implementation from
 * `src/host/broker/pq-crypto.ts` (zero `node:*`, `Buffer`, or `localStorage` dependencies).
 */
export * from "../../../../src/host/broker/pq-crypto.ts";

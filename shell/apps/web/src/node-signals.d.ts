/**
 * The shared status code (`src/protocol/seat-status.ts`) reaches, through the version helper it
 * compares builds with, one class that names a Node type: the signal a child process exited on.
 * A browser never has one. This names the type so that file typechecks here without bringing
 * Node's globals into browser code.
 */
declare namespace NodeJS {
  type Signals = string;
}

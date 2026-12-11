export class CloudEnvironmentLinkError extends Error {
  readonly code: string;

  constructor(message: string, code = "unsupported") {
    super(message);
    this.name = "CloudEnvironmentLinkError";
    this.code = code;
  }
}

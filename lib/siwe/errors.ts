import { AaOperationError, AaOperationErrorCode } from "../errors";

/**
 * Why an EIP-4361 message was rejected. Syntax reasons come from `parseSiweMessage`
 * (the text is not a well-formed message); policy reasons come from `checkSiweMessage`
 * (the message is well formed but not acceptable under the caller's policy).
 */
export const SiweMessageRejection = {
  // syntax
  NOT_A_STRING: "SIWE_NOT_A_STRING",
  CHARSET: "SIWE_CHARSET",
  TRAILING_NEWLINE: "SIWE_TRAILING_NEWLINE",
  HEADER: "SIWE_HEADER",
  SCHEME_NOT_ALLOWED: "SIWE_SCHEME_NOT_ALLOWED",
  DOMAIN: "SIWE_DOMAIN",
  ADDRESS: "SIWE_ADDRESS",
  LAYOUT: "SIWE_LAYOUT",
  STATEMENT: "SIWE_STATEMENT",
  FIELD_ORDER: "SIWE_FIELD_ORDER",
  URI: "SIWE_URI",
  VERSION: "SIWE_VERSION",
  CHAIN_ID: "SIWE_CHAIN_ID",
  NONCE: "SIWE_NONCE",
  ISSUED_AT: "SIWE_ISSUED_AT",
  EXPIRATION_TIME: "SIWE_EXPIRATION_TIME",
  NOT_BEFORE: "SIWE_NOT_BEFORE",
  REQUEST_ID: "SIWE_REQUEST_ID",
  RESOURCES: "SIWE_RESOURCES",
  // policy
  TOO_LONG: "SIWE_TOO_LONG",
  DOMAIN_NOT_ALLOWED: "SIWE_DOMAIN_NOT_ALLOWED",
  ADDRESS_MISMATCH: "SIWE_ADDRESS_MISMATCH",
  STATEMENT_MISMATCH: "SIWE_STATEMENT_MISMATCH",
  URI_MISMATCH: "SIWE_URI_MISMATCH",
  CHAIN_ID_MISMATCH: "SIWE_CHAIN_ID_MISMATCH",
  REQUEST_ID_NOT_ALLOWED: "SIWE_REQUEST_ID_NOT_ALLOWED",
  RESOURCES_NOT_ALLOWED: "SIWE_RESOURCES_NOT_ALLOWED",
  EXPIRATION_TIME_REQUIRED: "SIWE_EXPIRATION_TIME_REQUIRED",
  EXPIRATION_TIME_NOT_ALLOWED: "SIWE_EXPIRATION_TIME_NOT_ALLOWED",
  LIFETIME: "SIWE_LIFETIME",
  NOT_BEFORE_RANGE: "SIWE_NOT_BEFORE_RANGE",
  ISSUED_IN_FUTURE: "SIWE_ISSUED_IN_FUTURE",
  NOT_YET_VALID: "SIWE_NOT_YET_VALID",
  EXPIRED: "SIWE_EXPIRED",
} as const;
export type SiweMessageRejection = (typeof SiweMessageRejection)[keyof typeof SiweMessageRejection];

/** `"syntax"`: rejected by the parser. `"policy"`: rejected by the policy check. */
export type SiweMessageStage = "syntax" | "policy";

const REASONS: readonly string[] = Object.values(SiweMessageRejection);
const FIRST_POLICY_REASON = REASONS.indexOf(SiweMessageRejection.TOO_LONG);

/**
 * A rejected EIP-4361 message. `code` is `INPUT_INVALID_FORMAT` for syntax reasons and
 * `INPUT_INVALID` for policy reasons. An invalid policy or `now` is not a
 * `SiweMessageError`; it is a plain `AaOperationError` with a `CONFIG_*` or
 * `INPUT_OUT_OF_RANGE` code.
 */
export class SiweMessageError extends AaOperationError {
  readonly reason: SiweMessageRejection;
  readonly stage: SiweMessageStage;

  constructor(opts: { reason: SiweMessageRejection; operation: string; message: string }) {
    const stage: SiweMessageStage = REASONS.indexOf(opts.reason) < FIRST_POLICY_REASON ? "syntax" : "policy";
    super({
      code: stage === "syntax" ? AaOperationErrorCode.INPUT_INVALID_FORMAT : AaOperationErrorCode.INPUT_INVALID,
      operation: opts.operation,
      message: opts.message,
    });
    this.reason = opts.reason;
    this.stage = stage;
  }
}

/**
 * True when `err` carries a known `reason` and a `stage` of `"syntax"` or `"policy"`.
 * Uses neither `instanceof` nor `name`: both break when the CommonJS and ES module
 * copies of this package are loaded together or when a bundler renames classes.
 */
export function isSiweMessageError(err: unknown): err is SiweMessageError {
  if (typeof err !== "object" || err === null) return false;
  const { reason, stage } = err as { reason?: unknown; stage?: unknown };
  return typeof reason === "string" && REASONS.includes(reason) && (stage === "syntax" || stage === "policy");
}

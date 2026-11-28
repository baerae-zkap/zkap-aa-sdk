import { AaOperationError, AaOperationErrorCode } from "../errors";
import { SiweMessageError, SiweMessageRejection } from "./errors";
import { parseSiweMessageAs, serializeSiweMessage, type SiweMessageFields } from "./parse";
import { rfc3339ToMs } from "./rfc3339";

/**
 * What a message must satisfy. Every field is required; there are no defaults. Unknown
 * keys are ignored. `statement` and `uri` are templates: `{address}`, `{domain}` and
 * `{chainId}` are replaced with the message's own field values (as written) before an
 * exact comparison; any other `{` or `}` makes the policy invalid.
 */
export interface SiweMessagePolicy {
  /** Maximum message length in characters (the message is ASCII, so also bytes). Integer >= 1. */
  maxLength: number;
  /** Allowed domains, compared exactly (case, port and userinfo included). At least one, each non-empty. */
  domains: readonly string[];
  /** The expected address, compared exactly (case included). `0x` + 40 hex. */
  address: string;
  /** Statement template; `null` means the message must have no statement line. */
  statement: string | null;
  /** URI template. Non-empty. */
  uri: string;
  /** Expected chain id. String: `0` or digits without a leading zero. Number: safe integer >= 0. Bigint: >= 0. */
  chainId: string | number | bigint;
  /** Whether the message must carry an Expiration Time, or must not. */
  expirationTime: "required" | "absent";
  /** Maximum lifetime (Expiration Time - Issued At), and the lifetime given to a message without an Expiration Time. Finite, > 0. */
  maxLifetimeSeconds: number;
  /** Clock skew allowed when judging Issued At and Not Before against `now` (not expiry). Finite, >= 0. */
  clockToleranceSeconds: number;
}

/** Times of an accepted message, as UTC unix milliseconds. */
export interface SiweMessageValidity {
  issuedAtMs: number;
  /** The Expiration Time, or Issued At + `maxLifetimeSeconds` when the message has none. */
  expiresAtMs: number;
  /** Present only when the message has a Not Before. */
  notBeforeMs?: number;
}

const OPERATION = "check_siwe_message";
const PLACEHOLDERS = ["{address}", "{domain}", "{chainId}"] as const;
const DECIMAL = /^(0|[1-9][0-9]*)$/;
const HEX_ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const REQUIRED_MEMBERS = ["domain", "address", "uri", "version", "chainId", "nonce", "issuedAt"] as const;
const OPTIONAL_STRING_MEMBERS = ["statement", "expirationTime", "notBefore", "requestId"] as const;
const MEMBERS = [...REQUIRED_MEMBERS, ...OPTIONAL_STRING_MEMBERS, "resources"] as const;

function configError(code: typeof AaOperationErrorCode.CONFIG_REQUIRED_FIELD_MISSING | typeof AaOperationErrorCode.CONFIG_UNSUPPORTED, message: string) {
  return new AaOperationError({ code, operation: OPERATION, message });
}

function isTemplate(value: unknown): value is string {
  if (typeof value !== "string") return false;
  let rest = value;
  for (const placeholder of PLACEHOLDERS) rest = rest.split(placeholder).join("");
  return !rest.includes("{") && !rest.includes("}");
}

function requirePolicy(policy: unknown): SiweMessagePolicy & { chainId: string } {
  if (typeof policy !== "object" || policy === null) {
    throw configError(AaOperationErrorCode.CONFIG_REQUIRED_FIELD_MISSING, "policy: expected an object");
  }
  const p = policy as Record<string, unknown>;
  const checks: [string, (value: unknown) => boolean][] = [
    ["maxLength", (v) => typeof v === "number" && Number.isInteger(v) && v >= 1],
    [
      "domains",
      (v) => Array.isArray(v) && v.length > 0 && v.every((d) => typeof d === "string" && d.length > 0),
    ],
    ["address", (v) => typeof v === "string" && HEX_ADDRESS.test(v)],
    ["statement", (v) => v === null || isTemplate(v)],
    ["uri", (v) => isTemplate(v) && v.length > 0],
    [
      "chainId",
      (v) =>
        (typeof v === "string" && DECIMAL.test(v)) ||
        (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) ||
        (typeof v === "bigint" && v >= BigInt(0)),
    ],
    ["expirationTime", (v) => v === "required" || v === "absent"],
    ["maxLifetimeSeconds", (v) => typeof v === "number" && Number.isFinite(v) && v > 0],
    ["clockToleranceSeconds", (v) => typeof v === "number" && Number.isFinite(v) && v >= 0],
  ];
  // Each property is read exactly once; the checked values, not the caller's object, are returned.
  const v: Record<string, unknown> = {};
  for (const [name, valid] of checks) {
    const value = p[name];
    if (value === undefined) {
      throw configError(AaOperationErrorCode.CONFIG_REQUIRED_FIELD_MISSING, `policy.${name}: required`);
    }
    if (!valid(value)) throw configError(AaOperationErrorCode.CONFIG_UNSUPPORTED, `policy.${name}: invalid value`);
    v[name] = value;
  }
  return {
    maxLength: v.maxLength as number,
    domains: [...(v.domains as readonly string[])],
    address: v.address as string,
    statement: v.statement as string | null,
    uri: v.uri as string,
    chainId: String(v.chainId),
    expirationTime: v.expirationTime as SiweMessagePolicy["expirationTime"],
    maxLifetimeSeconds: v.maxLifetimeSeconds as number,
    clockToleranceSeconds: v.clockToleranceSeconds as number,
  };
}

function sameList(a: string[] | undefined, b: string[] | undefined): boolean {
  if (a === undefined || b === undefined) return a === b;
  return a.length === b.length && a.every((item, i) => item === b[i]);
}

function requireFields(fields: unknown): SiweMessageFields {
  const malformed = (message: string): never => {
    throw new SiweMessageError({ reason: SiweMessageRejection.LAYOUT, operation: OPERATION, message });
  };
  if (typeof fields !== "object" || fields === null) return malformed("fields: expected an object");
  const f = fields as Record<string, unknown>;
  for (const name of REQUIRED_MEMBERS) {
    if (typeof f[name] !== "string") malformed(`fields.${name}: expected a string`);
  }
  for (const name of OPTIONAL_STRING_MEMBERS) {
    if (name in f && typeof f[name] !== "string") malformed(`fields.${name}: expected a string`);
  }
  if ("resources" in f && !(Array.isArray(f.resources) && f.resources.every((r) => typeof r === "string"))) {
    malformed("fields.resources: expected an array of strings");
  }

  const reparsed = parseSiweMessageAs(serializeSiweMessage(f as unknown as SiweMessageFields), OPERATION);
  const r = reparsed as unknown as Record<string, unknown>;
  for (const name of MEMBERS) {
    const same =
      name === "resources"
        ? sameList(r.resources as string[] | undefined, f.resources as string[] | undefined)
        :(name in r) === (name in f) && r[name] === f[name];
    if (!same) malformed(`fields.${name}: does not round-trip through the message text`);
  }
  return reparsed;
}

function fill(template: string, fields: SiweMessageFields): string {
  return template
    .split("{address}")
    .join(fields.address)
    .split("{domain}")
    .join(fields.domain)
    .split("{chainId}")
    .join(fields.chainId);
}

/**
 * Check a parsed EIP-4361 message against a policy at time `now`. The fields are
 * serialized and parsed again first, so a hand-built object cannot skip the grammar.
 *
 * Checks, in order (the first failure is reported): length, domain, address, statement,
 * URI, chain id, no Request ID, no Resources, Expiration Time presence, lifetime, Not
 * Before range, Issued At not in the future (with tolerance), Not Before reached (with
 * tolerance), not expired (no tolerance).
 *
 * @throws `SiweMessageError` (stage `"policy"`, code `INPUT_INVALID`) for a rejected
 *   message, or (stage `"syntax"`) when `fields` do not form a well-formed message.
 *   `AaOperationError` (`CONFIG_REQUIRED_FIELD_MISSING` / `CONFIG_UNSUPPORTED`) for an
 *   invalid policy and (`INPUT_OUT_OF_RANGE`) for an invalid `now`.
 */
export function checkSiweMessage(fields: SiweMessageFields, policy: SiweMessagePolicy, now: Date): SiweMessageValidity {
  if (Object.prototype.toString.call(now) !== "[object Date]" || !Number.isFinite(now.getTime())) {
    throw new AaOperationError({
      code: AaOperationErrorCode.INPUT_OUT_OF_RANGE,
      operation: OPERATION,
      message: "now: expected a valid Date",
    });
  }
  const p = requirePolicy(policy);
  const m = requireFields(fields);
  const reject = (reason: SiweMessageRejection, message: string): never => {
    throw new SiweMessageError({ reason, operation: OPERATION, message });
  };

  const nowMs = now.getTime();
  const lifetimeMs = p.maxLifetimeSeconds * 1000;
  const toleranceMs = p.clockToleranceSeconds * 1000;
  const issuedAtMs = rfc3339ToMs(m.issuedAt) as number;
  const expirationMs = m.expirationTime === undefined ? undefined : (rfc3339ToMs(m.expirationTime) as number);
  const expiresAtMs = expirationMs === undefined ? issuedAtMs + lifetimeMs : expirationMs;
  const notBeforeMs = m.notBefore === undefined ? undefined : (rfc3339ToMs(m.notBefore) as number);

  const length = serializeSiweMessage(m).length;
  if (length > p.maxLength) reject(SiweMessageRejection.TOO_LONG, `length ${length} exceeds ${p.maxLength}`);
  if (!p.domains.includes(m.domain)) reject(SiweMessageRejection.DOMAIN_NOT_ALLOWED, "domain is not allowed");
  if (m.address !== p.address) reject(SiweMessageRejection.ADDRESS_MISMATCH, "address does not match");
  if (p.statement === null ? m.statement !== undefined : m.statement !== fill(p.statement, m)) {
    reject(SiweMessageRejection.STATEMENT_MISMATCH, "statement does not match");
  }
  if (m.uri !== fill(p.uri, m)) reject(SiweMessageRejection.URI_MISMATCH, "URI does not match");
  if (m.chainId !== p.chainId) reject(SiweMessageRejection.CHAIN_ID_MISMATCH, "chain id does not match");
  if (m.requestId !== undefined) reject(SiweMessageRejection.REQUEST_ID_NOT_ALLOWED, "Request ID is not allowed");
  if (m.resources !== undefined) reject(SiweMessageRejection.RESOURCES_NOT_ALLOWED, "Resources are not allowed");
  if (p.expirationTime === "required" && expirationMs === undefined) {
    reject(SiweMessageRejection.EXPIRATION_TIME_REQUIRED, "Expiration Time is required");
  }
  if (p.expirationTime === "absent" && expirationMs !== undefined) {
    reject(SiweMessageRejection.EXPIRATION_TIME_NOT_ALLOWED, "Expiration Time is not allowed");
  }
  if (expirationMs !== undefined && !(expirationMs - issuedAtMs > 0 && expirationMs - issuedAtMs <= lifetimeMs)) {
    reject(SiweMessageRejection.LIFETIME, "lifetime is not within (0, maxLifetimeSeconds]");
  }
  if (notBeforeMs !== undefined && !(issuedAtMs <= notBeforeMs && notBeforeMs < expiresAtMs)) {
    reject(SiweMessageRejection.NOT_BEFORE_RANGE, "Not Before is outside [Issued At, expiry)");
  }
  if (issuedAtMs > nowMs + toleranceMs) reject(SiweMessageRejection.ISSUED_IN_FUTURE, "Issued At is in the future");
  if (notBeforeMs !== undefined && notBeforeMs > nowMs + toleranceMs) {
    reject(SiweMessageRejection.NOT_YET_VALID, "Not Before has not been reached");
  }
  if (nowMs >= expiresAtMs) reject(SiweMessageRejection.EXPIRED, "the message has expired");

  return notBeforeMs === undefined ? { issuedAtMs, expiresAtMs } : { issuedAtMs, expiresAtMs, notBeforeMs };
}

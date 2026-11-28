import { ethers } from "ethers";
import { SiweMessageError, SiweMessageRejection } from "./errors";
import { isAuthority, isPchars, isUri } from "./rfc3986";
import { rfc3339ToMs } from "./rfc3339";

/**
 * The fields of an EIP-4361 message, each exactly as written in the text, so that
 * serializing them reproduces the text byte for byte. An optional field that the
 * message does not have is absent (no key), never `undefined`.
 */
export interface SiweMessageFields {
  /** RFC 3986 authority with a non-empty host. */
  domain: string;
  /** `0x` + 40 hex digits. */
  address: string;
  /** Absent when the message has no statement; "" for an empty statement line. */
  statement?: string;
  uri: string;
  version: "1";
  /** Decimal digits exactly as written (leading zeros kept). */
  chainId: string;
  nonce: string;
  /** RFC 3339 exactly as written; same for the two below. */
  issuedAt: string;
  expirationTime?: string;
  notBefore?: string;
  /** Present, possibly "", when the message has a Request ID line. */
  requestId?: string;
  /** Present, possibly empty, when the message has a Resources block. */
  resources?: string[];
}

const PARSE_OPERATION = "parse_siwe_message";
const HEADER_SUFFIX = " wants you to sign in with your Ethereum account:";
const STATEMENT_CHARS =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;= ";
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const NONCE = /^[A-Za-z0-9]{8,}$/;
const DIGITS = /^[0-9]+$/;

function isAllowedText(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit !== 0x0a && (unit < 0x20 || unit > 0x7e)) return false;
  }
  return true;
}

function isStatement(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    if (!STATEMENT_CHARS.includes(text[i])) return false;
  }
  return true;
}

/** `0x` + 40 hex; when the letters mix cases, the EIP-55 checksum must match. */
function isAddress(text: string): boolean {
  if (!ADDRESS.test(text)) return false;
  const hex = text.slice(2);
  if (hex === hex.toLowerCase() || hex === hex.toUpperCase()) return true;
  try {
    return ethers.getAddress(text) === text;
  } catch {
    return false; // ethers throws on a mixed-case address with a bad checksum
  }
}

/** Serialize fields into message text. The inverse of parsing for well-formed fields. */
export function serializeSiweMessage(fields: SiweMessageFields): string {
  const lines = [fields.domain + HEADER_SUFFIX, fields.address, ""];
  if (fields.statement !== undefined) lines.push(fields.statement);
  lines.push(
    "",
    `URI: ${fields.uri}`,
    `Version: ${fields.version}`,
    `Chain ID: ${fields.chainId}`,
    `Nonce: ${fields.nonce}`,
    `Issued At: ${fields.issuedAt}`
  );
  if (fields.expirationTime !== undefined) lines.push(`Expiration Time: ${fields.expirationTime}`);
  if (fields.notBefore !== undefined) lines.push(`Not Before: ${fields.notBefore}`);
  if (fields.requestId !== undefined) lines.push(`Request ID: ${fields.requestId}`);
  if (fields.resources !== undefined) {
    lines.push("Resources:");
    for (const resource of fields.resources) lines.push(`- ${resource}`);
  }
  return lines.join("\n");
}

/** The parser behind `parseSiweMessage`; `operation` labels the errors it throws. */
export function parseSiweMessageAs(text: unknown, operation: string): SiweMessageFields {
  const reject = (reason: SiweMessageRejection, message: string): never => {
    throw new SiweMessageError({ reason, operation, message });
  };

  if (typeof text !== "string") return reject(SiweMessageRejection.NOT_A_STRING, `expected a string, got ${typeof text}`);
  if (!isAllowedText(text)) {
    return reject(SiweMessageRejection.CHARSET, "only printable ASCII (0x20-0x7e) and LF (0x0a) are allowed");
  }
  if (text.endsWith("\n")) return reject(SiweMessageRejection.TRAILING_NEWLINE, "the message must not end with LF");

  const lines = text.split("\n");
  const header = lines[0];
  if (!header.endsWith(HEADER_SUFFIX)) return reject(SiweMessageRejection.HEADER, "line 1: header phrase not found");
  const domain = header.slice(0, header.length - HEADER_SUFFIX.length);
  if (domain.includes("://")) return reject(SiweMessageRejection.SCHEME_NOT_ALLOWED, "line 1: a scheme prefix is not allowed");
  if (!isAuthority(domain, true)) return reject(SiweMessageRejection.DOMAIN, "line 1: domain is not an authority with a host");

  const address = lines[1];
  if (address === undefined || !isAddress(address)) return reject(SiweMessageRejection.ADDRESS, "line 2: invalid address");
  if (lines[2] !== "") return reject(SiweMessageRejection.LAYOUT, "line 3: expected an empty line");

  const fields = { domain, address } as SiweMessageFields;
  let index: number;
  // Line 4 exists here: lines 1-3 with line 3 empty and nothing after would end the text with LF.
  if (lines[3] === "") {
    if (lines[4] === "") {
      fields.statement = "";
      index = 5;
    } else {
      index = 4;
    }
  } else {
    if (!isStatement(lines[3])) return reject(SiweMessageRejection.STATEMENT, "line 4: statement has a disallowed character");
    fields.statement = lines[3];
    if (lines[4] !== "") return reject(SiweMessageRejection.LAYOUT, "line 5: expected an empty line");
    index = 5;
  }

  const required = (tag: string, name: string, reason: SiweMessageRejection, valid: (value: string) => boolean): string => {
    const line = lines[index];
    if (line === undefined || !line.startsWith(tag)) {
      return reject(SiweMessageRejection.FIELD_ORDER, `line ${index + 1}: expected ${name}`);
    }
    const value = line.slice(tag.length);
    if (!valid(value)) return reject(reason, `line ${index + 1}: invalid ${name}`);
    index++;
    return value;
  };
  const optional = (tag: string, name: string, reason: SiweMessageRejection, valid: (value: string) => boolean) =>
    lines[index] !== undefined && lines[index].startsWith(tag) ? required(tag, name, reason, valid) : undefined;
  const isDateTime = (value: string) => rfc3339ToMs(value) !== null;

  fields.uri = required("URI: ", "URI", SiweMessageRejection.URI, isUri);
  fields.version = required("Version: ", "Version", SiweMessageRejection.VERSION, (v) => v === "1") as "1";
  fields.chainId = required("Chain ID: ", "Chain ID", SiweMessageRejection.CHAIN_ID, (v) => DIGITS.test(v));
  fields.nonce = required("Nonce: ", "Nonce", SiweMessageRejection.NONCE, (v) => NONCE.test(v));
  fields.issuedAt = required("Issued At: ", "Issued At", SiweMessageRejection.ISSUED_AT, isDateTime);

  const expirationTime = optional("Expiration Time: ", "Expiration Time", SiweMessageRejection.EXPIRATION_TIME, isDateTime);
  if (expirationTime !== undefined) fields.expirationTime = expirationTime;
  const notBefore = optional("Not Before: ", "Not Before", SiweMessageRejection.NOT_BEFORE, isDateTime);
  if (notBefore !== undefined) fields.notBefore = notBefore;
  const requestId = optional("Request ID: ", "Request ID", SiweMessageRejection.REQUEST_ID, isPchars);
  if (requestId !== undefined) fields.requestId = requestId;
  if (lines[index] === "Resources:") {
    const resources: string[] = [];
    for (index++; index < lines.length; index++) {
      const line = lines[index];
      if (!line.startsWith("- ") || !isUri(line.slice(2))) {
        return reject(SiweMessageRejection.RESOURCES, `line ${index + 1}: invalid resource`);
      }
      resources.push(line.slice(2));
    }
    fields.resources = resources;
  }
  if (index < lines.length) return reject(SiweMessageRejection.FIELD_ORDER, `line ${index + 1}: unexpected line`);

  /* istanbul ignore next -- defensive: the grammar above already pins the layout */
  if (serializeSiweMessage(fields) !== text) return reject(SiweMessageRejection.LAYOUT, "message is not in canonical form");
  return fields;
}

/**
 * Parse an EIP-4361 (Sign-In with Ethereum) message strictly. Every line is read in
 * order; anything the grammar does not allow is rejected, and the result serializes back
 * to exactly the input.
 *
 * Profile: LF line endings only, printable ASCII only, no trailing LF, and no scheme
 * prefix before the domain (the grammar allows one; this parser rejects it). A
 * mixed-case address must carry a valid EIP-55 checksum; an all-lowercase or
 * all-uppercase address is accepted.
 *
 * @throws `SiweMessageError` (stage `"syntax"`, code `INPUT_INVALID_FORMAT`) with the
 *   first reason that applies.
 */
export function parseSiweMessage(text: string): SiweMessageFields {
  return parseSiweMessageAs(text, PARSE_OPERATION);
}

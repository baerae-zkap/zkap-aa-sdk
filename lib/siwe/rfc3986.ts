/**
 * RFC 3986 syntax checks used by the EIP-4361 parser: `URI`, `authority` and `*pchar`.
 * Plain character scanning; no regular expression over the whole input.
 */

const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const DIGIT = "0123456789";
const HEXDIG = "0123456789ABCDEFabcdef";
const UNRESERVED = ALPHA + DIGIT + "-._~";
const SUB_DELIMS = "!$&'()*+,;=";

const REG_NAME_CHARS = UNRESERVED + SUB_DELIMS;
const USERINFO_CHARS = REG_NAME_CHARS + ":";
const PCHAR_CHARS = REG_NAME_CHARS + ":@";
const PATH_CHARS = PCHAR_CHARS + "/";
const QUERY_CHARS = PCHAR_CHARS + "/?";
const SCHEME_REST_CHARS = ALPHA + DIGIT + "+-.";

/** Every character is in `allowed` or starts a `pct-encoded` triplet (when `pct` is true). */
function scan(text: string, allowed: string, pct: boolean): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (allowed.includes(c)) continue;
    if (pct && c === "%" && i + 2 < text.length && HEXDIG.includes(text[i + 1]) && HEXDIG.includes(text[i + 2])) {
      i += 2;
      continue;
    }
    return false;
  }
  return true;
}

function allDigits(text: string): boolean {
  return scan(text, DIGIT, false);
}

/** `*pchar`. */
export function isPchars(text: string): boolean {
  return scan(text, PCHAR_CHARS, true);
}

function isScheme(text: string): boolean {
  return text.length > 0 && ALPHA.includes(text[0]) && scan(text.slice(1), SCHEME_REST_CHARS, false);
}

function isH16(text: string): boolean {
  return text.length >= 1 && text.length <= 4 && scan(text, HEXDIG, false);
}

/** `dec-octet "." dec-octet "." dec-octet "." dec-octet`, without leading zeros. */
function isIpv4(text: string): boolean {
  const parts = text.split(".");
  if (parts.length !== 4) return false;
  return parts.every(
    (part) =>
      part.length >= 1 && part.length <= 3 && allDigits(part) && (part === "0" || part[0] !== "0") && Number(part) <= 255
  );
}

/** `IPv6address`: eight 16-bit groups, at most one `::`, an optional trailing IPv4 address. */
function isIpv6(text: string): boolean {
  const gap = text.indexOf("::");
  if (gap !== -1 && text.indexOf("::", gap + 1) !== -1) return false;
  const head = gap === -1 ? text : text.slice(0, gap);
  const tail = gap === -1 ? "" : text.slice(gap + 2);
  const groups = [...(head === "" ? [] : head.split(":")), ...(tail === "" ? [] : tail.split(":"))];
  let width = 0;
  for (let i = 0; i < groups.length; i++) {
    // ls32 may close the address but cannot sit before a trailing "::"
    if (i === groups.length - 1 && (gap === -1 || tail !== "") && groups[i].includes(".")) {
      if (!isIpv4(groups[i])) return false;
      width += 2;
    } else {
      if (!isH16(groups[i])) return false;
      width += 1;
    }
  }
  return gap === -1 ? width === 8 : width <= 7;
}

/** `IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`. */
function isIpvFuture(text: string): boolean {
  const dot = text.indexOf(".");
  if (dot < 2) return false;
  const version = text.slice(1, dot);
  const rest = text.slice(dot + 1);
  return scan(version, HEXDIG, false) && rest.length > 0 && scan(rest, USERINFO_CHARS, false);
}

/**
 * `authority = [ userinfo "@" ] host [ ":" port ]`. With `requireHost`, the host must not
 * be empty (an empty `reg-name` is otherwise valid).
 */
export function isAuthority(text: string, requireHost: boolean): boolean {
  const at = text.indexOf("@");
  if (at !== -1 && !scan(text.slice(0, at), USERINFO_CHARS, true)) return false;
  const hostPort = text.slice(at + 1);
  let host: string;
  let port: string | undefined;
  if (hostPort.startsWith("[")) {
    const close = hostPort.indexOf("]");
    if (close === -1) return false;
    const literal = hostPort.slice(1, close);
    if (!(literal[0] === "v" || literal[0] === "V" ? isIpvFuture(literal) : isIpv6(literal))) return false;
    host = hostPort.slice(0, close + 1);
    const after = hostPort.slice(close + 1);
    if (after !== "" && !after.startsWith(":")) return false;
    port = after === "" ? undefined : after.slice(1);
  } else {
    const colon = hostPort.indexOf(":");
    host = colon === -1 ? hostPort : hostPort.slice(0, colon);
    port = colon === -1 ? undefined : hostPort.slice(colon + 1);
    if (!scan(host, REG_NAME_CHARS, true)) return false;
  }
  if (port !== undefined && !allDigits(port)) return false;
  return !requireHost || host.length > 0;
}

/** `URI = scheme ":" hier-part [ "?" query ] [ "#" fragment ]`. */
export function isUri(text: string): boolean {
  const colon = text.indexOf(":");
  if (colon === -1 || !isScheme(text.slice(0, colon))) return false;
  let rest = text.slice(colon + 1);
  const hash = rest.indexOf("#");
  if (hash !== -1) {
    if (!scan(rest.slice(hash + 1), QUERY_CHARS, true)) return false;
    rest = rest.slice(0, hash);
  }
  const question = rest.indexOf("?");
  if (question !== -1) {
    if (!scan(rest.slice(question + 1), QUERY_CHARS, true)) return false;
    rest = rest.slice(0, question);
  }
  if (rest.startsWith("//")) {
    const slash = rest.indexOf("/", 2);
    const authority = slash === -1 ? rest.slice(2) : rest.slice(2, slash);
    if (!isAuthority(authority, false)) return false;
    rest = slash === -1 ? "" : rest.slice(slash);
  }
  // path-abempty, path-absolute (cannot start with "//" here), path-rootless or path-empty
  return scan(rest, PATH_CHARS, true);
}

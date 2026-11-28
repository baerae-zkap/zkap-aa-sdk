import { AaOperationErrorCode } from "../../errors";
import { SiweMessageError, SiweMessageRejection } from "../errors";
import { parseSiweMessage, serializeSiweMessage, type SiweMessageFields } from "../parse";

const ADDRESS = "0xE8ca0643DF03d6A1407DdD4869394EeD754Be04f";
const HEADER = "wallet.example.com wants you to sign in with your Ethereum account:";
const BASE_LINES = [
  HEADER,
  ADDRESS,
  "",
  "Sign in to prove ownership of this wallet.",
  "",
  "URI: https://wallet.example.com",
  "Version: 1",
  "Chain ID: 8216",
  "Nonce: Bx7kQ2mZp9Lr4Wd1",
  "Issued At: 2026-01-01T00:00:00Z",
  "Expiration Time: 2026-01-01T00:05:00Z",
];
const BASE = BASE_LINES.join("\n");
const BASE_FIELDS: SiweMessageFields = {
  domain: "wallet.example.com",
  address: ADDRESS,
  statement: "Sign in to prove ownership of this wallet.",
  uri: "https://wallet.example.com",
  version: "1",
  chainId: "8216",
  nonce: "Bx7kQ2mZp9Lr4Wd1",
  issuedAt: "2026-01-01T00:00:00Z",
  expirationTime: "2026-01-01T00:05:00Z",
};

function replaceLine(index: number, line: string | null): string {
  const lines = [...BASE_LINES];
  if (line === null) lines.splice(index, 1);
  else lines[index] = line;
  return lines.join("\n");
}

function rejection(text: unknown): SiweMessageError {
  try {
    parseSiweMessage(text as string);
  } catch (err) {
    expect(err).toBeInstanceOf(SiweMessageError);
    return err as SiweMessageError;
  }
  throw new Error("expected parseSiweMessage to throw");
}

function expectReason(text: unknown, reason: SiweMessageRejection): void {
  const err = rejection(text);
  expect(err.reason).toBe(reason);
  expect(err.stage).toBe("syntax");
  expect(err.code).toBe(AaOperationErrorCode.INPUT_INVALID_FORMAT);
  expect(err.operation).toBe("parse_siwe_message");
}

function expectRoundTrip(text: string): SiweMessageFields {
  const fields = parseSiweMessage(text);
  expect(serializeSiweMessage(fields)).toBe(text);
  return fields;
}

describe("parseSiweMessage: accepted shapes", () => {
  it("parses the base message into strings exactly as written", () => {
    expect(expectRoundTrip(BASE)).toStrictEqual(BASE_FIELDS);
  });

  it("has no key for absent optional fields", () => {
    const fields = expectRoundTrip(replaceLine(10, null));
    for (const key of ["expirationTime", "notBefore", "requestId", "resources"]) expect(key in fields).toBe(false);
  });

  it("reads no statement (two blank lines) and an empty statement (three blank lines)", () => {
    const none = expectRoundTrip([HEADER, ADDRESS, "", "", ...BASE_LINES.slice(5)].join("\n"));
    expect("statement" in none).toBe(false);
    const empty = expectRoundTrip([HEADER, ADDRESS, "", "", "", ...BASE_LINES.slice(5)].join("\n"));
    expect(empty.statement).toBe("");
  });

  it("accepts every statement character", () => {
    const statement = "AZaz09-._~:/?#[]@!$&'()*+,;= ";
    expect(expectRoundTrip(replaceLine(3, statement)).statement).toBe(statement);
  });

  it("reads all optional fields in order", () => {
    const text = [
      BASE,
      "Not Before: 2026-01-01T00:00:30Z",
      "Request ID: req-1%20:@",
      "Resources:",
      "- https://wallet.example.com/terms",
      "- urn:example:1",
    ].join("\n");
    expect(expectRoundTrip(text)).toStrictEqual({
      ...BASE_FIELDS,
      notBefore: "2026-01-01T00:00:30Z",
      requestId: "req-1%20:@",
      resources: ["https://wallet.example.com/terms", "urn:example:1"],
    });
  });

  it("accepts an empty Request ID and an empty Resources block", () => {
    expect(expectRoundTrip(`${BASE}\nRequest ID: `).requestId).toBe("");
    expect(expectRoundTrip(`${BASE}\nResources:`).resources).toEqual([]);
  });

  it("keeps leading zeros in Chain ID and long nonces", () => {
    const fields = expectRoundTrip(replaceLine(7, "Chain ID: 08216").replace("Bx7kQ2mZp9Lr4Wd1", "a".repeat(64)));
    expect(fields.chainId).toBe("08216");
    expect(fields.nonce).toBe("a".repeat(64));
  });

  it.each([
    ["userinfo and port", "user@wallet.example.com:8443"],
    ["IPv4", "192.0.2.16"],
    ["IPv6", "[2001:db8::7]"],
    ["IPv6 and port", "[::1]:443"],
  ])("accepts a domain with %s", (_label, domain) => {
    expect(expectRoundTrip(BASE.replace("wallet.example.com wants", `${domain} wants`)).domain).toBe(domain);
  });

  it("accepts all-lowercase and all-uppercase addresses and an address without letters", () => {
    for (const address of [ADDRESS.toLowerCase(), "0x" + ADDRESS.slice(2).toUpperCase(), "0x" + "1".repeat(40)]) {
      expect(expectRoundTrip(replaceLine(1, address)).address).toBe(address);
    }
  });
});

describe("parseSiweMessage: rejections", () => {
  it("rejects a non-string", () => {
    for (const value of [undefined, null, 1, {}, ["x"]]) expectReason(value, SiweMessageRejection.NOT_A_STRING);
  });

  it.each([
    ["CR", BASE.replace(/\n/g, "\r\n")],
    ["tab", replaceLine(3, "Sign in\tto")],
    ["DEL", replaceLine(3, "Sign in\u007f")],
    ["NUL", replaceLine(3, "Sign\u0000")],
    ["non-ASCII", replaceLine(3, "Sign in \u00e9")],
  ])("rejects %s as a charset error", (_label, text) => {
    expectReason(text, SiweMessageRejection.CHARSET);
  });

  it("checks the charset before the trailing newline", () => {
    expectReason(`${BASE}\r\n`, SiweMessageRejection.CHARSET);
    expectReason(`${BASE}\n`, SiweMessageRejection.TRAILING_NEWLINE);
    expectReason(`${HEADER}\n${ADDRESS}\n`, SiweMessageRejection.TRAILING_NEWLINE);
  });

  it.each([
    ["empty text", ""],
    ["header case", BASE.replace(" wants you", " Wants you")],
    ["header without colon", BASE.replace("account:", "account")],
    ["header with trailing space", BASE.replace("account:", "account: ")],
  ])("rejects %s as a header error", (_label, text) => {
    expectReason(text, SiweMessageRejection.HEADER);
  });

  it("rejects a scheme prefix before checking the domain", () => {
    expectReason(`https://${BASE}`, SiweMessageRejection.SCHEME_NOT_ALLOWED);
    expectReason(`x://bad domain${BASE.slice("wallet.example.com".length)}`, SiweMessageRejection.SCHEME_NOT_ALLOWED);
  });

  it.each([
    ["empty domain", ""],
    ["domain with space", "wallet example.com"],
    ["userinfo only", "user@"],
    ["port with a letter", "wallet.example.com:8a"],
    ["bad IPv6", "[1::2::3]"],
  ])("rejects %s as a domain error", (_label, domain) => {
    expectReason(BASE.replace("wallet.example.com wants", `${domain} wants`), SiweMessageRejection.DOMAIN);
  });

  it.each([
    ["missing", HEADER],
    ["39 hex", replaceLine(1, ADDRESS.slice(0, -1))],
    ["41 hex", replaceLine(1, ADDRESS + "0")],
    ["bad checksum", replaceLine(1, "0xe8ca0643DF03d6A1407DdD4869394EeD754Be04f")],
    ["0X prefix", replaceLine(1, "0X" + ADDRESS.slice(2))],
    ["non-hex", replaceLine(1, "0x" + "g".repeat(40))],
    ["empty line", replaceLine(1, "")],
  ])("rejects an address that is %s", (_label, text) => {
    expectReason(text, SiweMessageRejection.ADDRESS);
  });

  it.each([
    ["no blank line after the address", replaceLine(2, null)],
    ["text where the blank line after the address belongs", replaceLine(2, "x")],
    ["no blank line after the statement", replaceLine(4, null)],
    ["text after the statement", replaceLine(4, "more")],
    ["the message ending after the statement", BASE_LINES.slice(0, 4).join("\n")],
  ])("rejects %s as a layout error", (_label, text) => {
    expectReason(text, SiweMessageRejection.LAYOUT);
  });

  it.each(['"', "%", "<", ">", "\\", "^", "`", "{", "|", "}"])("rejects %s in the statement", (char) => {
    expectReason(replaceLine(3, `Sign in ${char}`), SiweMessageRejection.STATEMENT);
  });

  it.each([
    ["a missing URI", replaceLine(5, null)],
    ["a missing Version", replaceLine(6, null)],
    ["a missing Chain ID", replaceLine(7, null)],
    ["a missing Nonce", replaceLine(8, null)],
    ["a missing Issued At", replaceLine(9, null)],
    ["the message ending before Issued At", BASE_LINES.slice(0, 9).join("\n")],
    ["Nonce before Chain ID", BASE.replace("Chain ID: 8216\nNonce: Bx7kQ2mZp9Lr4Wd1", "Nonce: Bx7kQ2mZp9Lr4Wd1\nChain ID: 8216")],
    ["a duplicated Nonce", replaceLine(9, "Nonce: Bx7kQ2mZp9Lr4Wd1")],
    ["a lowercase tag", replaceLine(5, "uri: https://wallet.example.com")],
    ["a tag without its space", replaceLine(6, "Version:1")],
    ["an unknown tag", `${BASE}\nComment: x`],
    ["Not Before before Expiration Time", replaceLine(10, "Not Before: 2026-01-01T00:00:30Z") + "\nExpiration Time: 2026-01-01T00:05:00Z"],
    ["Request ID before Not Before", `${BASE}\nRequest ID: 1\nNot Before: 2026-01-01T00:00:30Z`],
    ["a duplicated Expiration Time", `${BASE}\nExpiration Time: 2026-01-01T00:05:00Z`],
    ["an extra line", `${BASE}\nextra`],
    ["an empty line inside the fields", replaceLine(6, "")],
    ["a Resources tag with a trailing space", `${BASE}\nResources: `],
  ])("rejects %s as a field order error", (_label, text) => {
    expectReason(text, SiweMessageRejection.FIELD_ORDER);
  });

  it.each([
    [SiweMessageRejection.URI, 5, "URI: wallet.example.com"],
    [SiweMessageRejection.URI, 5, "URI: "],
    [SiweMessageRejection.URI, 5, "URI: https://wallet.example.com/a b"],
    [SiweMessageRejection.VERSION, 6, "Version: 2"],
    [SiweMessageRejection.VERSION, 6, "Version: 01"],
    [SiweMessageRejection.VERSION, 6, "Version: "],
    [SiweMessageRejection.CHAIN_ID, 7, "Chain ID: 82a6"],
    [SiweMessageRejection.CHAIN_ID, 7, "Chain ID: "],
    [SiweMessageRejection.CHAIN_ID, 7, "Chain ID: -1"],
    [SiweMessageRejection.NONCE, 8, "Nonce: Bx7kQ2m"],
    [SiweMessageRejection.NONCE, 8, "Nonce: Bx7k-Q2mZp9"],
    [SiweMessageRejection.NONCE, 8, "Nonce: "],
    [SiweMessageRejection.ISSUED_AT, 9, "Issued At: 2026-01-01"],
    [SiweMessageRejection.ISSUED_AT, 9, "Issued At: 2026-01-01T00:00:00"],
    [SiweMessageRejection.ISSUED_AT, 9, "Issued At: 2026-02-30T00:00:00Z"],
    [SiweMessageRejection.EXPIRATION_TIME, 10, "Expiration Time: 2026-01-01T00:05:60Z"],
  ])("rejects a bad value with %s", (reason, index, line) => {
    expectReason(replaceLine(index, line), reason);
  });

  it.each([
    [SiweMessageRejection.NOT_BEFORE, `${BASE}\nNot Before: 2026-01-01t00:00:30Z`],
    [SiweMessageRejection.REQUEST_ID, `${BASE}\nRequest ID: a b`],
    [SiweMessageRejection.REQUEST_ID, `${BASE}\nRequest ID: a/b`],
    [SiweMessageRejection.RESOURCES, `${BASE}\nResources:\nhttps://wallet.example.com`],
    [SiweMessageRejection.RESOURCES, `${BASE}\nResources:\n- not a uri`],
    [SiweMessageRejection.RESOURCES, `${BASE}\nResources:\n-https://wallet.example.com`],
    [SiweMessageRejection.RESOURCES, `${BASE}\nResources:\n- https://wallet.example.com\nRequest ID: 1`],
  ])("rejects an optional field with %s", (reason, text) => {
    expectReason(text, reason);
  });

  it("does not put the message text in the error message", () => {
    const err = rejection(replaceLine(8, "Nonce: SECRETx"));
    expect(err.message).not.toContain("SECRETx");
    expect(err.message).toContain("line 9");
  });
});

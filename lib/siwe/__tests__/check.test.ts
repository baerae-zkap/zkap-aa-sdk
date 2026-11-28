import { AaOperationError, AaOperationErrorCode } from "../../errors";
import { checkSiweMessage, type SiweMessagePolicy } from "../check";
import { SiweMessageError, SiweMessageRejection, isSiweMessageError } from "../errors";
import { parseSiweMessage, type SiweMessageFields } from "../parse";

const ADDRESS = "0xE8ca0643DF03d6A1407DdD4869394EeD754Be04f";
const OTHER = "0x0000000000000000000000000000000000000001";
const STATEMENT = "Sign in to prove ownership of this wallet.";
const T0 = 1767225600000; // 2026-01-01T00:00:00Z
const S = 1000;

const BASE: SiweMessageFields = {
  domain: "wallet.example.com",
  address: ADDRESS,
  statement: STATEMENT,
  uri: "https://wallet.example.com",
  version: "1",
  chainId: "8216",
  nonce: "Bx7kQ2mZp9Lr4Wd1",
  issuedAt: "2026-01-01T00:00:00Z",
  expirationTime: "2026-01-01T00:05:00Z",
};
const POLICY: SiweMessagePolicy = {
  maxLength: 1024,
  domains: ["wallet.example.com"],
  address: ADDRESS,
  statement: STATEMENT,
  uri: "https://wallet.example.com",
  chainId: 8216,
  expirationTime: "required",
  maxLifetimeSeconds: 300,
  clockToleranceSeconds: 30,
};
// The base message: header 67 + LF, address 42 + LF, LF, statement 42 + LF, LF,
// "URI: " line 31 + LF, "Version: 1" 10 + LF, "Chain ID: 8216" 14 + LF,
// "Nonce: ..." 23 + LF, "Issued At: ..." 31 + LF, "Expiration Time: ..." 37: 11 lines, 10 LFs.
const BASE_LENGTH = 67 + 42 + 42 + 31 + 10 + 14 + 23 + 31 + 37 + 10;
const NOW = new Date(T0 + 60 * S);

type FieldEdits = { [K in keyof SiweMessageFields]?: SiweMessageFields[K] | null };

function message(edits: FieldEdits = {}): SiweMessageFields {
  const fields: Record<string, unknown> = { ...BASE };
  for (const [key, value] of Object.entries(edits)) {
    if (value === null) delete fields[key];
    else fields[key] = value;
  }
  return fields as unknown as SiweMessageFields;
}

function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (err) {
    return err;
  }
  throw new Error("expected the call to throw");
}

function expectPolicyReason(
  fields: SiweMessageFields,
  policy: Partial<SiweMessagePolicy>,
  reason: SiweMessageRejection,
  now: Date = NOW
): void {
  const err = thrown(() => checkSiweMessage(fields, { ...POLICY, ...policy }, now));
  expect(err).toBeInstanceOf(SiweMessageError);
  expect(err).toMatchObject({
    reason,
    stage: "policy",
    code: AaOperationErrorCode.INPUT_INVALID,
    operation: "check_siwe_message",
  });
}

function expectSyntaxReason(fields: unknown, reason: SiweMessageRejection): void {
  const err = thrown(() => checkSiweMessage(fields as SiweMessageFields, POLICY, NOW));
  expect(err).toBeInstanceOf(SiweMessageError);
  expect(err).toMatchObject({
    reason,
    stage: "syntax",
    code: AaOperationErrorCode.INPUT_INVALID_FORMAT,
    operation: "check_siwe_message",
  });
}

function expectConfigError(policy: unknown, code: string, ...nowArg: unknown[]): void {
  const now = nowArg.length === 0 ? NOW : nowArg[0];
  const err = thrown(() => checkSiweMessage(BASE, policy as SiweMessagePolicy, now as Date));
  expect(err).toBeInstanceOf(AaOperationError);
  expect(err).not.toBeInstanceOf(SiweMessageError);
  expect(isSiweMessageError(err)).toBe(false);
  expect(err).toMatchObject({ code, operation: "check_siwe_message" });
}

describe("checkSiweMessage: accepted", () => {
  it("returns the validity window", () => {
    expect(checkSiweMessage(BASE, POLICY, NOW)).toStrictEqual({ issuedAtMs: T0, expiresAtMs: T0 + 300 * S });
  });

  it("derives expiry from the lifetime when the message has no Expiration Time", () => {
    const result = checkSiweMessage(message({ expirationTime: null }), { ...POLICY, expirationTime: "absent" }, NOW);
    expect(result).toStrictEqual({ issuedAtMs: T0, expiresAtMs: T0 + 300 * S });
  });

  it("returns notBeforeMs only when the message has Not Before", () => {
    expect(checkSiweMessage(message({ notBefore: "2026-01-01T00:00:30Z" }), POLICY, NOW)).toStrictEqual({
      issuedAtMs: T0,
      expiresAtMs: T0 + 300 * S,
      notBeforeMs: T0 + 30 * S,
    });
  });

  it("accepts a parsed message", () => {
    const fields = parseSiweMessage(
      "wallet.example.com wants you to sign in with your Ethereum account:\n" +
        `${ADDRESS}\n\n${STATEMENT}\n\nURI: https://wallet.example.com\nVersion: 1\nChain ID: 8216\n` +
        "Nonce: Bx7kQ2mZp9Lr4Wd1\nIssued At: 2026-01-01T00:00:00Z\nExpiration Time: 2026-01-01T00:05:00Z"
    );
    expect(checkSiweMessage(fields, POLICY, NOW).expiresAtMs).toBe(T0 + 300 * S);
  });

  it.each([
    ["number", 8216],
    ["bigint", BigInt(8216)],
    ["string", "8216"],
  ])("compares Chain ID to a %s policy value", (_label, chainId) => {
    expect(() => checkSiweMessage(BASE, { ...POLICY, chainId }, NOW)).not.toThrow();
  });

  it("accepts chain id 0 in every policy form", () => {
    for (const chainId of [0, BigInt(0), "0"]) {
      expect(() => checkSiweMessage(message({ chainId: "0" }), { ...POLICY, chainId }, NOW)).not.toThrow();
    }
  });

  it("fills the {address}, {domain} and {chainId} placeholders", () => {
    const fields = message({
      statement: `Sign in to wallet.example.com as ${ADDRESS} on chain 8216.`,
      uri: "https://wallet.example.com/8216/login",
    });
    const policy = {
      ...POLICY,
      statement: "Sign in to {domain} as {address} on chain {chainId}.",
      uri: "https://{domain}/{chainId}/login",
    };
    expect(() => checkSiweMessage(fields, policy, NOW)).not.toThrow();
  });

  it("fills a placeholder used twice", () => {
    const fields = message({ statement: "8216 8216" });
    expect(() => checkSiweMessage(fields, { ...POLICY, statement: "{chainId} {chainId}" }, NOW)).not.toThrow();
  });

  it("ignores unknown policy keys", () => {
    expect(() => checkSiweMessage(BASE, { ...POLICY, extra: 1 } as SiweMessagePolicy, NOW)).not.toThrow();
  });

  it("does not mutate the fields or the policy", () => {
    const fields = message();
    const policy = { ...POLICY };
    checkSiweMessage(fields, policy, NOW);
    expect(fields).toStrictEqual(BASE);
    expect(policy).toStrictEqual(POLICY);
  });
});

describe("checkSiweMessage: each check in order", () => {
  it("1. length", () => {
    expect(() => checkSiweMessage(BASE, { ...POLICY, maxLength: BASE_LENGTH }, NOW)).not.toThrow();
    expectPolicyReason(BASE, { maxLength: BASE_LENGTH - 1 }, SiweMessageRejection.TOO_LONG);
  });

  it("2. domain, compared exactly", () => {
    for (const domain of ["login.wallet.example.com", "wallet.example.com:443", "user@wallet.example.com", "Wallet.example.com"]) {
      expectPolicyReason(message({ domain }), {}, SiweMessageRejection.DOMAIN_NOT_ALLOWED);
    }
    expect(() =>
      checkSiweMessage(message({ domain: "wallet.example.com:443" }), { ...POLICY, domains: ["a.example.com", "wallet.example.com:443"] }, NOW)
    ).not.toThrow();
  });

  it("3. address, compared exactly", () => {
    expectPolicyReason(message({ address: ADDRESS.toLowerCase() }), {}, SiweMessageRejection.ADDRESS_MISMATCH);
    expectPolicyReason(message({ address: OTHER }), {}, SiweMessageRejection.ADDRESS_MISMATCH);
    expect(() => checkSiweMessage(message({ address: ADDRESS.toLowerCase() }), { ...POLICY, address: ADDRESS.toLowerCase() }, NOW)).not.toThrow();
  });

  it("4. statement", () => {
    expectPolicyReason(message({ statement: "Sign in." }), {}, SiweMessageRejection.STATEMENT_MISMATCH);
    expectPolicyReason(message({ statement: null }), {}, SiweMessageRejection.STATEMENT_MISMATCH);
    expectPolicyReason(message({ statement: null }), { statement: "" }, SiweMessageRejection.STATEMENT_MISMATCH);
    expectPolicyReason(BASE, { statement: null }, SiweMessageRejection.STATEMENT_MISMATCH);
    expectPolicyReason(message({ statement: "" }), { statement: null }, SiweMessageRejection.STATEMENT_MISMATCH);
    expect(() => checkSiweMessage(message({ statement: null }), { ...POLICY, statement: null }, NOW)).not.toThrow();
    expect(() => checkSiweMessage(message({ statement: "" }), { ...POLICY, statement: "" }, NOW)).not.toThrow();
    expectPolicyReason(BASE, { statement: "Sign in as {address}." }, SiweMessageRejection.STATEMENT_MISMATCH);
  });

  it("5. URI", () => {
    expectPolicyReason(message({ uri: "https://wallet.example.com/" }), {}, SiweMessageRejection.URI_MISMATCH);
    expectPolicyReason(BASE, { uri: "https://{domain}/login" }, SiweMessageRejection.URI_MISMATCH);
  });

  it("6. Chain ID", () => {
    expectPolicyReason(message({ chainId: "08216" }), {}, SiweMessageRejection.CHAIN_ID_MISMATCH);
    expectPolicyReason(message({ chainId: "08216" }), { chainId: "8216" }, SiweMessageRejection.CHAIN_ID_MISMATCH);
    expectPolicyReason(BASE, { chainId: 1 }, SiweMessageRejection.CHAIN_ID_MISMATCH);
  });

  it("7. Request ID, including an empty one", () => {
    expectPolicyReason(message({ requestId: "abc" }), {}, SiweMessageRejection.REQUEST_ID_NOT_ALLOWED);
    expectPolicyReason(message({ requestId: "" }), {}, SiweMessageRejection.REQUEST_ID_NOT_ALLOWED);
  });

  it("8. Resources, including an empty block", () => {
    expectPolicyReason(message({ resources: ["https://wallet.example.com/terms"] }), {}, SiweMessageRejection.RESOURCES_NOT_ALLOWED);
    expectPolicyReason(message({ resources: [] }), {}, SiweMessageRejection.RESOURCES_NOT_ALLOWED);
  });

  it("9. Expiration Time presence", () => {
    expectPolicyReason(message({ expirationTime: null }), {}, SiweMessageRejection.EXPIRATION_TIME_REQUIRED);
    expectPolicyReason(BASE, { expirationTime: "absent" }, SiweMessageRejection.EXPIRATION_TIME_NOT_ALLOWED);
  });

  it("10. lifetime in (0, L]", () => {
    expectPolicyReason(message({ expirationTime: "2026-01-01T00:05:01Z" }), {}, SiweMessageRejection.LIFETIME);
    expectPolicyReason(message({ expirationTime: "2026-01-01T00:00:00Z" }), {}, SiweMessageRejection.LIFETIME);
    expectPolicyReason(message({ expirationTime: "2025-12-31T23:59:59Z" }), {}, SiweMessageRejection.LIFETIME);
    expectPolicyReason(message({ expirationTime: "2026-01-01T00:05:00.001Z" }), {}, SiweMessageRejection.LIFETIME);
    expect(() => checkSiweMessage(message({ expirationTime: "2026-01-01T00:00:00.001Z" }), POLICY, new Date(T0))).not.toThrow();
  });

  it("11. Not Before in [Issued At, expiry)", () => {
    expectPolicyReason(message({ notBefore: "2025-12-31T23:59:59.999Z" }), {}, SiweMessageRejection.NOT_BEFORE_RANGE);
    expectPolicyReason(message({ notBefore: "2026-01-01T00:05:00Z" }), {}, SiweMessageRejection.NOT_BEFORE_RANGE);
    expectPolicyReason(
      message({ expirationTime: null, notBefore: "2026-01-01T00:05:00Z" }),
      { expirationTime: "absent" },
      SiweMessageRejection.NOT_BEFORE_RANGE
    );
    expect(() => checkSiweMessage(message({ notBefore: "2026-01-01T00:00:00Z" }), POLICY, NOW)).not.toThrow();
  });

  it("12. Issued At not after now + tolerance", () => {
    const fields = message({ issuedAt: "2026-01-01T00:00:30Z", expirationTime: "2026-01-01T00:05:30Z" });
    expect(() => checkSiweMessage(fields, POLICY, new Date(T0))).not.toThrow();
    expectPolicyReason(fields, {}, SiweMessageRejection.ISSUED_IN_FUTURE, new Date(T0 - 1));
    expectPolicyReason(fields, { clockToleranceSeconds: 0 }, SiweMessageRejection.ISSUED_IN_FUTURE, new Date(T0 + 29999));
  });

  it("13. Not Before not after now + tolerance", () => {
    const fields = message({ notBefore: "2026-01-01T00:00:30Z" });
    expect(() => checkSiweMessage(fields, POLICY, new Date(T0))).not.toThrow();
    expectPolicyReason(fields, {}, SiweMessageRejection.NOT_YET_VALID, new Date(T0 - 1));
  });

  it("14. not expired, without tolerance", () => {
    expect(() => checkSiweMessage(BASE, POLICY, new Date(T0 + 300 * S - 1))).not.toThrow();
    expectPolicyReason(BASE, {}, SiweMessageRejection.EXPIRED, new Date(T0 + 300 * S));
    expectPolicyReason(message({ expirationTime: null }), { expirationTime: "absent" }, SiweMessageRejection.EXPIRED, new Date(T0 + 300 * S));
  });

  it("reports the earlier check when two fail", () => {
    const long = { maxLength: BASE_LENGTH - 1 };
    expectPolicyReason(message({ domain: "other.example.com.x" }), long, SiweMessageRejection.TOO_LONG);
    expectPolicyReason(message({ domain: "other.example.com", address: OTHER }), {}, SiweMessageRejection.DOMAIN_NOT_ALLOWED);
    expectPolicyReason(message({ address: OTHER, statement: null }), {}, SiweMessageRejection.ADDRESS_MISMATCH);
    expectPolicyReason(message({ statement: null, uri: "https://x.example.com" }), {}, SiweMessageRejection.STATEMENT_MISMATCH);
    expectPolicyReason(message({ uri: "https://x.example.com", chainId: "1" }), {}, SiweMessageRejection.URI_MISMATCH);
    expectPolicyReason(message({ chainId: "1", requestId: "a" }), {}, SiweMessageRejection.CHAIN_ID_MISMATCH);
    expectPolicyReason(message({ requestId: "a", resources: [] }), {}, SiweMessageRejection.REQUEST_ID_NOT_ALLOWED);
    expectPolicyReason(message({ resources: [], expirationTime: null }), {}, SiweMessageRejection.RESOURCES_NOT_ALLOWED);
    expectPolicyReason(
      message({ expirationTime: "2026-01-01T00:05:01Z", notBefore: "2026-01-01T00:06:00Z" }),
      {},
      SiweMessageRejection.LIFETIME
    );
    expectPolicyReason(
      message({ issuedAt: "2026-01-01T00:10:00Z", expirationTime: "2026-01-01T00:12:00Z", notBefore: "2026-01-01T00:00:00Z" }),
      {},
      SiweMessageRejection.NOT_BEFORE_RANGE
    );
    expectPolicyReason(
      message({ issuedAt: "2026-01-01T00:00:31Z", expirationTime: "2026-01-01T00:05:31Z", notBefore: "2026-01-01T00:01:00Z" }),
      {},
      SiweMessageRejection.ISSUED_IN_FUTURE,
      new Date(T0)
    );
  });
});

describe("checkSiweMessage: hand-built fields", () => {
  it.each([
    ["null", null],
    ["a string", "x"],
    ["a missing member", message({ nonce: null })],
    ["a non-string member", { ...BASE, chainId: 8216 }],
    ["an undefined optional member", { ...BASE, notBefore: undefined }],
    ["a non-string optional member", { ...BASE, requestId: 1 }],
    ["resources that are not an array", { ...BASE, resources: "x" }],
    ["resources with a non-string", { ...BASE, resources: [1] }],
    [
      "a value with a line break that re-parses as another field",
      message({ expirationTime: null, issuedAt: "2026-01-01T00:00:00Z\nExpiration Time: 2026-01-01T00:05:00Z" }),
    ],
    ["a resource with a line break", { ...BASE, resources: ["https://a.example.com\n- https://b.example.com"] }],
  ])("rejects %s as a layout error", (_label, fields) => {
    expectSyntaxReason(fields, SiweMessageRejection.LAYOUT);
  });

  it("rejects a version other than 1 and a statement split over two lines", () => {
    expectSyntaxReason({ ...BASE, version: "2" }, SiweMessageRejection.VERSION);
    expectSyntaxReason({ ...BASE, statement: "a\nb" }, SiweMessageRejection.LAYOUT);
  });

  it("rejects values that break the grammar with that field's reason", () => {
    expectSyntaxReason({ ...BASE, domain: "https://wallet.example.com" }, SiweMessageRejection.SCHEME_NOT_ALLOWED);
    expectSyntaxReason({ ...BASE, address: "0x1234" }, SiweMessageRejection.ADDRESS);
    expectSyntaxReason({ ...BASE, statement: 'say "hi"' }, SiweMessageRejection.STATEMENT);
    expectSyntaxReason({ ...BASE, nonce: "short" }, SiweMessageRejection.NONCE);
    expectSyntaxReason({ ...BASE, issuedAt: "2026-01-01" }, SiweMessageRejection.ISSUED_AT);
    expectSyntaxReason({ ...BASE, uri: "\u00e9" }, SiweMessageRejection.CHARSET);
  });

  it("rejects a value with a trailing line break", () => {
    expectSyntaxReason({ ...BASE, expirationTime: "2026-01-01T00:05:00Z\n" }, SiweMessageRejection.TRAILING_NEWLINE);
  });
});

describe("checkSiweMessage: invalid policy and now", () => {
  it.each([
    ["undefined", undefined],
    ["null", null],
    ["a string", "policy"],
  ])("rejects a policy that is %s", (_label, policy) => {
    expectConfigError(policy, AaOperationErrorCode.CONFIG_REQUIRED_FIELD_MISSING);
  });

  it.each(Object.keys(POLICY))("requires policy.%s", (key) => {
    const policy: Record<string, unknown> = { ...POLICY };
    delete policy[key];
    expectConfigError(policy, AaOperationErrorCode.CONFIG_REQUIRED_FIELD_MISSING);
    expectConfigError({ ...POLICY, [key]: undefined }, AaOperationErrorCode.CONFIG_REQUIRED_FIELD_MISSING);
  });

  it.each([
    ["maxLength", 0],
    ["maxLength", 1.5],
    ["maxLength", "1024"],
    ["domains", []],
    ["domains", "wallet.example.com"],
    ["domains", [""]],
    ["domains", [1]],
    ["address", "0x1234"],
    ["address", ADDRESS.slice(2)],
    ["address", 1],
    ["statement", 1],
    ["statement", "Sign in as {user}."],
    ["statement", "Sign in {"],
    ["statement", "Sign in }"],
    ["uri", ""],
    ["uri", "https://{host}"],
    ["uri", 1],
    ["chainId", "08216"],
    ["chainId", ""],
    ["chainId", "-1"],
    ["chainId", -1],
    ["chainId", 1.5],
    ["chainId", Number.MAX_SAFE_INTEGER + 1],
    ["chainId", BigInt(-1)],
    ["chainId", null],
    ["expirationTime", "optional"],
    ["maxLifetimeSeconds", 0],
    ["maxLifetimeSeconds", Infinity],
    ["maxLifetimeSeconds", NaN],
    ["maxLifetimeSeconds", "300"],
    ["clockToleranceSeconds", -1],
    ["clockToleranceSeconds", Infinity],
    ["clockToleranceSeconds", "30"],
  ])("rejects policy.%s = %p", (key, value) => {
    expectConfigError({ ...POLICY, [key]: value }, AaOperationErrorCode.CONFIG_UNSUPPORTED);
  });

  it("accepts a zero clock tolerance and a fractional lifetime", () => {
    expect(() =>
      checkSiweMessage(message({ expirationTime: "2026-01-01T00:00:00.500Z" }), { ...POLICY, clockToleranceSeconds: 0, maxLifetimeSeconds: 0.5 }, new Date(T0))
    ).not.toThrow();
  });

  it.each([
    ["undefined", undefined],
    ["a number", T0],
    ["a string", "2026-01-01T00:00:00Z"],
    ["an invalid Date", new Date(NaN)],
    ["a Date-like object", { getTime: () => T0 }],
  ])("rejects now that is %s", (_label, now) => {
    expectConfigError(POLICY, AaOperationErrorCode.INPUT_OUT_OF_RANGE, now);
  });

  it("checks now before the policy and the policy before the fields", () => {
    expect(thrown(() => checkSiweMessage(null as never, null as never, null as never))).toMatchObject({
      code: AaOperationErrorCode.INPUT_OUT_OF_RANGE,
    });
    expect(thrown(() => checkSiweMessage(null as never, null as never, NOW))).toMatchObject({
      code: AaOperationErrorCode.CONFIG_REQUIRED_FIELD_MISSING,
    });
  });
});

describe("checkSiweMessage: policy properties are read once", () => {
  /** A policy whose properties return `first` on the first read and `later` after that. */
  function shiftingPolicy(first: Partial<SiweMessagePolicy>, later: Partial<SiweMessagePolicy>): SiweMessagePolicy {
    const policy = { ...POLICY } as Record<string, unknown>;
    for (const key of Object.keys(first)) {
      let reads = 0;
      Object.defineProperty(policy, key, {
        enumerable: true,
        get: () => (reads++ === 0 ? first[key as keyof SiweMessagePolicy] : later[key as keyof SiweMessagePolicy]),
      });
    }
    return policy as unknown as SiweMessagePolicy;
  }

  it("uses the first value read: a later read that would accept does not", () => {
    const policy = shiftingPolicy({ address: OTHER }, { address: ADDRESS });
    expect(() => checkSiweMessage(BASE, policy, NOW)).toThrow(
      expect.objectContaining({ reason: SiweMessageRejection.ADDRESS_MISMATCH })
    );
  });

  it("uses the first value read: a later read that would reject does not", () => {
    const policy = shiftingPolicy(
      { address: ADDRESS, domains: ["wallet.example.com"], maxLifetimeSeconds: 300 },
      { address: OTHER, domains: ["other.example.com"], maxLifetimeSeconds: 1 }
    );
    expect(checkSiweMessage(BASE, policy, NOW)).toEqual({ issuedAtMs: T0, expiresAtMs: T0 + 300 * S });
  });

  it("reads domains exactly once", () => {
    const domains = ["wallet.example.com"];
    let reads = 0;
    const policy = { ...POLICY } as Record<string, unknown>;
    Object.defineProperty(policy, "domains", {
      enumerable: true,
      get: () => {
        reads++;
        return domains;
      },
    });
    expect(checkSiweMessage(BASE, policy as unknown as SiweMessagePolicy, NOW)).toEqual({
      issuedAtMs: T0,
      expiresAtMs: T0 + 300 * S,
    });
    expect(reads).toBe(1);
  });
});

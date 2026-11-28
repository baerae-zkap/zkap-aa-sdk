import { AaOperationError, AaOperationErrorCode, ZKAP_AA_OP_CODES } from "../../errors";
import { SiweMessageError, SiweMessageRejection, isSiweMessageError } from "../errors";
import { parseSiweMessage } from "../parse";

const SYNTAX = [
  "NOT_A_STRING", "CHARSET", "TRAILING_NEWLINE", "HEADER", "SCHEME_NOT_ALLOWED", "DOMAIN", "ADDRESS",
  "LAYOUT", "STATEMENT", "FIELD_ORDER", "URI", "VERSION", "CHAIN_ID", "NONCE", "ISSUED_AT",
  "EXPIRATION_TIME", "NOT_BEFORE", "REQUEST_ID", "RESOURCES",
];
const POLICY = [
  "TOO_LONG", "DOMAIN_NOT_ALLOWED", "ADDRESS_MISMATCH", "STATEMENT_MISMATCH", "URI_MISMATCH",
  "CHAIN_ID_MISMATCH", "REQUEST_ID_NOT_ALLOWED", "RESOURCES_NOT_ALLOWED", "EXPIRATION_TIME_REQUIRED",
  "EXPIRATION_TIME_NOT_ALLOWED", "LIFETIME", "NOT_BEFORE_RANGE", "ISSUED_IN_FUTURE", "NOT_YET_VALID", "EXPIRED",
];

describe("SiweMessageRejection", () => {
  it("has exactly 34 reasons, each the key with a SIWE_ prefix", () => {
    expect(Object.keys(SiweMessageRejection)).toEqual([...SYNTAX, ...POLICY]);
    for (const [key, value] of Object.entries(SiweMessageRejection)) expect(value).toBe(`SIWE_${key}`);
  });

  it("does not extend the error code catalog", () => {
    expect(ZKAP_AA_OP_CODES).toHaveLength(24);
  });
});

describe("SiweMessageError", () => {
  it.each(SYNTAX)("%s is a syntax reason with INPUT_INVALID_FORMAT", (key) => {
    const reason = SiweMessageRejection[key as keyof typeof SiweMessageRejection];
    const err = new SiweMessageError({ reason, operation: "op", message: "m" });
    expect(err).toBeInstanceOf(AaOperationError);
    expect(err).toMatchObject({ reason, stage: "syntax", code: AaOperationErrorCode.INPUT_INVALID_FORMAT, operation: "op", message: "m" });
  });

  it.each(POLICY)("%s is a policy reason with INPUT_INVALID", (key) => {
    const reason = SiweMessageRejection[key as keyof typeof SiweMessageRejection];
    const err = new SiweMessageError({ reason, operation: "op", message: "m" });
    expect(err).toMatchObject({ reason, stage: "policy", code: AaOperationErrorCode.INPUT_INVALID });
    expect(err.name).toBe("SiweMessageError");
  });
});

describe("isSiweMessageError", () => {
  it("is true for a thrown error", () => {
    let caught: unknown;
    try {
      parseSiweMessage("x");
    } catch (err) {
      caught = err;
    }
    expect(isSiweMessageError(caught)).toBe(true);
  });

  it("is true for a plain object with a known reason and stage (another copy of the class)", () => {
    expect(isSiweMessageError({ reason: "SIWE_EXPIRED", stage: "policy" })).toBe(true);
    expect(isSiweMessageError({ reason: "SIWE_CHARSET", stage: "syntax", name: "Renamed" })).toBe(true);
  });

  it.each([
    ["null", null],
    ["undefined", undefined],
    ["a string", "SIWE_EXPIRED"],
    ["an Error", new Error("SIWE_EXPIRED")],
    ["another AaOperationError", new AaOperationError({ code: AaOperationErrorCode.INPUT_INVALID, operation: "x" })],
    ["an unknown reason", { reason: "SIWE_UNKNOWN", stage: "policy" }],
    ["a reason without prefix", { reason: "EXPIRED", stage: "policy" }],
    ["a non-string reason", { reason: 1, stage: "policy" }],
    ["an unknown stage", { reason: "SIWE_EXPIRED", stage: "other" }],
    ["no stage", { reason: "SIWE_EXPIRED" }],
  ])("is false for %s", (_label, value) => {
    expect(isSiweMessageError(value)).toBe(false);
  });
});

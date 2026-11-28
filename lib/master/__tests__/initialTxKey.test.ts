import { encodeInitialTxKey, type InitialTxKey } from "../initialTxKey";
import { AaOperationError, AaOperationErrorCode } from "../../errors";
import { loadInitialTxKeyVectors } from "../../__tests__/helpers/initialTxKeyVectors";
import { loadVectors } from "./fixtures/vectors";

const { outputs } = loadInitialTxKeyVectors();
const M = outputs.encodedMasterKey;
const operationalMaster = loadVectors().outputs.operationalMaster;

function thrownBy(fn: () => unknown): unknown {
  try {
    fn();
  } catch (err) {
    return err;
  }
  throw new Error("expected the call to throw");
}

describe("encodeInitialTxKey", () => {
  it('"empty" gives the vector encodedTxKey ("0x")', () => {
    expect(outputs.forms.empty.encodedTxKey).toBe("0x");
    expect(encodeInitialTxKey("empty", M)).toBe(outputs.forms.empty.encodedTxKey);
  });

  it('"master" gives the vector encodedTxKey (the initial master key itself)', () => {
    expect(outputs.forms.master.encodedTxKey).toBe(M);
    expect(encodeInitialTxKey("master", M)).toBe(outputs.forms.master.encodedTxKey);
  });

  it('"master" returns the given string unchanged, including upper-case hex', () => {
    const upper = "0x" + M.slice(2).toUpperCase();
    expect(upper).not.toBe(M);
    expect(encodeInitialTxKey("master", upper)).toBe(upper);
  });

  it.each([
    ["arbitrary hex", "0x1234"],
    ["empty string", ""],
    ["the operational master key", operationalMaster],
    ["non-hex", "not hex"],
  ])('"empty" ignores the second argument (%s)', (_label, blob) => {
    expect(encodeInitialTxKey("empty", blob)).toBe("0x");
  });

  it('"empty" ignores a missing second argument', () => {
    expect(encodeInitialTxKey("empty", undefined as unknown as string)).toBe("0x");
  });

  it.each([
    ["the operational master key", operationalMaster],
    ["arbitrary hex", "0x" + "ab".repeat(64)],
    ["empty bytes", "0x"],
  ])('"master" rethrows the parse error for %s', (_label, blob) => {
    const err = thrownBy(() => encodeInitialTxKey("master", blob));
    expect(err).toBeInstanceOf(AaOperationError);
    expect((err as AaOperationError).operation).toBe("parse_initial_master_key");
  });

  it.each([
    ["undefined", undefined],
    ["an unknown string", "copy"],
    ["a differently cased form", "Master"],
    ["null", null],
  ])("rejects %s as kind with INPUT_INVALID", (_label, kind) => {
    const err = thrownBy(() => encodeInitialTxKey(kind as unknown as InitialTxKey, M));
    expect(err).toBeInstanceOf(AaOperationError);
    expect((err as AaOperationError).code).toBe(AaOperationErrorCode.INPUT_INVALID);
    expect((err as AaOperationError).operation).toBe("encode_initial_tx_key");
  });
});

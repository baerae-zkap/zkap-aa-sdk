import { encodeCreateAccountCalldata, type CreateAccountCalldataParams } from "../createAccount";
import { AaOperationError, AaOperationErrorCode, type ZkapAaOperationErrorCode } from "../../errors";
import { loadInitialTxKeyVectors } from "../../__tests__/helpers/initialTxKeyVectors";

const { inputs, outputs } = loadInitialTxKeyVectors();
const M = outputs.encodedMasterKey;
const FORMS = ["empty", "master"] as const;

function expectCode(params: unknown, code: ZkapAaOperationErrorCode): void {
  let thrown: unknown;
  try {
    encodeCreateAccountCalldata(params as CreateAccountCalldataParams);
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(AaOperationError);
  expect((thrown as AaOperationError).code).toBe(code);
  expect((thrown as AaOperationError).operation).toBe("encode_create_account_calldata");
}

describe("encodeCreateAccountCalldata", () => {
  describe.each(FORMS)("%s form", (form) => {
    const T = outputs.forms[form].encodedTxKey;

    it("matches the vector createAccountCalldata", () => {
      expect(encodeCreateAccountCalldata({ salt: inputs.salt, encodedMasterKey: M, encodedTxKey: T })).toBe(
        outputs.forms[form].createAccountCalldata
      );
    });

    it("gives the same bytes for a decimal string, hex string and bigint salt", () => {
      const salt = BigInt(inputs.salt);
      for (const s of [inputs.salt, "0x" + salt.toString(16), salt]) {
        expect(encodeCreateAccountCalldata({ salt: s, encodedMasterKey: M, encodedTxKey: T })).toBe(
          outputs.forms[form].createAccountCalldata
        );
      }
    });
  });

  it("returns lowercase hex for upper-case input", () => {
    const upper = "0x" + M.slice(2).toUpperCase();
    expect(encodeCreateAccountCalldata({ salt: inputs.salt, encodedMasterKey: upper, encodedTxKey: upper })).toBe(
      outputs.forms.master.createAccountCalldata
    );
  });

  it("accepts the salt bounds 0 and 2^256 - 1", () => {
    const max = (BigInt(1) << BigInt(256)) - BigInt(1);
    expect(() => encodeCreateAccountCalldata({ salt: 0, encodedMasterKey: M, encodedTxKey: "0x" })).not.toThrow();
    expect(() => encodeCreateAccountCalldata({ salt: max, encodedMasterKey: M, encodedTxKey: "0x" })).not.toThrow();
  });

  describe("rejects", () => {
    it.each([
      ["missing encodedTxKey", { salt: inputs.salt, encodedMasterKey: M }],
      ["missing encodedMasterKey", { salt: inputs.salt, encodedTxKey: "0x" }],
      ["non-hex encodedTxKey", { salt: inputs.salt, encodedMasterKey: M, encodedTxKey: "0xzz" }],
      ["encodedTxKey without 0x", { salt: inputs.salt, encodedMasterKey: M, encodedTxKey: M.slice(2) }],
      ["odd-length encodedTxKey", { salt: inputs.salt, encodedMasterKey: M, encodedTxKey: "0x123" }],
      ["odd-length encodedMasterKey", { salt: inputs.salt, encodedMasterKey: M + "0", encodedTxKey: "0x" }],
      ["empty-string encodedTxKey", { salt: inputs.salt, encodedMasterKey: M, encodedTxKey: "" }],
      ["non-string encodedTxKey", { salt: inputs.salt, encodedMasterKey: M, encodedTxKey: 1 }],
    ])("%s with INPUT_INVALID_FORMAT", (_label, params) => {
      expectCode(params, AaOperationErrorCode.INPUT_INVALID_FORMAT);
    });

    it.each([
      ["a negative salt", -1n],
      ["a negative decimal salt", "-1"],
      ["a 2^256 salt", BigInt(1) << BigInt(256)],
      ["a missing salt", undefined],
      ["a non-integer salt", 1.5],
      ["a non-numeric salt", "salt"],
    ])("%s with INPUT_OUT_OF_RANGE", (_label, salt) => {
      expectCode({ salt, encodedMasterKey: M, encodedTxKey: "0x" }, AaOperationErrorCode.INPUT_OUT_OF_RANGE);
    });
  });
});

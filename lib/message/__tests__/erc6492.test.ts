import { ethers } from "ethers";
import {
  ERC6492_MAGIC_SUFFIX,
  decodeErc6492ValidatorResult,
  encodeErc6492Signature,
  encodeErc6492ValidatorCall,
  verifyErc6492Signature,
} from "../erc6492";
import { ERC6492_VALIDATOR_BYTECODE } from "../erc6492ValidatorBytecode";
import { AaFetchError, AaFetchErrorCode, AaOperationError, AaOperationErrorCode } from "../../errors";
import { encodeCreateAccountCalldata } from "../../utils/createAccount";
import { loadInitialTxKeyVectors } from "../../__tests__/helpers/initialTxKeyVectors";

const vectors = loadInitialTxKeyVectors();
const messages = vectors.outputs.messages;
const factory = vectors.inputs.contracts.factory;
const master = vectors.outputs.forms.master;
const coder = ethers.AbiCoder.defaultAbiCoder();

function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (err) {
    return err;
  }
  throw new Error("expected the call to throw");
}

function expectOperationError(fn: () => unknown, code: string, operation: string): void {
  const err = thrown(fn);
  expect(err).toBeInstanceOf(AaOperationError);
  expect(err).toMatchObject({ code, operation });
}

/** A `CALL_EXCEPTION` as ethers v6 throws it for an `eth_call` revert (`data`: revert data or null). */
function callException(data: string | null): Error {
  return ethers.AbiCoder.getBuiltinCallException("call", { data: "0x" }, data);
}

describe("ERC6492_VALIDATOR_BYTECODE", () => {
  it("is 1,684 bytes, as in the vectors", () => {
    expect(ethers.dataLength(ERC6492_VALIDATOR_BYTECODE)).toBe(1684);
    expect(vectors.outputs.validator.bytecodeBytes).toBe(1684);
  });

  it("has the pinned keccak256, as in the vectors", () => {
    expect(ethers.keccak256(ERC6492_VALIDATOR_BYTECODE)).toBe(
      "0x00f03afb646c45f698b5a1f540c482aebc9f5215003e4707d362a02526753936"
    );
    expect(ethers.keccak256(ERC6492_VALIDATOR_BYTECODE)).toBe(vectors.outputs.validator.bytecodeKeccak256);
  });
});

describe("ERC6492_MAGIC_SUFFIX", () => {
  it("is the vector magic, 32 bytes", () => {
    expect(ERC6492_MAGIC_SUFFIX).toBe(vectors.outputs.validator.magic);
    expect(ethers.dataLength(ERC6492_MAGIC_SUFFIX)).toBe(32);
  });
});

describe("encodeErc6492Signature", () => {
  it.each(messages.map((m) => [m.id, m] as const))("%s: matches the vector erc6492Signature", (_id, m) => {
    expect(
      encodeErc6492Signature({ factory, factoryCalldata: master.createAccountCalldata, signature: m.accountSignature })
    ).toBe(m.erc6492Signature);
  });

  it("matches with calldata from encodeCreateAccountCalldata(salt, M, M)", () => {
    const M = vectors.outputs.encodedMasterKey;
    const factoryCalldata = encodeCreateAccountCalldata({
      salt: vectors.inputs.salt,
      encodedMasterKey: M,
      encodedTxKey: M,
    });
    expect(factoryCalldata).toBe(master.createAccountCalldata);
    const m = messages[0];
    expect(encodeErc6492Signature({ factory, factoryCalldata, signature: m.accountSignature })).toBe(m.erc6492Signature);
  });

  it("is abi.encode(address, bytes, bytes) followed by the suffix", () => {
    const signature = "0x1234";
    const factoryCalldata = "0xdeadbeef";
    const wrapped = encodeErc6492Signature({ factory: factory.toLowerCase(), factoryCalldata, signature });
    expect(wrapped.endsWith(ERC6492_MAGIC_SUFFIX.slice(2))).toBe(true);
    const body = ethers.dataSlice(wrapped, 0, ethers.dataLength(wrapped) - 32);
    const [decodedFactory, decodedCalldata, decodedSignature] = coder.decode(["address", "bytes", "bytes"], body);
    expect([decodedFactory, decodedCalldata, decodedSignature]).toEqual([factory, factoryCalldata, signature]);
  });

  it("rejects double wrapping with INPUT_INVALID", () => {
    const m = messages[0];
    expectOperationError(
      () => encodeErc6492Signature({ factory, factoryCalldata: master.createAccountCalldata, signature: m.erc6492Signature }),
      AaOperationErrorCode.INPUT_INVALID,
      "encode_erc6492_signature"
    );
    expectOperationError(
      () => encodeErc6492Signature({ factory, factoryCalldata: "0xdeadbeef", signature: ERC6492_MAGIC_SUFFIX.toUpperCase().replace("0X", "0x") }),
      AaOperationErrorCode.INPUT_INVALID,
      "encode_erc6492_signature"
    );
  });

  it.each([
    ["not an address", "0x1234"],
    ["ICAP", "XE65GB6LDNXYOFTX0NSV3FUWKOWIXAMJK36"],
    ["40 hex without 0x", factory.slice(2)],
    ["non-string", 1],
    ["undefined", undefined],
  ])("rejects factory (%s) with INPUT_INVALID_ADDRESS", (_label, value) => {
    expectOperationError(
      () => encodeErc6492Signature({ factory: value as string, factoryCalldata: "0xdeadbeef", signature: "0x12" }),
      AaOperationErrorCode.INPUT_INVALID_ADDRESS,
      "encode_erc6492_signature"
    );
  });

  it("rejects an empty signature with INPUT_INVALID_FORMAT", () => {
    expectOperationError(
      () => encodeErc6492Signature({ factory, factoryCalldata: "0xdeadbeef", signature: "0x" }),
      AaOperationErrorCode.INPUT_INVALID_FORMAT,
      "encode_erc6492_signature"
    );
  });

  it.each([
    ["3 bytes", "0x123456"],
    ["empty", "0x"],
    ["odd length", "0xdeadbeef0"],
    ["non-hex", "0xdeadbeez"],
    ["non-string", 1],
  ])("rejects factoryCalldata (%s) with INPUT_INVALID_FORMAT", (_label, value) => {
    expectOperationError(
      () => encodeErc6492Signature({ factory, factoryCalldata: value as string, signature: "0x12" }),
      AaOperationErrorCode.INPUT_INVALID_FORMAT,
      "encode_erc6492_signature"
    );
  });

  it.each([
    ["non-hex", "0xzz"],
    ["odd length", "0x123"],
    ["non-string", 1],
  ])("rejects signature (%s) with INPUT_INVALID_FORMAT", (_label, value) => {
    expectOperationError(
      () => encodeErc6492Signature({ factory, factoryCalldata: "0xdeadbeef", signature: value as string }),
      AaOperationErrorCode.INPUT_INVALID_FORMAT,
      "encode_erc6492_signature"
    );
  });
});

describe("encodeErc6492ValidatorCall", () => {
  it.each(messages.map((m) => [m.id, m] as const))("%s: matches the vector validatorCallData", (_id, m) => {
    expect(
      encodeErc6492ValidatorCall({ signer: master.address, hash: m.hash, signature: m.erc6492Signature })
    ).toBe(m.validatorCallData);
  });

  it.each(messages.map((m) => [m.id, m] as const))("%s: passing the digest instead of the hash does not match", (_id, m) => {
    expect(
      encodeErc6492ValidatorCall({ signer: master.address, hash: m.digest, signature: m.erc6492Signature })
    ).not.toBe(m.validatorCallData);
  });

  it("is the bytecode followed by abi.encode(address, bytes32, bytes), for an unwrapped signature too", () => {
    const m = messages[0];
    const data = encodeErc6492ValidatorCall({ signer: master.address, hash: m.hash, signature: m.accountSignature });
    expect(ethers.dataSlice(data, 0, 1684)).toBe(ERC6492_VALIDATOR_BYTECODE);
    expect(coder.decode(["address", "bytes32", "bytes"], ethers.dataSlice(data, 1684)).toArray()).toEqual([
      master.address,
      m.hash,
      m.accountSignature,
    ]);
  });

  it.each([
    ["ICAP", "XE65GB6LDNXYOFTX0NSV3FUWKOWIXAMJK36"],
    ["40 hex without 0x", master.address.slice(2)],
    ["not an address", "0x1234"],
    ["undefined", undefined],
  ])("rejects signer (%s) with INPUT_INVALID_ADDRESS", (_label, value) => {
    expectOperationError(
      () => encodeErc6492ValidatorCall({ signer: value as string, hash: messages[0].hash, signature: "0x" }),
      AaOperationErrorCode.INPUT_INVALID_ADDRESS,
      "encode_erc6492_validator_call"
    );
  });

  it.each([
    ["short", "0x1234"],
    ["non-hex", "0x" + "zz".repeat(32)],
    ["non-string", 1],
  ])("rejects hash (%s) with INPUT_INVALID_FORMAT", (_label, value) => {
    expectOperationError(
      () => encodeErc6492ValidatorCall({ signer: master.address, hash: value as string, signature: "0x" }),
      AaOperationErrorCode.INPUT_INVALID_FORMAT,
      "encode_erc6492_validator_call"
    );
  });

  it.each([
    ["non-hex", "0xzz"],
    ["undefined", undefined],
  ])("rejects signature (%s) with INPUT_INVALID_FORMAT", (_label, value) => {
    expectOperationError(
      () => encodeErc6492ValidatorCall({ signer: master.address, hash: messages[0].hash, signature: value as string }),
      AaOperationErrorCode.INPUT_INVALID_FORMAT,
      "encode_erc6492_validator_call"
    );
  });
});

describe("decodeErc6492ValidatorResult", () => {
  it("reads 0x01 as valid and 0x00 as rejected", () => {
    expect(decodeErc6492ValidatorResult("0x01")).toEqual({ valid: true });
    expect(decodeErc6492ValidatorResult("0x00")).toEqual({ valid: false, reason: "rejected" });
  });

  it.each([
    ["0x", "0x"],
    ["0x02", "0x02"],
    ["0x0001", "0x0001"],
    ["a 32-byte true", "0x" + "00".repeat(31) + "01"],
    ["a number", 1],
    ["undefined", undefined],
  ])("throws AaFetchError RESPONSE_SHAPE for %s", (_label, value) => {
    const err = thrown(() => decodeErc6492ValidatorResult(value as string));
    expect(err).toBeInstanceOf(AaFetchError);
    expect(err).toMatchObject({
      code: AaFetchErrorCode.RESPONSE_SHAPE,
      service: "rpc",
      method: "POST",
      operation: "decode_erc6492_validator_result",
    });
    expect(typeof (err as AaFetchError).rawResponse).toBe("string");
    expect((err as AaFetchError).rawResponse).toBe(typeof value === "string" ? value : String(value));
  });
});

describe("verifyErc6492Signature", () => {
  const m = messages[0];
  const params = { signer: master.address, hash: m.hash, signature: m.erc6492Signature };
  const expectedData = m.validatorCallData;

  function fakeCall(outcome: { returns: unknown } | { throws: unknown }) {
    return jest.fn(async (tx: { data: string }) => {
      void tx;
      if ("throws" in outcome) throw outcome.throws;
      return outcome.returns as string;
    });
  }

  it("sends the validator call data without gas or to", async () => {
    const call = fakeCall({ returns: "0x01" });
    await verifyErc6492Signature(call, params);
    expect(call).toHaveBeenCalledTimes(1);
    const [tx] = call.mock.calls[0];
    expect(tx).toEqual({ data: expectedData });
    expect(Object.keys(tx)).toEqual(["data"]);
  });

  it("returns valid for 0x01 and rejected for 0x00", async () => {
    await expect(verifyErc6492Signature(fakeCall({ returns: "0x01" }), params)).resolves.toEqual({ valid: true });
    await expect(verifyErc6492Signature(fakeCall({ returns: "0x00" }), params)).resolves.toEqual({
      valid: false,
      reason: "rejected",
    });
  });

  it("throws RESPONSE_SHAPE for any other return value", async () => {
    const promise = verifyErc6492Signature(fakeCall({ returns: "0x02" }), params);
    await expect(promise).rejects.toBeInstanceOf(AaFetchError);
    await expect(verifyErc6492Signature(fakeCall({ returns: "0x02" }), params)).rejects.toMatchObject({
      code: AaFetchErrorCode.RESPONSE_SHAPE,
      rawResponse: "0x02",
    });
  });

  it.each([
    ["a custom error", "0x1234abcd" + "00".repeat(32)],
    ["an empty revert", "0x"],
    [
      'Error("SignatureValidator: deployment")',
      ethers.concat([
        ethers.id("Error(string)").slice(0, 10),
        coder.encode(["string"], ["SignatureValidator: deployment"]),
      ]),
    ],
  ])("returns reverted with the revert data for %s", async (_label, revertData) => {
    const err = callException(revertData);
    expect(ethers.isCallException(err)).toBe(true);
    await expect(verifyErc6492Signature(fakeCall({ throws: err }), params)).resolves.toEqual({
      valid: false,
      reason: "reverted",
      revertData,
    });
  });

  it.each([
    ["a CALL_EXCEPTION without data", () => callException(null)],
    ["a plain Error", () => new Error("socket hang up")],
    ["an Error with a hex data field that is not a CALL_EXCEPTION", () => Object.assign(new Error("x"), { data: "0x" })],
    ["a non-Error value", () => "boom"],
  ])("throws TRANSPORT with the original error as cause for %s", async (_label, make) => {
    const original = make();
    const promise = verifyErc6492Signature(fakeCall({ throws: original }), params);
    await expect(promise).rejects.toBeInstanceOf(AaFetchError);
    await expect(verifyErc6492Signature(fakeCall({ throws: original }), params)).rejects.toMatchObject({
      code: AaFetchErrorCode.TRANSPORT,
      service: "rpc",
      method: "POST",
      operation: "verify_erc6492_signature",
      cause: original,
    });
  });

  describe("revertDataOf", () => {
    const original = new Error("transport-specific error");

    it.each([
      ["hex", "0xdeadbeef"],
      ["0x", "0x"],
    ])("treats %s as revert data", async (_label, revertData) => {
      const revertDataOf = jest.fn(() => revertData);
      await expect(
        verifyErc6492Signature(fakeCall({ throws: original }), params, { revertDataOf })
      ).resolves.toEqual({ valid: false, reason: "reverted", revertData });
      expect(revertDataOf).toHaveBeenCalledWith(original);
    });

    it.each([
      ["null", null],
      ["undefined", undefined],
      ["a non-hex string", "execution reverted"],
      ["odd-length hex", "0xabc"],
    ])("treats %s as not a revert (TRANSPORT)", async (_label, value) => {
      await expect(
        verifyErc6492Signature(fakeCall({ throws: original }), params, { revertDataOf: () => value as string })
      ).rejects.toMatchObject({ code: AaFetchErrorCode.TRANSPORT, cause: original });
    });

    it("replaces the default rule: an ethers revert is not a revert when it returns null", async () => {
      await expect(
        verifyErc6492Signature(fakeCall({ throws: callException("0x") }), params, { revertDataOf: () => null })
      ).rejects.toMatchObject({ code: AaFetchErrorCode.TRANSPORT });
    });

    it("is not called when the call succeeds", async () => {
      const revertDataOf = jest.fn(() => "0x");
      await expect(verifyErc6492Signature(fakeCall({ returns: "0x01" }), params, { revertDataOf })).resolves.toEqual({
        valid: true,
      });
      expect(revertDataOf).not.toHaveBeenCalled();
    });
  });

  it.each([
    ["undefined", undefined],
    ["an object", {}],
    ["a string", "eth_call"],
  ])("rejects call (%s) with AaOperationError INPUT_INVALID", async (_label, value) => {
    const promise = verifyErc6492Signature(value as never, params);
    await expect(promise).rejects.toBeInstanceOf(AaOperationError);
    await expect(verifyErc6492Signature(value as never, params)).rejects.toMatchObject({
      code: AaOperationErrorCode.INPUT_INVALID,
      operation: "verify_erc6492_signature",
    });
  });

  it("rejects malformed params with the encodeErc6492ValidatorCall error, without calling", async () => {
    const call = fakeCall({ returns: "0x01" });
    await expect(verifyErc6492Signature(call, { ...params, hash: "0x12" })).rejects.toMatchObject({
      code: AaOperationErrorCode.INPUT_INVALID_FORMAT,
      operation: "encode_erc6492_validator_call",
    });
    await expect(verifyErc6492Signature(call, { ...params, signer: "0x12" })).rejects.toMatchObject({
      code: AaOperationErrorCode.INPUT_INVALID_ADDRESS,
      operation: "encode_erc6492_validator_call",
    });
    expect(call).not.toHaveBeenCalled();
  });
});

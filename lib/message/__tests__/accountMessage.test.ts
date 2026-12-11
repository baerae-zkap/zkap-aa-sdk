import { ethers } from "ethers";
import { accountMessageDigest } from "../accountMessage";
import { AaOperationError, AaOperationErrorCode } from "../../errors";
import { SNARK_SCALAR_FIELD } from "../../utils/crypto";
import { loadInitialTxKeyVectors } from "../../__tests__/helpers/initialTxKeyVectors";

const vectors = loadInitialTxKeyVectors();
const { chainId } = vectors.inputs;
const account = vectors.outputs.forms.master.address;
const cases = vectors.inputs.messages.map((input, i) => ({ input, output: vectors.outputs.messages[i] }));

function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (err) {
    return err;
  }
  throw new Error("expected the call to throw");
}

function expectCode(fn: () => unknown, code: string): void {
  const err = thrown(fn);
  expect(err).toBeInstanceOf(AaOperationError);
  expect(err).toMatchObject({ code, operation: "account_message_digest" });
}

describe("accountMessageDigest", () => {
  it("covers the four vector messages in order", () => {
    expect(cases.map(({ input, output }) => [input.id, output.id])).toEqual([
      ["short", "short"],
      ["long", "long"],
      ["siwe", "siwe"],
      ["utf8-multibyte", "utf8-multibyte"],
    ]);
  });

  describe.each(cases.map((c) => [c.input.id, c] as const))("%s", (_id, { input, output }) => {
    const result = accountMessageDigest({ chainId, account, message: input.text });

    it("matches the vector hash and digest", () => {
      expect(result).toEqual({ hash: output.hash, digest: output.digest });
    });

    it("hash matches ethers.hashMessage", () => {
      expect(result.hash).toBe(ethers.hashMessage(input.text));
    });

    it("digest matches the EIP-712 hash of PersonalSign(prefixed) in the (chainId, verifyingContract) domain", () => {
      const expected = ethers.TypedDataEncoder.hash(
        { chainId, verifyingContract: account },
        { PersonalSign: [{ name: "prefixed", type: "bytes32" }] },
        { prefixed: output.hash }
      );
      expect(result.digest).toBe(expected);
    });

    it("digest mod r is the vector hSignUserOp", () => {
      expect((BigInt(result.digest) % SNARK_SCALAR_FIELD).toString()).toBe(output.hSignUserOp);
    });

    it("the message bytes are the vector textBytesHex", () => {
      expect(ethers.hexlify(ethers.toUtf8Bytes(input.text))).toBe(output.textBytesHex);
      expect(ethers.dataLength(output.textBytesHex)).toBe(output.byteLength);
    });

    it("accepts a bigint chainId and a lowercase account", () => {
      expect(
        accountMessageDigest({ chainId: BigInt(chainId), account: account.toLowerCase(), message: input.text })
      ).toEqual({ hash: output.hash, digest: output.digest });
    });
  });

  it("uses the UTF-8 byte length, not the UTF-16 length", () => {
    const { input, output } = cases.find((c) => c.input.id === "utf8-multibyte")!;
    expect(output.byteLength).toBe(34);
    expect(input.text.length).toBe(24);
    expect(output.byteLength).not.toBe(input.text.length);
    const utf16Prefixed = ethers.keccak256(
      ethers.concat([ethers.toUtf8Bytes(`\x19Ethereum Signed Message:\n${input.text.length}`), ethers.toUtf8Bytes(input.text)])
    );
    expect(accountMessageDigest({ chainId, account, message: input.text }).hash).not.toBe(utf16Prefixed);
  });

  it("depends on the chain id and the account", () => {
    const base = accountMessageDigest({ chainId, account, message: "Hello!" });
    const otherChain = accountMessageDigest({ chainId: chainId + 1, account, message: "Hello!" });
    const otherAccount = accountMessageDigest({ chainId, account: vectors.outputs.forms.empty.address, message: "Hello!" });
    expect(otherChain.hash).toBe(base.hash);
    expect(otherChain.digest).not.toBe(base.digest);
    expect(otherAccount.digest).not.toBe(base.digest);
  });

  it("accepts the empty message and valid surrogate pairs", () => {
    expect(accountMessageDigest({ chainId, account, message: "" }).hash).toBe(ethers.hashMessage(""));
    const pair = "a😀b";
    expect(accountMessageDigest({ chainId, account, message: pair }).hash).toBe(ethers.hashMessage(pair));
  });

  it("accepts the largest chain ids", () => {
    expect(() => accountMessageDigest({ chainId: Number.MAX_SAFE_INTEGER, account, message: "x" })).not.toThrow();
    expect(() =>
      accountMessageDigest({ chainId: (BigInt(1) << BigInt(256)) - BigInt(1), account, message: "x" })
    ).not.toThrow();
  });

  it.each([
    ["0", 0],
    ["negative", -1],
    ["fractional", 1.5],
    ["unsafe integer", Number.MAX_SAFE_INTEGER + 1],
    ["NaN", Number.NaN],
    ["bigint 0", BigInt(0)],
    ["negative bigint", BigInt(-1)],
    ["2^256", BigInt(1) << BigInt(256)],
    ["string", "8216"],
    ["undefined", undefined],
  ])("rejects chainId %s with INPUT_OUT_OF_RANGE", (_label, value) => {
    expectCode(
      () => accountMessageDigest({ chainId: value as number, account, message: "x" }),
      AaOperationErrorCode.INPUT_OUT_OF_RANGE
    );
  });

  it.each([
    ["zero address", ethers.ZeroAddress],
    ["not an address", "0x1234"],
    ["bad checksum", account.replace("E8ca", "e8Ca")],
    ["ICAP", "XE65GB6LDNXYOFTX0NSV3FUWKOWIXAMJK36"],
    ["40 hex without 0x", account.slice(2)],
    ["non-string", 123],
    ["undefined", undefined],
  ])("rejects account %s with INPUT_INVALID_ADDRESS", (_label, value) => {
    expectCode(
      () => accountMessageDigest({ chainId, account: value as string, message: "x" }),
      AaOperationErrorCode.INPUT_INVALID_ADDRESS
    );
  });

  it.each([
    ["non-string", 42],
    ["bytes", new Uint8Array([1])],
    ["undefined", undefined],
    ["lone high surrogate at the end", "abc\ud800"],
    ["lone high surrogate before a non-surrogate", "\ud800x"],
    ["lone low surrogate", "x\udc00"],
    ["lone low surrogate at the top of the range", "\udfff"],
    ["reversed pair", "\ude00\ud83d"],
  ])("rejects message (%s) with INPUT_INVALID_FORMAT", (_label, value) => {
    expectCode(
      () => accountMessageDigest({ chainId, account, message: value as string }),
      AaOperationErrorCode.INPUT_INVALID_FORMAT
    );
  });
});

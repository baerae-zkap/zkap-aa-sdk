import { ethers } from "ethers";
import { checkCosignedSignature, decodeAccountSignature } from "../accountSignature";
import { AaOperationError, AaOperationErrorCode } from "../../errors";
import { MASTER_OP_SIGNATURE_LENGTH } from "../../master/constants";
import { SNARK_SCALAR_FIELD } from "../../utils/crypto";
import { loadInitialTxKeyVectors } from "../../__tests__/helpers/initialTxKeyVectors";

const vectors = loadInitialTxKeyVectors();
const messages = vectors.outputs.messages;
const cosigner = vectors.outputs.birthState.master.signer;
const coder = ethers.AbiCoder.defaultAbiCoder();
const ZK_TYPES = ["uint256[6]", "uint256[]", "uint256[]", "uint256[16][]"];
/** secp256k1 group order. */
const SECP256K1_N = BigInt("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");

function encodeAccountSignature(keyIndexList: number[], keySignatureList: string[]): string {
  return coder.encode(["uint8[]", "bytes[]"], [keyIndexList, keySignatureList]);
}

/**
 * Encodes an account signature of exactly `total` bytes by appending zero bytes to the
 * last key signature. The zk signature (first) stays canonical, so the checks that come
 * after its canonical-encoding check are reached.
 */
function encodePadded(keyIndexList: number[], keySignatureList: string[], total: number): string {
  const missing = total - ethers.dataLength(encodeAccountSignature(keyIndexList, keySignatureList));
  if (missing < 0 || missing % 32 !== 0) throw new Error(`cannot pad by ${missing} bytes`);
  const rest = keySignatureList.slice(0, -1);
  const last = keySignatureList[keySignatureList.length - 1];
  const padded = encodeAccountSignature(keyIndexList, [...rest, ethers.concat([last, new Uint8Array(missing)])]);
  expect(ethers.dataLength(padded)).toBe(total);
  return padded;
}

function withByte(hex: string, index: number, value: number): string {
  const bytes = ethers.getBytes(hex);
  bytes[index] = value;
  return ethers.hexlify(bytes);
}

function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (err) {
    return err;
  }
  throw new Error("expected the call to throw");
}

function expectError(fn: () => unknown, code: string, operation: string, message?: RegExp): void {
  const err = thrown(fn);
  expect(err).toBeInstanceOf(AaOperationError);
  expect(err).toMatchObject({ code, operation });
  if (message) expect((err as Error).message).toMatch(message);
}

const expectDecodeError = (fn: () => unknown, code: string) => expectError(fn, code, "decode_account_signature");
/** `message` pins which check rejected the input. */
const expectCheckError = (fn: () => unknown, code: string, message?: RegExp) =>
  expectError(fn, code, "check_cosigned_signature", message);

describe("account signature vectors", () => {
  it.each(messages.map((m) => [m.id, m] as const))("%s: abi.encode([0, 1], [zk, cosign]) is the vector accountSignature", (_id, m) => {
    const encoded = encodeAccountSignature([0, 1], [m.zkSignature, m.cosignSignature]);
    expect(encoded).toBe(m.accountSignature);
    expect(ethers.dataLength(encoded)).toBe(m.accountSignatureBytes);
    expect(m.accountSignatureBytes).toBe(1376);
    expect(MASTER_OP_SIGNATURE_LENGTH.singleProof).toBe(1376);
  });

  it.each(messages.map((m) => [m.id, m] as const))("%s: the cosigner signature recovers to the signer from the digest only", (_id, m) => {
    expect(ethers.recoverAddress(m.digest, m.cosignSignature)).toBe(cosigner);
    expect(ethers.recoverAddress(m.hash, m.cosignSignature)).not.toBe(cosigner);
  });
});

describe("decodeAccountSignature", () => {
  it.each(messages.map((m) => [m.id, m] as const))("%s: decodes the vector signature", (_id, m) => {
    expect(decodeAccountSignature(m.accountSignature)).toEqual({
      keyIndexList: [0, 1],
      keySignatureList: [m.zkSignature, m.cosignSignature],
    });
  });

  it("accepts uppercase hex digits", () => {
    const m = messages[0];
    expect(decodeAccountSignature("0x" + m.accountSignature.slice(2).toUpperCase()).keyIndexList).toEqual([0, 1]);
  });

  it("does not check that the two lists have the same length", () => {
    expect(decodeAccountSignature(encodeAccountSignature([0, 1, 2], ["0x01"]))).toEqual({
      keyIndexList: [0, 1, 2],
      keySignatureList: ["0x01"],
    });
  });

  it.each([
    ["non-hex", "0xzz"],
    ["odd length", "0x123"],
    ["no prefix", "abcd"],
    ["non-string", 7],
    ["undefined", undefined],
  ])("rejects %s input with INPUT_INVALID_FORMAT", (_label, value) => {
    expectDecodeError(() => decodeAccountSignature(value as string), AaOperationErrorCode.INPUT_INVALID_FORMAT);
  });

  it("rejects trailing bytes with ENCODE_PARSE_FAILED", () => {
    expectDecodeError(
      () => decodeAccountSignature(messages[0].accountSignature + "00"),
      AaOperationErrorCode.ENCODE_PARSE_FAILED
    );
    expectDecodeError(
      () => decodeAccountSignature(ethers.concat([messages[0].accountSignature, new Uint8Array(32)])),
      AaOperationErrorCode.ENCODE_PARSE_FAILED
    );
  });

  it.each([
    ["empty", "0x"],
    ["all 0xff", "0x" + "ff".repeat(128)],
    ["truncated", messages[0].accountSignature.slice(0, 2 + 2 * 200)],
  ])("rejects %s input that does not decode with ENCODE_PARSE_FAILED", (_label, value) => {
    expectDecodeError(() => decodeAccountSignature(value), AaOperationErrorCode.ENCODE_PARSE_FAILED);
  });

  it("rejects an index word above 255 with ENCODE_PARSE_FAILED", () => {
    // Same layout as encode([0, 1], ...) but the second index word holds 257.
    const canonical = encodeAccountSignature([0, 1], ["0x01", "0x02"]);
    const bytes = ethers.getBytes(canonical);
    // Words: [0] offset, [1] offset, [2] length 2, [3] index 0, [4] index 1.
    bytes[4 * 32 + 30] = 1;
    expectDecodeError(() => decodeAccountSignature(ethers.hexlify(bytes)), AaOperationErrorCode.ENCODE_PARSE_FAILED);
  });
});

describe("checkCosignedSignature", () => {
  describe.each(messages.map((m) => [m.id, m] as const))("%s", (_id, m) => {
    it("passes with the digest and returns the two key signatures", () => {
      expect(
        checkCosignedSignature({ signature: m.accountSignature, signedHash: m.digest, cosigner, proofCount: 1 })
      ).toEqual({ zkSignature: m.zkSignature, cosignerSignature: m.cosignSignature });
    });

    it("rejects the message hash (not the digest) with INPUT_INVALID", () => {
      expectCheckError(
        () => checkCosignedSignature({ signature: m.accountSignature, signedHash: m.hash, cosigner, proofCount: 1 }),
        AaOperationErrorCode.INPUT_INVALID,
        /sharedInputs\[3\]/
      );
    });
  });

  const m = messages[0];
  const base = { signature: m.accountSignature, signedHash: m.digest, cosigner, proofCount: 1 as const };

  it("accepts a lowercase cosigner", () => {
    expect(() => checkCosignedSignature({ ...base, cosigner: cosigner.toLowerCase() })).not.toThrow();
  });

  describe("arguments", () => {
    it.each([
      ["short", "0x1234"],
      ["33 bytes", m.digest + "00"],
      ["non-hex", "0x" + "zz".repeat(32)],
      ["non-string", 1],
    ])("rejects signedHash (%s) with INPUT_INVALID_FORMAT", (_label, value) => {
      expectCheckError(
        () => checkCosignedSignature({ ...base, signedHash: value as string }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT
      );
    });

    it.each([
      ["not an address", "0x1234"],
      ["non-string", 1],
      ["undefined", undefined],
      ["ICAP", "XE65GB6LDNXYOFTX0NSV3FUWKOWIXAMJK36"],
      ["40 hex without 0x", cosigner.slice(2)],
    ])("rejects cosigner (%s) with INPUT_INVALID_ADDRESS", (_label, value) => {
      expectCheckError(
        () => checkCosignedSignature({ ...base, cosigner: value as string }),
        AaOperationErrorCode.INPUT_INVALID_ADDRESS
      );
    });

    it.each([0, 2, 6, "1", undefined])("rejects proofCount %p with INPUT_INVALID_FORMAT", (value) => {
      expectCheckError(
        () => checkCosignedSignature({ ...base, proofCount: value as 1 }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT
      );
    });
  });

  describe("signature length and encoding", () => {
    it("rejects proofCount 3 for a single-proof signature (length) with INPUT_INVALID_FORMAT", () => {
      expectCheckError(
        () => checkCosignedSignature({ ...base, proofCount: 3 }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT,
        /expected 2528 bytes/
      );
    });

    it.each([
      ["one byte longer", m.accountSignature + "00"],
      ["one byte shorter", m.accountSignature.slice(0, -2)],
      ["non-hex", "0x" + "zz".repeat(1376)],
      ["non-string", 1],
    ])("rejects a signature %s with INPUT_INVALID_FORMAT", (_label, value) => {
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature: value as string }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT
      );
    });

    it("rejects a 64-byte compact cosigner signature with INPUT_INVALID_FORMAT", () => {
      const compact = ethers.Signature.from(m.cosignSignature).compactSerialized;
      expect(ethers.dataLength(compact)).toBe(64);
      const signature = encodeAccountSignature([0, 1], [m.zkSignature, compact]);
      expectCheckError(() => checkCosignedSignature({ ...base, signature }), AaOperationErrorCode.INPUT_INVALID_FORMAT);
      // Same rejection when the total length is made to match.
      const padded = encodePadded([0, 1], [m.zkSignature, compact], 1376);
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature: padded }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT,
        /cosigner signature: expected 65 bytes/
      );
    });

    it("rejects a 66-byte cosigner signature with INPUT_INVALID_FORMAT", () => {
      const signature = encodeAccountSignature([0, 1], [m.zkSignature, m.cosignSignature + "00"]);
      expect(ethers.dataLength(signature)).toBe(1376);
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT,
        /cosigner signature: expected 65 bytes/
      );
    });

    it("rethrows decodeAccountSignature errors for a non-canonical signature of the right length", () => {
      const bytes = ethers.getBytes(m.accountSignature);
      bytes[31] = 0x41; // first offset word: 0x40 -> 0x41
      const err = thrown(() => checkCosignedSignature({ ...base, signature: ethers.hexlify(bytes) }));
      expect(err).toBeInstanceOf(AaOperationError);
      expect(err).toMatchObject({ code: AaOperationErrorCode.ENCODE_PARSE_FAILED, operation: "decode_account_signature" });
    });
  });

  describe("key indices", () => {
    it("rejects indices [1, 0] (signatures swapped) with INPUT_INVALID", () => {
      const signature = encodeAccountSignature([1, 0], [m.cosignSignature, m.zkSignature]);
      expect(ethers.dataLength(signature)).toBe(1376);
      expectCheckError(() => checkCosignedSignature({ ...base, signature }), AaOperationErrorCode.INPUT_INVALID, /key indices/);
    });

    it("rejects indices [0, 0] with INPUT_INVALID", () => {
      const signature = encodeAccountSignature([0, 0], [m.zkSignature, m.cosignSignature]);
      expectCheckError(() => checkCosignedSignature({ ...base, signature }), AaOperationErrorCode.INPUT_INVALID);
    });

    it("rejects a single index with INPUT_INVALID", () => {
      const signature = encodePadded([0], [m.zkSignature, m.cosignSignature], 1376);
      expectCheckError(() => checkCosignedSignature({ ...base, signature }), AaOperationErrorCode.INPUT_INVALID);
    });

    it("rejects three signatures with INPUT_INVALID", () => {
      const signature = encodePadded([0, 1], [m.zkSignature, m.cosignSignature, "0x"], 2528);
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature, proofCount: 3 }),
        AaOperationErrorCode.INPUT_INVALID
      );
    });
  });

  describe("zk signature", () => {
    it("rejects a non-canonical zk signature (same values, dynamic tails swapped) with INPUT_INVALID_FORMAT", () => {
      // Canonical layout: head = 6 static words + 3 offsets (0x120 bytes); tails in order
      // jwtExp, partialRhs, proofs. Swap where the two uint256[] tails sit and point their
      // offsets at the swapped places: decodes to the same values, 960 bytes, not canonical.
      const zkBytes = ethers.getBytes(m.zkSignature);
      expect(zkBytes.length).toBe(960);
      const word = (i: number) => zkBytes.slice(i * 32, (i + 1) * 32);
      const offJwt = Number(ethers.toBigInt(word(6)));
      const offRhs = Number(ethers.toBigInt(word(7)));
      const offProofs = Number(ethers.toBigInt(word(8)));
      const jwtTail = zkBytes.slice(offJwt, offRhs);
      const rhsTail = zkBytes.slice(offRhs, offProofs);
      const swapped = ethers.concat([
        zkBytes.slice(0, 6 * 32),
        ethers.zeroPadValue(ethers.toBeHex(offJwt + rhsTail.length), 32),
        ethers.zeroPadValue(ethers.toBeHex(offJwt), 32),
        word(8),
        rhsTail,
        jwtTail,
        zkBytes.slice(offProofs),
      ]);
      expect(ethers.dataLength(swapped)).toBe(960);
      expect(swapped).not.toBe(m.zkSignature);
      expect(coder.decode(ZK_TYPES, swapped).toArray(true)).toEqual(coder.decode(ZK_TYPES, m.zkSignature).toArray(true));

      const signature = encodeAccountSignature([0, 1], [swapped, m.cosignSignature]);
      expect(ethers.dataLength(signature)).toBe(1376);
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT,
        /zk signature: not the canonical encoding/
      );
    });

    it("rejects a zk signature that does not decode with INPUT_INVALID_FORMAT", () => {
      const junk = "0x" + "ff".repeat(ethers.dataLength(m.zkSignature));
      const signature = encodeAccountSignature([0, 1], [junk, m.cosignSignature]);
      expect(ethers.dataLength(signature)).toBe(1376);
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT,
        /zk signature: does not decode/
      );
    });

    it("rejects one proof declared as three (length matched) with INPUT_INVALID", () => {
      const signature = encodePadded([0, 1], [m.zkSignature, m.cosignSignature], 2528);
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature, proofCount: 3 }),
        AaOperationErrorCode.INPUT_INVALID,
        /list lengths \[1, 1, 1\]/
      );
    });

    it("rejects lists of unequal length with INPUT_INVALID", () => {
      // Three proofs whose partialRhs list has two entries, at the three-proof length.
      const [shared, jwtExp, partialRhs, proofs] = coder.decode(ZK_TYPES, m.zkSignature);
      const zk = coder.encode(ZK_TYPES, [
        shared,
        [jwtExp[0], jwtExp[0], jwtExp[0]],
        [partialRhs[0], partialRhs[0]],
        [proofs[0], proofs[0], proofs[0]],
      ]);
      const signature = encodePadded([0, 1], [zk, m.cosignSignature], 2528);
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature, proofCount: 3 }),
        AaOperationErrorCode.INPUT_INVALID,
        /list lengths \[3, 2, 3\]/
      );
    });

    it("rejects sharedInputs[3] bound to another hash with INPUT_INVALID", () => {
      const [shared, jwtExp, partialRhs, proofs] = coder.decode(ZK_TYPES, m.zkSignature);
      const rebound = [...shared];
      rebound[3] = (BigInt(messages[1].digest) % SNARK_SCALAR_FIELD);
      const zk = coder.encode(ZK_TYPES, [rebound, jwtExp, partialRhs, proofs]);
      const signature = encodeAccountSignature([0, 1], [zk, m.cosignSignature]);
      expectCheckError(() => checkCosignedSignature({ ...base, signature }), AaOperationErrorCode.INPUT_INVALID, /sharedInputs\[3\]/);
    });
  });

  describe("cosigner signature", () => {
    const resign = (cosign: string) => encodeAccountSignature([0, 1], [m.zkSignature, cosign]);

    it.each([0, 1, 26, 29])("rejects v = %d with INPUT_INVALID_FORMAT", (v) => {
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature: resign(withByte(m.cosignSignature, 64, v)) }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT,
        /v of 27 or 28/
      );
    });

    it("rejects the high-S twin (s' = N - s, v flipped) with INPUT_INVALID_FORMAT", () => {
      const s = BigInt(ethers.dataSlice(m.cosignSignature, 32, 64));
      const v = ethers.getBytes(m.cosignSignature)[64];
      const twin = ethers.concat([
        ethers.dataSlice(m.cosignSignature, 0, 32),
        ethers.toBeHex(SECP256K1_N - s, 32),
        new Uint8Array([v === 27 ? 28 : 27]),
      ]);
      expect(BigInt(ethers.dataSlice(twin, 32, 64)) > SECP256K1_N / BigInt(2)).toBe(true);
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature: resign(twin) }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT,
        /high-S/
      );
    });

    it("accepts s exactly N/2 in the shape check (recovery decides)", () => {
      const halfN = SECP256K1_N / BigInt(2);
      const sig = ethers.concat([
        ethers.dataSlice(m.cosignSignature, 0, 32),
        ethers.toBeHex(halfN, 32),
        new Uint8Array([27]),
      ]);
      // Passes the shape checks, then recovers to some other address.
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature: resign(sig) }),
        AaOperationErrorCode.INPUT_INVALID,
        /recovers to/
      );
    });

    it("rejects a signature whose recovery fails (r = 0) with INPUT_INVALID_FORMAT", () => {
      const sig = ethers.concat([new Uint8Array(32), ethers.toBeHex(1, 32), new Uint8Array([27])]);
      expect(() => ethers.recoverAddress(m.digest, sig)).toThrow();
      expectCheckError(
        () => checkCosignedSignature({ ...base, signature: resign(sig) }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT,
        /recovery failed/
      );
    });

    it("rejects another cosigner with INPUT_INVALID", () => {
      expectCheckError(
        () => checkCosignedSignature({ ...base, cosigner: vectors.inputs.contracts.factory }),
        AaOperationErrorCode.INPUT_INVALID,
        /recovers to/
      );
    });

    it("rejects a cosigner signature over another hash with INPUT_INVALID", () => {
      const signature = encodeAccountSignature([0, 1], [m.zkSignature, messages[1].cosignSignature]);
      expectCheckError(() => checkCosignedSignature({ ...base, signature }), AaOperationErrorCode.INPUT_INVALID, /recovers to/);
    });
  });

  describe("three proofs", () => {
    const signedHash = ethers.keccak256(ethers.toUtf8Bytes("three-proof test hash"));
    const key = new ethers.SigningKey("0x" + "01".repeat(32));
    const testCosigner = ethers.computeAddress(key.publicKey);
    const proof = Array.from({ length: 16 }, (_, i) => BigInt(i + 1));
    const zk = coder.encode(ZK_TYPES, [
      [BigInt(1), BigInt(2), BigInt(3), BigInt(signedHash) % SNARK_SCALAR_FIELD, BigInt(5), BigInt(6)],
      [BigInt(11), BigInt(12), BigInt(13)],
      [BigInt(21), BigInt(22), BigInt(23)],
      [proof, proof, proof],
    ]);
    const cosign = key.sign(signedHash).serialized;
    const signature = encodeAccountSignature([0, 1], [zk, cosign]);

    it("is 2,528 bytes", () => {
      expect(ethers.dataLength(signature)).toBe(2528);
      expect(MASTER_OP_SIGNATURE_LENGTH.threeProofs).toBe(2528);
    });

    it("passes with proofCount 3", () => {
      expect(checkCosignedSignature({ signature, signedHash, cosigner: testCosigner, proofCount: 3 })).toEqual({
        zkSignature: zk,
        cosignerSignature: cosign,
      });
    });

    it("rejects proofCount 1 with INPUT_INVALID_FORMAT", () => {
      expectCheckError(
        () => checkCosignedSignature({ signature, signedHash, cosigner: testCosigner, proofCount: 1 }),
        AaOperationErrorCode.INPUT_INVALID_FORMAT
      );
    });
  });
});

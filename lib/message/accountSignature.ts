import { ethers } from "ethers";
import { AaOperationError, AaOperationErrorCode, type ZkapAaOperationErrorCode } from "../errors";
import { MASTER_OP_KEY_INDEX_LIST, MASTER_OP_SIGNATURE_LENGTH } from "../master/constants";
import { BN254_FR } from "../utils/crypto";

const DECODE_OPERATION = "decode_account_signature";
const CHECK_OPERATION = "check_cosigned_signature";
const ACCOUNT_SIGNATURE_TYPES = ["uint8[]", "bytes[]"];
const ZK_SIGNATURE_TYPES = ["uint256[6]", "uint256[]", "uint256[]", "uint256[8][]"];
/** secp256k1 `N / 2`: the largest `s` of a canonical (low-s) ECDSA signature. */
const SECP256K1_HALF_N = BigInt("0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0");
const ECDSA_SIGNATURE_LENGTH = 65;
const HEX_ADDRESS = /^0x[0-9a-fA-F]{40}$/;

export interface DecodedAccountSignature {
  /** Index of each signing key in the key set, in signature order. */
  keyIndexList: number[];
  /** Signature of each key (lowercase hex), in the same order as `keyIndexList`. */
  keySignatureList: string[];
}

export interface CheckCosignedSignatureParams {
  /** The account signature, `abi.encode(uint8[] [0, 1], bytes[] [zkSignature, cosignerSignature])`. */
  signature: string;
  /**
   * The 32-byte value both keys signed. For an account message this is
   * `accountMessageDigest().digest` (not `.hash`); for a UserOperation it is the `userOpHash`.
   */
  signedHash: string;
  /** Expected address of the cosigner key. */
  cosigner: string;
  /** Number of zk proofs: 1 for the initial master key, 3 for the operational master key. */
  proofCount: 1 | 3;
}

export interface CosignedSignatureParts {
  /** The zk key's signature, `abi.encode(uint256[6], uint256[], uint256[], uint256[8][])`. */
  zkSignature: string;
  /** The cosigner's 65-byte ECDSA signature (`r ‖ s ‖ v`). */
  cosignerSignature: string;
}

function decodeError(code: ZkapAaOperationErrorCode, message: string, cause?: unknown): AaOperationError {
  return new AaOperationError({ code, operation: DECODE_OPERATION, message, cause });
}

function checkError(code: ZkapAaOperationErrorCode, message: string, cause?: unknown): AaOperationError {
  return new AaOperationError({ code, operation: CHECK_OPERATION, message, cause });
}

/**
 * Decodes an account signature, `abi.encode(uint8[] keyIndexList, bytes[] keySignatureList)`.
 *
 * The input must be the canonical encoding: it is decoded, encoded again, and the result
 * must equal the input (compared in lowercase). Trailing bytes, non-canonical offsets and
 * out-of-range `uint8` words are therefore rejected. The function does not check that the
 * two lists have the same length.
 *
 * @throws AaOperationError (`operation: "decode_account_signature"`): `INPUT_INVALID_FORMAT`
 *   when `signature` is not a 0x-prefixed, even-length hex string; `ENCODE_PARSE_FAILED`
 *   when it does not decode as `(uint8[], bytes[])` or is not the canonical encoding.
 */
export function decodeAccountSignature(signature: string): DecodedAccountSignature {
  if (!ethers.isHexString(signature, true)) {
    throw decodeError(
      AaOperationErrorCode.INPUT_INVALID_FORMAT,
      "signature: expected a 0x-prefixed hex string of whole bytes"
    );
  }
  const coder = ethers.AbiCoder.defaultAbiCoder();
  let keyIndexList: number[];
  let keySignatureList: string[];
  try {
    const decoded = coder.decode(ACCOUNT_SIGNATURE_TYPES, signature);
    keyIndexList = Array.from(decoded[0] as Iterable<bigint>, (value) => Number(value));
    keySignatureList = Array.from(decoded[1] as Iterable<string>);
  } catch (err) {
    throw decodeError(
      AaOperationErrorCode.ENCODE_PARSE_FAILED,
      "signature: does not decode as (uint8[], bytes[])",
      err
    );
  }
  if (coder.encode(ACCOUNT_SIGNATURE_TYPES, [keyIndexList, keySignatureList]) !== signature.toLowerCase()) {
    throw decodeError(
      AaOperationErrorCode.ENCODE_PARSE_FAILED,
      "signature: not the canonical encoding of (uint8[], bytes[])"
    );
  }
  return { keyIndexList, keySignatureList };
}

/**
 * Checks the shape and binding of a cosigned account signature (zk key + cosigner). It
 * checks the signature's layout, that the zk signature is bound to `signedHash`, and the
 * address the cosigner signature recovers to. **It does not verify the zk proof itself.**
 * Passing this check does not mean the chain will accept the signature.
 *
 * `signedHash` is the 32-byte value both keys signed: for an account message it is
 * `accountMessageDigest().digest`, not `.hash`; for a UserOperation it is the `userOpHash`.
 *
 * Checks, in order:
 * 1. Arguments: `signedHash` is 32-byte hex, `cosigner` is `0x` + 40 hex (with a valid
 *    EIP-55 checksum when mixed-case), `proofCount` is 1 or 3.
 * 2. The byte length of `signature` is `MASTER_OP_SIGNATURE_LENGTH.singleProof` (1 proof)
 *    or `.threeProofs` (3 proofs).
 * 3. `signature` passes `decodeAccountSignature`.
 * 4. The key indices are exactly `MASTER_OP_KEY_INDEX_LIST` (`[0, 1]`) with two signatures.
 *    The account contract also accepts `[1, 0]`; this function does not.
 * 5. The zk signature decodes as `(uint256[6], uint256[], uint256[], uint256[8][])` and is
 *    its canonical encoding (encoding the decoded values again gives the same bytes), the
 *    last three lists each hold `proofCount` entries, and `sharedInputs[3]` equals
 *    `signedHash mod p` (BN254 scalar field).
 * 6. The cosigner signature is exactly 65 bytes, its last byte (`v`) is 27 or 28, and its
 *    `s` is at most secp256k1 `N / 2`. These are checked here because `ethers.recoverAddress`
 *    accepts `v` of 0/1, 64-byte compact signatures, and checks high-S only by its top bit.
 * 7. `ethers.recoverAddress(signedHash, cosignerSignature)` equals `cosigner` (case-insensitive).
 *
 * @returns The two key signatures.
 * @throws AaOperationError (`operation: "check_cosigned_signature"`, except errors from
 *   `decodeAccountSignature`, which are rethrown as they are): `INPUT_INVALID_FORMAT` for a
 *   malformed `signedHash` or `proofCount`, a wrong signature length, a zk signature that
 *   does not decode or is not canonically encoded, or a malformed cosigner signature; `INPUT_INVALID_ADDRESS` for a
 *   malformed `cosigner`; `INPUT_INVALID` for wrong key indices, a wrong proof count, a zk
 *   signature bound to another hash, or a cosigner signature from another address.
 */
export function checkCosignedSignature(params: CheckCosignedSignatureParams): CosignedSignatureParts {
  const { signature, signedHash, cosigner, proofCount } = params;

  if (!ethers.isHexString(signedHash, 32)) {
    throw checkError(AaOperationErrorCode.INPUT_INVALID_FORMAT, "signedHash: expected 0x-prefixed 32-byte hex");
  }
  if (typeof cosigner !== "string" || !HEX_ADDRESS.test(cosigner) || !ethers.isAddress(cosigner)) {
    throw checkError(AaOperationErrorCode.INPUT_INVALID_ADDRESS, "cosigner: expected 0x + 40 hex (a valid checksum when mixed-case)");
  }
  if (proofCount !== 1 && proofCount !== 3) {
    throw checkError(AaOperationErrorCode.INPUT_INVALID_FORMAT, `proofCount: expected 1 or 3, got ${String(proofCount)}`);
  }

  const expectedLength =
    proofCount === 1 ? MASTER_OP_SIGNATURE_LENGTH.singleProof : MASTER_OP_SIGNATURE_LENGTH.threeProofs;
  if (!ethers.isHexString(signature, true) || ethers.dataLength(signature) !== expectedLength) {
    throw checkError(
      AaOperationErrorCode.INPUT_INVALID_FORMAT,
      `signature: expected ${expectedLength} bytes of hex for ${proofCount} proof(s)`
    );
  }

  const { keyIndexList, keySignatureList } = decodeAccountSignature(signature);

  if (
    keyIndexList.length !== MASTER_OP_KEY_INDEX_LIST.length ||
    keyIndexList.some((index, i) => index !== MASTER_OP_KEY_INDEX_LIST[i]) ||
    keySignatureList.length !== MASTER_OP_KEY_INDEX_LIST.length
  ) {
    throw checkError(
      AaOperationErrorCode.INPUT_INVALID,
      `signature: expected key indices [${MASTER_OP_KEY_INDEX_LIST.join(", ")}] with two signatures, ` +
        `got [${keyIndexList.join(", ")}] with ${keySignatureList.length}`
    );
  }
  const [zkSignature, cosignerSignature] = keySignatureList;

  let zk: ethers.Result;
  try {
    zk = ethers.AbiCoder.defaultAbiCoder().decode(ZK_SIGNATURE_TYPES, zkSignature);
  } catch (err) {
    throw checkError(
      AaOperationErrorCode.INPUT_INVALID_FORMAT,
      "zk signature: does not decode as (uint256[6], uint256[], uint256[], uint256[8][])",
      err
    );
  }
  const reencoded = ethers.AbiCoder.defaultAbiCoder().encode(ZK_SIGNATURE_TYPES, zk);
  if (reencoded.toLowerCase() !== zkSignature.toLowerCase()) {
    throw checkError(AaOperationErrorCode.INPUT_INVALID_FORMAT, "zk signature: not the canonical encoding");
  }
  const listLengths = [zk[1].length, zk[2].length, zk[3].length] as number[];
  if (listLengths.some((length) => length !== proofCount)) {
    throw checkError(
      AaOperationErrorCode.INPUT_INVALID,
      `zk signature: expected ${proofCount} proof(s), got list lengths [${listLengths.join(", ")}]`
    );
  }
  if ((zk[0][3] as bigint) !== BigInt(signedHash) % BN254_FR) {
    throw checkError(
      AaOperationErrorCode.INPUT_INVALID,
      "zk signature: sharedInputs[3] is not signedHash mod p (signed over another hash)"
    );
  }

  if (ethers.dataLength(cosignerSignature) !== ECDSA_SIGNATURE_LENGTH) {
    throw checkError(
      AaOperationErrorCode.INPUT_INVALID_FORMAT,
      `cosigner signature: expected ${ECDSA_SIGNATURE_LENGTH} bytes, got ${ethers.dataLength(cosignerSignature)}`
    );
  }
  const v = Number(ethers.dataSlice(cosignerSignature, 64, 65));
  if (v !== 27 && v !== 28) {
    throw checkError(AaOperationErrorCode.INPUT_INVALID_FORMAT, `cosigner signature: expected v of 27 or 28, got ${v}`);
  }
  if (BigInt(ethers.dataSlice(cosignerSignature, 32, 64)) > SECP256K1_HALF_N) {
    throw checkError(AaOperationErrorCode.INPUT_INVALID_FORMAT, "cosigner signature: s is above secp256k1 N/2 (high-S)");
  }

  let recovered: string;
  try {
    recovered = ethers.recoverAddress(signedHash, cosignerSignature);
  } catch (err) {
    throw checkError(AaOperationErrorCode.INPUT_INVALID_FORMAT, "cosigner signature: address recovery failed", err);
  }
  if (recovered.toLowerCase() !== cosigner.toLowerCase()) {
    throw checkError(
      AaOperationErrorCode.INPUT_INVALID,
      `cosigner signature: recovers to ${recovered}, expected ${cosigner}`
    );
  }

  return { zkSignature, cosignerSignature };
}

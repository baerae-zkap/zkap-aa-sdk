import { ethers } from "ethers";
import { IUserOpSigner } from "../utils/IUserOpSigner";
import { PrimitiveAccountKeyTypes } from "../types/AccountKey";
import { SNARK_SCALAR_FIELD } from "../utils/crypto";
import { AaOperationError, AaOperationErrorCode } from "../errors";
import { ZK_PROOF_WORD_COUNT, ZK_SIGNATURE_TYPES } from "../master/constants";

/** Order of the BLS12-381 base field (p): every proof coordinate is below it. */
const BLS12_381_BASE_FIELD =
  0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;
/** A uint256 as decimal or 0x-hex, the two forms the proving SDKs return. */
const UINT_STRING = /^(0x[0-9a-fA-F]{1,64}|\d+)$/;

/** How a rejected value reads in an error message. Never throws (JSON.stringify does for a bigint). */
function describeValue(value: unknown): string {
  if (typeof value === "string") return JSON.stringify(value);
  return value === null ? "null" : `a value of type ${typeof value}`;
}

/** One public input: a decimal or 0x-hex string below the BLS12-381 scalar field order. */
function parseScalarField(value: unknown, label: string): bigint {
  if (typeof value !== "string" || !UINT_STRING.test(value)) {
    throw new AaOperationError({
      code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
      operation: "set_proof_data",
      message: `setProofData: ${label} must be a decimal or 0x-hex string, got ${describeValue(value)}`,
    });
  }
  const val = BigInt(value);
  if (val >= SNARK_SCALAR_FIELD) {
    throw new AaOperationError({
      code: AaOperationErrorCode.CRYPTO_FIELD_RANGE,
      operation: "set_proof_data",
      message: `${label} is out of BLS12-381 scalar field range: ${value}`,
    });
  }
  return val;
}

/** Every element of a public input list, by index: a hole in a sparse array is rejected, not skipped. */
function parseScalarList(list: readonly unknown[], label: string): bigint[] {
  return Array.from({ length: list.length }, (_, i) => parseScalarField(list[i], `${label}[${i}]`));
}

/** One proof: 16 uint256 words whose (hi, lo) pairs are base field elements. Returns the words. */
function parseProofWords(words: readonly unknown[], label: string): bigint[] {
  const parsed: bigint[] = [];
  for (let j = 0; j < ZK_PROOF_WORD_COUNT; j++) {
    const word = words[j];
    if (typeof word !== "string" || !UINT_STRING.test(word) || BigInt(word) >= 1n << 256n) {
      throw new AaOperationError({
        code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
        operation: "set_proof_data",
        message: `setProofData: ${label}[${j}] must be a uint256 as a decimal or 0x-hex string, got ${describeValue(word)}`,
      });
    }
    parsed.push(BigInt(word));
  }
  for (let j = 0; j < ZK_PROOF_WORD_COUNT; j += 2) {
    if ((parsed[j] << 256n) + parsed[j + 1] >= BLS12_381_BASE_FIELD) {
      throw new AaOperationError({
        code: AaOperationErrorCode.CRYPTO_FIELD_RANGE,
        operation: "set_proof_data",
        message: `setProofData: ${label}[${j}..${j + 1}] (hi, lo) is not below the BLS12-381 base field order`,
      });
    }
  }
  return parsed;
}

export class ZkOidcSigner implements IUserOpSigner {
  public readonly keyTypes: number[] = [PrimitiveAccountKeyTypes.keyZkOAuthRS256];
  private sharedInputs: bigint[] | undefined;
  private jwtExpList: bigint[] | undefined;
  private partialRhsList: bigint[] | undefined;
  private proofs: bigint[][] | undefined;

  /**
   * Sets ZK proof data.
   * Public inputs and proof words are decimal or 0x-hex strings, so the proving SDK's
   * output can be passed as it is. Any other type (a bigint, a number) is rejected with
   * `SIGNER_PROOF_INVALID`. The values are copied: changing `data` afterwards does not
   * change what `signUserOpHash` signs.
   * @param data.sharedInputs - Array of 6 elements
   *   - [0] hanchor: Anchor hash
   *   - [1] h_ctx: Context hash
   *   - [2] root: Merkle root
   *   - [3] h_sign_userop: the 32-byte hash being signed, mod SNARK_SCALAR_FIELD
   *     (a `userOpHash`, or an account message `digest`; see `signUserOpHash`)
   *   - [4] lhs: Left-hand side sum
   *   - [5] h_aud_list: Audience list hash
   * @param data.jwtExpList - K elements: jwt_exp (Unix timestamp) for each proof
   * @param data.partialRhsList - K elements: partial_rhs for each proof
   * @param data.proofs - K x 16 array: K Groth16 proofs over BLS12-381, each as the verifier's
   *   16 uint256 words (A.x, A.y, B.x.c0, B.x.c1, B.y.c0, B.y.c1, C.x, C.y, every coordinate
   *   split into hi = value >> 256 and lo = value mod 2^256), as decimal or 0x-hex strings.
   *   This is the form the proving SDK returns; the signer does not split coordinates itself.
   */
  setProofData(data: {
    sharedInputs: string[];
    jwtExpList: string[];
    partialRhsList: string[];
    proofs: string[][];
  }): void {
    if (data === null || typeof data !== "object") {
      throw new AaOperationError({
        code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
        operation: "set_proof_data",
        message: `setProofData: data must be an object, got ${describeValue(data)}`,
      });
    }
    if (!Array.isArray(data.sharedInputs) || data.sharedInputs.length !== 6) {
      throw new AaOperationError({
        code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
        operation: "set_proof_data",
        message: `setProofData: sharedInputs must be an array of 6 elements, got ${data.sharedInputs?.length}`,
      });
    }
    const sharedInputs = parseScalarList(data.sharedInputs, "sharedInputs");
    if (!Array.isArray(data.jwtExpList)) {
      throw new AaOperationError({
        code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
        operation: "set_proof_data",
        message: "setProofData: jwtExpList must be an array",
      });
    }
    if (!Array.isArray(data.partialRhsList)) {
      throw new AaOperationError({
        code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
        operation: "set_proof_data",
        message: "setProofData: partialRhsList must be an array",
      });
    }
    if (!Array.isArray(data.proofs) || data.proofs.length === 0) {
      throw new AaOperationError({
        code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
        operation: "set_proof_data",
        message: "setProofData: proofs must be a non-empty array",
      });
    }
    if (data.jwtExpList.length !== data.proofs.length) {
      throw new AaOperationError({
        code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
        operation: "set_proof_data",
        message: `setProofData: jwtExpList.length (${data.jwtExpList.length}) must equal proofs.length (${data.proofs.length})`,
      });
    }
    if (data.partialRhsList.length !== data.proofs.length) {
      throw new AaOperationError({
        code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
        operation: "set_proof_data",
        message: `setProofData: partialRhsList.length (${data.partialRhsList.length}) must equal proofs.length (${data.proofs.length})`,
      });
    }
    for (let i = 0; i < data.proofs.length; i++) {
      if (!Array.isArray(data.proofs[i]) || data.proofs[i].length !== ZK_PROOF_WORD_COUNT) {
        throw new AaOperationError({
          code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
          operation: "set_proof_data",
          message: `setProofData: proofs[${i}] must be an array of ${ZK_PROOF_WORD_COUNT} elements, got ${data.proofs[i]?.length}`,
        });
      }
    }
    const jwtExpList = parseScalarList(data.jwtExpList, "jwtExpList");
    const partialRhsList = parseScalarList(data.partialRhsList, "partialRhsList");
    const proofs: bigint[][] = [];
    for (let i = 0; i < data.proofs.length; i++) {
      proofs.push(parseProofWords(data.proofs[i], `proofs[${i}]`));
    }
    this.sharedInputs = sharedInputs;
    this.jwtExpList = jwtExpList;
    this.partialRhsList = partialRhsList;
    this.proofs = proofs;
  }

  /**
   * Returns the zk key's signature over a 32-byte hash: the ABI-encoded proof data, as a
   * one-element list.
   *
   * Any 32-byte hash works, whatever it is a hash of; the proof's `sharedInputs[3]` must
   * equal the hash mod SNARK_SCALAR_FIELD (BLS12-381 scalar field), or this throws
   * `SIGNER_PROOF_INVALID`. Besides a `userOpHash`, use it for the `digest` of an account
   * message (`accountMessageDigest().digest`). One signature does not serve both a
   * UserOperation and a message: they sign different hashes.
   * @param userOpHash - The 32-byte hash to sign (0x-prefixed hex).
   */
  async signUserOpHash(userOpHash: string): Promise<string[]> {
    if (!this.sharedInputs || !this.jwtExpList || !this.partialRhsList || !this.proofs) {
      throw new AaOperationError({
        code: AaOperationErrorCode.SIGNER_NOT_INITIALIZED,
        operation: "sign_user_op_hash",
        message: "sharedInputs, jwtExpList, partialRhsList, and proofs must be set before signing",
      });
    }

    if (typeof userOpHash !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(userOpHash)) {
      throw new AaOperationError({
        code: AaOperationErrorCode.INPUT_INVALID_FORMAT,
        operation: "sign_user_op_hash",
        message: `signUserOpHash: userOpHash must be a 0x-prefixed 32-byte hex string (66 chars), got: ${userOpHash}`,
      });
    }

    // Validate binding between userOpHash and sharedInputs[3]
    // sharedInputs[3] == userOpHash mod SNARK_SCALAR_FIELD
    if (this.sharedInputs[3] !== BigInt(userOpHash) % SNARK_SCALAR_FIELD) {
      throw new AaOperationError({
        code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
        operation: "sign_user_op_hash",
        message: `signUserOpHash: proof does not match userOpHash. sharedInputs[3] must equal userOpHash mod SNARK_SCALAR_FIELD`,
      });
    }

    const abiCoder = ethers.AbiCoder.defaultAbiCoder();
    const encoded = abiCoder.encode(
      ZK_SIGNATURE_TYPES,
      [this.sharedInputs, this.jwtExpList, this.partialRhsList, this.proofs]
    );

    return [encoded];
  }

  /**
   * Removes ZK proof data references from memory.
   * @note Call this after use to prevent reuse of sensitive proof data.
   */
  destroy(): void {
    this.sharedInputs = undefined;
    this.jwtExpList = undefined;
    this.partialRhsList = undefined;
    this.proofs = undefined;
  }
}

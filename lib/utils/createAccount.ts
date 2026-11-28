import { ethers } from "ethers";
import { ZkapAccountFactoryABI } from "../types/abi";
import { AaOperationError, AaOperationErrorCode } from "../errors";

const OPERATION = "encode_create_account_calldata";
const UINT256_LIMIT = BigInt(1) << BigInt(256);

export interface CreateAccountCalldataParams {
  /** Deterministic salt, an integer in `[0, 2^256)` (use `computeSalt(aud, sub)`). */
  salt: ethers.BigNumberish;
  /** ABI-encoded master key the wallet is deployed with. */
  encodedMasterKey: string;
  /**
   * ABI-encoded tx key the wallet is deployed with. Required: `"0x"` (no tx key) is a
   * valid value, but there is no default. It is part of the address derivation.
   */
  encodedTxKey: string;
}

function requireBlob(value: unknown, field: string): string {
  if (!ethers.isHexString(value, true)) {
    throw new AaOperationError({
      code: AaOperationErrorCode.INPUT_INVALID_FORMAT,
      operation: OPERATION,
      message: `${field}: expected a 0x-prefixed hex string of whole bytes, got ${typeof value === "string" ? `"${value}"` : String(value)}`,
    });
  }
  return value;
}

function requireSalt(value: unknown): bigint {
  let salt: bigint | undefined;
  try {
    salt = ethers.getBigInt(value as ethers.BigNumberish);
  } catch {
    salt = undefined;
  }
  if (salt === undefined || salt < BigInt(0) || salt >= UINT256_LIMIT) {
    throw new AaOperationError({
      code: AaOperationErrorCode.INPUT_OUT_OF_RANGE,
      operation: OPERATION,
      message: `salt: expected an integer in [0, 2^256), got ${typeof value === "string" ? `"${value}"` : String(value)}`,
    });
  }
  return salt;
}

/**
 * Encodes the factory call `createAccount(uint256 salt, bytes encodedMasterKey, bytes encodedTxKey)`.
 *
 * The wallet address is derived from all three arguments, so the same master key with a
 * different `encodedTxKey` gives a different address. A wallet's initCode is
 * `factory ++ encodeCreateAccountCalldata(...)` (see `ZkapBuilder.setInitCode`).
 *
 * @returns The calldata as lowercase hex.
 * @throws AaOperationError `INPUT_OUT_OF_RANGE` when `salt` is not an integer in `[0, 2^256)`;
 *   `INPUT_INVALID_FORMAT` when a key blob is not a 0x-prefixed, even-length hex string.
 */
export function encodeCreateAccountCalldata(params: CreateAccountCalldataParams): string {
  const salt = requireSalt(params.salt);
  const encodedMasterKey = requireBlob(params.encodedMasterKey, "encodedMasterKey");
  const encodedTxKey = requireBlob(params.encodedTxKey, "encodedTxKey");
  return new ethers.Interface(ZkapAccountFactoryABI).encodeFunctionData("createAccount", [
    salt,
    encodedMasterKey,
    encodedTxKey,
  ]);
}

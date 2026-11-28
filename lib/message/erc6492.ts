import { ethers } from "ethers";
import {
  AaFetchError,
  AaFetchErrorCode,
  AaOperationError,
  AaOperationErrorCode,
  type ZkapAaOperationErrorCode,
} from "../errors";
import { safeStringify } from "../utils/safeStringify";
import { ERC6492_VALIDATOR_BYTECODE } from "./erc6492ValidatorBytecode";

/** The 32-byte ERC-6492 magic suffix that marks a wrapped signature. */
export const ERC6492_MAGIC_SUFFIX = "0x" + "6492".repeat(16);

export interface Erc6492SignatureParams {
  /** The factory that deploys the account. */
  factory: string;
  /** Calldata of the factory call that deploys the account (4-byte selector and arguments). */
  factoryCalldata: string;
  /** The account signature to wrap (not already wrapped). */
  signature: string;
}

export interface Erc6492ValidatorCallParams {
  /** The account (signer) address. */
  signer: string;
  /** `accountMessageDigest().hash` — not `.digest`. */
  hash: string;
  /** The signature, wrapped in ERC-6492 or not. */
  signature: string;
}

/**
 * Result of the deployless ERC-6492 validator.
 * - `{ valid: true }`: the validator returned `0x01`.
 * - `{ valid: false, reason: "rejected" }`: it returned `0x00` (the account answered
 *   "invalid").
 * - `{ valid: false, reason: "reverted", revertData }`: the call reverted; `revertData` is
 *   the revert data as hex (`"0x"` for a revert without data), kept for diagnosis.
 */
export type Erc6492ValidationResult =
  | { valid: true }
  | { valid: false; reason: "rejected" }
  | { valid: false; reason: "reverted"; revertData: string };

/** Sends an `eth_call` without a `to` address and returns its return data as hex. */
export type Erc6492EthCall = (tx: { data: string }) => Promise<string>;

export interface VerifyErc6492SignatureOptions {
  /**
   * Extracts the revert data from an error thrown by `call`. Return the revert data as a
   * 0x-prefixed hex string of whole bytes (`"0x"` for a revert without data) when the error is a contract
   * revert, and `null` or `undefined` when it is not (a transport or node error). When set,
   * only its result is used. The default handles ethers v6: an error for which
   * `ethers.isCallException(err)` holds and whose `data` is a hex string.
   */
  revertDataOf?: (err: unknown) => string | null | undefined;
}

function operationError(
  operation: string,
  code: ZkapAaOperationErrorCode,
  message: string
): AaOperationError {
  return new AaOperationError({ code, operation, message });
}

function requireAddress(operation: string, field: string, value: unknown): void {
  // `ethers.isAddress` alone also accepts ICAP addresses and hex without `0x`.
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(value) || !ethers.isAddress(value)) {
    throw operationError(
      operation,
      AaOperationErrorCode.INPUT_INVALID_ADDRESS,
      `${field}: expected 0x + 40 hex (a valid checksum when mixed-case)`
    );
  }
}

function requireHex(operation: string, field: string, value: unknown): void {
  if (!ethers.isHexString(value, true)) {
    throw operationError(
      operation,
      AaOperationErrorCode.INPUT_INVALID_FORMAT,
      `${field}: expected a 0x-prefixed hex string of whole bytes`
    );
  }
}

/**
 * Wraps an account signature in ERC-6492 for an account that is not deployed yet:
 * `abi.encode(address factory, bytes factoryCalldata, bytes signature) ‖ ERC6492_MAGIC_SUFFIX`.
 *
 * The content of `factoryCalldata` (which function it calls) is not checked. A ZKAP account
 * is deployed by `createAccount(salt, encodedMasterKey, encodedTxKey)`, so the calldata must
 * be the `encodeCreateAccountCalldata` result for the same arguments that derived the
 * account's address; any other calldata deploys a different account or none.
 *
 * @returns The wrapped signature as lowercase hex.
 * @throws AaOperationError (`operation: "encode_erc6492_signature"`): `INPUT_INVALID_ADDRESS`
 *   when `factory` is not `0x` + 40 hex (with a valid EIP-55 checksum when mixed-case);
 *   `INPUT_INVALID_FORMAT` when `factoryCalldata` is not hex of at least 4 bytes or
 *   `signature` is not hex or is empty (`"0x"`); `INPUT_INVALID` when `signature`
 *   already ends with the magic suffix.
 */
export function encodeErc6492Signature(params: Erc6492SignatureParams): string {
  const operation = "encode_erc6492_signature";
  const { factory, factoryCalldata, signature } = params;
  requireAddress(operation, "factory", factory);
  if (!ethers.isHexString(factoryCalldata, true) || ethers.dataLength(factoryCalldata) < 4) {
    throw operationError(
      operation,
      AaOperationErrorCode.INPUT_INVALID_FORMAT,
      "factoryCalldata: expected 0x-prefixed hex of at least 4 bytes"
    );
  }
  requireHex(operation, "signature", signature);
  if (signature === "0x") {
    throw operationError(operation, AaOperationErrorCode.INPUT_INVALID_FORMAT, "signature: empty");
  }
  if (signature.toLowerCase().endsWith(ERC6492_MAGIC_SUFFIX.slice(2))) {
    throw operationError(
      operation,
      AaOperationErrorCode.INPUT_INVALID,
      "signature: already ends with the ERC-6492 magic suffix"
    );
  }
  const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
    ["address", "bytes", "bytes"],
    [factory, factoryCalldata, signature]
  );
  return ethers.concat([encoded, ERC6492_MAGIC_SUFFIX]);
}

/**
 * Builds the `data` of the deployless ERC-6492 validator call:
 * `ERC6492_VALIDATOR_BYTECODE ‖ abi.encode(address signer, bytes32 hash, bytes signature)`.
 * Send it as an `eth_call` without a `to` address (see `verifyErc6492Signature`).
 *
 * `hash` is `accountMessageDigest().hash`, not `.digest`: the account derives the digest
 * from it. `signature` may be wrapped in ERC-6492 or not.
 *
 * @returns The call data as lowercase hex.
 * @throws AaOperationError (`operation: "encode_erc6492_validator_call"`):
 *   `INPUT_INVALID_ADDRESS` when `signer` is not `0x` + 40 hex (with a valid EIP-55
 *   checksum when mixed-case); `INPUT_INVALID_FORMAT` when
 *   `hash` is not 32-byte hex or `signature` is not hex.
 */
export function encodeErc6492ValidatorCall(params: Erc6492ValidatorCallParams): string {
  const operation = "encode_erc6492_validator_call";
  const { signer, hash, signature } = params;
  requireAddress(operation, "signer", signer);
  if (!ethers.isHexString(hash, 32)) {
    throw operationError(operation, AaOperationErrorCode.INPUT_INVALID_FORMAT, "hash: expected 0x-prefixed 32-byte hex");
  }
  requireHex(operation, "signature", signature);
  const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
    ["address", "bytes32", "bytes"],
    [signer, hash, signature]
  );
  return ethers.concat([ERC6492_VALIDATOR_BYTECODE, encoded]);
}

/**
 * Interprets the return data of the validator call: `"0x01"` is valid, `"0x00"` is
 * rejected.
 *
 * @throws AaFetchError `RESPONSE_SHAPE` (`service: "rpc"`, `operation:
 *   "decode_erc6492_validator_result"`) for any other value, with the value in `rawResponse`.
 */
export function decodeErc6492ValidatorResult(returnData: string): Erc6492ValidationResult {
  if (returnData === "0x01") return { valid: true };
  if (returnData === "0x00") return { valid: false, reason: "rejected" };
  const raw = safeStringify(returnData);
  throw new AaFetchError({
    code: AaFetchErrorCode.RESPONSE_SHAPE,
    operation: "decode_erc6492_validator_result",
    service: "rpc",
    method: "POST",
    rawResponse: raw,
    message: `ERC-6492 validator: expected 0x01 or 0x00, got ${raw}`,
  });
}

function defaultRevertDataOf(err: unknown): string | null {
  if (ethers.isCallException(err) && ethers.isHexString(err.data)) return err.data;
  return null;
}

/**
 * Verifies a signature with the deployless ERC-6492 validator: sends
 * `encodeErc6492ValidatorCall(params)` through `call` (an `eth_call` without a `to`
 * address) and interprets the outcome.
 *
 * | Outcome of `call` | Result |
 * | --- | --- |
 * | returns `"0x01"` | `{ valid: true }` |
 * | returns `"0x00"` | `{ valid: false, reason: "rejected" }` |
 * | returns anything else | throws `AaFetchError` `RESPONSE_SHAPE` |
 * | throws, and the revert data is hex of whole bytes (`"0x"` included) | `{ valid: false, reason: "reverted", revertData }` |
 * | throws, and there is no revert data | throws `AaFetchError` `TRANSPORT` (`cause`: the error) |
 *
 * This function sets no `gas` on the call; the caller of `call` decides it.
 *
 * Caveats:
 * - When the signature ends with the ERC-6492 suffix, the validator calls the factory even
 *   if the address already has code. If the account is already deployed, that factory call
 *   uses up almost all the gas it is given, and the account's `isValidSignature` is left
 *   with about 3% of it. **Do not set a small gas limit on this `eth_call`.** Measured on a
 *   local test chain (zk verification stubbed, so these are lower bounds), the minimum gas
 *   that returns valid is 1,190,993 for an undeployed account and 2,457,632 for an
 *   already-deployed one.
 * - The account's zk key does not answer "invalid" for a mismatched signature; it reverts.
 *   A revert is therefore reported as invalid (`reason: "reverted"`).
 * - `revertData === "0x"` has two meanings this function cannot tell apart: the contract
 *   reverted without data (for example, the account's tx key has already changed, or the
 *   signature was wrapped with calldata of another shape), or an inner call failed for
 *   lack of gas.
 * - A node that answers a revert without data with no `data` field at all, and a top-level
 *   out-of-gas, are not recognized as reverts; they throw `AaFetchError` `TRANSPORT`.
 *   Transports other than ethers supply their own rule through `options.revertDataOf`.
 * - The encodings are checked against known-answer vectors. A signature carrying a real zk
 *   proof is not exercised by this package's tests.
 *
 * @throws AaOperationError `INPUT_INVALID` (`operation: "verify_erc6492_signature"`) when
 *   `call` is not a function; errors of `encodeErc6492ValidatorCall` for malformed `params`.
 * @throws AaFetchError `RESPONSE_SHAPE` or `TRANSPORT`, as in the table above.
 */
export async function verifyErc6492Signature(
  call: Erc6492EthCall,
  params: Erc6492ValidatorCallParams,
  options?: VerifyErc6492SignatureOptions
): Promise<Erc6492ValidationResult> {
  const operation = "verify_erc6492_signature";
  if (typeof call !== "function") {
    throw operationError(operation, AaOperationErrorCode.INPUT_INVALID, "call: expected a function");
  }
  const data = encodeErc6492ValidatorCall(params);

  let returnData: string;
  try {
    returnData = await call({ data });
  } catch (err) {
    const revertData = options?.revertDataOf ? options.revertDataOf(err) : defaultRevertDataOf(err);
    if (ethers.isHexString(revertData, true)) {
      return { valid: false, reason: "reverted", revertData };
    }
    throw new AaFetchError({
      code: AaFetchErrorCode.TRANSPORT,
      operation,
      service: "rpc",
      method: "POST",
      cause: err,
      message: "ERC-6492 validator call failed without revert data",
    });
  }
  return decodeErc6492ValidatorResult(returnData);
}

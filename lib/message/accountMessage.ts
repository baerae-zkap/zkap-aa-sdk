import { ethers } from "ethers";
import { AaOperationError, AaOperationErrorCode, type ZkapAaOperationErrorCode } from "../errors";

const OPERATION = "account_message_digest";
const UINT256_LIMIT = BigInt(1) << BigInt(256);
const MESSAGE_PREFIX = "\x19Ethereum Signed Message:\n";

export interface AccountMessageDigestParams {
  /** Chain id: a positive safe integer, or a positive `bigint` below `2^256`. */
  chainId: number | bigint;
  /** The account (wallet) address. Must not be the zero address; case does not matter. */
  account: string;
  /** The message text. Encoded as UTF-8; it must not contain unpaired surrogates. */
  message: string;
}

export interface AccountMessageDigest {
  /**
   * `keccak256("\x19Ethereum Signed Message:\n" ‖ len ‖ message)`, where `len` is the
   * decimal UTF-8 byte length of `message`. This is the value a verifier receives
   * (ERC-1271 `isValidSignature(hash, signature)`, the ERC-6492 validator).
   */
  hash: string;
  /** The account-domain digest of `hash`. This is the value the account's keys sign. */
  digest: string;
}

function invalid(code: ZkapAaOperationErrorCode, message: string): AaOperationError {
  return new AaOperationError({ code, operation: OPERATION, message });
}

function display(value: unknown): string {
  return typeof value === "string" ? `"${value}"` : typeof value === "bigint" ? `${value}n` : String(value);
}

function requireChainId(value: unknown): bigint {
  if (typeof value === "number" && Number.isSafeInteger(value) && value > 0) return BigInt(value);
  if (typeof value === "bigint" && value > BigInt(0) && value < UINT256_LIMIT) return value;
  throw invalid(
    AaOperationErrorCode.INPUT_OUT_OF_RANGE,
    `chainId: expected a positive safe integer or a bigint in (0, 2^256), got ${display(value)}`
  );
}

function requireAccount(value: unknown): string {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(value) || !ethers.isAddress(value)) {
    throw invalid(
      AaOperationErrorCode.INPUT_INVALID_ADDRESS,
      `account: expected 0x + 40 hex (a valid checksum when mixed-case), got ${display(value)}`
    );
  }
  const account = ethers.getAddress(value);
  if (account === ethers.ZeroAddress) {
    throw invalid(AaOperationErrorCode.INPUT_INVALID_ADDRESS, "account: the zero address is not an account");
  }
  return account;
}

/**
 * Returns the message unchanged when it is a string whose UTF-16 code units form valid
 * surrogate pairs. `ethers.toUtf8Bytes` rejects a lone high surrogate but silently encodes
 * a lone low surrogate into three bytes, so the scan is done here.
 */
function requireMessage(value: unknown): string {
  if (typeof value !== "string") {
    throw invalid(AaOperationErrorCode.INPUT_INVALID_FORMAT, `message: expected a string, got ${typeof value}`);
  }
  for (let i = 0; i < value.length; i++) {
    const unit = value.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
      throw invalid(AaOperationErrorCode.INPUT_INVALID_FORMAT, `message: unpaired high surrogate at index ${i}`);
    }
    if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw invalid(AaOperationErrorCode.INPUT_INVALID_FORMAT, `message: unpaired low surrogate at index ${i}`);
    }
  }
  return value;
}

/**
 * Computes the two hashes of a message signed by a ZKAP account.
 *
 * ```
 * hash   = keccak256("\x19Ethereum Signed Message:\n" ‖ decimal(len) ‖ message)   // len = UTF-8 bytes
 * digest = keccak256(0x1901 ‖ keccak256(abi.encode(DOMAIN_TYPEHASH, chainId, account))
 *                           ‖ keccak256(abi.encode(PERSONAL_SIGN_TYPEHASH, hash)))
 * DOMAIN_TYPEHASH        = keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")
 * PERSONAL_SIGN_TYPEHASH = keccak256("PersonalSign(bytes32 prefixed)")
 * ```
 *
 * - `hash` is what a verifier receives: pass it to ERC-1271 `isValidSignature` or to the
 *   ERC-6492 validator (`encodeErc6492ValidatorCall`, `verifyErc6492Signature`).
 * - `digest` is what the account's keys sign (the zk key through
 *   `ZkOidcSigner.signUserOpHash(digest)`, the cosigner over the raw 32 bytes).
 *
 * The domain has exactly two fields, `(chainId, verifyingContract)`. It is **not** the
 * ERC-7739 domain. A signature over `digest` cannot be used as a UserOperation signature,
 * and a UserOperation signature cannot be used as a message signature: the domains differ.
 *
 * @throws AaOperationError (`operation: "account_message_digest"`): `INPUT_OUT_OF_RANGE`
 *   when `chainId` is not a positive integer below `2^256` (a `number` must be a safe
 *   integer); `INPUT_INVALID_ADDRESS` when `account` is not `0x` + 40 hex (with a valid
 *   EIP-55 checksum when mixed-case) or is the zero
 *   address; `INPUT_INVALID_FORMAT` when `message` is not a string or contains an
 *   unpaired surrogate.
 */
export function accountMessageDigest(params: AccountMessageDigestParams): AccountMessageDigest {
  const chainId = requireChainId(params.chainId);
  const account = requireAccount(params.account);
  const message = requireMessage(params.message);

  const messageBytes = ethers.toUtf8Bytes(message);
  const hash = ethers.keccak256(
    ethers.concat([
      ethers.toUtf8Bytes(MESSAGE_PREFIX),
      ethers.toUtf8Bytes(String(messageBytes.length)),
      messageBytes,
    ])
  );

  const coder = ethers.AbiCoder.defaultAbiCoder();
  const domainSeparator = ethers.keccak256(
    coder.encode(
      ["bytes32", "uint256", "address"],
      [ethers.id("EIP712Domain(uint256 chainId,address verifyingContract)"), chainId, account]
    )
  );
  const structHash = ethers.keccak256(
    coder.encode(["bytes32", "bytes32"], [ethers.id("PersonalSign(bytes32 prefixed)"), hash])
  );
  const digest = ethers.keccak256(ethers.concat(["0x1901", domainSeparator, structHash]));

  return { hash, digest };
}

import { AaOperationError, AaOperationErrorCode } from "../errors";
import { parseInitialMasterKey } from "./parsing";

/**
 * The tx key a wallet is deployed with, as a function of its initial master key:
 * - `"empty"` — no tx key (`"0x"`).
 * - `"master"` — a copy of the initial master key.
 */
export type InitialTxKey = "master" | "empty";

/**
 * Returns the `encodedTxKey` to deploy a wallet with, for the given form.
 *
 * The wallet address is derived from all three `createAccount` arguments (salt, master
 * key, tx key), so the two forms of the same master key give two different addresses.
 * There is no default form: the caller must choose one.
 *
 * - `"master"`: `encodedInitialMasterKey` must pass `parseInitialMasterKey`; it is
 *   returned exactly as given (no case normalization).
 * - `"empty"`: returns `"0x"`; `encodedInitialMasterKey` is not read.
 *
 * @throws AaOperationError `INPUT_INVALID` for any other `kind`; for `"master"`, whatever
 *   `parseInitialMasterKey` throws.
 */
export function encodeInitialTxKey(kind: InitialTxKey, encodedInitialMasterKey: string): string {
  if (kind === "empty") return "0x";
  if (kind === "master") {
    parseInitialMasterKey(encodedInitialMasterKey);
    return encodedInitialMasterKey;
  }
  throw new AaOperationError({
    code: AaOperationErrorCode.INPUT_INVALID,
    operation: "encode_initial_tx_key",
    message: `kind: expected "master" or "empty", got ${typeof kind === "string" ? `"${kind}"` : String(kind)}`,
  });
}

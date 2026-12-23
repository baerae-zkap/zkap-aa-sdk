# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-23

Final release of 0.4.0. It contains every change listed under 0.4.0-rc.1
below, plus the following.

### Removed

- **BREAKING:** `ZkapProviderConfig.fromPreset()`, the `ProviderPreset` type
  and the built-in `embedded-zkap` and `zkap-web3` presets. The package no
  longer ships OAuth client IDs, so an app bundle holds only the IDs the app
  passes itself. Use `ZkapProviderConfig.custom({ providers })`.

## [0.4.0-rc.1] - 2026-12-14

Release candidate for 0.4.0, published under the npm `next` dist-tag.
Install it with the exact version: `npm install @baerae/zkap-aa@0.4.0-rc.1`.

Moves the zk signature to the BLS12-381 ZKAP circuit and verifier.

**Why:** the ZKAP zk verifier contracts now check Groth16 proofs over
BLS12-381. A zk signature in the old BN254 layout no longer verifies, so
the signer, the dummy signatures, the signature checks and the fixtures move
to the new verifier ABI together.

### Changed

- **BREAKING:** the scalar field is BLS12-381's r. `sharedInputs`,
  `jwtExpList`, `partialRhsList`, master key `anchor` and `hAudList` are
  range-checked against it, and `sharedInputs[3]` is the signed hash mod r.
- **BREAKING:** `ZkOidcSigner.setProofData` takes each proof as the
  verifier's 16 uint256 words (A.x, A.y, B.x.c0, B.x.c1, B.y.c0, B.y.c1,
  C.x, C.y, every coordinate as hi, lo), as decimal or `0x`-hex strings.
  Each (hi, lo) pair must be below the BLS12-381 base field order; words
  are no longer checked against r. The zk signature is
  `abi.encode(uint256[6], uint256[], uint256[], uint256[16][])`.
- **BREAKING:** `setProofData` takes every value as a string of decimal
  digits, or of `0x` and at most 64 hex digits. `sharedInputs` now takes
  hex too. `jwtExpList`, `partialRhsList` and the proof words used to take
  whatever `BigInt()` parses: a `bigint`, a number, and strings such as
  `0X1f`, `0b1`, ` 12` or the empty string are now rejected with
  `SIGNER_PROOF_INVALID`. The signer keeps its own copy of every value, so
  a change to the arrays after the call is not signed.
- **BREAKING:** `MASTER_OP_SIGNATURE_LENGTH` is `{ singleProof: 1376,
  threeProofs: 2528 }` (was 1120 / 1760); `createDummyZkSignature` and
  `createDummyMasterOpSignature` emit 16-word proofs, and
  `checkCosignedSignature` expects the new lengths and layout.
- **BREAKING:** `ZkapProviderConfig` carries OAuth client IDs only. The
  presets held BN254 Poseidon hashes that do not match the BLS12-381
  circuit, so `ProviderEntry.hAud`, `ZkapProviderConfigOptions.hAudLists`
  and `hAudLists1`, and `getHAud()`, `getHAudLists()` and `getHAudLists1()`
  are removed. Compute `hAud` and `hAudList` with the ZKAP zk prover SDK
  (`generateAudHash`).
- **BREAKING:** `BN254_FR` is renamed `SNARK_SCALAR_FIELD` and
  `padAndStrToFieldsBN254` is renamed `padAndStrToFields`. The function
  returns the same values as before: a 31-byte limb is below both field
  orders.
- The dummy zk signature `autoFillUserOp()` installs when no signature is
  set is 2,112 bytes (was 2,000), the length of a three-proof zk signature,
  so `preVerificationGas` computed on it is not below the real one.
- `AccountKeyBuilder.computeHAudList()` is deprecated. Its keccak256 value is
  not the `hAudList` the circuit proves, so a zk key registered with it does
  not verify a proof. The error `getEncodedZkOAuthRS256KeyInitData()` throws
  for a missing `hAudList` no longer points to it.
- `fixtures/master-key-cosign-vectors.json` was regenerated on a BLS12-381
  deployment (new `hAudList`, anchors, keys, wallet address and signature
  lengths).
- `fixtures/birth-txkey-6492-vectors.json`: the zk part of every message
  (`hSignUserOp`, `zkSignature`, `accountSignature`, `erc6492Signature`,
  `validatorCallData`) was re-encoded for 16-word proofs. Its initial master
  key is no longer the one in `master-key-cosign-vectors.json`. The
  re-encoded stand-in is not accepted by any verifier, and `validatorResult`
  is still the value read for the earlier encoding: compare encodings only.
- CI: the release workflow publishes a release candidate (tag
  `vX.Y.Z-rc.N`, version `x.y.z-rc.N`) under the npm `next` dist-tag;
  `latest` stays on the last final release.

### Removed

- **BREAKING:** `AccountKeyBuilder.getEncodedZkOAuthRS256Key()` and the
  `ZkOAuthRS256KeyInfo` type. They encoded a user-specific verifying key in
  a BN254 layout (each G2 point as four words). The verifiers register a zk
  key from `(n, k, hAudList, anchor)`, not from a verifying key, so nothing
  replaces them. The parsers behind them (`commonVkParser`,
  `userSpecificVkParser`, `userSpecificVkToStringArray`) are removed too;
  they were not reachable from the package entry point.

### Migration

- Upgrade an app only after the BLS12-381 verifier is deployed on its chain
  and its prover produces BLS12-381 proofs. Against a BN254 verifier every
  zk signature from this version fails.
- The verifier calls the EIP-2537 precompiles, so the chain must have them
  (Prague).

### Unchanged

- Every gas budget constant, including the zk validation budgets (900,000 /
  400,000), and the contract ABIs (the BLS12-381 verifier and directory
  keep the same interface).

## [0.3.3] - 2026-11-28

Adds a second initial tx key form — a copy of the initial master key — with
its encoding and classification, and pure functions to build, check and
verify account message signatures (ERC-1271 / ERC-6492) and to parse and
check EIP-4361 messages.

**Why:** a wallet deployed with a copy of its initial master key as tx key can
have a message signature verified through ERC-6492 before it is deployed. The
tx key is part of the wallet address, so this form has to be chosen
explicitly and encoded the same way everywhere, and `classifyMasterKey` has to
recognise such a wallet as freshly deployed. The message functions compute
the digest the account's keys sign, check a cosigned signature's shape, wrap
it for an undeployed wallet and interpret the deployless validator's result,
all without network access of their own.

### Added

- **Initial tx key forms** — `encodeInitialTxKey(kind, encodedInitialMasterKey)`
  and type `InitialTxKey` (`"empty"` | `"master"`). `"empty"` returns `"0x"`;
  `"master"` returns the initial master key unchanged after checking it with
  `parseInitialMasterKey`. There is no default.
- **`encodeCreateAccountCalldata({ salt, encodedMasterKey, encodedTxKey })`**
  (type `CreateAccountCalldataParams`) — the factory `createAccount` calldata,
  used by `setInitCode` and for ERC-6492 wrapping.
- **`MasterKeyClassification.initialTxKey`** — `"empty"` or `"master"` on an
  `"initial"` result, absent on every other kind.
- **Account message signatures** — `accountMessageDigest` (types
  `AccountMessageDigestParams`, `AccountMessageDigest`),
  `decodeAccountSignature` (`DecodedAccountSignature`),
  `checkCosignedSignature` (`CheckCosignedSignatureParams`,
  `CosignedSignatureParts`). `checkCosignedSignature` checks the layout, the
  binding of the zk signature to the signed hash and the cosigner's address;
  it does not verify the zk proof.
- **ERC-6492** — `ERC6492_MAGIC_SUFFIX`, `ERC6492_VALIDATOR_BYTECODE`,
  `encodeErc6492Signature`, `encodeErc6492ValidatorCall`,
  `decodeErc6492ValidatorResult`, `verifyErc6492Signature` (types
  `Erc6492SignatureParams`, `Erc6492ValidatorCallParams`,
  `Erc6492ValidationResult`, `Erc6492EthCall`,
  `VerifyErc6492SignatureOptions`). A revert is reported as invalid; a call
  that fails without revert data throws `AaFetchError`.
- **EIP-4361** — `parseSiweMessage`, `checkSiweMessage`, `SiweMessageError`,
  `SiweMessageRejection`, `isSiweMessageError` (types `SiweMessageFields`,
  `SiweMessagePolicy`, `SiweMessageValidity`). A strict parser and a policy
  check with a fixed check order; the allowed values come from the caller's
  policy.
- **Fixtures** `fixtures/birth-txkey-6492-vectors.json` and
  `fixtures/siwe-message-vectors.json`, exported as
  `@baerae/zkap-aa/fixtures/birth-txkey-6492-vectors.json` and
  `@baerae/zkap-aa/fixtures/siwe-message-vectors.json`. The zk part of the
  first file's signatures is a stand-in for a test double of the Groth16
  verifier, so compare encodings only.
- **`THIRD_PARTY_NOTICES.md`**, shipped in the package: the MIT notice of the
  validator bytecode's source (viem).

### Changed

- **`classifyMasterKey`**: a wallet in its initial state whose tx key is a copy
  of its initial master key is now `"initial"` (with `initialTxKey: "master"`)
  instead of `"other"`. Such a state exists only at an address derived with
  that tx key. **Versions before 0.3.3 classify these wallets as `"other"`.**
  Recognising them needs the reader's `maxTxKeys` ≥ 2 (default 5); with 1 they
  stay `"other"`, with the truncated tx key read among the reasons.
- **`"initial"` results carry `initialTxKey`.** Code that compares the whole
  result object (for example `toEqual` in tests) must add the field.
- **`"initial"` is wider:** it meant "no tx key"; it now means "no tx key, or a
  copy of the initial master key". With `initialTxKey: "master"` the tx key is
  live, and calls signed with it can pass — do not read `"initial"` as "nothing
  can run yet".
- **`"other"` reasons**: when the master key matches the initial layout but the
  tx key is neither empty nor a copy of it, the reasons now also list why the
  tx key is not a copy (`tx key is not a copy of the …: …`). Every other state
  gives the same reasons as 0.3.2.
- **`setInitCode`** with a malformed salt or key hex throws `AaOperationError`
  (`INPUT_OUT_OF_RANGE` / `INPUT_INVALID_FORMAT`) instead of an ethers error.
- **Addresses depend on the form.** The same salt and master key give different
  addresses for `"empty"` and `"master"`; this package has no default form.

### Unchanged

- The bytes `setInitCode` produces for the same inputs, every gas constant
  (`UPDATE_KEYS_CALL_GAS` stays 1,800,000: about 1.50x and 1.46x the smallest
  callGasLimit measured on a local test chain for the two forms), the dummy
  signatures, and the bytes of `fixtures/master-key-cosign-vectors.json`.
- `ZkOidcSigner` behaviour (its JSDoc now notes that `signUserOpHash` also
  signs an account message digest), the error code catalog, and the reader's
  runtime behaviour, including the default and minimum of `maxTxKeys`.

## [0.3.2] - 2026-11-18

Raises the verification budget of an address key so that ops signed only by
address keys pass validation.

**Why:** on a local chain running EntryPoint v0.8, the smallest
`verificationGasLimit` that validated a user-paid op was 51,315 with one
address-key signature and 66,574 with two. With the previous budget,
`autoFillUserOp()` set 48,000 and 66,000 — both below that, so the bundler
rejects the op (`AA26`). Ops that also carry a zk or WebAuthn signature were
covered by those keys' larger budgets.

### Changed

- **`ZkapBuilder.ADDRESS_KEY_VALIDATION_GAS`** is 25,000 (was 15,000). One
  address key now gives a `verificationGasLimit` of 60,000 (1.17x the measured
  minimum) and two give 90,000 (1.35x).
- Cosigned master ops (`[keyZkOAuthRS256, keyAddress]`, the default of the
  master-op setters) get 12,000 more: 540,000 with one proof (was 528,000) and
  1,140,000 with three (was 1,128,000). Unused `verificationGasLimit` is not
  charged; it only raises the required prefund.

### Unchanged

- Every other gas constant, the encoders, parsers, classification,
  reconstruction, dummy signatures and the known-answer vectors.

## [0.3.1] - 2026-11-15

Lets `classifyMasterKey` and `reconstructOperationalMasterKey` take a separate
deployment cosigner and a list of operating cosigners, and gives
`updateMasterKey` on a deployed wallet the same callGasLimit margin as
`updateKeys`.

**Why:** a service can deploy wallets with one cosigner and operate them with
another. The cosigner of the initial master key is fixed at deployment — it is
part of the wallet address — while the cosigner of the operational master key
can be rotated, so different wallets may carry different operational
cosigners, all from an accepted list. In 0.3.0 both functions take a single
`cosigner` and use it for both layouts. A caller could call twice and combine
the answers, but a wrong reconstruction locks a wallet's master key for good,
so that combination now lives in the SDK, in one place.

### Added

- **Split form of `MasterKeyExpectation.cosigner`** — `cosigner` also accepts
  `{ initial, operational }` (type `MasterKeyCosigners`, exported). The `[1]`
  signer of an initial master key must equal `initial`; the `[1]` signer of an
  operational master key must be one of `operational`. Addresses are compared
  case-insensitively, as before. A malformed split form (a missing or
  non-address `initial`, an `operational` that is not a non-empty list of
  addresses) matches nothing: a deployed wallet classifies as `"other"`.
- **Overlapping input is reported, not thrown.** When `operational` contains
  `initial`, the check that keeps the deployment cosigner out of an
  operational master key (and an operational cosigner out of an initial one)
  could no longer fail. `classifyMasterKey` then returns `"other"` with one
  reason (`cosigner expectation: initial cosigner … is also an operational
  cosigner`) for every state, an undeployed account included, and never
  throws; `reconstructOperationalMasterKey` refuses with `AaOperationError`
  (`INPUT_INVALID`) carrying that reason.
- **Reconstruction keeps the wallet's own cosigner.** In the split form,
  `reconstructOperationalMasterKey` installs the wallet's on-chain `[1]` signer
  — which classification has confirmed is in `operational` — never another
  address from the list. The `AccountReader` wrappers of both functions accept
  the split form unchanged.

### Changed

- **`updateMasterKey` on a deployed wallet**: `autoFillUserOp()` now sets
  callGasLimit to estimate × 1.2 + 25,000 (was estimate + 25,000), the margin
  `updateKeys` already had. No code change is needed by callers; the declared
  limit is higher. This margin has not been measured for `updateMasterKey`.
  The fixed budget for `updateMasterKey` on an undeployed wallet with initCode
  is unchanged.

### Unchanged

- Builders, parsers, constants, dummy signatures and the known-answer vectors.
- The string form of `cosigner`: same classifications, reason strings,
  reconstructed bytes and errors as 0.3.0. Code that passes a string compiles
  as before; code that reads `.cosigner` back from a value typed
  `MasterKeyExpectation` now gets `string | MasterKeyCosigners` and has to
  narrow it.
- The known-answer vectors use one cosigner for both layouts, so classify
  vector states with the string form.

## [0.3.0] - 2026-11-13

Adds builders, parsers and an on-chain reader for the cosigned master key, and
makes master key operations default to a cosigned signature.

**Why:** a ZKAP wallet's master key is no longer a zk key on its own. It now
pairs the zk key with the service's cosigner key (an address key), so every
master key operation carries two signatures:

| | Keys (index: key, weight) | Threshold |
|---|---|---|
| Initial master key (installed at deployment, part of the address) | `[0]` zk 1-of-1, 1 · `[1]` cosigner address key, 1 | 2 |
| Operational master key | `[0]` zk 3-of-6, 2 · `[1]` cosigner address key, 1 · `[2]` passkey (`requireUV = false`), 1 | 3 |

Until now a consumer had to assemble these blobs with `AccountKeyBuilder` and
read them back with `getMasterKeyInfo`, which could not do the job: it called
verifier getters with the wrong signature and always came back with an empty
anchor. A wrong master key blob in `updateKeys` installs a key no proof can
satisfy and locks the wallet's master key, so the layouts, their strict
parsers, the on-chain classification and the gas profile of a cosigned op now
live in the SDK, checked against known-answer vectors that the account
contracts accepted on a local test chain.

> **Released as a minor.** The changes under *Breaking* alter defaults and
> return types that existing code relies on, which on 0.x calls for a minor
> bump. `^0.2.0` ranges do not pick this release up; move to `^0.3.0` after
> going through the migration notes below.

### Breaking

- **`setUpdateKeysCallData` / `setUpdateMasterKeyCallData` /
  `setUpdateTxKeyCallData` default to cosigned signer key types.** They used to
  force `signerKeyTypes = [keyZkOAuthRS256]`. They now take an optional second
  argument, `signerKeyTypes`, validated like `setSignerKeyTypes()`, and default
  to `[keyZkOAuthRS256, keyAddress]` (`MASTER_OP_SIGNER_KEY_TYPES`). The
  `verificationGasLimit` that `autoFillUserOp()` computes changes with it: the
  default adds the address key's budget (`ADDRESS_KEY_VALIDATION_GAS`).
  - **Migration**: for a wallet whose master key is still a zk key alone, pass
    `[PrimitiveAccountKeyTypes.keyZkOAuthRS256]` explicitly. When the passkey
    cosigns instead of the cosigner, pass
    `[keyZkOAuthRS256, keyWebAuthn]`. Keep `keyZkOAuthRS256` first.
- **`AccountReader.getMasterKeyInfo` returns a different shape.** `keyCount`,
  `is3of3`, `anchor` and `verifierAddress` are gone. `MasterKeyInfo` is now
  `{ account, deployed, threshold, keys, truncated, readVia }`, where `keys` is
  every master key as an `OnchainKeyEntry` (logic contract, key id, weight,
  key type, and the zk / signer / WebAuthn data its logic contract holds). It
  reads the whole list instead of `masterKeyList(0)` only, and an undeployed
  account resolves with `deployed: false`, `threshold: 0`, `keys: []` instead
  of throwing `AaFetchError`. It is now `readKeyState().master`: it reads the
  tx key list as well, so the request is larger (two `eth_call`s through
  Multicall3 whatever the key count; without Multicall3, one call per getter)
  and a failed read on the tx side fails it too.
  - **Migration**: read the zk key from `keys.find((k) => k.keyType === 'zkOAuth')?.zk`
    (`anchorWithHash` is the `getAnchor()` return — the anchor followed by one
    on-chain hash). Check `deployed` where you used to catch the throw. To ask
    "which layout is this wallet on", use `classifyMasterKey` instead.
- **A key list ends only on a revert without data or `Panic(0x32)`.**
  `readTxKeySlots`, `getTxKeyList`, `getPasskeys` and `findTxKeysByRpId` end
  the list at the first `txKeyList(i)` that reverts without data — what the
  account's compiler-generated array getter answers past the end of the list —
  or with `Panic(0x32)`, or at a zero-address slot. `readKeyState` and
  everything built on it end the master and tx lists the same way, except that
  a zero-address slot throws there. Any other failure — other revert data
  (`Error(string)`, another `Panic`), empty data, a failure that carries no
  revert data (a node error such as a rate limit on the per-call path) — now
  throws `AaFetchError`. Before, any failed slot silently ended the list.
  - **Migration**: none on a chain with Multicall3. On a chain without it
    the reader calls each getter on its own and relies on the node answering
    a data-less revert with `data: "0x"` (checked against a local anvil
    node); a node that omits `data` for such a revert makes every key list
    read throw — it never reads as a short list. There, and for a custom
    `call`, pass an
    `isRevertError` that returns `true` only for a contract revert and passes
    the revert data through as the error's `data` — `"0x"` for a revert
    without data. If it drops the data, every list end reads as a failure; if
    it reports a node error as a revert with `data: "0x"`, the node error reads
    as the end of a list. Reverts are routine there: `readKeyState` asks each
    key's logic contract for the getters of every key type, and the ones that
    do not match the key's type always revert.
- **`readTxKeySlots` throws on a node error in its second round.** On the
  per-call path, a `keyType()` or `getKeyData` call that failed without revert
  data (a node error) used to come back as an `"unknown"` key or a WebAuthn
  key without data; it now throws `AaFetchError`. A real revert there still
  gives `"unknown"` / no data, as before.
- **`ZkapBuilder.setSignature` validates its arguments.** It throws
  `AaOperationError` — `INPUT_OUT_OF_RANGE` when `keyIndexList` and
  `keySignatureList` differ in length, `INPUT_INVALID` when `keyIndexList`
  contains a duplicate index. It used to encode whatever it was given.
- **`updateKeys` callGasLimit.** With initCode (wallet not yet deployed) it is
  `ZkapBuilder.UPDATE_KEYS_CALL_GAS + GAS_BUFFER` = 1,825,000 (was 1,325,000):
  installing the operational master key needed at least 1,202,822 on a local
  test chain. On a deployed wallet `updateKeys` gets `estimate × 1.2 + 25,000`
  (was `estimate + 25,000`); every other call keeps `estimate + 25,000`.

### Migration

- **Master key blobs**: replace hand-assembled `AccountKeyBuilder` master keys
  with `buildInitialMasterKey` (deployment) and `buildOperationalMasterKey`
  (onboarding, passkey replacement). The initial master key determines the
  wallet address, so derive the address from the builder's output.
- **Dummy signature for a master op**: replace
  `setSignature([0], [createDummyZkSignature(n)])` with the cosigned dummy —
  `setSignature([...MASTER_OP_KEY_INDEX_LIST], [createDummyZkSignature(n), createDummyCosignSignature()])`,
  whose bytes equal `createDummyMasterOpSignature(n)`. `n` is 1 for the
  initial master key and 3 for the operational one.
- **Passkey tx key**: build it with `buildPasskeyTxKey`. `TxKeyHelper` encodes
  a new key with `requireUV = true` by default and always re-encodes existing
  keys with `requireUV = true`, so its bytes differ from the passkey entry of
  the operational master key (`requireUV = false`).

### Added

- **Builders** — `buildInitialMasterKey({ contracts, zk, cosigner })`,
  `buildOperationalMasterKey({ contracts, zk, cosigner, passkey })`,
  `buildPasskeyTxKey({ contracts, passkey })` and
  `encodePasskeyKeyInitData(passkey)`. They validate every input (non-zero
  well-formed addresses, numbers below the BN254 scalar field,
  `hAudList ≠ 0`, the anchor length of the layout) and throw
  `AaOperationError` rather than encode a key that cannot sign. Numbers are
  `bigint`, `0x` hex or decimal strings; JS numbers are rejected. A passkey is
  given as a COSE public key or as `x` / `y`, and with `rpId`, `rpIdHash` or
  both (then `rpIdHash` must equal `sha256(rpId)`); both key forms encode to
  the same bytes. An `rpId` containing `/` or `:` (an origin) is rejected, and
  `requireUV` may be passed only as `false` — so the passkey records of the
  known-answer vectors can be passed in unchanged. The SDK does not compute `hAudList` or
  the anchor. Types: `UintInput`, `ZkKeyInput`, `PasskeyKeyInput`,
  `InitialMasterKeyContracts`, `OperationalMasterKeyContracts`,
  `InitialMasterKeyParams`, `OperationalMasterKeyParams`, `PasskeyTxKeyParams`.
- **Strict parsers** — `decodeKeySet` (no shape check), `parseInitialMasterKey`,
  `parseOperationalMasterKey`, `parsePasskeyTxKey`. Each rejects a layout
  mismatch and any input the builder would not reproduce byte for byte. Types:
  `DecodedKeySet`, `ParsedZkKey`, `ParsedCosignerKey`, `ParsedPasskeyKey`,
  `ParsedInitialMasterKey`, `ParsedOperationalMasterKey`, `ParsedPasskeyTxKey`.
- **Layout constants** — `MASTER_KEY_INDEX` (`{ zk: 0, cosigner: 1, passkey: 2 }`),
  `INITIAL_MASTER_KEY`, `OPERATIONAL_MASTER_KEY`, `PASSKEY_TX_KEY`,
  `MASTER_OP_KEY_INDEX_LIST` (`[0, 1]`), `MASTER_OP_SIGNER_KEY_TYPES`
  (`[keyZkOAuthRS256, keyAddress]`), `MASTER_OP_SIGNATURE_LENGTH`
  (`{ singleProof: 1120, threeProofs: 1760 }`); types `MasterKeyShape`,
  `TxKeyShape`.
- **`AccountReader.readKeyState(address)`** — both key lists with thresholds,
  weights, key types and each key's logic-contract data. Through Multicall3 it
  takes two `eth_call`s; the second repeats the first one's reads and must
  match them byte for byte, so the details belong to the state the lists were
  read from. Without Multicall3 the first round is read again at the end. A
  value the read needs but did not get throws `AaFetchError`; it is never
  reported as absent. Types: `OnchainKeyState`, `OnchainKeySet`,
  `OnchainKeyEntry`, `OnchainZkKeyData`. Key ids and zk values are `bigint`,
  so `JSON.stringify` throws on an `OnchainKeyState` (and on `MasterKeyInfo`)
  — pass a replacer that converts `bigint`, e.g. to a decimal string.
- **`Result3.revertDataMissing`** — set on a per-call result whose error was
  classified as a revert but carried no revert data (`err.data` not a string);
  `returnData` is `"0x"` as before. The reader never reads such a result as a
  value or as the end of a key list. `BatchCallerOptions.isRevertError` now
  documents what a classifier must keep apart.
- **`classifyMasterKey(state, expected)`** and
  **`AccountReader.classifyMasterKey(address, expected)`** — `"undeployed"`,
  `"initial"`, `"operational"` or `"other"` (with `reasons`), given the
  expected contract addresses and cosigner. Types: `MasterKeyExpectation`,
  `MasterKeyKind`, `MasterKeyClassification`.
- **`reconstructOperationalMasterKey(state, params)`** and
  **`AccountReader.reconstructOperationalMasterKey(address, params)`** —
  rebuild a wallet's operational master key with a new passkey, taking
  `hAudList` and the anchor from chain. Refuses (`AaOperationError`,
  `INPUT_INVALID`) unless the state classifies as `"operational"`. Type:
  `ReconstructOperationalMasterKeyParams`.
- **Dummy signatures** — `createDummyCosignSignature()` (65 bytes) and
  `createDummyMasterOpSignature(proofCount: 1 | 3)` (the full cosigned
  signature, 1120 / 1760 bytes).
- **`ZkapBuilder.UPDATE_KEYS_CALL_GAS`** (`1_800_000n`).
- **Known-answer vectors** — `fixtures/master-key-cosign-vectors.json`, shipped
  in the package and exported as
  `@baerae/zkap-aa/fixtures/master-key-cosign-vectors.json`: inputs, the
  encoded keys, the on-chain `getAnchor()` value and the signature lengths,
  produced by an encoder independent of this package.

### Changed

- `createDummyZkSignature(n)` is documented as the zk entry only; master key
  operations need the cosigned signature.
- The WebAuthn key encoding of `AccountKeyBuilder` and of the new builders goes
  through one encoder; `AccountKeyBuilder` output is byte-for-byte unchanged.
- The reader and `lib/master` read contracts only through the generated ABIs;
  an ESLint rule rejects hand-written ABI fragments there.

### Fixed

- **`getMasterKeyInfo` always returned an empty anchor.** It called
  `getData(uint256)` and `getAnchor(uint256)` on the verifier, while the
  contract's getters take `(purpose, account, keyId)`. Both calls reverted, the
  errors were swallowed, and the result reported `anchor: []`. The reader now
  uses the generated contract ABIs.
- The txKey reads no longer turn a failed slot read into the end of the list
  (see *Breaking*).

## [0.2.2] - 2026-09-09

Adds `AccountReader.getPasskeys` and re-implements txKey reads over Multicall3.

**Why:** `getTxKeyList` walked the slots one at a time — `txKeyList(i)`,
`keyType()`, `getKeyData()` per slot, list end detected by a revert — so a
one-key wallet cost four round trips, and a payment that needs the slot index
twice paid eight. Worse, its `catch { break }` could not tell "out of bounds"
from "the node did not answer": a dead RPC came back as `[]`, and apps
concluded that this device's passkey was not registered when the node was
simply unreachable (observed on mainnet by a payments consumer). Two consumers
had independently re-implemented a Multicall3 reader and a COSE encoder to get
around both. This release moves that work into the SDK and adds the
classification hosts actually want — is *my service's* passkey registered, is
it *this device's*, are *other services'* passkeys on the wallet too.

> **Shipped as a patch, deliberately.** `getTxKeyList` and `findTxKeysByRpId`
> now throw `AaFetchError` when the node cannot be read, where they used to
> return `[]`. Semver would call that a minor on 0.x; releasing as 0.2.2 lets
> `^0.2.0` dependants pick the fix up without a coordinated pin bump, and every
> known consumer wants the throw — the silent `[]` is the bug. If you relied on
> `[]`-on-failure, catch `AaFetchError` (`code === AaFetchErrorCode.TRANSPORT`).

### Added

- **`AccountReader.getPasskeys(address, options?)`** — WebAuthn txKeys, decoded
  and classified. `options.service = { rpId, origins }` identifies your
  service; a key is yours only when its rpIdHash is `sha256(rpId)` **and** its
  originHash is `keccak256(origin)` for one of `origins` (an array, because the
  same app registers under a different origin per platform).
  `options.credentialId` marks this device's key (`mine`); `knownRpIds` /
  `knownOrigins` label foreign keys. The result carries `myService`,
  `sameRpIdOtherOrigin`, `otherServices`, `mine`, plus `deployed`,
  `truncated` (more slots than the window), `unreadable` (WebAuthn slots whose
  key data failed to decode) and `readVia` — each a reason not to read an
  empty list as "not registered". Every key exposes its public key as
  normalized `{ x, y }`, COSE (ES256) bytes and a JWK. Types:
  `GetPasskeysOptions`, `PasskeyServiceIdentity`, `PasskeysResult`,
  `PasskeyKey`, `PasskeyPublicKey`, `NormalizedPasskeyOptions`; the pure
  classifier is exported as `buildPasskeysResult` / `normalizePasskeyOptions`.
- **`AccountReader.readTxKeySlots(address)`** — the low-level read:
  `{ deployed, keys, truncated, readVia }`. `deployed` comes from the same
  round trip (a call to an address without code returns empty data), so
  `call`-mode users do not need `eth_getCode`.
- **Transport injection.** The constructor takes exactly one of
  `{ rpcUrl, chainId? }` (unchanged), `{ provider: ethers.Provider }` or
  `{ call: EthCall }` — a bare `eth_call` function, for proxies and relays. A
  `call` must throw on any error; `"0x"` means "no code at this address".
  Exported: `EthCall`, `ethCallFromProvider`, `MULTICALL3_ADDRESS`,
  `Multicall3ABI`, `BatchCallerOptions`. Options: `multicallAddress`
  (`string | false`), `maxTxKeys` (default 5), `isRevertError`.
- **Public-key helpers**: `toCosePublicKey`, `toJwkPublicKey`, `rpIdHashOf`
  (sha256), `originHashOf` (keccak256), `normalizeBytes32`; types
  `P256Coordinates`, `EcP256Jwk`.
- Types `TxKeySlots`, `ReadVia`, `AccountReaderConfig`, `AccountReaderOptions`.

### Changed

- `getTxKeyList` / `findTxKeysByRpId` read through Multicall3 — two `eth_call`s
  for any number of keys — and fall back to parallel per-slot calls on chains
  without it (absence is confirmed with `eth_getCode` in provider modes; a
  transport that answers `0x` for a Multicall3 that exists is rejected as
  `RESPONSE_SHAPE`). They validate the address (`AaOperationError`
  `INPUT_INVALID_ADDRESS`) and throw `AaFetchError` on transport failure
  (`TRANSPORT`) or undecodable data (`RESPONSE_SHAPE`).
- `getMasterKeyInfo` runs over the same injected transport.
- `isDeployed` / `getBalance` throw `AaOperationError`
  (`CONFIG_REQUIRED_FIELD_MISSING`) in `call` mode — read `deployed` from
  `readTxKeySlots()` instead.
- `TxKeyInfo`, `KeyType`, `WebAuthnKeyData`, `MasterKeyInfo` now live in
  `lib/reader/types.ts`; the old import path re-exports them.

### Fixed

- `AccountWebAuthnKeyData.allowedOriginHash` was documented as SHA-256 of the
  origin. The contract stores `keccak256(origin)`; the JSDoc now says so and
  `originHashOf` computes it.

### Unchanged

- `getTxKeyList` still returns `[]` for an undeployed account.
- The `TxKeyInfo` shape and `keyId`/`index` semantics.
- `getMasterKeyInfo` still throws `AaFetchError` for an undeployed account.

## [0.2.1] - 2026-08-10

Removes `ZkOAuthSigner`, which called a proof server that does not exist.

**Why:** the signer POSTed a raw `id_token` to `${proofServerUrl}/proof2` and got
a proof back. No ZKAP-operated service implements `/proof2` — it is a leftover
from a v0.0.6-era prototype prover (2025-09), and no code in any ZKAP repository
constructs this class. It also contradicts the product decision that proof
generation is not offered as an external service: handing a server your own
`id_token` in exchange for a proof is exactly the client self-prove pattern the
ZKAP server contract forbids.

`ZkOidcSigner` is the supported zk signer and is unaffected. It takes a finished
proof and encodes it into the UserOperation signature — no network, no
`id_token`. It is now documented in the README, which previously covered only the
removed signer.

### BREAKING CHANGES

> **Shipped as a patch, deliberately.** These are breaking changes and semver
> would call for a minor bump on 0.x. 0.2.0 went out on 2026-08-04 and the
> removed surface is dead on arrival — `ZkOAuthSigner` targets an endpoint no
> ZKAP service has ever served, and no known consumer imports it or the types
> that went with it. Releasing as 0.2.1 lets `^0.2.0` dependants pick the fix up
> without a coordinated pin bump. If you pinned `^0.2.0` **and** used any symbol
> below, pin `0.2.0` explicitly and migrate as described.

- **`ZkOAuthSigner` removed.** No replacement with the same shape: the SDK does
  not fetch proofs.
  - **Migration**: produce the proof in your own backend, then
    `new ZkOidcSigner()` + `setProofData({ sharedInputs, jwtExpList,
    partialRhsList, proofs })` + `signUserOpHash(userOpHash)`. See the README
    "ZkOidcSigner" section. Note `signUserOpHash` enforces
    `sharedInputs[3] === userOpHash mod SNARK_SCALAR_FIELD`, so the proof must be
    generated for the exact UserOperation being signed.
- **`JwkKey` and `JwtHeader` types removed** (`lib/types/jwk.ts`, re-exported
  from the package root). `ZkOAuthSigner` was their only consumer — they
  described the JWKS documents it fetched.
  - **Migration**: declare the shapes you need locally, or take them from a JOSE
    library. They were plain structural interfaces with no SDK behaviour attached.
- **`FetchService` members `"proof_server"` and `"jwks"` removed.** Both were
  produced only by `ZkOAuthSigner`; the SDK no longer talks to either service.
  - **Migration**: only affects code that narrows on `err.service`. The remaining
    members are `"bundler"`, `"paymaster"`, `"swap_aggregator"` and `"rpc"`.

### Unchanged

- `AccountKeyZkOAuthRS256VerifierABI` and `PoseidonMerkleTreeDirectoryABI` keep
  shipping. They are generated contract ABIs, still needed to register a zk key
  (`AccountKeyBuilder`), and are not tied to the removed signer.
- `AaOperationErrorCode.SIGNER_PROOF_INVALID` stays — `ZkOidcSigner` raises it.

## [0.2.0] - 2026-08-04

Removes the SDK's dependencies on ZKAP Server's chain-config and bundler REST
endpoints, and repairs the ESM build.

**Why now:** the ZKAP web3 server is removing `rpcUrl` and `explorerUrl` from its
public chain-config surface (`GET /api/v1/chains*` and the GCS static JSON),
because that surface is unauthenticated and therefore cannot carry a keyed RPC
endpoint. Every SDK path that consumed it was already dead — two of the three
endpoints do not exist server-side at all — so this release removes the latent
trap rather than reacting to a live break.

### BREAKING CHANGES

- **`ChainRegistry` and type `ChainConfig` removed.** The class fetched chain
  config from `GET /api/v1/chains` and `/api/v1/chains/:id` and threw when the
  response had no `rpcUrl`. No consumer used it — every product independently
  reimplemented chain config instead.
  - **Migration**: supply chain configuration yourself. `AccountReader({ rpcUrl })`
    and `ZkapBuilder({ enUrl })` already take the RPC URL directly, and contract
    addresses keep coming from your own config service. There is **no replacement
    type** for `ChainConfig` — model your own. Note that `ChainConfig.contracts`
    carried the key-logic addresses (`zkOAuthVerifier1of1` / `zkOAuthVerifier3of3`);
    those are the `logicContract` values `AccountKeyBuilder` needs, so keep sourcing
    them.
- **`WalletHelper` and type `WalletHelperConfig` removed.** It required a
  `ChainRegistry`, and no consumer used it.
  - **Migration** (sends): `ZkapBuilder` + `BundlerClient` + `Erc4337BundlerProvider`.
    See the rewritten Quick Start in the README.
  - **Migration** (`computeSalt`): use the already-exported `computeSalt` — the
    static method only delegated to it, so this is 1:1.
  - **Migration** (`deriveAddress`): `ZkapCreator.deriveZkapAddress()`. Note this
    method could not have worked: it called a `getAddress(uint256)` selector
    (`0xb93f9b0a`) that `ZkapAccountFactory` does not implement — absent from both
    the ABI and the `deployedBytecode` of the compiled factory artifact this SDK
    ships, and never present in the repository's history. The factory exposes
    `calcAccountAddress(uint256,bytes,bytes)` (`0xfc8737d2`) instead. A ZKAP
    counterfactual address is CREATE2 over init code embedding `encodedMasterKey`
    and `encodedTxKey` — inputs `deriveAddress` never received. Its only test
    coverage mocked `ethers.Contract` outright.
  - **Migration** (reads): the `AccountReader` methods share the names but are
    **not drop-in**. Drop the per-call `chainId` argument and pass it to the
    constructor instead — `new AccountReader({ rpcUrl, chainId })`, which also sets
    ethers' `staticNetwork` and skips the `eth_chainId` probe. `isDeployed`,
    `getBalance` and `getTxKeyList` become single-argument;
    `findTxKeysByRpId(address, chainId, rpIdHash)` becomes
    `findTxKeysByRpId(address, rpIdHash)`, so its second argument changes meaning.
- **`ZkapBundlerProvider` removed.** It called `/api/v1/bundler/submit-direct` and
  `/api/v1/bundler/status/:hash`; ZKAP Server has no bundler controller, so both
  404'd.
  - **Migration**: `Erc4337BundlerProvider({ rpcUrl: <bundler RPC endpoint> })`.
    Note `rpcUrl` here is the **bundler** endpoint, not a JSON-RPC node.
- **`FetchService` union member `"chain_registry"` removed**, since
  `ChainRegistry` was its only producer.
  - **Migration**: only affects code that narrows on `err.service`. The four now
    unused `operation` strings (`get_chain_config`, `get_supported_chains`,
    `parse_chain_config`, `derive_address`) are not a breaking concern —
    `operation` is documented as a free-form string, not a closed catalog.
- **The Hardhat artifact `.json` files no longer ship in `dist`**, and `dist/esm`
  is now genuinely ESM (see Fixed). Every `*ABI` export keeps its exact name and
  type. Only code deep-importing `dist/**/types/abi/*.json` is affected; the
  package's `exports` map has only ever exposed `"."`.

### Fixed

- **`dist/esm/index.js` was unloadable in native Node.** Two defects: no
  `{"type":"module"}` marker for `dist/esm` (so Node classified the output as
  CommonJS and only newer versions rescued it via module-syntax detection), and
  bare `.json` specifiers, which native ESM rejects without an import attribute.
  The build now emits `dist/esm/package.json` and generates ABI modules
  (`scripts/gen-abi.mjs` → `lib/types/abi/generated.ts`) so no runtime JSON
  import remains. `engines.node` is unchanged.
  - Side effect: ~820 KB of unused contract bytecode and metadata no longer ships.
    `dist/lib` 1.5M → 1.1M, `dist/esm` 1.3M → 908K.
- **README documented a receipt field that does not exist.** `UserOpReceipt` is
  flat — the transaction hash is `receipt.txHash`, not
  `result.receipt.transactionHash`. Same bug in `examples/basic-userop`.
- **README nested `poseidonMerkleTreeDirectory` under `contracts`** in the
  `ZkOAuthSigner` sample. `ChainConfig` declared it at the top level, so the
  sample would not have compiled.
- **README documented the ZKAP bundler default as `https://bundler.zkap.app`**
  while the code used `https://api.zkap.app`. Moot with the provider removed.

### Removed

- Dead internal test helpers (`lib/__tests__/helpers/{mocks,fixtures}.ts`) — zero
  inbound references, excluded from both test discovery and coverage, never
  shipped. No consumer impact.

### Changed

- README rewritten around the API consumers actually use: a caller-supplied
  `CHAIN` config object, `ZkapBuilder` + `BundlerClient` +
  `Erc4337BundlerProvider` for sends, `ZkapCreator` for address derivation, and
  `AccountReader` for reads. `examples/basic-userop` rewritten to match, with its
  `chains` command replaced by `info`.
- `exports` conditions reordered so `types` resolves first. Hygiene only —
  TypeScript already fell through a matched-but-failing `import` condition.
  `dist/esm` intentionally ships no `.d.ts`; types always resolve from the CJS
  build.
- CI: the release workflow now verifies `package.json`'s version matches the
  release version before publishing, always builds (previously skippable), and
  asserts both entrypoints actually load. PR CI additionally typechecks test
  files and verifies the generated ABI module is in sync.

## [0.1.10] - 2026-08-03

### Added

- `calcAltoRequiredPvg()` / `calibrateBundlerPvg()` (`lib/utils/bundlerPvg.ts`) and
  `BaseAccountBuilder.applyBundlerPreVerificationGas()`: compute the bundler's actual
  `preVerificationGas` floor instead of guessing at it. The calculation is a port of
  Pimlico alto's `calcExecutionPvgComponent`, which is exactly what
  `eth_sendUserOperation` compares against; `calibrateBundlerPvg` adds a margin
  (default `x1.10 + 15,000`, the same 110% alto's own estimator returns, plus a flat
  cushion for overhead drift).

  **Why it matters:** EntryPoint charges `preVerificationGas` in FULL — `preOpGas` is
  `measuredValidationGas + preVerificationGas` — so anything declared above the floor is
  paid and never refunded, while anything below it is rejected at submission. The common
  "multiply the SDK estimate by 4" workaround costs ~200k gas per op on ZK-signed ops.
  Measured on Sepolia (EntryPoint v0.8): the floor for a wallet-deploy op is 76,673 gas
  against 295,232 declared under the x4 policy.

  Verified against the live endpoint, not just unit-tested: for five op shapes on chains
  1 and 11155111, `eth_estimateUserOperationGas` returned exactly `port x 1.10`. Re-run
  `scripts/check-pvg-floor.mjs` after an alto release or a bundler-vendor change.

  ⚠️ **alto-specific, execution component only.** Chains where alto adds an L2
  data-availability component (`op-stack`, `arbitrum`, `mantle`, `etherlink`, `citrea`,
  `monad`) need that part supplied via `extraComponent`, or a conservative multiplier
  instead. Verified `chainType=default` (component 0): Ethereum mainnet, Sepolia.
  ⚠️ The op must be complete before calling: the signature must already have the REAL
  signature's byte length (that is what dummy signatures are for), and `callGasLimit`
  must be final. Call it after `autoFillUserOp()` and before any paymaster handoff or
  `getUserOpHash()`.

- `ZkapBuilder.ZK_OAUTH_RS256_SINGLE_PROOF_VALIDATION_GAS` (400,000): zk-OAuth
  validation budget for a single-proof (1-of-1) signature, selected automatically from
  the proof count in the signature already set. Undecodable or absent signatures keep
  using the conservative 3-of-6 constant.

### Changed

- `ZkapBuilder.ZK_OAUTH_RS256_KEY_VALIDATION_GAS` lowered from 1,000,000 to 900,000.
  Sepolia-measured `validateUserOp` for shuffled 3-of-6 key updates is 753,719–753,790
  gas across six ops; with `autoFillUserOp`'s x1.2 buffer the resulting
  `verificationGasLimit` drops from 1,230,000 to 1,110,000 (~1.43x measured). Wallet
  deployments drop much further — their validation is 1-of-1 (250,215–278,797 measured;
  the 3-of-6 verification happens in `updateKeys` EXECUTION, not validation), so with the
  new single-proof constant a deploy's `verificationGasLimit` goes from 1,919,821 to
  ~1,199,821. Fees are unchanged (unused verification gas is never charged by EntryPoint
  v0.7/v0.8); what shrinks is the required prefund locked per op, which is what gates a
  user-paid wallet on having "enough" balance.

- `updateKeys` (wallet-creation `callGasLimit`, used when the wallet is not yet deployed
  so on-chain estimation is impossible) lowered from 2,000,000 to 1,300,000 (+25,000
  buffer = 1,325,000). Sepolia-measured execution is 867,516 gas, stable across traced
  deploys, with a ~927,500 worst case derived from the callData-length spread of 20
  deploys — the new value keeps ~1.4x headroom.

  **Why it matters:** EntryPoint v0.7/v0.8 charge a 10% penalty on UNUSED
  `callGasLimit` above a 40,000 threshold, so the old value burned ~115k gas per deploy.
  ⚠️ This is the one field whose under-declaration is not a free rejection: execution
  reverts ON-CHAIN and is still charged, leaving a wallet deployed with its keys
  un-updated. The constants are measurements of the CURRENT contract deployment —
  re-measure after a ZkapAccount/verifier redeploy or a circuit change.

## [0.1.9] - 2026-07-28

### Changed

- `ZkapBuilder.WEB_AUTHN_KEY_VALIDATION_GAS` lowered from 470,000 to 150,000. The old value was
  measured on the pure-Solidity P-256 verification path before the P256VERIFY precompile
  (EIP-7951); mainnet-measured validation via the precompile is now ~97k gas. WebAuthn ops'
  `verificationGasLimit` drops from 594,000 to 210,000. Fees are unchanged (unused verification
  gas is never charged by EntryPoint v0.7/v0.8); the required prefund locked per op shrinks by
  ~384k gas and app-side fee previews (limit-sum based) become accurate. ⚠️ Chains without the
  P256VERIFY precompile fall back to the pure-Solidity path and will revert with this limit —
  verify precompile support before using WebAuthn ops on non-mainnet/Sepolia chains.
- Release CI: `npm` pinned to 11 in the publish workflow — `npm@latest` (12) requires Node ≥ 22
  and EBADENGINEs on the Node 20 runner (broke the v0.1.8 tag publish on first run).

### Removed

- `withTokenPayment` helper and `AaOperationErrorCode.PAYMASTER_REWRITE_MISMATCH` (revert of the
  unshipped byte-level paymaster rewrite-verification path; `PaymasterService` trimmed
  accordingly). No known consumers.

## [0.1.8] - 2026-07-28

Salt-only release, cut from `v0.1.7` (excludes everything above).

### Added

- `computeSalt(aud, sub, walletIndex?)` — optional third argument derives additional wallets
  from the same social account. `undefined`/`0` keep the historical 2-arg salt byte-for-byte;
  `1..255` append `String(walletIndex)` as a third ABI string. ABI slot 3 is reserved for the
  walletIndex decimal string; future derivation parameters must use slot 4+. Out-of-range or
  non-integer values (including `null`) throw. Canonical salt implementation — mirrored test
  vectors live in embedded-zkap and zkap-web3-server.
- `MAX_WALLET_INDEX` (= 255) export.
- `WalletHelper.computeSalt(aud, sub, walletIndex?)` and
  `WalletHelper.deriveAddress({ aud, sub, chainId, walletIndex? })`.

## [0.1.5] - 2026-04-21

### Added
- **`rpcEstimateGasCap` constructor option** on `ZkapBuilder` / `ZkapCreator` (via `ZkapAccountInfo` / `ZkapCreatorInfo`). Bounds `gasLimit` in internal `eth_estimateGas` calls with a default of 15M. Fixes Base Sepolia public RPCs rejecting wallet deploy with `"intrinsic gas too high"`. Set to `0n` to disable injection and fall back to node default behavior (escape hatch).
- **`BaseAccountBuilder` constructor 4th positional arg `rpcEstimateGasCap?: bigint`** — propagated from the subclasses above.

### Fixed
- `autoFillUserOp()` no longer fails on Base Sepolia (chainId 84532) public RPC endpoints (sepolia.base.org, onfinality, drpc, Tenderly gateway) when estimating gas for `createAccount` or `execute`.

## [0.1.4] - 2026-04-09

### Added
- **`estimateUserOpGas()`** — gas estimation via `eth_estimateUserOperationGas` on `Erc4337BundlerProvider`
- **`PimlicoGasEstimate` type** — typed response for gas estimation (preVerificationGas, verificationGasLimit, callGasLimit, paymaster gas fields)
- **`normalizeHex()` helper** — pads odd-length hex strings from bundler responses to even length for ethers.js compatibility

## [0.1.3] - 2026-04-08

### Added
- **Pimlico bundler support** — `Erc4337BundlerProvider` now accepts `usePimlicoFormat: true` to convert packed UserOperations to Pimlico v0.7/v0.8 JSON-RPC format
- **`PimlicoUserOperation` type** — unpacked format with separate `factory`/`factoryData` fields instead of `initCode`
- **`toPimlicoFormat()` utility** — converts `PackedUserOperation` to Pimlico format with minimal hex encoding (JSON-RPC convention)
- **`Erc4337BundlerProviderConfig` type** — typed configuration for `Erc4337BundlerProvider`
- Input validation in `toPimlicoFormat()`: rejects malformed `initCode` (truncated address) and `paymasterAndData` (missing gas fields)

### Changed
- Package renamed from `@baerae/zkap` to `@baerae/zkap-aa`
- `ethers` moved from dependencies to peerDependencies (`^6.0.0`)
- Fixed GitHub repository URLs in package.json

## [0.1.0] - 2026-03-31

First public open-source release on [npmjs.com](https://www.npmjs.com/package/@baerae/zkap-aa).

### BREAKING CHANGES

- **ZkPasskeySigner renamed to ZkOAuthSigner** — reflects actual functionality (ZK proofs of OAuth JWTs, not WebAuthn)
  - **Migration**: Replace all `ZkPasskeySigner` imports and usages with `ZkOAuthSigner`
  - `clearJwksCache` is no longer exported; it is internal only

- **WalletHelperConfig**: `apiUrl` field removed (was dead code)
  - **Migration**: Configure the API URL on `ChainRegistry` directly: `new ChainRegistry({ apiUrl: '...' })`

- **IUserOpSigner**: `keyTypes` property is now optional (`keyTypes?: number[]`)
  - **Migration**: If your code reads `signer.keyTypes`, add a fallback: `signer.keyTypes ?? []`

- **BaseAccountBuilder**: Constructor now rejects `chainId <= 0`
  - **Migration**: Use a valid EVM chain ID (e.g., `1`, `11155111`)

- **OneInchAggregator**: `allowance` field type changed from `number | null` to `string | null`
  - **Migration**: Parse with `BigInt(allowance)` instead of numeric operations

### Added

- **ESM build** — dual CJS + ESM output (`dist/lib/` and `dist/esm/`). ESM is the recommended target for bundlers; CJS for direct Node.js use.
- **`package.json` exports map** — `import` resolves to `dist/esm/index.js`, `require` to `dist/lib/index.js`
- **`ChainRegistry`** — fetches chain config (RPC URL, entry point, factory, bundler, contract addresses) from the ZKAP API with 5-minute cache
- **`WalletHelper`** — high-level interface: `deriveAddress`, `sendTransaction`, `sendBatchTransaction`

### Changed

- Package published to `https://registry.npmjs.org/` (was private GCP Artifact Registry)
- **`strictNullChecks: true`** enabled — zero TypeScript errors
- **PaymasterService**: HTTPS enforcement — HTTP rejected except for `localhost` / `127.0.0.1`
- **ZkOAuthSigner**: `proofServerUrl` HTTPS enforcement — same localhost exception applies

### Refactored (non-breaking)

- **ZkOAuthSigner** (formerly ZkPasskeySigner): `getSignatures()` slot branching replaced with generic pad-to-3 loop (behavior unchanged)
- **ZkOAuthSigner**: `BN254_FR` constant imported from `utils/crypto` instead of re-declared inline
- **ZkOidcSigner**: `validateBN254Field()` helper extracted; `sharedInputs` range checks unified
- All source file comments translated to English

## [0.0.25] - 2026-02-06

### BREAKING CHANGES

- **ZkOidcSigner**: Complete API redesign to match `AccountKeyZkOAuthRS256Verifier.sol` contract's new signature format
- Removed `setProofAndPublicInput(proof, publicInputs)` method
- Added `setProofData({ sharedInputs, partialRhsList, proofs })` method
- Changed signature encoding format from `["uint256[8]", "uint256[8]"]` to `["uint256[7]", "uint256[]", "uint256[8][]"]`

### Changed

- **ZkOidcSigner**: Restructured internal fields
  - Removed: `proof: string[]`, `publicInputs: string[]`
  - Added: `sharedInputs: string[]`, `partialRhsList: string[]`, `proofs: string[][]`
- **Signature Format**: Updated to match contract's `abi.decode(sig, (uint256[7], uint256[], uint256[8][]))`
  - `sharedInputs`: 7-element array containing [hanchor, h_ctx, root, h_sign_userop, block_timestamp, lhs, h_aud_list]
  - `partialRhsList`: K-element array (K = number of proofs)
  - `proofs`: K × 8 array (K Groth16 proofs, each with 8 elements)

### Migration Guide

Users must update all `ZkOidcSigner` usage:

```typescript
// Before (0.0.24)
const signer = new ZkOidcSigner();
signer.setProofAndPublicInput(proof, publicInputs);
const signature = await signer.signUserOpHash();

// After (Unreleased)
const signer = new ZkOidcSigner();
signer.setProofData({
  sharedInputs: proofResult.sharedInputs,    // 7 elements
  partialRhsList: proofResult.partialRhsList, // K elements
  proofs: proofResult.proofs                  // K × 8 array
});
const signature = await signer.signUserOpHash();
```

### Technical Details

The new format aligns with the contract's validate function at `AccountKeyZkOAuthRS256Verifier.sol` (lines 108-112), which expects:
- `uint256[7] sharedInputs`: Common inputs shared across all K proofs
- `uint256[] partialRhsList`: K partial right-hand side values (one per proof)
- `uint256[8][] proofs`: K Groth16 proofs in BN254 scalar field

This change enables multi-proof ZK-OIDC authentication with proper separation of shared and per-proof inputs.

## [0.0.24] - 2026-02-05

### BREAKING CHANGES

- Added required `hAudList` parameter to `ZkOAuthRS256KeyData` type
- Updated ABI encoding to include `hAudList` as third parameter: `(n, k, hAudList, commitment[])`
- This change aligns SDK with smart contract `AccountKeyZkOAuthRS256Verifier.sol` requirements

### Changed

- **Type Definition**: Added `hAudList: string` field to `ZkOAuthRS256KeyData` in `lib/types/AccountKey.ts`
- **Encoding Functions**: Updated both `getEncodedZkOAuthRS256KeyInitData` and `setEncodedInitData` in `lib/builders/AccountKeyBuilder.ts` to encode 4 parameters instead of 3
- **ABI Format**: Changed from `["uint256", "uint256", "uint256[]"]` to `["uint256", "uint256", "uint256", "uint256[]"]`
- **Encoding Values**: Changed from `[n, k, commitment]` to `[n, k, hAudList, commitment]`

### Migration Guide

Users must update all `ZkOAuthRS256KeyData` objects to include the `hAudList` field:

```typescript
// Before (0.0.23)
const keyData: ZkOAuthRS256KeyData = {
  n: 121,
  k: 17,
  commitment: [...],
  poseidonMerkleTreeDirectory: "0x..."
};

// After (0.0.24)
const keyData: ZkOAuthRS256KeyData = {
  n: 121,
  k: 17,
  hAudList: "0x...", // NEW: Poseidon hash of audience list
  commitment: [...],
  poseidonMerkleTreeDirectory: "0x..."
};
```

### Technical Details

The `hAudList` parameter represents a Poseidon hash of the audience list in the ZK-OIDC verification context. It is encoded as `uint256` to match the Solidity contract's state variable type.

The contract expects the following decoding format:
```solidity
// encoded format: (n, k, hAudList, tag[])
(n, k, hAudList, anchor) = abi.decode(
    encoded,
    (uint256, uint256, uint256, uint256[])
);
```

## [0.0.23] - Previous release

See git history for changes prior to 0.0.24.

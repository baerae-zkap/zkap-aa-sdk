# @baerae/zkap-aa

[![npm version](https://img.shields.io/npm/v/@baerae/zkap-aa)](https://www.npmjs.com/package/@baerae/zkap-aa)
[![CI](https://github.com/baerae-zkap/zkap-aa-sdk/actions/workflows/dev-pr-ci.yml/badge.svg)](https://github.com/baerae-zkap/zkap-aa-sdk/actions)
[![License: ISC](https://img.shields.io/badge/License-ISC-blue.svg)](LICENSE)

TypeScript SDK for [ZKAP](https://zkap.app) smart wallets — ERC-4337 account abstraction with WebAuthn (Passkey) and ZK-OIDC (Google / Kakao) signing.

## Features

- **Passkey signing** — WebAuthn / FIDO2 credentials, no seed phrases
- **ZK-OIDC signing** — sign with Google or Kakao identity, privacy-preserving via ZK proofs
- **EOA signing** — standard private key / `ethers.Wallet` integration
- **Gas sponsorship** — verifying and ERC-20 paymaster support
- **Batch transactions** — multiple calls in a single UserOperation
- **Account message signatures** — ERC-1271 digest, cosigned signature checks, ERC-6492 wrapping and verification for undeployed wallets
- **EIP-4361 (Sign-In with Ethereum)** — strict message parser and policy check
- **Dual build** — CommonJS and ESM, works in Node.js and bundlers

## Installation

```bash
npm install @baerae/zkap-aa
```

`ethers` is a peer dependency — install it alongside:

```bash
npm install ethers
```

Requires Node.js >= 18.

## Quick Start

> **Prerequisites:** ZKAP wallets are ERC-4337 smart contract wallets, so before sending UserOps you need three things the SDK does not discover for you:
> - **Chain config** — an RPC URL, a bundler RPC URL, the EntryPoint address, and (only when deriving or deploying a wallet) the ZkapAccountFactory and key-logic addresses. Keep these in your own config table; see step 1.
> - **A wallet address** — an already-deployed wallet, or a counterfactual address derived with `ZkapCreator` (step 3).
> - **A signer** whose key type matches a key registered on that wallet.
>
> The first UserOp sent from a counterfactual address deploys the wallet on-chain via `initCode` — that is what `ZkapCreator` sets up.

### 1. Configure your chain

The SDK never fetches configuration — you pass addresses and endpoints in. Keep one entry per chain in your app; every sample below reads from this `CHAIN` object.

```typescript
const CHAIN = {
  chainId: 11155111,                     // Ethereum Sepolia
  rpcUrl: process.env.RPC_URL!,           // JSON-RPC node — gas estimation, nonce reads
  bundlerUrl: process.env.BUNDLER_URL!,   // ERC-4337 bundler RPC (Pimlico, Alchemy, alto, ...)
  entryPoint: '0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108', // EntryPoint v0.8

  // Only needed by the features that use them:
  zkapFactory: process.env.ZKAP_FACTORY!,               // deriving / deploying a wallet
  addressKeyLogic: process.env.ADDRESS_KEY_LOGIC!,      // building an EOA master key
  poseidonMerkleTreeDirectory: process.env.MERKLE_DIR!, // AccountKeyBuilder (zk key)
};
```

> `rpcUrl` and `bundlerUrl` are **different endpoints**. `Erc4337BundlerProvider` takes the bundler one.

This is the subset the samples below use. A production integration also needs a logic-contract address per key type it registers — `addressKeyLogic` for EOA keys, and the zkOAuth verifier or WebAuthn implementation address for those key types.

### 2. Send a transaction (EOA signer)

`ZkapBuilder` builds and signs the UserOperation; `BundlerClient` submits it and waits for the receipt.

```typescript
import {
  ZkapBuilder,
  BundlerClient,
  Erc4337BundlerProvider,
  AddressKeySigner,
} from '@baerae/zkap-aa';

const WALLET_ADDRESS = '0xYourZkapWalletAddress';
const signer = new AddressKeySigner([process.env.PRIVATE_KEY!]);

const builder = new ZkapBuilder({
  chainId: CHAIN.chainId,
  entryPoint: CHAIN.entryPoint,
  enUrl: CHAIN.rpcUrl,
});

builder
  .setSender(WALLET_ADDRESS)
  .setExecuteCallData(
    '0xRecipientAddress',
    '1000000000000000', // 0.001 ETH in wei
    '0x',               // calldata — '0x' for a plain transfer
    signer.keyTypes,    // which on-chain key verifies this op
  );

await builder.autoFillUserOp(); // nonce, gas limits and fee fields, from CHAIN.rpcUrl

// Trim preVerificationGas to what the bundler actually requires. Must run before
// getUserOpHash() — see "preVerificationGas calibration" below.
builder.applyBundlerPreVerificationGas();

const userOpHash = builder.getUserOpHash();
const signatures = await signer.signUserOpHash(userOpHash);
builder.setSignature(signer.keyTypes.map((_, i) => i), signatures);

const bundlerClient = new BundlerClient(
  new Erc4337BundlerProvider({
    rpcUrl: CHAIN.bundlerUrl,  // the BUNDLER endpoint, not CHAIN.rpcUrl
    usePimlicoFormat: true,    // Pimlico / alto want the unpacked factory+factoryData shape
  }),
);

const submittedHash = await bundlerClient.submitUserOp(
  builder.getPackedUserOp(),
  CHAIN.entryPoint,
);
console.log('Submitted:', submittedHash);

const receipt = await bundlerClient.waitForReceipt(submittedHash);
console.log('Confirmed in tx:', receipt.txHash, '— success:', receipt.success);
```

`waitForReceipt` returns a flat `UserOpReceipt` (`txHash`, `blockNumber`, `success`, `actualGasCost`, `actualGasUsed`, plus `revertReason` / `contractError` on an execution revert).

### 3. Derive a counterfactual wallet address

A ZKAP address is `CREATE2(salt, encodedMasterKey, encodedTxKey)` — it depends on the key material the wallet will be **deployed** with, not on the identity alone. All three inputs count: the same salt and master key with a different `encodedTxKey` give a different address. Derive it from exactly the inputs you will deploy with, or you will fund an address the deploy never targets.

```typescript
import { computeSalt, ZkapCreator, AccountKeyBuilder, PrimitiveAccountKeyTypes } from '@baerae/zkap-aa';
import { ethers } from 'ethers';

// keccak256(abi.encode(aud, sub)). Pass a walletIndex of 1-255 to derive additional
// independent wallets for the same identity; 0 and omitted both mean the default wallet.
const salt = computeSalt(aud, sub);

// For a wallet controlled by an EOA:
const encodedMasterKey = new AccountKeyBuilder(1, [
  {
    keyType: PrimitiveAccountKeyTypes.keyAddress,
    logicContract: CHAIN.addressKeyLogic, // on-chain verifier for keyAddress
    weight: 1,
    keyData: { signerAddress: new ethers.Wallet(process.env.PRIVATE_KEY!).address },
  },
]).getEncodedKey();

const creator = new ZkapCreator({
  chainId: CHAIN.chainId,
  entryPoint: CHAIN.entryPoint,
  zkapFactory: CHAIN.zkapFactory,
  enUrl: CHAIN.rpcUrl,
  salt,
  encodedMasterKey,
  encodedTxKey: '0x', // no tx key at deploy; a different tx key here gives a different address
});

const address = await creator.deriveZkapAddress(); // factory.calcAccountAddress eth_call
```

`ZkapCreator` extends `ZkapBuilder`, and `deriveZkapAddress()` has already set both `initCode` and `sender` — so the same instance sends the wallet's first UserOp, and that op deploys it. Use `ZkapCreator` for the first op and plain `ZkapBuilder` after that.

A ZKAP wallet with a zk key is deployed with the **initial cosigned master key** instead — build it with `buildInitialMasterKey` and pass that as `encodedMasterKey`, with an `encodedTxKey` from `encodeInitialTxKey`. See [Cosigned master key](#cosigned-master-key) and [Initial tx key forms](#initial-tx-key-forms).

## Signers

### AddressKeySigner

Signs with one or more EOA private keys. Useful for testing or server-side flows.

```typescript
import { AddressKeySigner } from '@baerae/zkap-aa';

const signer = new AddressKeySigner([privateKey]);
```

### PasskeySigner

Signs with a WebAuthn credential. Provide a `verifyWithPasskey` callback that calls
`navigator.credentials.get` and returns the assertion response. The txKey slot the
signature goes into is not always 0 — read it with
`(await reader.getPasskeys(address, { credentialId })).mine?.index`
(see [Reading account state](#reading-account-state)).

```typescript
import { PasskeySigner } from '@baerae/zkap-aa';

const signer = new PasskeySigner(
  credentialId,
  async (credentialId, challenge) => {
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: Buffer.from(challenge, 'base64url'),
        allowCredentials: [{ type: 'public-key', id: Buffer.from(credentialId, 'base64url') }],
        userVerification: 'required',
      },
    }) as PublicKeyCredential;

    const response = assertion.response as AuthenticatorAssertionResponse;
    return {
      response: {
        signature: Buffer.from(response.signature).toString('base64url'),
        authenticatorData: Buffer.from(response.authenticatorData).toString('base64url'),
        clientDataJSON: Buffer.from(response.clientDataJSON).toString('base64url'),
      },
    };
  }
);
```

### ZkOidcSigner

Signs with a ZK proof of an OIDC id_token. The user's identity is never revealed
on-chain — the proof shows they hold a valid token without exposing it.

This signer performs **no network calls and never touches an id_token**. It takes
a finished proof and encodes it into the UserOperation signature. Producing that
proof — collecting the logins, fetching JWKS, running the circuit — is the job of
whatever backend you operate; the raw id_token must never reach the client.

```typescript
import { ZkOidcSigner } from '@baerae/zkap-aa';

const signer = new ZkOidcSigner();

signer.setProofData({
  // uint256[6]: hanchor, h_ctx, root, h_sign_userop, lhs, h_aud_list
  sharedInputs,
  // K entries each, one per proof
  jwtExpList,
  partialRhsList,
  // K x 16 words: each BLS12-381 Groth16 proof as the verifier takes it —
  // A.x, A.y, B.x.c0, B.x.c1, B.y.c0, B.y.c1, C.x, C.y, every coordinate as (hi, lo)
  proofs,
});

// signUserOpHash re-checks the binding itself:
//   sharedInputs[3] === userOpHash mod SNARK_SCALAR_FIELD
// so a proof cannot be replayed against a different UserOperation.
const signature = await signer.signUserOpHash(userOpHash);

// Drop the proof once used — it is single-use material.
signer.destroy();
```

`signUserOpHash` signs any 32-byte hash the proof is bound to — also the `digest` of an account message (see [Account message signatures](#account-message-signatures-erc-1271--erc-6492)). One signature does not serve both a UserOperation and a message: they sign different hashes.

Every value is a string: decimal digits, or `0x` and at most 64 hex digits. A
`bigint` or a number is rejected. `sharedInputs`, `jwtExpList` and
`partialRhsList` are range-checked against the BLS12-381 scalar field. Proof
words are uint256, and each (hi, lo) pair must be below the BLS12-381 base field
order. A malformed proof throws `AaOperationError` rather than producing an
unusable signature: `CRYPTO_FIELD_RANGE` for a well-formed public input or
coordinate at or above its field order, `SIGNER_PROOF_INVALID` for anything
else. The signer keeps its own copy of the values, so changing the arrays after
`setProofData` does not change what is signed.

## Batch transactions

`setExecuteBatchCallData` puts several calls into one UserOperation. Everything else — `autoFillUserOp`, PVG calibration, signing, submission — is identical to Quick Start step 2.

```typescript
builder
  .setSender(WALLET_ADDRESS)
  .setExecuteBatchCallData(
    [tokenAddress, recipient],  // to
    ['0', '1000000000000000'],  // value, in wei
    [approveCallData, '0x'],    // data
    signer.keyTypes,
  );
```

All three arrays must be the same length and in the same order — the calls execute sequentially, and a revert in any one reverts the whole UserOperation.

## preVerificationGas calibration

`autoFillUserOp()` leaves a conservative `preVerificationGas`. EntryPoint charges PVG in FULL — anything declared above the bundler's floor is paid and never refunded, and anything below it is rejected at submission — so `applyBundlerPreVerificationGas()` sets what the bundler actually requires plus a margin (default `x1.10 + 15,000`).

```typescript
await builder.autoFillUserOp();

// ORDER MATTERS:
//  1. after autoFillUserOp() — nonce / initCode / callData / signature must be final;
//  2. after the final callGasLimit — the EIP-7623 branch reads it;
//  3. BEFORE getUserOpHash() — preVerificationGas is part of the hash.
builder.applyBundlerPreVerificationGas();

const userOpHash = builder.getUserOpHash(); // safe to sign now
```

The signature present when you call it must already have the byte length of the REAL signature — that is what the dummy signature `autoFillUserOp()` installs is for. The bundler recomputes its floor from the bytes you submit, so a length that changes between calibration and submission invalidates the result.

> **Not compatible with a builder-configured paymaster.** When `paymaster` is set on `ZkapBuilder`, `autoFillUserOp()` performs the paymaster handoff itself and the paymaster signs a digest that includes `preVerificationGas`. Changing PVG afterwards invalidates that signature. Use a conservative multiplier on paymaster-sponsored ops instead.

Calibrated against Pimlico alto's **execution** component only. On chains where alto adds an L2 data-availability component (`op-stack`, `arbitrum`, `mantle`, `etherlink`, `citrea`, `monad`) supply it explicitly, or keep a conservative multiplier:

```typescript
builder.applyBundlerPreVerificationGas({ extraComponent: 40_000n });
```

Other options: `marginPercent` (default `110n`) and `marginAbsolute` (default `15000n`). The underlying functions are exported for direct use — `calcAltoRequiredPvg(userOp, opts)` and `calibrateBundlerPvg(userOp, opts)`.

## Gas Sponsorship (Paymaster)

Pass a `paymaster` config to `ZkapBuilder` to sponsor gas or accept ERC-20 payment:

```typescript
import { ZkapBuilder, PaymasterMode } from '@baerae/zkap-aa';

const builder = new ZkapBuilder({
  chainId: CHAIN.chainId,
  entryPoint: CHAIN.entryPoint,
  enUrl: CHAIN.rpcUrl,
  paymaster: {
    serverUrl: 'https://paymaster.example.com',
    paymasterAddress: '0xPaymasterContractAddress',
    chainId: CHAIN.chainId,
    mode: PaymasterMode.VERIFYING, // or PaymasterMode.ERC20
    // tokenAddress: '0x...'       // required for ERC20 mode
  },
});
```

`autoFillUserOp()` fetches and installs the paymaster signature itself when this config is present — do not call `applyBundlerPreVerificationGas()` on a sponsored op (see above).

## Reading account state

`AccountReader` reads a deployed ZkapAccount over plain JSON-RPC — no bundler, no server. Give it exactly one transport:

```typescript
import { AccountReader } from '@baerae/zkap-aa';

// 1. Let the reader build an ethers JsonRpcProvider.
//    chainId is optional but worth it — it sets staticNetwork and skips the eth_chainId probe.
const reader = new AccountReader({ rpcUrl: CHAIN.rpcUrl, chainId: CHAIN.chainId });

// 2. Reuse an ethers Provider you already have (BrowserProvider, a shared JsonRpcProvider, …).
const reader = new AccountReader({ provider });

// 3. Bring your own eth_call — a proxy, a relay, a rate-limited gateway.
const reader = new AccountReader({
  call: ({ to, data }) => proxy.ethCall({ to, data }), // must throw on any error — see below
});

await reader.isDeployed(WALLET_ADDRESS);   // false for a counterfactual address (forms 1 and 2 only)
await reader.getBalance(WALLET_ADDRESS);   // native balance in wei, as a string (forms 1 and 2 only)
```

`isDeployed()` and `getBalance()` need `eth_getCode` / `eth_getBalance`, so they work only with the first two forms; in `call` mode read `deployed` from `readTxKeySlots()` or `getPasskeys()` instead.

A `call` implementation **must throw** on a transport failure, HTTP error or JSON-RPC `error` — never resolve to `"0x"`. The reader treats `"0x"` as "a successful call to an address without code", which is how it detects an undeployed wallet and a chain without Multicall3; a transport that swallows errors into `"0x"` would make a dead node look like a missing wallet. `ethers.Provider.call` and any proxy that throws on a JSON-RPC `error` satisfy this.

### Passkeys registered as txKeys

```typescript
const result = await reader.getPasskeys(WALLET_ADDRESS, {
  service: {
    rpId: 'zkap.app',
    // The same app registers under a different origin per platform — list every one it signs from.
    origins: ['https://zkap.app', 'android:apk-key-hash:<base64url-sha256-of-signing-cert>'],
  },
  credentialId: localPasskeyId,  // base64url — the value you hand to PasskeySigner
  knownRpIds: ['pay.ifez.app'],  // optional: label other services' keys with their rpId
});

if (!result.deployed) { /* no wallet yet — not "no keys" */ }

result.mine?.index           // slot to pass to ZkapBuilder.setSignature([index], …)
result.myService             // rpId AND origin match
result.sameRpIdOtherOrigin   // same rpId, an origin you did not list (e.g. another platform of your app)
result.otherServices         // another service's passkeys
result.passkeys[0].publicKey // { x, y, cose, jwk } — hex coordinates, COSE (ES256) bytes, JWK
result.unreadable            // WebAuthn slots whose key data failed to decode — non-empty ⇒ don't conclude "not registered"
result.truncated             // more slots than the read window ⇒ don't conclude "no other keys"
result.readVia               // "multicall" | "direct" — "direct" on a chain that has Multicall3 means the transport misbehaved
```

- "My service" is strict: a key counts only when its `allowedRpIdHash` equals `sha256(rpId)` **and** its `allowedOriginHash` equals `keccak256(origin)` for one of `origins`. `origins` takes a string or an array.
- Any number of keys costs two `eth_call`s via Multicall3. On a chain without Multicall3 the reader confirms its absence with `eth_getCode` (provider modes) and falls back to one call per slot, in parallel; `readVia` tells you which path served the read.
- To rebuild the txKey list with `TxKeyHelper.buildReplaceTxKeyByRpId`, pass `result.txKeys` straight in and resolve origins from the classified keys — `(hash) => result.passkeys.find((k) => k.originHash === hash)?.origin`. The helper needs the plaintext origin of **every** WebAuthn key; a foreign key whose origin you do not know (neither in `service.origins` nor `knownOrigins`) cannot be re-encoded.

### Raw txKey slots

```typescript
import { rpIdHashOf } from '@baerae/zkap-aa';

await reader.readTxKeySlots(WALLET_ADDRESS);   // { deployed, keys, truncated, readVia }
await reader.getTxKeyList(WALLET_ADDRESS);     // keys only — [] for an undeployed account
await reader.getMasterKeyInfo(WALLET_ADDRESS); // { account, deployed, threshold, keys, truncated, readVia }
await reader.readKeyState(WALLET_ADDRESS);     // master and tx lists from one consistent state

// WebAuthn keys registered for one relying party
await reader.findTxKeysByRpId(WALLET_ADDRESS, rpIdHashOf('zkap.app'));
```

A key list ends at the first index whose getter **reverts without data** — what the account's public array getters answer past the end of the list — or reverts with `Panic(0x32)` (array index out of bounds). The two paths differ at a slot that holds the zero address: `readTxKeySlots` (and `getTxKeyList`, `getPasskeys`, `findTxKeysByRpId`) ends its list there, while `readKeyState` (and `getMasterKeyInfo`, `classifyMasterKey`) throws, because it reads every listed key's logic contract. Any other failed slot throws instead of ending the list: `AaFetchError` — `TRANSPORT` when the node cannot be reached, `RESPONSE_SHAPE` when it answers with undecodable data, with other revert data (`Error(string)`, another `Panic`), or with a failure that carries no revert data at all (a node error, such as a rate limit, on the per-call path). An empty array means the account has no keys, never that the RPC failed.

On a chain without Multicall3 the reader calls each getter on its own, and tells a revert from a node error through the error ethers throws: a revert carries its revert data in `err.data` (`"0x"` when there is none), a node error has `err.data === null`. That holds for a node that answers a data-less revert with `data: "0x"` (checked against a local anvil node); a node that omits the `data` field for such a revert looks like a node error here, and every key list read on this path then throws rather than returning a short list. Chains with Multicall3 are not affected. A custom `isRevertError` must keep that distinction — return `true` only for a contract revert and pass the revert data through as the error's `data` — or every list end reads as a failure (data dropped) or a node error reads as a list end (`data: "0x"` invented). Reverts are routine on this path: `readKeyState` asks each key's logic contract for the getters of every key type, and the ones that do not match its type revert.

On an **undeployed** account `getTxKeyList` returns `[]`, and `getMasterKeyInfo` resolves with `deployed: false`, `threshold: 0` and no keys. Check `deployed` (on `readTxKeySlots()`, `getMasterKeyInfo()` or `readKeyState()`) to tell "no keys" apart from "no wallet".

`getMasterKeyInfo` returns the same data as `readKeyState().master`: every master key as an `OnchainKeyEntry` — `logicContract`, `keyId`, `weight`, `keyType`, and the data its logic contract holds (`zk`, `signer` or `webauthn`, matching `keyType`). `zk.anchorWithHash` is the verifier's `getAnchor()` return: the registered anchor followed by one on-chain hash. Master keys are read over a window of 5, txKeys over `maxTxKeys`; `truncated: true` means the list continues past it.

### Public key formats

```typescript
import { toCosePublicKey, toJwkPublicKey, rpIdHashOf, originHashOf } from '@baerae/zkap-aa';

toCosePublicKey({ x, y });        // COSE_Key (ES256) hex — what a WebAuthn registration returns as credentialPublicKey
toJwkPublicKey({ x, y });         // { kty: 'EC', crv: 'P-256', x, y } with base64url coordinates
rpIdHashOf('zkap.app');           // sha256(rpId)      — what the chain stores as allowedRpIdHash
originHashOf('https://zkap.app'); // keccak256(origin) — what the chain stores as allowedOriginHash (keccak, not SHA-256)
```

## Cosigned master key

A ZKAP wallet's master key pairs the zk key with the service's cosigner key — an address key — so every master key operation (`updateKeys`, `updateMasterKey`, `updateTxKey`) carries two signatures. The SDK builds, parses and reads two fixed layouts:

| Layout | `[0]` zk key | `[1]` cosigner (address key) | `[2]` passkey | Threshold |
|---|---|---|---|---|
| Initial — installed at deployment (`INITIAL_MASTER_KEY`) | 1-of-1, weight 1 | weight 1 | — | 2 |
| Operational — installed by onboarding (`OPERATIONAL_MASTER_KEY`) | 3-of-6, weight 2 | weight 1 | weight 1, `requireUV = false` | 3 |

The initial key needs both signatures. The operational key is satisfied by zk + cosigner or zk + passkey. The positions are exported as `MASTER_KEY_INDEX` (`{ zk: 0, cosigner: 1, passkey: 2 }`).

### Building the keys

```typescript
import {
  buildInitialMasterKey,
  buildOperationalMasterKey,
  buildPasskeyTxKey,
  rpIdHashOf,
  type PasskeyKeyInput,
} from '@baerae/zkap-aa';

const contracts = {
  zkVerifier1of1: '0x…',      // zk verifier deployed for the 1-of-1 parameters
  zkVerifier3of6: '0x…',      // zk verifier deployed for the 3-of-6 parameters
  addressKeyLogic: '0x…',
  webAuthnLogic: '0x…',
  merkleTreeDirectory: '0x…',
};
const COSIGNER = '0x…';       // the service's cosigner address

// Computed by your backend — this package does not compute hAudList or the anchor.
const initialZk = { hAudList: '0x…', anchor: ['0x…'] };                       // 1 anchor element
const operationalZk = { hAudList: '0x…', anchor: ['0x…', '0x…', '0x…', '0x…'] }; // 4 anchor elements

// A passkey, in either form. Both encode to the same bytes.
const passkey: PasskeyKeyInput = {
  credentialPubkey: '0x…',              // COSE_Key bytes from the WebAuthn registration
  credentialId,                         // base64url, as the authenticator returned it
  origin: 'https://wallet.example.com',
  rpId: 'wallet.example.com',           // hashed here with SHA-256
};
const samePasskey: PasskeyKeyInput = {
  x: '0x…', y: '0x…',                   // 32-byte P-256 coordinates
  credentialId,
  origin: 'https://wallet.example.com',
  rpIdHash: rpIdHashOf('wallet.example.com'),
};

const initialMasterKey = buildInitialMasterKey({ contracts, zk: initialZk, cosigner: COSIGNER });
const operationalMasterKey = buildOperationalMasterKey({ contracts, zk: operationalZk, cosigner: COSIGNER, passkey });
const passkeyTxKey = buildPasskeyTxKey({ contracts, passkey });
```

Each builder takes only the contract addresses its layout uses; extra fields in `contracts` are ignored. Input rules — a violation throws `AaOperationError` instead of encoding a key that cannot sign:

- Addresses must be well-formed and non-zero.
- Numbers (`hAudList`, anchor elements) are a `bigint`, a `0x`-prefixed hex string or a decimal string of digits only. JS numbers and hex without `0x` are rejected. Each must be below the BLS12-381 scalar field size, and `hAudList` must be non-zero.
- The anchor has exactly 1 element for the initial key and 4 for the operational key.
- A passkey has exactly one public key form (`credentialPubkey`, or `x` and `y`) and `rpId`, `rpIdHash` or both — given both, `rpIdHash` must equal `sha256(rpId)`. `rpId` is a bare host name (`wallet.example.com`); a value with `/` or `:` — an origin — is rejected. `credentialId` and `origin` are non-empty. User verification is never required: `requireUV` is always encoded as `false`, and may be passed only as `false`.

`encodePasskeyKeyInitData(passkey)` returns the passkey's init data alone — the same bytes the operational key's `[2]` and the passkey tx key carry.

> **`TxKeyHelper` encodes passkeys differently.** It registers a new key with `requireUV = true` unless told otherwise, and always re-encodes existing keys with `requireUV = true` (the chain does not expose the flag). Its output therefore differs from `buildPasskeyTxKey` and from the passkey entry of the operational master key. Use `buildPasskeyTxKey` for the tx key that goes with the operational master key.

The strict parsers `parseInitialMasterKey`, `parseOperationalMasterKey` and `parsePasskeyTxKey` read a blob back and throw unless it has the layout's shape and the builder reproduces it byte for byte. They do not check which contracts or cosigner it names — compare the returned values yourself. `decodeKeySet` decodes any key set without a shape check.

### Initial tx key forms

A wallet deployed with the initial master key gets one of two tx keys at deployment (type `InitialTxKey`):

| Form | `encodedTxKey` | Tx key right after deployment |
|---|---|---|
| `"empty"` | `"0x"` | None. |
| `"master"` | A copy of the initial master key | The same zk key + cosigner as the initial master key. |

```typescript
import { buildInitialMasterKey, encodeInitialTxKey, encodeCreateAccountCalldata } from '@baerae/zkap-aa';

const initialMasterKey = buildInitialMasterKey({ contracts, zk: initialZk, cosigner: COSIGNER });
const form = 'master'; // or 'empty' — there is no default
const encodedTxKey = encodeInitialTxKey(form, initialMasterKey);

// factory.createAccount(salt, initialMasterKey, encodedTxKey), as lowercase hex
const createAccountCalldata = encodeCreateAccountCalldata({ salt, encodedMasterKey: initialMasterKey, encodedTxKey });
```

- **There is no default form.** The tx key is part of the address, so the same master key gives two different addresses for the two forms. Choose a form once, then derive the address and deploy with that same value.
- `"master"` requires the second argument to be a canonical initial master key: it must pass `parseInitialMasterKey`, and it is returned exactly as given. Pass the same bytes you deploy as `encodedMasterKey`. `"empty"` returns `"0x"` and does not read the second argument. Any other `kind` throws `AaOperationError` (`INPUT_INVALID`).
- `encodeCreateAccountCalldata` is the calldata both of the wallet's initCode (`factory ‖ calldata`, built by `setInitCode`) and of its ERC-6492 wrapping (see [Account message signatures](#account-message-signatures-erc-1271--erc-6492)). It throws `AaOperationError` for a salt outside `[0, 2^256)` (`INPUT_OUT_OF_RANGE`) or a key that is not `0x` hex of whole bytes (`INPUT_INVALID_FORMAT`).
- A `"master"` wallet has a live tx key from the start: calls signed with it (zk key + cosigner) can pass. This package's tests do not confirm that with a real zk proof. In this form a cosigned message signature can be checked with ERC-6492 even before the wallet is deployed. A wallet deployed in the `"empty"` form has no tx key, so a message signature does not become valid for it.

### Deploying with the initial master key

The initial master key is part of the wallet address (`CREATE2(salt, encodedMasterKey, encodedTxKey)`), and so is the tx key, so derive the address from the builders' output and deploy with exactly the same bytes. The wallet's first op typically installs the operational master key and the passkey tx key with `updateKeys`, signed by the initial master key:

```typescript
import {
  ZkapCreator,
  encodeInitialTxKey,
  MASTER_OP_KEY_INDEX_LIST,
  createDummyZkSignature,
  createDummyCosignSignature,
} from '@baerae/zkap-aa';

const creator = new ZkapCreator({
  chainId: CHAIN.chainId,
  entryPoint: CHAIN.entryPoint,
  zkapFactory: CHAIN.zkapFactory,
  enUrl: CHAIN.rpcUrl,
  salt,
  encodedMasterKey: initialMasterKey,
  // Pick the form explicitly ('empty' or 'master'); it changes the address.
  encodedTxKey: encodeInitialTxKey('master', initialMasterKey),
});
const address = await creator.deriveZkapAddress();

creator.setUpdateKeysCallData({ encodedMasterKey: operationalMasterKey, encodedTxKey: passkeyTxKey });

// Dummy with the real signature's shape: the initial key's zk signature carries 1 proof.
creator.setSignature([...MASTER_OP_KEY_INDEX_LIST], [createDummyZkSignature(1), createDummyCosignSignature()]);
await creator.autoFillUserOp();
creator.applyBundlerPreVerificationGas();

const userOpHash = creator.getUserOpHash();
const [zkSignature] = await zkSigner.signUserOpHash(userOpHash); // ZkOidcSigner, 1-proof data
const cosignerSignature = await requestCosignature(userOpHash);  // your service's cosigner, 65 bytes
creator.setSignature([...MASTER_OP_KEY_INDEX_LIST], [zkSignature, cosignerSignature]);
```

### Master op signatures

- Key indices are `MASTER_OP_KEY_INDEX_LIST` (`[0, 1]`): the zk signature first, then the cosigner's 65-byte ECDSA signature over `userOpHash` (the format `AddressKeySigner` produces). The full signature is 1376 bytes with one proof (initial key) and 2528 bytes with three (operational key) — `MASTER_OP_SIGNATURE_LENGTH`.
- Put in only the signatures of the keys needed to reach the threshold. A well-formed signature from the wrong signer only fails to count, but a **malformed** one — an ECDSA signature of the wrong length, an undecodable or invalid proof — makes verification revert, and the whole op fails even when the other signatures would reach the threshold.
- To sign the operational key with zk + passkey instead, use indices `[0, 2]` and pass `[PrimitiveAccountKeyTypes.keyZkOAuthRS256, PrimitiveAccountKeyTypes.keyWebAuthn]` as the setter's second argument. Keep the zk key first in both lists.
- `setSignature` throws when the two lists differ in length or `keyIndexList` repeats an index.

### Dummy signature and gas

- `setUpdateKeysCallData`, `setUpdateMasterKeyCallData` and `setUpdateTxKeyCallData` set the signer key types to `[keyZkOAuthRS256, keyAddress]` (`MASTER_OP_SIGNER_KEY_TYPES`) unless you pass a second argument. For a wallet whose master key is still a zk key alone, pass `[PrimitiveAccountKeyTypes.keyZkOAuthRS256]`. The key types decide the `verificationGasLimit` that `autoFillUserOp()` computes.
- Before `autoFillUserOp()`, install a dummy with the real signature's shape, as above. Its bytes equal `createDummyMasterOpSignature(n)` — `n` is 1 for the initial key, 3 for the operational key. The proof count in the dummy picks the zk verification budget, and its length is what `applyBundlerPreVerificationGas()` calibrates against.
- `updateKeys` callGasLimit: with initCode (wallet not deployed yet) `ZkapBuilder.UPDATE_KEYS_CALL_GAS + GAS_BUFFER` = 1,825,000; on a deployed wallet the node's estimate × 1.2 + 25,000. `updateMasterKey` on a deployed wallet gets the same estimate × 1.2 + 25,000. Under-declaring reverts the execution on-chain and the op is still charged.
- The undeployed-wallet constant is the same for both [initial tx key forms](#initial-tx-key-forms). On a local test chain the smallest callGasLimit with which that `updateKeys` succeeded was 1,202,822 for a wallet deployed without a tx key and 1,230,744 for one deployed with a copy of its initial master key; 1,800,000 is about 1.50x and 1.46x of those. The `"master"` form's larger initCode raises the factory estimate inside `verificationGasLimit` and the `preVerificationGas`, both of which `autoFillUserOp()` and `applyBundlerPreVerificationGas()` compute from the op itself.

### Classifying a wallet's master key

```typescript
// One cosigner for both layouts:
const expected = { contracts, cosigner: COSIGNER };
// Or, when wallets are deployed with one cosigner and operated with another:
const split = {
  contracts,
  cosigner: { initial: DEPLOYMENT_COSIGNER, operational: [OPERATING_COSIGNER_A, OPERATING_COSIGNER_B] },
};
const { kind, reasons, state } = await reader.classifyMasterKey(WALLET_ADDRESS, expected);
```

`cosigner` is checked against the master key's `[1]` signer. As a string it must match in both layouts. As `{ initial, operational }` (`MasterKeyCosigners`), the initial master key's `[1]` must equal `initial` and the operational master key's `[1]` must be one of `operational`. A wallet's operational cosigner can be rotated, so different wallets may carry different entries of the list.

| `kind` | Meaning |
|---|---|
| `"undeployed"` | No code at the address yet. |
| `"initial"` | The initial master key with the expected contracts and the initial cosigner (`cosigner`, or `cosigner.initial`), and the tx key it was deployed with: none, or a copy of that initial master key — onboarding has not run. `initialTxKey` tells which (`"empty"` or `"master"`). |
| `"operational"` | The operational master key with the expected contracts and an operational cosigner (`cosigner`, or one of `cosigner.operational`). Tx keys are not looked at. |
| `"other"` | Anything else, including a truncated read. `reasons` lists every failed condition with its expected and actual value. |

`initialTxKey` is present only when `kind` is `"initial"`; other results have no such property. Notes on the `"initial"` kind:

- **`"initial"` does not mean "nothing can run yet".** An `initialTxKey: "master"` wallet has a live tx key, so calls signed with that tx key (zk key + cosigner) can pass. This package's tests do not confirm that with a real zk proof.
- A `"master"` wallet is recognized only when the reader's `maxTxKeys` is at least 2 (the default is 5). With 1, the tx key read is truncated and the wallet classifies as `"other"`, with the truncated read among the `reasons`.
- **Versions before 0.3.3 classify a `"master"`-form wallet as `"other"`.**
- `getPasskeys` returns no passkeys for such a wallet: its two tx keys are a zk key and an address key, not passkeys.

If `operational` contains `initial`, the expectation cannot tell a deployment cosigner from an operating one. Such an expectation classifies every state as `"other"` — an undeployed account included — with a single `cosigner expectation: …` reason; it is reported rather than thrown, and reconstruction refuses it. A malformed split form (a non-address `initial`, an `operational` that is not a non-empty list of addresses) matches nothing, so a deployed wallet reads as `"other"`.

A failed read throws `AaFetchError`; it is never reported as `"other"`. Addresses compare case-insensitively. `"operational"` checks the layout, not every value: such a state can still fail reconstruction when its on-chain anchor or `hAudList` is out of the builder's range. The pure function `classifyMasterKey(state, expected)` classifies a state you read with `readKeyState()`.

### Rebuilding the operational master key

`reconstructOperationalMasterKey` rebuilds a wallet's operational master key with a new passkey at `[2]` — to replace a lost passkey, for example. `hAudList` and the anchor exist only on chain, so it takes them from the read state; contract addresses come from your parameters. With a string `cosigner`, the cosigner at `[1]` is that address. With `{ initial, operational }`, the rebuilt key keeps the wallet's own on-chain `[1]` cosigner — which classification has confirmed is in `operational` — never another address from the list.

```typescript
import {
  AccountReader,
  ZkapBuilder,
  buildPasskeyTxKey,
  MASTER_OP_KEY_INDEX_LIST,
  createDummyZkSignature,
  createDummyCosignSignature,
  type MasterKeyExpectation,
  type PasskeyKeyInput,
} from '@baerae/zkap-aa';

// CHAIN: see "Configure your chain".
const WALLET_ADDRESS = '0x…';  // the wallet whose passkey is replaced
const COSIGNER = '0x…';        // the service's cosigner address
const newCredentialId = '…';   // base64url credential id of the new passkey

const reader = new AccountReader({ rpcUrl: CHAIN.rpcUrl, chainId: CHAIN.chainId });
const contracts = {
  zkVerifier1of1: '0x…',
  zkVerifier3of6: '0x…',
  addressKeyLogic: '0x…',
  webAuthnLogic: '0x…',
  merkleTreeDirectory: '0x…',
};
const expected: MasterKeyExpectation = { contracts, cosigner: COSIGNER };
// The replacement passkey, from its WebAuthn registration.
const newPasskey: PasskeyKeyInput = {
  credentialPubkey: '0x…',
  credentialId: newCredentialId,
  origin: 'https://wallet.example.com',
  rpId: 'wallet.example.com',
};

const { encodedMasterKey, state } = await reader.reconstructOperationalMasterKey(WALLET_ADDRESS, {
  ...expected,
  passkey: newPasskey,
});

const builder = new ZkapBuilder({ chainId: CHAIN.chainId, entryPoint: CHAIN.entryPoint, enUrl: CHAIN.rpcUrl });
builder
  .setSender(state.account) // the result is valid for this wallet only
  .setUpdateKeysCallData({ encodedMasterKey, encodedTxKey: buildPasskeyTxKey({ contracts, passkey: newPasskey }) });
// The operational key's zk signature carries 3 proofs.
builder.setSignature([...MASTER_OP_KEY_INDEX_LIST], [createDummyZkSignature(3), createDummyCosignSignature()]);
```

**A wrong blob locks the wallet's master key for good** — it installs a master key no zk proof can satisfy. So:

- It throws `AaOperationError` (`INPUT_INVALID`) unless the state classifies as `"operational"` against your `contracts` and `cosigner` (either form). There are no defaults and no partial matches.
- The result is valid only for the wallet at `state.account`. Submitted to any other wallet it locks that wallet's master key — check that the op's sender is `state.account`.
- The result is only as current as the read. Use it right after reading, and re-check the wallet's key state before submitting; that check is yours.

The pure function `reconstructOperationalMasterKey(state, params)` does the same for a state you read with `readKeyState()`.

### Checking your own encoder against the vectors

The package ships known-answer vectors that the account contracts accepted on a local test chain, produced by an encoder independent of this package. Use them to test an implementation of your own (another language, a backend):

CommonJS:

```javascript
const assert = require('node:assert');
const vectors = require('@baerae/zkap-aa/fixtures/master-key-cosign-vectors.json');

const { contracts, initialMaster, operationalMaster, cosigner, passkey } = vectors.inputs;
// passkey carries x, y, credentialId, origin, rpId, rpIdHash (= sha256(rpId)) and requireUV: false.

assert.equal(myEncodeInitialMasterKey(contracts, initialMaster.zk, cosigner), vectors.outputs.initialMaster);
assert.equal(
  myEncodeOperationalMasterKey(contracts, operationalMaster.zk, cosigner, passkey),
  vectors.outputs.operationalMaster,
);
```

ES modules:

```javascript
import assert from 'node:assert';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const vectors = require('@baerae/zkap-aa/fixtures/master-key-cosign-vectors.json');
// Or, where your Node.js version supports import attributes:
// import vectors from '@baerae/zkap-aa/fixtures/master-key-cosign-vectors.json' with { type: 'json' };

const { contracts, operationalMaster, cosigner, passkey } = vectors.inputs;
assert.equal(
  myEncodeOperationalMasterKey(contracts, operationalMaster.zk, cosigner, passkey),
  vectors.outputs.operationalMaster,
);
```

The SDK's own builders take the vector's records as they are, e.g. `buildOperationalMasterKey({ contracts, zk: operationalMaster.zk, cosigner, passkey })` returns `outputs.operationalMaster`.

- `inputs` — integers are decimal strings, bytes `0x` hex. `contracts` are addresses of the local test deployment: inputs to the encoding, not addresses of any live network.
- `outputs.initialMaster`, `operationalMaster`, `txKey` — the encoded keys. `reconstructedMaster` and `newTxKey` are the operational key and tx key with `inputs.newPasskey`.
- `outputs.onchainGetAnchor` — the verifier's `getAnchor()` return for the operational zk key (the anchor, then its on-chain hash). `outputs.walletAddress` — `calcAccountAddress(salt, initialMaster, 0x)` on that deployment. `outputs.signatureLength` — 1376 and 2528.
- The cosigner and passkeys are fixed, publicly known test keys. Never use them outside tests.

Two more fixtures cover the [initial tx key forms](#initial-tx-key-forms), [account message signatures](#account-message-signatures-erc-1271--erc-6492) and the [EIP-4361 parser](#eip-4361-messages-sign-in-with-ethereum). Load them the same way:

```javascript
const assert = require('node:assert');
const forms = require('@baerae/zkap-aa/fixtures/birth-txkey-6492-vectors.json');
const siwe = require('@baerae/zkap-aa/fixtures/siwe-message-vectors.json');

const { salt, contracts } = forms.inputs;
const M = forms.outputs.encodedMasterKey;
for (const form of ['empty', 'master']) {
  const out = forms.outputs.forms[form];
  assert.equal(myEncodeCreateAccount(salt, M, out.encodedTxKey), out.createAccountCalldata);
  assert.equal(myInitCode(contracts.factory, out.createAccountCalldata), out.initCode);
}
// The messages are signed by the "master"-form account; inputs.messages[i] matches outputs.messages[i].
for (const [i, m] of forms.outputs.messages.entries()) {
  const { hash, digest } = myMessageDigest(forms.inputs.chainId, forms.outputs.forms.master.address, forms.inputs.messages[i].text);
  assert.equal(hash, m.hash);
  assert.equal(digest, m.digest);
}
```

`birth-txkey-6492-vectors.json`:

- `inputs` — `chainId`, `salt`, `contracts` (addresses of a local test deployment, inputs to the encoding), the initial master key's parts and `messages` (`id`, `text`).
- `outputs.encodedMasterKey` — the initial master key `M`. `outputs.forms.empty` / `.master` — per form, `encodedTxKey` (`"0x"` or `M`), `createAccountCalldata`, `initCode`, `initCodeBytes` (984 / 1,784) and the counterfactual `address`.
- `outputs.birthState` — the master and tx key state read right after deploying the `"master"` form, and the empty form's tx key count and threshold.
- `outputs.validator` — keccak256 and byte length of the validator bytecode, and the 32-byte ERC-6492 magic suffix.
- `outputs.messages[]` — per message, for the `"master"`-form account: `hash`, `digest`, `zkSignature`, `cosignSignature`, `accountSignature` (and its byte length), `erc6492Signature`, `validatorCallData` and `validatorResult`.
- The values were made with fixed, publicly known test keys. The zk part of every signature is a stand-in — not a real proof of these messages, and not accepted by any verifier: its proof words are a BLS12-381 proof made for other public inputs. `validatorResult` is the value read on a test chain for the earlier `uint256[8]` proof encoding, whose stand-in that chain's test double of the Groth16 verifier accepted; the zk part was re-encoded for `uint256[16]` proofs afterwards and not run on chain again, so it is not a result for these bytes. The initial master key is not the one in `master-key-cosign-vectors.json`; only `salt` and `contracts` are shared. Compare encodings only.

`siwe-message-vectors.json`:

- `policies` — named `SiweMessagePolicy` objects.
- `accept[]` — `parseSiweMessage(message)` equals `fields`, and `checkSiweMessage(fields, policies[policy], new Date(now))` equals `validity`.
- `rejectParse[]` — `parseSiweMessage(message)` throws with `reason` (stage `"syntax"`).
- `rejectCheck[]` — `message` parses; `checkSiweMessage(parsed, policies[policy], new Date(now))` throws with `reason` (stage `"policy"`). Some vectors carry two violations and pin the check order.

## Account message signatures (ERC-1271 / ERC-6492)

A ZKAP account can sign an arbitrary message with the same two keys that sign master ops: the zk key and the cosigner. The functions here are pure — no network calls except the one `eth_call` you hand to `verifyErc6492Signature`.

```typescript
import { ethers } from 'ethers';
import {
  accountMessageDigest,
  checkCosignedSignature,
  encodeCreateAccountCalldata,
  encodeErc6492Signature,
  encodeInitialTxKey,
  verifyErc6492Signature,
  MASTER_OP_KEY_INDEX_LIST,
} from '@baerae/zkap-aa';

const { hash, digest } = accountMessageDigest({ chainId: CHAIN.chainId, account: WALLET_ADDRESS, message });

// Both keys sign `digest`.
const [zkSignature] = await zkSigner.signUserOpHash(digest);  // ZkOidcSigner, proof bound to digest
const cosignerSignature = await requestCosignature(digest);   // your cosigner: 65-byte ECDSA over the raw 32 bytes

// The account signature has the same encoding as ZkapBuilder.setSignature.
const signature = ethers.AbiCoder.defaultAbiCoder().encode(
  ['uint8[]', 'bytes[]'],
  [[...MASTER_OP_KEY_INDEX_LIST], [zkSignature, cosignerSignature]],
);

// Shape and binding check before you hand the signature out (does not verify the proof).
checkCosignedSignature({ signature, signedHash: digest, cosigner: COSIGNER, proofCount: 1 });

// Wrap for a wallet that is not deployed yet: the factory calldata that deploys it.
const factoryCalldata = encodeCreateAccountCalldata({
  salt,
  encodedMasterKey: initialMasterKey,
  encodedTxKey: encodeInitialTxKey('master', initialMasterKey),
});
const wrapped = encodeErc6492Signature({ factory: CHAIN.zkapFactory, factoryCalldata, signature });

// Verify with the deployless ERC-6492 validator. Verifiers receive `hash`, not `digest`.
const provider = new ethers.JsonRpcProvider(CHAIN.rpcUrl);
const result = await verifyErc6492Signature(
  (tx) => provider.call(tx),
  { signer: WALLET_ADDRESS, hash, signature: wrapped },
);
if (!result.valid) { /* result.reason: 'rejected' | 'reverted' */ }
```

**`hash` and `digest`.** `accountMessageDigest` returns both:

- `hash` is the EIP-191 hash of the message (`"\x19Ethereum Signed Message:\n" ‖ UTF-8 length ‖ message`). It is what a verifier receives: ERC-1271 `isValidSignature`, `encodeErc6492ValidatorCall`, `verifyErc6492Signature`.
- `digest` is what the account's keys sign: `keccak256(0x1901 ‖ domainSeparator ‖ keccak256(abi.encode(PERSONAL_SIGN_TYPEHASH, hash)))`. The domain has exactly two fields, `(chainId, verifyingContract)` — it is **not** the ERC-7739 domain.
- A message signature and a UserOperation signature are not interchangeable: they sign different hashes. `ZkOidcSigner.signUserOpHash` signs any 32-byte hash, so it serves both, but one signature never serves both.
- It throws `AaOperationError` for a `chainId` that is not a positive integer (`INPUT_OUT_OF_RANGE`), an `account` that is not a non-zero address (`INPUT_INVALID_ADDRESS`), or a `message` that is not a string or holds an unpaired surrogate (`INPUT_INVALID_FORMAT`).

**What `checkCosignedSignature` checks** — `signedHash` is `digest` here (the `userOpHash` for an op), never `hash`:

1. The length is `MASTER_OP_SIGNATURE_LENGTH` for `proofCount` (1,376 bytes with one proof, 2,528 with three).
2. The signature is the canonical `abi.encode(uint8[], bytes[])` (`decodeAccountSignature`) and the key indices are exactly `[0, 1]`. The account also accepts `[1, 0]`; this function does not.
3. The zk signature decodes as `(uint256[6], uint256[], uint256[], uint256[16][])`, is its canonical encoding, has `proofCount` entries in each list, and `sharedInputs[3]` equals `signedHash` mod the BLS12-381 scalar field.
4. The cosigner signature is exactly 65 bytes, `v` is 27 or 28, `s` is in the lower half of the curve order, and it recovers to `cosigner` (case-insensitive).

**It does not verify the zk proof itself.** Passing it does not mean the chain will accept the signature. It returns `{ zkSignature, cosignerSignature }` and throws `AaOperationError` on the first failed check.

**`encodeErc6492Signature`** builds `abi.encode(factory, factoryCalldata, signature) ‖ ERC6492_MAGIC_SUFFIX`. It does not read `factoryCalldata`: it must be the `encodeCreateAccountCalldata` result for the same salt, master key and tx key that derived the address, or the validator deploys a different account (or none). An empty signature (`"0x"`) and a signature that already ends with the suffix are rejected. Address arguments of these functions (`account`, `cosigner`, `factory`, `signer`) must be `0x` + 40 hex, with a valid EIP-55 checksum when mixed-case.

**`verifyErc6492Signature(call, params, options?)`** sends `encodeErc6492ValidatorCall(params)` through `call` — an `eth_call` without a `to` address — and reads the outcome:

| Outcome of `call` | Result |
|---|---|
| Returns `0x01` | `{ valid: true }` |
| Returns `0x00` | `{ valid: false, reason: 'rejected' }` — the account answered "invalid" |
| Throws, with revert data (`"0x"` included) | `{ valid: false, reason: 'reverted', revertData }` |
| Returns anything else | Throws `AaFetchError` (`RESPONSE_SHAPE`, the value in `rawResponse`) |
| Throws, without revert data | Throws `AaFetchError` (`TRANSPORT`, the original error in `cause`) |

- A revert is reported as invalid, not thrown: the account's zk key reverts on a mismatched signature instead of answering "invalid".
- `revertData === "0x"` has two meanings this function cannot tell apart: the contract reverted without data (for example, the account's tx key has changed since deployment, or the wrapping carries calldata of another shape), or an inner call ran out of gas.
- By default a revert is an ethers call exception whose `data` is hex. A node that answers a revert without data with no `data` field at all — and a top-level out-of-gas — therefore throws `AaFetchError` (`TRANSPORT`). Transports other than ethers pass `options.revertDataOf(err)`: return the revert data as hex (`"0x"` for an empty revert) when `err` is a contract revert, `null` or `undefined` otherwise.
- `decodeErc6492ValidatorResult(returnData)` interprets a return value alone, for callers that send the call themselves.

> **Gas.** When a signature ends with the ERC-6492 suffix, this validator calls the factory even if the address already has code. If the account is already deployed, that factory call uses up almost all the gas it is given, and the account's `isValidSignature` is left with about 3% of it. **Do not set a small gas limit on this `eth_call`.** On a local test chain (zk verification stubbed, so these are lower bounds), the smallest gas that returned valid was 1,190,993 for an undeployed account and 2,457,632 for an already-deployed one. `verifyErc6492Signature` sets no `gas` itself.

`ERC6492_VALIDATOR_BYTECODE` (1,684 bytes) is the deployless validator from viem 2.47.10 (MIT), pinned as a literal; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

**What has been checked.** This package's encodings (digest, account signature, ERC-6492 wrapping, validator call data) match, byte for byte, vectors recorded on a local test chain. On that chain the Groth16 pairing check was a test double. Whether a signature carrying a real zk proof passes is not covered by this package's tests.

## EIP-4361 messages (Sign-In with Ethereum)

`parseSiweMessage` parses an EIP-4361 message strictly; `checkSiweMessage` checks the parsed fields against your policy. The package ships no allowed domains, statements or URIs — they come from your policy.

```typescript
import { parseSiweMessage, checkSiweMessage, isSiweMessageError, type SiweMessagePolicy } from '@baerae/zkap-aa';

const policy: SiweMessagePolicy = {
  maxLength: 1024,
  domains: ['wallet.example.com'],
  address: WALLET_ADDRESS,               // compared exactly, case included
  statement: 'Sign in to {domain} as {address} on chain {chainId}.',
  uri: 'https://{domain}/login',
  chainId: CHAIN.chainId,
  expirationTime: 'required',
  maxLifetimeSeconds: 300,
  clockToleranceSeconds: 30,
};

try {
  const fields = parseSiweMessage(text);
  const { issuedAtMs, expiresAtMs, notBeforeMs } = checkSiweMessage(fields, policy, new Date());
} catch (err) {
  if (isSiweMessageError(err)) {
    console.log(err.stage, err.reason); // e.g. 'policy', 'SIWE_EXPIRED'
  } else {
    throw err; // an invalid policy or `now` — a bug, not a rejected message
  }
}
```

**Parser profile.** The parser reads every line in order and accepts only what the EIP-4361 grammar allows, with a narrower profile:

- Printable ASCII (`0x20`–`0x7E`) and LF only — no CR, tab or non-ASCII. No trailing LF.
- No scheme prefix before the domain (the grammar allows one; this parser rejects it). The domain is an RFC 3986 authority with a non-empty host.
- The address is `0x` + 40 hex. A mixed-case address must carry a valid EIP-55 checksum; all-lowercase and all-uppercase are accepted.
- Field order and repetition follow the grammar: a missing, reordered, repeated or unknown field, or a leftover line, is rejected. Version, Chain ID and Nonce are grammar checks, so the parser rejects them.
- Times are RFC 3339 (`T` and `Z` uppercase), checked against the calendar; second 60 is rejected, and digits below a millisecond are truncated.
- Every value is the string exactly as written (Chain ID keeps leading zeros), and the result serializes back to exactly the input. An optional field the message does not have is absent (no key). A message with no statement has no `statement`; a message with an empty statement line has `statement: ""`.

**Policy.** Every field is required; there are no defaults.

| Field | Meaning |
|---|---|
| `maxLength` | Maximum message length in characters (= bytes, the message is ASCII). Integer ≥ 1. |
| `domains` | Allowed domains, compared exactly (case, port and userinfo included). At least one, each non-empty. |
| `address` | The expected address, compared exactly (case included). `0x` + 40 hex. |
| `statement` | Statement template, or `null` when the message must have no statement. |
| `uri` | URI template. Non-empty. |
| `chainId` | Expected chain id: a decimal string without leading zeros, a safe integer ≥ 0, or a bigint ≥ 0. |
| `expirationTime` | `'required'` or `'absent'`: whether the message must carry an Expiration Time. |
| `maxLifetimeSeconds` | Maximum Expiration Time − Issued At, and the lifetime given to a message without an Expiration Time. Finite, > 0. |
| `clockToleranceSeconds` | Clock skew allowed when judging Issued At and Not Before against `now` — not expiry. Finite, ≥ 0. |

- `statement` and `uri` are templates: `{address}`, `{domain}` and `{chainId}` are replaced with the message's own values as written, then compared exactly. Any other `{` or `}` makes the policy invalid.
- A Request ID or Resources field is always rejected; there is no switch for it.
- `now` is a `Date`. The tolerance applies only to the future-side checks (Issued At, Not Before); a message is expired at its expiry time exactly.
- The fields are serialized and parsed again first, so a hand-built object cannot skip the grammar.
- Checks run in a fixed order and the first failure is reported: length, domain, address, statement, URI, chain id, no Request ID, no Resources, Expiration Time presence, lifetime, Not Before range, Issued At not in the future, Not Before reached, not expired.
- It returns `{ issuedAtMs, expiresAtMs, notBeforeMs? }` in UTC unix milliseconds. `expiresAtMs` is the Expiration Time, or Issued At + `maxLifetimeSeconds` without one; `notBeforeMs` is present only with a Not Before.

**Errors.** A rejected message throws `SiweMessageError` (an `AaOperationError`) with `reason` and `stage`: `stage: 'syntax'` (code `INPUT_INVALID_FORMAT`) from the parser, `stage: 'policy'` (code `INPUT_INVALID`) from the check. `checkSiweMessage` also throws `stage: 'syntax'` when `fields` is not a `parseSiweMessage` result: any syntax reason from parsing the serialized fields again, and `SIWE_LAYOUT` when the object is malformed or does not round-trip. Tell it apart with `isSiweMessageError(err)`, which looks at `reason` and `stage` — not `instanceof` or `name`, which break when the CommonJS and ES module copies of the package are loaded together or a bundler renames classes. An invalid policy or `now` is not a `SiweMessageError`: it throws a plain `AaOperationError` with `CONFIG_REQUIRED_FIELD_MISSING` / `CONFIG_UNSUPPORTED` (policy) or `INPUT_OUT_OF_RANGE` (`now`). `SiweMessageRejection` holds every reason:

| Stage | `reason` | When |
|---|---|---|
| syntax | `SIWE_NOT_A_STRING` | The input is not a string. |
| syntax | `SIWE_CHARSET` | A character outside printable ASCII and LF. |
| syntax | `SIWE_TRAILING_NEWLINE` | The message ends with LF. |
| syntax | `SIWE_HEADER` | The first line does not end with ` wants you to sign in with your Ethereum account:`. |
| syntax | `SIWE_SCHEME_NOT_ALLOWED` | The domain has a scheme prefix (`://`). |
| syntax | `SIWE_DOMAIN` | The domain is not an authority with a host. |
| syntax | `SIWE_ADDRESS` | The address line is missing or not an address (or has a bad checksum). |
| syntax | `SIWE_LAYOUT` | The blank lines around the statement do not fit the grammar. |
| syntax | `SIWE_STATEMENT` | The statement has a character the grammar does not allow. |
| syntax | `SIWE_FIELD_ORDER` | A field is missing, out of order, repeated or unknown, or a line is left over. |
| syntax | `SIWE_URI` | Bad URI. |
| syntax | `SIWE_VERSION` | Version is not `1`. |
| syntax | `SIWE_CHAIN_ID` | Bad Chain ID. |
| syntax | `SIWE_NONCE` | Bad Nonce (8 or more letters and digits). |
| syntax | `SIWE_ISSUED_AT` | Bad Issued At. |
| syntax | `SIWE_EXPIRATION_TIME` | Bad Expiration Time. |
| syntax | `SIWE_NOT_BEFORE` | Bad Not Before. |
| syntax | `SIWE_REQUEST_ID` | Bad Request ID. |
| syntax | `SIWE_RESOURCES` | Bad Resources entry. |
| policy | `SIWE_TOO_LONG` | Longer than `maxLength`. |
| policy | `SIWE_DOMAIN_NOT_ALLOWED` | The domain is not in `domains`. |
| policy | `SIWE_ADDRESS_MISMATCH` | The address differs from `address`. |
| policy | `SIWE_STATEMENT_MISMATCH` | The statement differs from the template (or is present / absent against it). |
| policy | `SIWE_URI_MISMATCH` | The URI differs from the template. |
| policy | `SIWE_CHAIN_ID_MISMATCH` | The Chain ID differs from `chainId`. |
| policy | `SIWE_REQUEST_ID_NOT_ALLOWED` | The message has a Request ID. |
| policy | `SIWE_RESOURCES_NOT_ALLOWED` | The message has Resources. |
| policy | `SIWE_EXPIRATION_TIME_REQUIRED` | `expirationTime: 'required'` and the message has none. |
| policy | `SIWE_EXPIRATION_TIME_NOT_ALLOWED` | `expirationTime: 'absent'` and the message has one. |
| policy | `SIWE_LIFETIME` | Expiration Time − Issued At is not in `(0, maxLifetimeSeconds]`. |
| policy | `SIWE_NOT_BEFORE_RANGE` | Not Before is not in `[Issued At, expiry)`. |
| policy | `SIWE_ISSUED_IN_FUTURE` | Issued At > `now` + tolerance. |
| policy | `SIWE_NOT_YET_VALID` | Not Before > `now` + tolerance. |
| policy | `SIWE_EXPIRED` | `now` ≥ expiry (no tolerance). |

## Bundler Providers

```typescript
import { Erc4337BundlerProvider, BundlerClient } from '@baerae/zkap-aa';

// Any ERC-4337 JSON-RPC bundler (Pimlico, Alchemy, Stackup, self-hosted alto).
const provider = new Erc4337BundlerProvider({ rpcUrl: CHAIN.bundlerUrl });

// Pimlico / alto expect the unpacked v0.7+ shape — factory + factoryData instead of
// initCode, and individual gas fields instead of packed bytes32 values.
const pimlico = new Erc4337BundlerProvider({
  rpcUrl: 'https://public.pimlico.io/v2/11155111/rpc',
  usePimlicoFormat: true,
});

const bundlerClient = new BundlerClient(provider);
```

`Erc4337BundlerProvider` additionally exposes `estimateUserOpGas(packedUserOp, entryPoint)` for bundlers that implement `eth_estimateUserOperationGas`. It is not part of the `BundlerProvider` interface, so call it on the provider directly.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

[ISC](LICENSE) — © 2026 baerae-zkap

Third-party material included in this package, and its license notices, is listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

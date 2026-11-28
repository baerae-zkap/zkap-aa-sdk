/**
 * Loader for the initial tx key known-answer vectors
 * (`fixtures/birth-txkey-6492-vectors.json`). Read with `fs` rather than a JSON
 * import: JSON is not a program root of the package build (see tsconfig.json).
 *
 * Notation in the file: uint256 values are decimal strings; bytes, hashes and
 * addresses are hex (addresses EIP-55); small integers and `chainId` are numbers.
 */
import fs from "fs";
import path from "path";

export const INITIAL_TX_KEY_VECTORS_PATH = path.resolve(
  __dirname,
  "../../../fixtures/birth-txkey-6492-vectors.json"
);

export interface InitialTxKeyVectorZk {
  n: string;
  k: string;
  hAudList: string;
  anchor: string[];
}

export interface InitialTxKeyVectorForm {
  encodedTxKey: string;
  createAccountCalldata: string;
  initCode: string;
  initCodeBytes: number;
  address: string;
}

export interface InitialTxKeyVectorKey {
  logic: string;
  keyId: string;
  weight: number;
  keyType: number;
}

/** A key set read back from a deployed wallet: a zk key at index 0, an address key at index 1. */
export interface InitialTxKeyVectorKeySet {
  threshold: number;
  keys: InitialTxKeyVectorKey[];
  zk: {
    directory: string;
    n: string;
    k: string;
    hAudList: string;
    getAnchor: string[];
    cachedRoots: string[];
  };
  signer: string;
}

export interface InitialTxKeyVectorMessage {
  id: string;
  textBytesHex: string;
  byteLength: number;
  hash: string;
  digest: string;
  digestGeFieldOrder: boolean;
  hSignUserOp: string;
  zkSignature: string;
  cosignSignature: string;
  accountSignature: string;
  accountSignatureBytes: number;
  erc6492Signature: string;
  validatorCallData: string;
  /** Recorded on a test chain with a stand-in zk verifier; never compare against it. */
  validatorResult: string;
}

export interface InitialTxKeyVectors {
  description: string;
  warning: string;
  notes: string[];
  inputs: {
    chainId: number;
    salt: string;
    contracts: {
      factory: string;
      accountImplementation: string;
      zkVerifier1of1: string;
      addressKeyLogic: string;
      merkleTreeDirectory: string;
    };
    initialMaster: {
      threshold: number;
      weights: number[];
      zk: InitialTxKeyVectorZk;
      cosigner: string;
    };
    messages: { id: string; text: string; note?: string }[];
  };
  outputs: {
    encodedMasterKey: string;
    forms: { empty: InitialTxKeyVectorForm; master: InitialTxKeyVectorForm };
    birthState: {
      master: InitialTxKeyVectorKeySet;
      tx: InitialTxKeyVectorKeySet;
      emptyForm: { txKeyCount: number; txKeyThreshold: number };
    };
    validator: { bytecodeKeccak256: string; bytecodeBytes: number; magic: string };
    messages: InitialTxKeyVectorMessage[];
  };
}

export function readInitialTxKeyVectorsFile(): Buffer {
  return fs.readFileSync(INITIAL_TX_KEY_VECTORS_PATH);
}

export function loadInitialTxKeyVectors(): InitialTxKeyVectors {
  return JSON.parse(readInitialTxKeyVectorsFile().toString("utf8")) as InitialTxKeyVectors;
}

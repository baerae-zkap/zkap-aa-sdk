/**
 * AccountReader on a wallet deployed with its tx key a copy of its initial
 * master key, against a strict fake chain that answers only through the
 * package's generated ABIs. Values come from `birthState` in
 * `fixtures/birth-txkey-6492-vectors.json`.
 */
import { AccountReader } from "../../reader/AccountReader";
import type { MasterKeyExpectation } from "../onchain";
import { strictChain, type FakeAccountState, type FakeKeySet } from "../../__tests__/helpers/fakeEthCall";
import {
  loadInitialTxKeyVectors,
  type InitialTxKeyVectorKeySet,
} from "../../__tests__/helpers/initialTxKeyVectors";
import { loadVectors } from "./fixtures/vectors";

const vectors = loadInitialTxKeyVectors();
const { birthState } = vectors.outputs;
const { contracts } = vectors.inputs;
// The two fixtures record the same deployment; only the older one lists the
// operational layout's contracts.
const cosignContracts = loadVectors().inputs.contracts;

const ACCOUNT = "0x" + "11".repeat(20);

const EXPECTED: MasterKeyExpectation = {
  contracts: {
    zkVerifier1of1: contracts.zkVerifier1of1,
    zkVerifier3of6: cosignContracts.zkVerifier3of6,
    addressKeyLogic: contracts.addressKeyLogic,
    webAuthnLogic: cosignContracts.webAuthnLogic,
    merkleTreeDirectory: contracts.merkleTreeDirectory,
  },
  cosigner: vectors.inputs.initialMaster.cosigner,
};

/** A recorded key set: `[zk key (1-of-1 verifier), address key]`. */
function fakeKeySet(set: InitialTxKeyVectorKeySet): FakeKeySet {
  const [zkKey, addressKey] = set.keys;
  return {
    threshold: set.threshold,
    keys: [
      {
        logic: zkKey.logic,
        keyId: zkKey.keyId,
        weight: zkKey.weight,
        zk: {
          directory: set.zk.directory,
          n: set.zk.n,
          k: set.zk.k,
          hAudList: set.zk.hAudList,
          anchorWithHash: set.zk.getAnchor,
        },
      },
      { logic: addressKey.logic, keyId: addressKey.keyId, weight: addressKey.weight, signer: set.signer },
    ],
  };
}

const birth = (): FakeAccountState => ({ master: fakeKeySet(birthState.master), tx: fakeKeySet(birthState.tx) });

describe("AccountReader on a wallet whose tx key copies its initial master key", () => {
  it.each<[string, number | undefined]>([
    ["default maxTxKeys", undefined],
    ["maxTxKeys 2", 2],
  ])("classifyMasterKey → initial/master (%s)", async (_label, maxTxKeys) => {
    const chain = strictChain(ACCOUNT, birth());
    const reader = new AccountReader(maxTxKeys === undefined ? { call: chain.call } : { call: chain.call, maxTxKeys });
    const { state, ...classification } = await reader.classifyMasterKey(ACCOUNT, EXPECTED);
    expect(classification).toEqual({ kind: "initial", reasons: [], initialTxKey: "master" });
    expect(state.tx.keys).toHaveLength(2);
    expect(state.tx.truncated).toBe(false);
  });

  it("classifyMasterKey → other with a truncated tx read when maxTxKeys is 1", async () => {
    const chain = strictChain(ACCOUNT, birth());
    const reader = new AccountReader({ call: chain.call, maxTxKeys: 1 });
    const { state, ...classification } = await reader.classifyMasterKey(ACCOUNT, EXPECTED);
    expect(state.tx.truncated).toBe(true);
    expect(classification.kind).toBe("other");
    expect("initialTxKey" in classification).toBe(false);
    expect(classification.reasons).toContain("not initial master key: tx key read truncated: expected false, got true");
  });

  it("readTxKeySlots returns the zk and address slots", async () => {
    const chain = strictChain(ACCOUNT, birth());
    const slots = await new AccountReader({ call: chain.call }).readTxKeySlots(ACCOUNT);
    expect(slots.deployed).toBe(true);
    expect(slots.truncated).toBe(false);
    expect(slots.keys.map((k) => k.keyType)).toEqual(["zkOAuth", "address"]);
  });

  it("getPasskeys finds no passkey", async () => {
    const chain = strictChain(ACCOUNT, birth());
    const result = await new AccountReader({ call: chain.call }).getPasskeys(ACCOUNT, {
      service: { rpId: "wallet.example.com", origins: "https://wallet.example.com" },
    });
    expect(result.deployed).toBe(true);
    expect(result.total).toBe(2);
    expect(result.passkeys).toEqual([]);
    expect(result.unreadable).toEqual([]);
    expect(result.myService).toEqual([]);
    expect(result.mine).toBeUndefined();
  });
});

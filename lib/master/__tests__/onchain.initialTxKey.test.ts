/**
 * classifyMasterKey — the two tx key forms of an initial wallet.
 *
 * A wallet is deployed with its initial master key and a tx key that is either
 * empty or a copy of that master key. Both read back as `"initial"`, and the
 * result's `initialTxKey` says which form the wallet has. Inputs come from the
 * state recorded in `fixtures/birth-txkey-6492-vectors.json` (`birthState`);
 * expected reasons are written from the classification rules, not from running
 * the implementation.
 */
import { classifyMasterKey, type MasterKeyClassification, type MasterKeyExpectation } from "../onchain";
import type { KeyType, OnchainKeyEntry, OnchainKeySet, OnchainKeyState } from "../../reader/types";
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
const cosignVectors = loadVectors();

const COSIGNER = vectors.inputs.initialMaster.cosigner;
const OTHER_ADDRESS = "0x" + "5e".repeat(20);

const EXPECTED: MasterKeyExpectation = {
  contracts: {
    zkVerifier1of1: contracts.zkVerifier1of1,
    zkVerifier3of6: cosignVectors.inputs.contracts.zkVerifier3of6,
    addressKeyLogic: contracts.addressKeyLogic,
    webAuthnLogic: cosignVectors.inputs.contracts.webAuthnLogic,
    merkleTreeDirectory: contracts.merkleTreeDirectory,
  },
  cosigner: COSIGNER,
};

const KEY_TYPES: Record<number, KeyType> = { 6: "zkOAuth", 1: "address" };

/** A recorded key set (zk key at 0, address key at 1) as `readKeyState` reports it. */
function keySetOf(set: InitialTxKeyVectorKeySet): OnchainKeySet {
  return {
    threshold: set.threshold,
    truncated: false,
    keys: set.keys.map((key, index): OnchainKeyEntry => {
      const entry: OnchainKeyEntry = {
        index,
        logicContract: key.logic,
        keyId: BigInt(key.keyId),
        weight: key.weight,
        keyType: KEY_TYPES[key.keyType],
      };
      if (index === 0) {
        entry.zk = {
          directory: set.zk.directory,
          n: BigInt(set.zk.n),
          k: BigInt(set.zk.k),
          hAudList: BigInt(set.zk.hAudList),
          anchorWithHash: set.zk.getAnchor.map((v) => BigInt(v)),
        };
      } else {
        entry.signer = set.signer;
      }
      return entry;
    }),
  };
}

const EMPTY_TX: OnchainKeySet = {
  threshold: birthState.emptyForm.txKeyThreshold,
  keys: [],
  truncated: false,
};

/** A wallet deployed with the tx key a copy of its initial master key. */
function birth(): OnchainKeyState {
  return {
    account: "0x" + "11".repeat(20),
    deployed: true,
    readVia: "multicall",
    master: keySetOf(birthState.master),
    tx: keySetOf(birthState.tx),
  };
}

function birthWith(mutate: (state: OnchainKeyState) => void): OnchainKeyState {
  const state = birth();
  mutate(state);
  return state;
}

const MASTER_HAUD = birthState.master.zk.hAudList;
const MASTER_ANCHOR = birthState.master.zk.getAnchor;

/** The operational reasons for a master key in the initial layout. */
const NOT_OPERATIONAL = [
  "not operational master key: master threshold: expected 3, got 2",
  "not operational master key: master key count: expected 3, got 2",
];

/** Reasons of a wallet whose master key is initial but whose tx keys are in neither form. */
function notInitialForm(emptyForm: string[], copy: string[]): string[] {
  return [
    ...emptyForm.map((reason) => `not initial master key: ${reason}`),
    ...copy.map((reason) => `not initial master key: tx key is not a copy of the initial master key: ${reason}`),
    ...NOT_OPERATIONAL,
  ];
}

const json = (value: string) => JSON.stringify(value);

describe("classifyMasterKey: initial tx key forms", () => {
  it("classifies the recorded wallet (tx key = copy of the initial master key) as initial/master", () => {
    expect(classifyMasterKey(birth(), EXPECTED)).toEqual({ kind: "initial", reasons: [], initialTxKey: "master" });
  });

  it("classifies the same master key with no tx key as initial/empty", () => {
    const state = birthWith((s) => (s.tx = { ...EMPTY_TX }));
    expect(classifyMasterKey(state, EXPECTED)).toEqual({ kind: "initial", reasons: [], initialTxKey: "empty" });
  });

  it("example: the tx key is a single passkey (threshold 1)", () => {
    const state = birthWith((s) => {
      s.tx = {
        threshold: 1,
        truncated: false,
        keys: [
          {
            index: 0,
            logicContract: EXPECTED.contracts.webAuthnLogic,
            keyId: 0n,
            weight: 1,
            keyType: "webauthn",
            webauthn: {
              x: "0x" + "12".repeat(32),
              y: "0x" + "34".repeat(32),
              credentialId: "credential",
              allowedOriginHash: "0x" + "56".repeat(32),
              allowedRpIdHash: "0x" + "78".repeat(32),
            },
          },
        ],
      };
    });
    expect(classifyMasterKey(state, EXPECTED)).toEqual({
      kind: "other",
      reasons: [
        "not initial master key: tx key count: expected 0, got 1",
        "not initial master key: tx key is not a copy of the initial master key: tx threshold: expected 2, got 1",
        "not initial master key: tx key is not a copy of the initial master key: tx key count: expected 2, got 1",
        "not operational master key: master threshold: expected 3, got 2",
        "not operational master key: master key count: expected 3, got 2",
      ],
    });
  });

  it("example: the tx key is a copy except for hAudList = 1", () => {
    const state = birthWith((s) => (s.tx.keys[0].zk!.hAudList = 1n));
    expect(classifyMasterKey(state, EXPECTED)).toEqual({
      kind: "other",
      reasons: [
        "not initial master key: tx key count: expected 0, got 2",
        "not initial master key: tx key is not a copy of the initial master key: tx[0] zk hAudList: expected 11960830504059177411803274130521226399774491280160870224309522710288083259453, got 1",
        "not operational master key: master threshold: expected 3, got 2",
        "not operational master key: master key count: expected 3, got 2",
      ],
    });
  });

  describe("one copy condition broken at a time", () => {
    const COUNT_2 = "tx key count: expected 0, got 2";
    const thirdKey = (s: OnchainKeyState) => s.tx.keys.push({ ...s.tx.keys[1], index: 2 });

    it.each<[string, (s: OnchainKeyState) => void, string[], string[]]>([
      [
        "truncated tx read",
        (s) => (s.tx.truncated = true),
        ["tx key read truncated: expected false, got true", COUNT_2],
        ["tx key read truncated: expected false, got true"],
      ],
      [
        "one tx key",
        (s) => s.tx.keys.pop(),
        ["tx key count: expected 0, got 1"],
        ["tx key count: expected 2, got 1"],
      ],
      [
        "three tx keys",
        thirdKey,
        ["tx key count: expected 0, got 3"],
        ["tx key count: expected 2, got 3"],
      ],
      ["threshold 1", (s) => (s.tx.threshold = 1), [COUNT_2], ["tx threshold: expected 2, got 1"]],
      ["threshold 3", (s) => (s.tx.threshold = 3), [COUNT_2], ["tx threshold: expected 2, got 3"]],
      ["weights [2, 1]", (s) => (s.tx.keys[0].weight = 2), [COUNT_2], ["tx[0] weight: expected 1, got 2"]],
      ["weights [1, 2]", (s) => (s.tx.keys[1].weight = 2), [COUNT_2], ["tx[1] weight: expected 1, got 2"]],
      [
        "[0] keyType webauthn",
        (s) => (s.tx.keys[0].keyType = "webauthn"),
        [COUNT_2],
        [`tx[0] keyType: expected "zkOAuth", got "webauthn"`],
      ],
      [
        "[0] logic on another contract",
        (s) => (s.tx.keys[0].logicContract = OTHER_ADDRESS),
        [COUNT_2],
        [`tx[0] logic contract: expected ${json(contracts.zkVerifier1of1)}, got ${json(OTHER_ADDRESS)}`],
      ],
      ["[0] without zk data", (s) => delete s.tx.keys[0].zk, [COUNT_2], ["tx[0]: no zk key data"]],
      [
        "[0] another directory",
        (s) => (s.tx.keys[0].zk!.directory = OTHER_ADDRESS),
        [COUNT_2],
        [`tx[0] merkle tree directory: expected ${json(contracts.merkleTreeDirectory)}, got ${json(OTHER_ADDRESS)}`],
      ],
      ["[0] n = 2", (s) => (s.tx.keys[0].zk!.n = 2n), [COUNT_2], ["tx[0] zk n: expected 1, got 2"]],
      ["[0] k = 2", (s) => (s.tx.keys[0].zk!.k = 2n), [COUNT_2], ["tx[0] zk k: expected 1, got 2"]],
      [
        "[0] another hAudList",
        (s) => (s.tx.keys[0].zk!.hAudList = 12345n),
        [COUNT_2],
        [`tx[0] zk hAudList: expected ${MASTER_HAUD}, got 12345`],
      ],
      [
        "[0] another first anchor element",
        (s) => (s.tx.keys[0].zk!.anchorWithHash[0] = 777n),
        [COUNT_2],
        [`tx[0] getAnchor[0]: expected ${MASTER_ANCHOR[0]}, got 777`],
      ],
      [
        "[0] another last anchor element (the on-chain hash)",
        (s) => (s.tx.keys[0].zk!.anchorWithHash[1] = 888n),
        [COUNT_2],
        [`tx[0] getAnchor[1]: expected ${MASTER_ANCHOR[1]}, got 888`],
      ],
      [
        "[0] anchor of another length",
        (s) => s.tx.keys[0].zk!.anchorWithHash.push(999n),
        [COUNT_2],
        ["tx[0] getAnchor length: expected 2, got 3"],
      ],
      [
        "[1] keyType webauthn",
        (s) => (s.tx.keys[1].keyType = "webauthn"),
        [COUNT_2],
        [`tx[1] keyType: expected "address", got "webauthn"`],
      ],
      [
        "[1] logic on another contract",
        (s) => (s.tx.keys[1].logicContract = OTHER_ADDRESS),
        [COUNT_2],
        [`tx[1] logic contract: expected ${json(contracts.addressKeyLogic)}, got ${json(OTHER_ADDRESS)}`],
      ],
      [
        "[1] another signer",
        (s) => (s.tx.keys[1].signer = OTHER_ADDRESS),
        [COUNT_2],
        [`tx[1] cosigner: expected ${json(COSIGNER)}, got ${json(OTHER_ADDRESS)}`],
      ],
    ])("%s → other", (_label, mutate, emptyForm, copy) => {
      expect(classifyMasterKey(birthWith(mutate), EXPECTED)).toEqual({
        kind: "other",
        reasons: notInitialForm(emptyForm, copy),
      });
    });
  });

  it("does not compare key ids", () => {
    const state = birthWith((s) => s.tx.keys.forEach((key) => (key.keyId = 7n)));
    expect(classifyMasterKey(state, EXPECTED)).toEqual({ kind: "initial", reasons: [], initialTxKey: "master" });
  });

  it("compares addresses case-insensitively", () => {
    const state = birthWith((s) => {
      for (const set of [s.master, s.tx]) {
        set.keys[0].logicContract = set.keys[0].logicContract.toLowerCase();
        set.keys[0].zk!.directory = set.keys[0].zk!.directory.toLowerCase();
        set.keys[1].logicContract = set.keys[1].logicContract.toLowerCase();
        set.keys[1].signer = set.keys[1].signer!.toLowerCase();
      }
    });
    expect(classifyMasterKey(state, EXPECTED)).toEqual({ kind: "initial", reasons: [], initialTxKey: "master" });
  });

  describe("split cosigner form", () => {
    const SPLIT: MasterKeyExpectation = { ...EXPECTED, cosigner: { initial: COSIGNER, operational: [OTHER_ADDRESS] } };

    it("accepts a tx key whose signer is the initial cosigner", () => {
      expect(classifyMasterKey(birth(), SPLIT)).toEqual({ kind: "initial", reasons: [], initialTxKey: "master" });
    });

    it("rejects a tx key whose signer is an operational cosigner", () => {
      const state = birthWith((s) => (s.tx.keys[1].signer = OTHER_ADDRESS));
      expect(classifyMasterKey(state, SPLIT)).toEqual({
        kind: "other",
        reasons: notInitialForm(
          ["tx key count: expected 0, got 2"],
          [`tx[1] cosigner: expected ${json(COSIGNER)}, got ${json(OTHER_ADDRESS)}`]
        ),
      });
    });
  });

  describe("initialTxKey is present only for initial", () => {
    const operationalState = (): OnchainKeyState => {
      const { inputs: i, outputs: o } = cosignVectors;
      const zk = i.operationalMaster.zk;
      return birthWith((s) => {
        s.master = {
          threshold: i.operationalMaster.threshold,
          truncated: false,
          keys: [
            {
              index: 0,
              logicContract: i.contracts.zkVerifier3of6,
              keyId: 0n,
              weight: i.operationalMaster.weights[0],
              keyType: "zkOAuth",
              zk: {
                directory: i.contracts.merkleTreeDirectory,
                n: BigInt(zk.n),
                k: BigInt(zk.k),
                hAudList: BigInt(zk.hAudList),
                anchorWithHash: o.onchainGetAnchor.map((v) => BigInt(v)),
              },
            },
            {
              index: 1,
              logicContract: i.contracts.addressKeyLogic,
              keyId: 0n,
              weight: i.operationalMaster.weights[1],
              keyType: "address",
              signer: i.cosigner,
            },
            {
              index: 2,
              logicContract: i.contracts.webAuthnLogic,
              keyId: 0n,
              weight: i.operationalMaster.weights[2],
              keyType: "webauthn",
              webauthn: {
                x: i.passkey.x,
                y: i.passkey.y,
                credentialId: i.passkey.credentialId,
                allowedOriginHash: "0x" + "56".repeat(32),
                allowedRpIdHash: i.passkey.rpIdHash,
              },
            },
          ],
        };
      });
    };

    it.each<[string, () => OnchainKeyState, MasterKeyClassification["kind"]]>([
      ["undeployed", () => ({ ...birth(), deployed: false, master: { ...EMPTY_TX }, tx: { ...EMPTY_TX } }), "undeployed"],
      ["operational", operationalState, "operational"],
      ["other", () => birthWith((s) => (s.tx.threshold = 1)), "other"],
      ["initial/master", birth, "initial"],
      ["initial/empty", () => birthWith((s) => (s.tx = { ...EMPTY_TX })), "initial"],
    ])("%s", (_label, make, kind) => {
      const result = classifyMasterKey(make(), EXPECTED);
      expect(result.kind).toBe(kind);
      expect("initialTxKey" in result).toBe(kind === "initial");
    });
  });

  it("does not look at the copy form when the master key is not the initial one", () => {
    const state = birthWith((s) => (s.master.threshold = 3));
    const { kind, reasons } = classifyMasterKey(state, EXPECTED);
    expect(kind).toBe("other");
    expect(reasons.filter((r) => r.includes("tx key is not a copy"))).toEqual([]);
    expect(reasons).toEqual([
      "not initial master key: master threshold: expected 2, got 3",
      "not initial master key: tx key count: expected 0, got 2",
      "not operational master key: master key count: expected 3, got 2",
    ]);
  });

  describe("copy values count as equal only when both sides are bigints", () => {
    const COPY_PREFIX = "not initial master key: tx key is not a copy of the initial master key: ";
    const copyReasons = (state: OnchainKeyState) => {
      const result = classifyMasterKey(state, EXPECTED);
      expect(result.kind).toBe("other");
      expect("initialTxKey" in result).toBe(false);
      return result.reasons.filter((r) => r.startsWith(COPY_PREFIX)).map((r) => r.slice(COPY_PREFIX.length));
    };

    it("master anchor not a list and hAudList missing on both sides", () => {
      const state = birthWith((s) => {
        const masterZk = s.master.keys[0].zk as unknown as Record<string, unknown>;
        masterZk.hAudList = undefined;
        masterZk.anchorWithHash = 2;
        const txZk = s.tx.keys[0].zk as unknown as Record<string, unknown>;
        txZk.hAudList = undefined;
        txZk.anchorWithHash = [1n, 2n];
      });
      const reasons = copyReasons(state);
      expect(reasons).toHaveLength(2);
      expect(reasons[0].startsWith("tx[0] zk hAudList: expected ")).toBe(true);
      expect(reasons[1].startsWith("tx[0] getAnchor: expected 2, got ")).toBe(true);
    });

    it("hAudList missing on both sides", () => {
      const state = birthWith((s) => {
        (s.master.keys[0].zk as unknown as Record<string, unknown>).hAudList = undefined;
        (s.tx.keys[0].zk as unknown as Record<string, unknown>).hAudList = undefined;
      });
      const reasons = copyReasons(state);
      expect(reasons).toHaveLength(1);
      expect(reasons[0].startsWith("tx[0] zk hAudList: expected ")).toBe(true);
    });

    it("the same string anchor element on both sides", () => {
      const state = birthWith((s) => {
        (s.master.keys[0].zk!.anchorWithHash as unknown[])[0] = "7";
        (s.tx.keys[0].zk!.anchorWithHash as unknown[])[0] = "7";
      });
      expect(copyReasons(state)).toEqual(['tx[0] getAnchor[0]: expected "7", got "7"']);
    });

    it("the recorded wallet stays initial/master", () => {
      expect(classifyMasterKey(birth(), EXPECTED)).toEqual({ kind: "initial", reasons: [], initialTxKey: "master" });
    });
  });

  describe("never throws on malformed tx keys", () => {
    it.each<[string, (s: OnchainKeyState) => void]>([
      ["tx undefined", (s) => ((s as unknown as { tx: undefined }).tx = undefined)],
      ["tx.keys not a list", (s) => ((s.tx as unknown as { keys: unknown }).keys = "keys")],
      ["tx.keys[0] null", (s) => ((s.tx.keys as unknown[])[0] = null)],
      [
        "zk fields as strings",
        (s) => {
          const zk = s.tx.keys[0].zk as unknown as Record<string, unknown>;
          zk.n = "1";
          zk.k = "1";
          zk.hAudList = MASTER_HAUD;
          zk.anchorWithHash = "anchor";
        },
      ],
      ["zk anchor elements as strings", (s) => ((s.tx.keys[0].zk!.anchorWithHash as unknown[]) = [...MASTER_ANCHOR])],
    ])("%s → other", (_label, mutate) => {
      const state = birthWith(mutate);
      let result: MasterKeyClassification | undefined;
      expect(() => (result = classifyMasterKey(state, EXPECTED))).not.toThrow();
      expect(result!.kind).toBe("other");
      expect("initialTxKey" in result!).toBe(false);
    });
  });
});

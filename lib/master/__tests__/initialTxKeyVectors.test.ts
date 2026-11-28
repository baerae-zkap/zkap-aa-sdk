/**
 * Known-answer tests against `fixtures/birth-txkey-6492-vectors.json`: the two initial
 * tx key forms of one initial master key, recorded on a local test chain. The vectors
 * are canonical; these tests check this package against them.
 */
import { ethers } from "ethers";
import { ZkapBuilder } from "../../builders/ZkapBuilder";
import { ZkapFactoryBuilder } from "../../builders/ZkapFactoryBuilder";
import { ZkapCreator } from "../../builders/ZkapCreator";
import { ZkapAccountABI, ZkapAccountFactoryABI } from "../../types/abi";
import { encodeInitialTxKey } from "../initialTxKey";
import { ERC1967_PROXY_CREATION_CODE } from "./fixtures/erc1967ProxyCreationCode";
import { loadVectors } from "./fixtures/vectors";
import {
  loadInitialTxKeyVectors,
  readInitialTxKeyVectorsFile,
} from "../../__tests__/helpers/initialTxKeyVectors";

const { inputs, outputs } = loadInitialTxKeyVectors();
const { contracts } = inputs;
const M = outputs.encodedMasterKey;
const FORMS = ["empty", "master"] as const;
const RPC_URL = "http://127.0.0.1:8545";
const ENTRY_POINT = "0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108";
// 20-byte factory + 4-byte selector + salt + two offsets + M (32-byte length + 800 bytes)
// + T (32-byte length, plus 800 bytes for the master form).
const INIT_CODE_BYTES = { empty: 984, master: 1784 } as const;

describe("initial tx key vectors", () => {
  describe.each(FORMS)("%s form", (form) => {
    const vector = outputs.forms[form];
    const T = vector.encodedTxKey;

    it("encodeInitialTxKey gives the vector encodedTxKey", () => {
      expect(encodeInitialTxKey(form, M)).toBe(T);
    });

    it("ZkapBuilder.setInitCode gives the vector initCode", () => {
      const builder = new ZkapBuilder({ chainId: inputs.chainId, entryPoint: ENTRY_POINT, enUrl: RPC_URL });
      builder.setInitCode(contracts.factory, inputs.salt, { encodedMasterKey: M, encodedTxKey: T });
      const { initCode } = builder.setSender(vector.address).getUserOp();

      expect(initCode).toBe(vector.initCode);
      expect(ethers.dataLength(initCode)).toBe(vector.initCodeBytes);
      expect(vector.initCodeBytes).toBe(INIT_CODE_BYTES[form]);
      expect(ethers.concat([contracts.factory, vector.createAccountCalldata]).toLowerCase()).toBe(vector.initCode);
    });

    describe("address: the factory is asked calcAccountAddress(salt, M, T)", () => {
      const factoryInterface = new ethers.Interface(ZkapAccountFactoryABI);
      const expectedCallData = factoryInterface.encodeFunctionData("calcAccountAddress", [inputs.salt, M, T]);
      let calls: ethers.TransactionRequest[];

      beforeEach(() => {
        calls = [];
        jest
          .spyOn(ethers.JsonRpcProvider.prototype, "call")
          .mockImplementation(async (tx: ethers.TransactionRequest) => {
            calls.push(tx);
            return factoryInterface.encodeFunctionResult("calcAccountAddress", [vector.address]);
          });
      });

      afterEach(() => {
        jest.restoreAllMocks();
      });

      it("ZkapFactoryBuilder.calcAccountAddress", async () => {
        const factory = new ZkapFactoryBuilder(contracts.factory, RPC_URL);
        const address = await factory.calcAccountAddress(inputs.salt, M, T);

        expect(address).toBe(vector.address);
        expect(calls).toHaveLength(1);
        expect(String(calls[0].to).toLowerCase()).toBe(contracts.factory.toLowerCase());
        expect(calls[0].data).toBe(expectedCallData);
      });

      it("ZkapCreator.deriveZkapAddress", async () => {
        const creator = new ZkapCreator({
          chainId: inputs.chainId,
          entryPoint: ENTRY_POINT,
          zkapFactory: contracts.factory,
          enUrl: RPC_URL,
          salt: inputs.salt,
          encodedMasterKey: M,
          encodedTxKey: T,
        });
        const address = await creator.deriveZkapAddress();

        expect(address).toBe(vector.address);
        expect(calls).toHaveLength(1);
        expect(String(calls[0].to).toLowerCase()).toBe(contracts.factory.toLowerCase());
        expect(calls[0].data).toBe(expectedCallData);
        expect(creator.getUserOp().initCode).toBe(vector.initCode);
      });
    });
  });

  describe("address: local CREATE2 recomputation (test-only proxy creation code)", () => {
    const accountInterface = new ethers.Interface(ZkapAccountABI);

    function create2Address(encodedMasterKey: string, encodedTxKey: string): string {
      const initializeCalldata = accountInterface.encodeFunctionData("initialize", [encodedMasterKey, encodedTxKey]);
      const constructorArgs = ethers.AbiCoder.defaultAbiCoder().encode(
        ["address", "bytes"],
        [contracts.accountImplementation, initializeCalldata]
      );
      const initCodeHash = ethers.keccak256(ethers.concat([ERC1967_PROXY_CREATION_CODE, constructorArgs]));
      return ethers.getCreate2Address(contracts.factory, ethers.toBeHex(BigInt(inputs.salt), 32), initCodeHash);
    }

    it.each(FORMS)("%s form matches the vector address", (form) => {
      expect(create2Address(M, outputs.forms[form].encodedTxKey)).toBe(outputs.forms[form].address);
    });

    it("the two forms have different addresses", () => {
      expect(outputs.forms.empty.address).not.toBe(outputs.forms.master.address);
    });
  });

  describe("consistency with the master-key vectors", () => {
    const masterKeyVectors = loadVectors();

    it("uses the same initial master key, salt and contracts", () => {
      expect(M).toBe(masterKeyVectors.outputs.initialMaster);
      expect(inputs.salt).toBe(masterKeyVectors.inputs.salt);
      for (const [name, address] of Object.entries(contracts)) {
        expect(address).toBe(masterKeyVectors.inputs.contracts[name as keyof typeof masterKeyVectors.inputs.contracts]);
      }
    });

    it("the empty form address is the master-key vectors' wallet address", () => {
      expect(outputs.forms.empty.address).toBe(masterKeyVectors.outputs.walletAddress);
    });
  });

  it("fixture file sha256 is pinned", () => {
    expect(ethers.sha256(readInitialTxKeyVectorsFile()).slice(2)).toBe(
      "f192f24cbe515c8f2297db09a41d01e5a83be996f097b9f3bd1a8d3f3172442e"
    );
  });
});

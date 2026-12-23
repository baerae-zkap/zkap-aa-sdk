/**
 * ZkOidcSigner over an account message digest: `signUserOpHash` takes any 32-byte hash
 * whose value mod r is the proof's sharedInputs[3].
 */
import { ethers } from "ethers";
import { ZkOidcSigner } from "../ZkOidcSigner";
import { AaOperationError, AaOperationErrorCode } from "../../errors";
import { loadInitialTxKeyVectors } from "../../__tests__/helpers/initialTxKeyVectors";

const vectors = loadInitialTxKeyVectors();
const ZK_TYPES = ["uint256[6]", "uint256[]", "uint256[]", "uint256[16][]"];

function signerFor(zkSignature: string): ZkOidcSigner {
  const [shared, jwtExp, partialRhs, proofs] = ethers.AbiCoder.defaultAbiCoder().decode(ZK_TYPES, zkSignature);
  const toDecimal = (list: Iterable<bigint>) => Array.from(list, (value) => value.toString());
  const signer = new ZkOidcSigner();
  signer.setProofData({
    sharedInputs: toDecimal(shared),
    jwtExpList: toDecimal(jwtExp),
    partialRhsList: toDecimal(partialRhs),
    proofs: Array.from(proofs as Iterable<Iterable<bigint>>, toDecimal),
  });
  return signer;
}

describe("ZkOidcSigner with an account message digest", () => {
  describe.each(vectors.outputs.messages.map((m) => [m.id, m] as const))("%s", (_id, m) => {
    it("signUserOpHash(digest) returns the vector zkSignature", async () => {
      await expect(signerFor(m.zkSignature).signUserOpHash(m.digest)).resolves.toEqual([m.zkSignature]);
    });

    it("signUserOpHash(hash) throws SIGNER_PROOF_INVALID", async () => {
      const promise = signerFor(m.zkSignature).signUserOpHash(m.hash);
      await expect(promise).rejects.toBeInstanceOf(AaOperationError);
      await expect(signerFor(m.zkSignature).signUserOpHash(m.hash)).rejects.toMatchObject({
        code: AaOperationErrorCode.SIGNER_PROOF_INVALID,
      });
    });
  });
});

/**
 * The zk signature ZkOidcSigner encodes for a BLS12-381 proof is byte-for-byte the one the
 * ZKAP contracts' test helper builds for the same proof (fixture copied from that helper).
 */
import fs from "fs";
import path from "path";
import { ethers } from "ethers";
import { ZkOidcSigner } from "../ZkOidcSigner";

interface LayoutFixture {
  proof: { a: string[]; b: { x: string[]; y: string[] }; c: string[] };
  sharedInputs: string[];
  jwtExpList: string[];
  partialRhsList: string[];
  zkSignature: string;
}

const fx: LayoutFixture = JSON.parse(
  fs.readFileSync(path.join(__dirname, "fixtures/bls12-381-1of1-zk-signature.json"), "utf8")
);
const ZK_TYPES = ["uint256[6]", "uint256[]", "uint256[]", "uint256[16][]"];
const LO_MASK = (1n << 256n) - 1n;

/** Coordinates in the verifier's order: A.x, A.y, B.x.c0, B.x.c1, B.y.c0, B.y.c1, C.x, C.y. */
const coordinates = [fx.proof.a[0], fx.proof.a[1], fx.proof.b.x[0], fx.proof.b.x[1], fx.proof.b.y[0], fx.proof.b.y[1], fx.proof.c[0], fx.proof.c[1]].map(BigInt);
/** The 16 words the proving SDK hands the signer: each coordinate as (hi, lo). */
const words = coordinates.flatMap((v) => [v >> 256n, v & LO_MASK]);
/** 32-byte hash whose value mod r is the proof's h_sign_user_op. */
const signedHash = ethers.zeroPadValue(ethers.toBeHex(BigInt(fx.sharedInputs[3])), 32);

async function sign(proof: string[]): Promise<string[]> {
  const signer = new ZkOidcSigner();
  signer.setProofData({
    sharedInputs: fx.sharedInputs,
    jwtExpList: fx.jwtExpList,
    partialRhsList: fx.partialRhsList,
    proofs: [proof],
  });
  return signer.signUserOpHash(signedHash);
}

describe("ZkOidcSigner BLS12-381 proof layout", () => {
  it("the fixture signature carries the proof as (hi, lo) words in the verifier's coordinate order", () => {
    const [, , , proofs] = ethers.AbiCoder.defaultAbiCoder().decode(ZK_TYPES, fx.zkSignature);
    const decoded = (proofs[0] as bigint[]).map(BigInt);
    expect(decoded).toHaveLength(16);
    const recombined = Array.from({ length: 8 }, (_, k) => (decoded[2 * k] << 256n) + decoded[2 * k + 1]);
    expect(recombined).toEqual(coordinates);
    for (let k = 0; k < 8; k++) expect(decoded[2 * k] < 1n << 128n).toBe(true);
  });

  it("encodes decimal words to the contracts' bytes", async () => {
    await expect(sign(words.map(String))).resolves.toEqual([fx.zkSignature]);
  });

  it("encodes 0x-hex words to the same bytes", async () => {
    await expect(sign(words.map((w) => ethers.toBeHex(w)))).resolves.toEqual([fx.zkSignature]);
  });
});

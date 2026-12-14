/**
 * ZkOidcSigner tests
 *
 * Signer that performs OAuth OIDC authentication using ZK proofs
 */

import { ZkOidcSigner } from '../ZkOidcSigner';
import { PrimitiveAccountKeyTypes } from '../../types/AccountKey';
import { ethers } from 'ethers';

// sharedInputs[3] = userOpHash mod SNARK_SCALAR_FIELD
// BLS12-381 scalar field order r (independent literal, not the package constant)
const SNARK_SCALAR_FIELD = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
// BLS12-381 base field order p
const BASE_FIELD = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;
function computeHSignUserOp(userOpHash: string): string {
  return (BigInt(userOpHash) % SNARK_SCALAR_FIELD).toString();
}

describe('ZkOidcSigner', () => {
  describe('constructor', () => {
    it('should set keyTypes to keyZkOAuthRS256', () => {
      const signer = new ZkOidcSigner();

      expect(signer.keyTypes).toEqual([PrimitiveAccountKeyTypes.keyZkOAuthRS256]);
      expect(signer.keyTypes[0]).toBe(6);
    });
  });

  describe('setProofData', () => {
    it('should set proof data (sharedInputs, jwtExpList, partialRhsList, proofs)', () => {
      const userOpHash = '0x' + 'ab'.repeat(32);
      const signer = new ZkOidcSigner();
      const mockSharedInputs = Array(6).fill('0').map((_, i) => i === 3 ? computeHSignUserOp(userOpHash) : `${i}`);
      const mockJwtExpList = ['1700000000', '1700000001'];
      const mockPartialRhsList = ['100', '200'];
      const mockProofs = [
        Array(16).fill('0').map((_, i) => `${i}`),
        Array(16).fill('0').map((_, i) => `${i + 100}`)
      ];

      signer.setProofData({ sharedInputs: mockSharedInputs, jwtExpList: mockJwtExpList, partialRhsList: mockPartialRhsList, proofs: mockProofs });

      // After setting, signUserOpHash should work
      expect(async () => await signer.signUserOpHash(userOpHash)).not.toThrow();
    });

    it('should throw when sharedInputs is not 6 elements', () => {
      const signer = new ZkOidcSigner();
      expect(() => signer.setProofData({
        sharedInputs: ['1', '2', '3'],
        jwtExpList: ['1700000000'],
        partialRhsList: ['100'],
        proofs: [Array(16).fill('0')],
      })).toThrow('setProofData: sharedInputs must be an array of 6 elements, got 3');
    });

    it('should throw when jwtExpList is not an array', () => {
      const signer = new ZkOidcSigner();
      expect(() => signer.setProofData({
        sharedInputs: Array(6).fill('0'),
        jwtExpList: 'not-array' as any,
        partialRhsList: ['100'],
        proofs: [Array(16).fill('0')],
      })).toThrow('setProofData: jwtExpList must be an array');
    });

    it('should throw when partialRhsList is not an array', () => {
      const signer = new ZkOidcSigner();
      expect(() => signer.setProofData({
        sharedInputs: Array(6).fill('0'),
        jwtExpList: ['1700000000'],
        partialRhsList: 'not-array' as any,
        proofs: [Array(16).fill('0')],
      })).toThrow('setProofData: partialRhsList must be an array');
    });

    it('should throw when proofs is empty', () => {
      const signer = new ZkOidcSigner();
      expect(() => signer.setProofData({
        sharedInputs: Array(6).fill('0'),
        jwtExpList: [],
        partialRhsList: [],
        proofs: [],
      })).toThrow('setProofData: proofs must be a non-empty array');
    });

    it('should throw when jwtExpList.length !== proofs.length', () => {
      const signer = new ZkOidcSigner();
      expect(() => signer.setProofData({
        sharedInputs: Array(6).fill('0'),
        jwtExpList: ['1700000000'],
        partialRhsList: ['100', '200'],
        proofs: [Array(16).fill('0'), Array(16).fill('0')],
      })).toThrow('setProofData: jwtExpList.length (1) must equal proofs.length (2)');
    });

    it('should throw when partialRhsList.length !== proofs.length', () => {
      const signer = new ZkOidcSigner();
      expect(() => signer.setProofData({
        sharedInputs: Array(6).fill('0'),
        jwtExpList: ['1700000000', '1700000001'],
        partialRhsList: ['100'],
        proofs: [Array(16).fill('0'), Array(16).fill('0')],
      })).toThrow('setProofData: partialRhsList.length (1) must equal proofs.length (2)');
    });

    it('should throw when a proof element is not 16 elements', () => {
      const signer = new ZkOidcSigner();
      expect(() => signer.setProofData({
        sharedInputs: Array(6).fill('0'),
        jwtExpList: ['1700000000', '1700000001'],
        partialRhsList: ['100', '200'],
        proofs: [Array(16).fill('0'), Array(5).fill('0')],
      })).toThrow('setProofData: proofs[1] must be an array of 16 elements, got 5');
    });

    it('should throw when sharedInputs contains non-numeric string', () => {
      const signer = new ZkOidcSigner();
      expect(() => signer.setProofData({
        sharedInputs: ['0', '1', '2', 'abc', '4', '5'],
        jwtExpList: ['1700000000'],
        partialRhsList: ['100'],
        proofs: [Array(16).fill('0')],
      })).toThrow('setProofData: sharedInputs[3] must be a decimal or 0x-hex string');
    });

    it('should throw when jwtExpList element is not a decimal or 0x-hex string', () => {
      const signer = new ZkOidcSigner();
      expect(() => signer.setProofData({
        sharedInputs: ['0', '1', '2', '3', '4', '5'],
        jwtExpList: ['1e9'],
        partialRhsList: ['100'],
        proofs: [Array(16).fill('0')],
      })).toThrow('setProofData: jwtExpList[0] must be a decimal or 0x-hex string');
    });

    it('should throw when jwtExpList element is out of BLS12-381 scalar field range', () => {
      const signer = new ZkOidcSigner();
      const outOfRange = SNARK_SCALAR_FIELD.toString();
      expect(() => signer.setProofData({
        sharedInputs: Array(6).fill('0'),
        jwtExpList: [outOfRange],
        partialRhsList: ['100'],
        proofs: [Array(16).fill('0')],
      })).toThrow('jwtExpList[0] is out of BLS12-381 scalar field range');
    });

    it('should throw when partialRhsList element is out of BLS12-381 scalar field range', () => {
      const signer = new ZkOidcSigner();
      const outOfRange = SNARK_SCALAR_FIELD.toString();
      expect(() => signer.setProofData({
        sharedInputs: Array(6).fill('0'),
        jwtExpList: ['1700000000'],
        partialRhsList: [outOfRange],
        proofs: [Array(16).fill('0')],
      })).toThrow('partialRhsList[0] is out of BLS12-381 scalar field range');
    });

    describe('proof words', () => {
      const setProof = (proof: string[]) => new ZkOidcSigner().setProofData({
        sharedInputs: Array(6).fill('0'),
        jwtExpList: ['1700000000'],
        partialRhsList: ['100'],
        proofs: [proof],
      });
      const hiLo = (v: bigint) => [(v >> 256n).toString(), (v & ((1n << 256n) - 1n)).toString()];

      it('accepts words at or above the scalar field order (they are base field halves)', () => {
        const proof = Array(16).fill('0');
        proof[1] = SNARK_SCALAR_FIELD.toString();
        proof[3] = ((1n << 256n) - 1n).toString();
        expect(() => setProof(proof)).not.toThrow();
      });

      it('accepts 0x-hex words', () => {
        expect(() => setProof(Array(16).fill('0x1f'))).not.toThrow();
      });

      it.each([0, 2, 4, 6, 8, 10, 12, 14])(
        'accepts a coordinate of p - 1 and rejects p with CRYPTO_FIELD_RANGE (words %i and the next)',
        (hi) => {
          const below = Array(16).fill('0');
          [below[hi], below[hi + 1]] = hiLo(BASE_FIELD - 1n);
          expect(() => setProof(below)).not.toThrow();

          const at = Array(16).fill('0');
          [at[hi], at[hi + 1]] = hiLo(BASE_FIELD);
          expect(() => setProof(at)).toThrow(
            expect.objectContaining({ code: 'ZKAP_AA_OP_CRYPTO_FIELD_RANGE', operation: 'set_proof_data' })
          );
        }
      );

      it.each([
        ['2^256', (1n << 256n).toString()],
        ['negative', '-1'],
        ['empty', ''],
        ['hex without 0x', 'ff'],
        ['spaces', ' 1'],
        ['hex of 65 digits', '0x' + '0'.repeat(65)],
        ['0X prefix', '0X1f'],
      ])('rejects a word that is not a uint256 string (%s) with SIGNER_PROOF_INVALID', (_name, word) => {
        const proof = Array(16).fill('0');
        proof[5] = word;
        expect(() => setProof(proof)).toThrow(expect.objectContaining({ code: 'ZKAP_AA_OP_SIGNER_PROOF_INVALID' }));
      });
    });

    describe('values that are not strings', () => {
      const valid = () => ({
        sharedInputs: Array(6).fill('0') as unknown[],
        jwtExpList: ['1700000000'] as unknown[],
        partialRhsList: ['100'] as unknown[],
        proofs: [Array(16).fill('0')] as unknown[][],
      });
      const set = (data: ReturnType<typeof valid>) => new ZkOidcSigner().setProofData(data as any);
      const invalid = expect.objectContaining({ code: 'ZKAP_AA_OP_SIGNER_PROOF_INVALID', operation: 'set_proof_data' });

      it.each([
        ['a bigint', 7n],
        ['a number', 7],
        ['null', null],
        ['undefined', undefined],
        ['an object', {}],
      ])('rejects %s in each list with SIGNER_PROOF_INVALID (an AaOperationError, not a TypeError)', (_name, value) => {
        const shared = valid();
        shared.sharedInputs[2] = value;
        expect(() => set(shared)).toThrow(invalid);

        const jwtExp = valid();
        jwtExp.jwtExpList[0] = value;
        expect(() => set(jwtExp)).toThrow(invalid);

        const partialRhs = valid();
        partialRhs.partialRhsList[0] = value;
        expect(() => set(partialRhs)).toThrow(invalid);

        const proofWord = valid();
        proofWord.proofs[0][9] = value;
        expect(() => set(proofWord)).toThrow(invalid);
      });

      it.each([
        ['null', null],
        ['undefined', undefined],
        ['a string', 'proof'],
      ])('rejects %s in place of the data object with SIGNER_PROOF_INVALID', (_name, data) => {
        expect(() => new ZkOidcSigner().setProofData(data as any)).toThrow(invalid);
      });

      it('rejects a hole in a sparse array instead of skipping it', () => {
        const shared = valid();
        delete shared.sharedInputs[4];
        expect(() => set(shared)).toThrow(invalid);

        const jwtExp = valid();
        jwtExp.jwtExpList = new Array(1);
        expect(() => set(jwtExp)).toThrow(invalid);

        const partialRhs = valid();
        partialRhs.partialRhsList = new Array(1);
        expect(() => set(partialRhs)).toThrow(invalid);

        const proofWord = valid();
        delete proofWord.proofs[0][15];
        expect(() => set(proofWord)).toThrow(invalid);

        const proofs = valid();
        proofs.proofs = new Array(1);
        expect(() => set(proofs)).toThrow(invalid);
      });
    });

    it('accepts public inputs of r - 1 and rejects r with CRYPTO_FIELD_RANGE in every list', () => {
      const max = (SNARK_SCALAR_FIELD - 1n).toString();
      const outOfRange = SNARK_SCALAR_FIELD.toString();
      const data = (value: string) => ({
        sharedInputs: Array(6).fill(value),
        jwtExpList: [value],
        partialRhsList: [value],
        proofs: [Array(16).fill('0')],
      });
      expect(() => new ZkOidcSigner().setProofData(data(max))).not.toThrow();

      const rangeError = expect.objectContaining({ code: 'ZKAP_AA_OP_CRYPTO_FIELD_RANGE', operation: 'set_proof_data' });
      for (let i = 0; i < 6; i++) {
        const shared = data(max);
        shared.sharedInputs[i] = outOfRange;
        expect(() => new ZkOidcSigner().setProofData(shared)).toThrow(rangeError);
      }
      expect(() => new ZkOidcSigner().setProofData({ ...data(max), jwtExpList: [outOfRange] })).toThrow(rangeError);
      expect(() => new ZkOidcSigner().setProofData({ ...data(max), partialRhsList: [outOfRange] })).toThrow(rangeError);
    });

    it('should throw when sharedInputs element is out of BLS12-381 scalar field range', () => {
      const signer = new ZkOidcSigner();
      const outOfRange = SNARK_SCALAR_FIELD.toString();
      expect(() => signer.setProofData({
        sharedInputs: ['0', '0', '0', outOfRange, '0', '0'],
        jwtExpList: ['1700000000'],
        partialRhsList: ['100'],
        proofs: [Array(16).fill('0')],
      })).toThrow('sharedInputs[3] is out of BLS12-381 scalar field range');
    });
  });

  describe('signUserOpHash', () => {
    const mockUserOpHash = '0x' + 'ab'.repeat(32);

    it('should throw when proof data not set', async () => {
      const signer = new ZkOidcSigner();

      await expect(signer.signUserOpHash(mockUserOpHash))
        .rejects.toThrow('sharedInputs, jwtExpList, partialRhsList, and proofs must be set before signing');
    });

    it('should throw when userOpHash is not a valid 32-byte hex string', async () => {
      const signer = new ZkOidcSigner();
      const mockSharedInputs = Array(6).fill('0').map((_, i) => i === 3 ? computeHSignUserOp(mockUserOpHash) : `${i}`);
      signer.setProofData({
        sharedInputs: mockSharedInputs,
        jwtExpList: ['1700000000'],
        partialRhsList: ['100'],
        proofs: [Array(16).fill('0')],
      });

      await expect(signer.signUserOpHash('invalid-hash'))
        .rejects.toThrow('userOpHash must be a 0x-prefixed 32-byte hex string');
    });

    it('should throw when sharedInputs[3] does not match userOpHash mod SNARK_SCALAR_FIELD', async () => {
      const signer = new ZkOidcSigner();
      // sharedInputs[3] = "3" which won't match the computed value for mockUserOpHash
      const wrongSharedInputs = Array(6).fill('0').map((_, i) => `${i}`);
      const mockJwtExpList = ['1700000000', '1700000001'];
      const mockPartialRhsList = ['100', '200'];
      const mockProofs = [
        Array(16).fill('0').map((_, i) => `${i}`),
        Array(16).fill('0').map((_, i) => `${i + 100}`)
      ];

      signer.setProofData({ sharedInputs: wrongSharedInputs, jwtExpList: mockJwtExpList, partialRhsList: mockPartialRhsList, proofs: mockProofs });

      await expect(signer.signUserOpHash(mockUserOpHash))
        .rejects.toThrow('signUserOpHash: proof does not match userOpHash. sharedInputs[3] must equal userOpHash mod SNARK_SCALAR_FIELD');
    });

    it('should return encoded signature when proof data is set with correct sharedInputs[3]', async () => {
      const signer = new ZkOidcSigner();
      const mockSharedInputs = Array(6).fill('0').map((_, i) => i === 3 ? computeHSignUserOp(mockUserOpHash) : `${i}`);
      const mockJwtExpList = ['1700000000', '1700000001'];
      const mockPartialRhsList = ['100', '200'];
      const mockProofs = [
        Array(16).fill('0').map((_, i) => `${i}`),
        Array(16).fill('0').map((_, i) => `${i + 100}`)
      ];

      signer.setProofData({ sharedInputs: mockSharedInputs, jwtExpList: mockJwtExpList, partialRhsList: mockPartialRhsList, proofs: mockProofs });
      const signatures = await signer.signUserOpHash(mockUserOpHash);

      expect(Array.isArray(signatures)).toBe(true);
      expect(signatures.length).toBe(1);
      expect(signatures[0]).toMatch(/^0x/);
    });

    it('should throw when signing with different userOpHash than sharedInputs[3] binding', async () => {
      const signer = new ZkOidcSigner();
      const hashA = '0x' + '11'.repeat(32);
      const hashB = '0x' + '22'.repeat(32);
      // sharedInputs[3] matches hashA
      const mockSharedInputs = Array(6).fill('0').map((_, i) => i === 3 ? computeHSignUserOp(hashA) : `${i}`);
      const mockJwtExpList = ['1700000000', '1700000001'];
      const mockPartialRhsList = ['100', '200'];
      const mockProofs = [
        Array(16).fill('0').map((_, i) => `${i}`),
        Array(16).fill('0').map((_, i) => `${i + 100}`)
      ];

      signer.setProofData({ sharedInputs: mockSharedInputs, jwtExpList: mockJwtExpList, partialRhsList: mockPartialRhsList, proofs: mockProofs });

      // Signing with hashB should fail since sharedInputs[3] was computed for hashA
      await expect(signer.signUserOpHash(hashB))
        .rejects.toThrow('signUserOpHash: proof does not match userOpHash. sharedInputs[3] must equal userOpHash mod SNARK_SCALAR_FIELD');
    });

    it('should encode as uint256[6], uint256[], uint256[], uint256[16][] format', async () => {
      const signer = new ZkOidcSigner();
      const testUserOpHash = '0x' + 'ab'.repeat(32);
      const mockSharedInputs = ['1', '2', '3', computeHSignUserOp(testUserOpHash), '5', '6'];
      const mockJwtExpList = ['1700000000', '1700000001'];
      const mockPartialRhsList = ['100', '200'];
      const mockProofs = [
        Array.from({ length: 16 }, (_, i) => `${10 * (i + 1)}`),
        Array.from({ length: 16 }, (_, i) => `${10 * (i + 1) + 1}`)
      ];

      signer.setProofData({ sharedInputs: mockSharedInputs, jwtExpList: mockJwtExpList, partialRhsList: mockPartialRhsList, proofs: mockProofs });
      const signatures = await signer.signUserOpHash(testUserOpHash);

      // Should be ABI encoded
      expect(signatures[0]).toMatch(/^0x/);

      // Decode and verify structure
      const abiCoder = ethers.AbiCoder.defaultAbiCoder();
      const decoded = abiCoder.decode(
        ["uint256[6]", "uint256[]", "uint256[]", "uint256[16][]"],
        signatures[0]
      );

      expect(decoded[0].length).toBe(6); // sharedInputs
      expect(decoded[1].length).toBe(2); // jwtExpList (K=2)
      expect(decoded[2].length).toBe(2); // partialRhsList (K=2)
      expect(decoded[3].length).toBe(2); // proofs (K=2)
      expect(decoded[3][0].map(String)).toEqual(mockProofs[0]); // each proof is its 16 words, as given
      expect(decoded[3][1].map(String)).toEqual(mockProofs[1]);
    });

    it('encodes 0x-hex public inputs, as the proving SDK returns them, to the same bytes as decimal', async () => {
      const userOpHash = ethers.keccak256(ethers.toUtf8Bytes('hex-inputs'));
      const decimal = {
        sharedInputs: ['11', '22', '33', computeHSignUserOp(userOpHash), '44', '55'],
        jwtExpList: ['1700000000'],
        partialRhsList: ['100'],
        proofs: [Array(16).fill('0').map((_, i) => `${i}`)],
      };
      const hex = (v: string) => '0x' + BigInt(v).toString(16).padStart(64, '0');
      const hexed = {
        sharedInputs: decimal.sharedInputs.map(hex),
        jwtExpList: decimal.jwtExpList.map(hex),
        partialRhsList: decimal.partialRhsList.map(hex),
        proofs: decimal.proofs,
      };

      const a = new ZkOidcSigner();
      a.setProofData(decimal);
      const b = new ZkOidcSigner();
      b.setProofData(hexed);
      expect(await b.signUserOpHash(userOpHash)).toEqual(await a.signUserOpHash(userOpHash));
    });

    it("signs the values given to setProofData, not later changes to the caller's arrays", async () => {
      const userOpHash = ethers.keccak256(ethers.toUtf8Bytes('copied-inputs'));
      const make = () => ({
        sharedInputs: ['11', '22', '33', computeHSignUserOp(userOpHash), '44', '55'],
        jwtExpList: ['1700000000'],
        partialRhsList: ['100'],
        proofs: [Array(16).fill('0').map((_, i) => `${i}`)],
      });

      const untouched = new ZkOidcSigner();
      untouched.setProofData(make());

      const data = make();
      const signer = new ZkOidcSigner();
      signer.setProofData(data);
      data.sharedInputs[0] = '999';
      data.jwtExpList[0] = '1';
      data.partialRhsList[0] = 'not a number';
      data.proofs[0][0] = (1n << 255n).toString(); // with words[1], a coordinate above p
      data.proofs[0][5] = 'not a number';
      data.proofs.push(Array(16).fill('0')); // a second proof without its jwtExp / partialRhs

      expect(await signer.signUserOpHash(userOpHash)).toEqual(await untouched.signUserOpHash(userOpHash));
    });

    it('should produce consistent signatures for same userOpHash', async () => {
      const signer = new ZkOidcSigner();
      const testUserOpHash = '0x' + 'ab'.repeat(32);
      const mockSharedInputs = Array(6).fill('0').map((_, i) => i === 3 ? computeHSignUserOp(testUserOpHash) : `${i * 1000}`);
      const mockJwtExpList = ['1700000000', '1700000001'];
      const mockPartialRhsList = ['10000', '20000'];
      const mockProofs = [
        Array(16).fill('0').map((_, i) => `${i * 100}`),
        Array(16).fill('0').map((_, i) => `${i * 200}`)
      ];

      signer.setProofData({ sharedInputs: mockSharedInputs, jwtExpList: mockJwtExpList, partialRhsList: mockPartialRhsList, proofs: mockProofs });

      const sig1 = await signer.signUserOpHash(testUserOpHash);
      const sig2 = await signer.signUserOpHash(testUserOpHash);

      expect(sig1[0]).toBe(sig2[0]);
    });

    it('should produce different signatures for different proofs (with correct hash bindings)', async () => {
      const signer1 = new ZkOidcSigner();
      const signer2 = new ZkOidcSigner();

      const testUserOpHash = '0x' + 'ab'.repeat(32);
      const hSignUserOp = computeHSignUserOp(testUserOpHash);

      const sharedInputs1 = Array(6).fill('100').map((v, i) => i === 3 ? hSignUserOp : v);
      const sharedInputs2 = Array(6).fill('100').map((v, i) => i === 3 ? hSignUserOp : v);
      const jwtExpList1 = ['1700000000', '1700000001'];
      const jwtExpList2 = ['1700000002', '1700000003'];
      const partialRhsList1 = ['10', '20'];
      const partialRhsList2 = ['30', '40'];
      const proofs1 = [Array(16).fill('1'), Array(16).fill('2')];
      const proofs2 = [Array(16).fill('3'), Array(16).fill('4')];

      signer1.setProofData({ sharedInputs: sharedInputs1, jwtExpList: jwtExpList1, partialRhsList: partialRhsList1, proofs: proofs1 });
      signer2.setProofData({ sharedInputs: sharedInputs2, jwtExpList: jwtExpList2, partialRhsList: partialRhsList2, proofs: proofs2 });

      const sig1 = await signer1.signUserOpHash(testUserOpHash);
      const sig2 = await signer2.signUserOpHash(testUserOpHash);

      expect(sig1[0]).not.toBe(sig2[0]);
    });
  });
});

/**
 * Known-answer vectors in `fixtures/siwe-message-vectors.json`. Read with `fs` rather than
 * a JSON import: JSON is not a program root of the package build (see tsconfig.json).
 */
import { createHash } from "crypto";
import fs from "fs";
import path from "path";
import { AaOperationErrorCode } from "../../errors";
import { loadInitialTxKeyVectors } from "../../__tests__/helpers/initialTxKeyVectors";
import { checkSiweMessage, type SiweMessagePolicy, type SiweMessageValidity } from "../check";
import { SiweMessageError, SiweMessageRejection } from "../errors";
import { parseSiweMessage, type SiweMessageFields } from "../parse";

const FIXTURE_PATH = path.resolve(__dirname, "../../../fixtures/siwe-message-vectors.json");
const FIXTURE_SHA256 = "bddbb99df838a31ae68ebcf8a25df6617c519dbd80a799a6ff9e677c50d32e43";

interface Vectors {
  description: string;
  notes: string[];
  policies: Record<string, SiweMessagePolicy>;
  accept: { id: string; message: string; policy: string; now: string; fields: SiweMessageFields; validity: SiweMessageValidity }[];
  rejectParse: { id: string; message: string; reason: string }[];
  rejectCheck: { id: string; message: string; policy: string; now: string; reason: string }[];
}

const raw = fs.readFileSync(FIXTURE_PATH);
const vectors = JSON.parse(raw.toString("utf8")) as Vectors;

function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (err) {
    return err;
  }
  throw new Error("expected the call to throw");
}

function policyOf(name: string): SiweMessagePolicy {
  const policy = vectors.policies[name];
  expect(policy).toBeDefined();
  return policy;
}

function nowOf(now: string): Date {
  expect(now.endsWith("Z")).toBe(true);
  return new Date(now);
}

describe("siwe-message-vectors.json", () => {
  it("is pinned by sha256", () => {
    expect(createHash("sha256").update(raw).digest("hex")).toBe(FIXTURE_SHA256);
  });

  it("is ASCII only, 2-space indented, with one trailing newline", () => {
    expect(raw.every((byte) => byte < 0x80)).toBe(true);
    const text = raw.toString("utf8");
    const escaped = JSON.stringify(vectors, null, 2).replace(
      /[\u0080-\uffff]/g,
      (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")
    );
    expect(text).toBe(escaped + "\n");
  });

  it("has unique kebab-case ids", () => {
    const ids = [...vectors.accept, ...vectors.rejectParse, ...vectors.rejectCheck].map((v) => v.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/);
  });

  it("uses every reason except SIWE_NOT_A_STRING at least once", () => {
    const used = new Set([...vectors.rejectParse, ...vectors.rejectCheck].map((v) => v.reason));
    const expected = Object.values(SiweMessageRejection).filter((r) => r !== SiweMessageRejection.NOT_A_STRING);
    expect([...used].sort()).toEqual([...expected].sort());
  });

  it("starts from the contract vector's siwe message and carries its utf8-multibyte text", () => {
    const messages = loadInitialTxKeyVectors().inputs.messages;
    const text = (id: string) => messages.find((m) => m.id === id)?.text;
    expect(vectors.accept[0].message).toBe(text("siwe"));
    const multibyte = vectors.rejectParse.find((v) => v.id === "utf8-multibyte");
    expect(multibyte?.message).toBe(text("utf8-multibyte"));
    expect(multibyte?.reason).toBe(SiweMessageRejection.CHARSET);
  });

  it.each(vectors.accept.map((v) => [v.id, v] as const))("accept: %s", (_id, v) => {
    const fields = parseSiweMessage(v.message);
    expect(fields).toStrictEqual(v.fields);
    expect(checkSiweMessage(fields, policyOf(v.policy), nowOf(v.now))).toStrictEqual(v.validity);
  });

  it.each(vectors.rejectParse.map((v) => [v.id, v] as const))("rejectParse: %s", (_id, v) => {
    const err = thrown(() => parseSiweMessage(v.message));
    expect(err).toBeInstanceOf(SiweMessageError);
    expect(err).toMatchObject({ reason: v.reason, stage: "syntax", code: AaOperationErrorCode.INPUT_INVALID_FORMAT });
  });

  it.each(vectors.rejectCheck.map((v) => [v.id, v] as const))("rejectCheck: %s", (_id, v) => {
    const fields = parseSiweMessage(v.message);
    const err = thrown(() => checkSiweMessage(fields, policyOf(v.policy), nowOf(v.now)));
    expect(err).toBeInstanceOf(SiweMessageError);
    expect(err).toMatchObject({ reason: v.reason, stage: "policy", code: AaOperationErrorCode.INPUT_INVALID });
  });
});

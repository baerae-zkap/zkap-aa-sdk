/**
 * Sources that must run unchanged in browsers and React Native: only `ethers` and plain
 * JavaScript. Each file is scanned for tokens of Node-only APIs and of regular expression
 * features some engines lack.
 */
import fs from "fs";
import path from "path";

const LIB = path.resolve(__dirname, "..");

/** Directories whose non-test `.ts` files are all portable. */
const PORTABLE_DIRECTORIES = ["message", "siwe"];
/** Single portable files. */
const PORTABLE_FILES = ["utils/createAccount.ts", "master/initialTxKey.ts"];

const FORBIDDEN_TOKENS = [
  "Buffer",
  'from "fs"',
  'from "crypto"',
  'from "node:',
  "process.",
  "Date.parse",
  "(?<",
  "\\p{",
];

function portableSources(): string[] {
  const fromDirectories = PORTABLE_DIRECTORIES.flatMap((dir) =>
    fs
      .readdirSync(path.join(LIB, dir))
      .filter((name) => name.endsWith(".ts") && !name.endsWith(".test.ts"))
      .map((name) => `${dir}/${name}`)
  );
  return [...fromDirectories, ...PORTABLE_FILES].sort();
}

describe("portable sources", () => {
  const files = portableSources();

  it("lists the expected files", () => {
    expect(files).toEqual(
      expect.arrayContaining([
        "master/initialTxKey.ts",
        "message/accountMessage.ts",
        "message/accountSignature.ts",
        "message/erc6492.ts",
        "message/erc6492ValidatorBytecode.ts",
        "siwe/check.ts",
        "siwe/errors.ts",
        "siwe/parse.ts",
        "siwe/rfc3339.ts",
        "siwe/rfc3986.ts",
        "utils/createAccount.ts",
      ])
    );
  });

  it.each(files)("%s has no forbidden tokens", (file) => {
    const source = fs.readFileSync(path.join(LIB, file), "utf8");
    const found = FORBIDDEN_TOKENS.filter((token) => source.includes(token));
    expect(found).toEqual([]);
  });

  it("detects a forbidden token", () => {
    const source = 'import { x } from "node:fs";';
    expect(FORBIDDEN_TOKENS.filter((token) => source.includes(token))).toEqual(['from "node:']);
  });
});

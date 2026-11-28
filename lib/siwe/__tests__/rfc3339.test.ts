import { rfc3339ToMs } from "../rfc3339";

// 2026-01-01T00:00:00Z, written by hand: 20,454 days after the epoch.
const JAN_1_2026 = 1767225600000;

describe("rfc3339ToMs", () => {
  it("converts UTC date-times", () => {
    expect(rfc3339ToMs("1970-01-01T00:00:00Z")).toBe(0);
    expect(rfc3339ToMs("2026-01-01T00:00:00Z")).toBe(JAN_1_2026);
    expect(rfc3339ToMs("2026-01-01T23:59:59Z")).toBe(JAN_1_2026 + 86399000);
    expect(rfc3339ToMs("9999-12-31T23:59:59Z")).toBe(253402300799000);
  });

  it("handles years 0-99 without the Date.UTC 1900 shift", () => {
    expect(rfc3339ToMs("0001-01-01T00:00:00Z")).toBe(-62135596800000);
    expect(rfc3339ToMs("0000-01-01T00:00:00Z")).toBe(-62167219200000);
    expect(rfc3339ToMs("0099-12-31T23:59:59Z")).toBe(-59011459201000);
  });

  it("subtracts the offset", () => {
    expect(rfc3339ToMs("2026-01-01T09:00:00+09:00")).toBe(JAN_1_2026);
    expect(rfc3339ToMs("2025-12-31T19:30:00-04:30")).toBe(JAN_1_2026);
    expect(rfc3339ToMs("2026-01-01T00:00:00+00:00")).toBe(JAN_1_2026);
    expect(rfc3339ToMs("2026-01-01T00:00:00-00:00")).toBe(JAN_1_2026);
    expect(rfc3339ToMs("2026-01-01T00:00:00+23:59")).toBe(JAN_1_2026 - (23 * 60 + 59) * 60000);
  });

  it("truncates and pads fraction digits to milliseconds", () => {
    expect(rfc3339ToMs("2026-01-01T00:00:00.9999Z")).toBe(JAN_1_2026 + 999);
    expect(rfc3339ToMs("2026-01-01T00:00:00.5Z")).toBe(JAN_1_2026 + 500);
    expect(rfc3339ToMs("2026-01-01T00:00:00.05Z")).toBe(JAN_1_2026 + 50);
    expect(rfc3339ToMs("2026-01-01T00:00:00.123Z")).toBe(JAN_1_2026 + 123);
    expect(rfc3339ToMs("2026-01-01T00:00:00.000000001Z")).toBe(JAN_1_2026);
  });

  it("applies leap-year rules", () => {
    expect(rfc3339ToMs("2024-02-29T00:00:00Z")).toBe(1709164800000);
    expect(rfc3339ToMs("2000-02-29T00:00:00Z")).toBe(951782400000);
    expect(rfc3339ToMs("2023-02-29T00:00:00Z")).toBeNull();
    expect(rfc3339ToMs("1900-02-29T00:00:00Z")).toBeNull();
    expect(rfc3339ToMs("2023-02-28T00:00:00Z")).toBe(1677542400000);
  });

  it.each([
    ["month 01 and 12", "2026-12-31T00:00:00Z", true],
    ["month 00", "2026-00-01T00:00:00Z", false],
    ["month 13", "2026-13-01T00:00:00Z", false],
    ["day 00", "2026-01-00T00:00:00Z", false],
    ["day 31 in a 31-day month", "2026-01-31T00:00:00Z", true],
    ["day 32", "2026-01-32T00:00:00Z", false],
    ["day 30 in a 30-day month", "2026-04-30T00:00:00Z", true],
    ["day 31 in April", "2026-04-31T00:00:00Z", false],
    ["day 31 in June", "2026-06-31T00:00:00Z", false],
    ["day 31 in September", "2026-09-31T00:00:00Z", false],
    ["day 31 in November", "2026-11-31T00:00:00Z", false],
    ["hour 23", "2026-01-01T23:00:00Z", true],
    ["hour 24", "2026-01-01T24:00:00Z", false],
    ["minute 59", "2026-01-01T00:59:00Z", true],
    ["minute 60", "2026-01-01T00:60:00Z", false],
    ["second 59", "2026-01-01T00:00:59Z", true],
    ["second 60", "2026-01-01T00:00:60Z", false],
    ["offset hour 24", "2026-01-01T00:00:00+24:00", false],
    ["offset minute 60", "2026-01-01T00:00:00+00:60", false],
  ])("range: %s", (_label, text, ok) => {
    expect(rfc3339ToMs(text) !== null).toBe(ok);
  });

  it.each([
    ["date only", "2026-01-01"],
    ["no zone", "2026-01-01T00:00:00"],
    ["lowercase t", "2026-01-01t00:00:00Z"],
    ["lowercase z", "2026-01-01T00:00:00z"],
    ["space separator", "2026-01-01 00:00:00Z"],
    ["empty fraction", "2026-01-01T00:00:00.Z"],
    ["no seconds", "2026-01-01T00:00Z"],
    ["short year", "226-01-01T00:00:00Z"],
    ["five-digit year", "20260-01-01T00:00:00Z"],
    ["offset without colon", "2026-01-01T00:00:00+0900"],
    ["offset hour only", "2026-01-01T00:00:00+09"],
    ["leading space", " 2026-01-01T00:00:00Z"],
    ["trailing text", "2026-01-01T00:00:00Zx"],
    ["empty", ""],
  ])("rejects %s", (_label, text) => {
    expect(rfc3339ToMs(text)).toBeNull();
  });
});

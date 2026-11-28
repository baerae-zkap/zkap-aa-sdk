/**
 * RFC 3339 `date-time` to UTC unix milliseconds, for the EIP-4361 parser.
 *
 * Accepted form: `YYYY-MM-DDTHH:MM:SS`, an optional `.` and one or more fraction digits,
 * then `Z` or `+HH:MM` / `-HH:MM`. `T` and `Z` are uppercase only. Calendar ranges are
 * checked (leap years included); a leap second (`60`) is rejected. Fraction digits past
 * milliseconds are truncated. The built-in date string parser is not used.
 */

const DATE_TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$/;

const MS_PER_MINUTE = 60000;
/** A Gregorian 400-year cycle is exactly 146097 days. */
const MS_PER_400_YEARS = 146097 * 86400000;

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  if (month === 2) return isLeapYear(year) ? 29 : 28;
  return month === 4 || month === 6 || month === 9 || month === 11 ? 30 : 31;
}

/** Milliseconds since the unix epoch (UTC), or `null` when `text` is not a valid date-time. */
export function rfc3339ToMs(text: string): number | null {
  const match = DATE_TIME.exec(text);
  if (match === null) return null;
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  if (month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;

  let offsetMinutes = 0;
  const zone = match[8];
  if (zone !== "Z") {
    const offsetHour = Number(zone.slice(1, 3));
    const offsetMinute = Number(zone.slice(4, 6));
    if (offsetHour > 23 || offsetMinute > 59) return null;
    offsetMinutes = (zone[0] === "-" ? -1 : 1) * (offsetHour * 60 + offsetMinute);
  }

  const fraction = match[7] === undefined ? "" : match[7].slice(1);
  const millis = Number((fraction + "000").slice(0, 3));

  // Date.UTC maps years 0-99 to 1900-1999; shifting by one 400-year cycle avoids that
  // range for every year and leaves the weekday/leap-year pattern unchanged.
  const shifted = Date.UTC(year + 400, month - 1, day, hour, minute, second, millis);
  return shifted - MS_PER_400_YEARS - offsetMinutes * MS_PER_MINUTE;
}

import { isAuthority, isPchars, isUri } from "../rfc3986";

describe("isUri", () => {
  it.each([
    // RFC 3986 section 1.1.2 examples
    "ftp://ftp.is.co.za/rfc/rfc1808.txt",
    "http://www.ietf.org/rfc/rfc2396.txt",
    "ldap://[2001:db8::7]/c=GB?objectClass?one",
    "mailto:John.Doe@example.com",
    "news:comp.infosystems.www.servers.unix",
    "tel:+1-816-555-1212",
    "telnet://192.0.2.16:80/",
    "urn:oasis:names:specification:docbook:dtd:xml:4.1.2",
    // other shapes
    "https://wallet.example.com",
    "https://wallet.example.com/a/b?x=1&y=%2F#frag/ment?",
    "https://user:pw@wallet.example.com:8443/",
    "https://wallet.example.com:/",
    "file:///etc/hosts",
    "a:",
    "a:/",
    "a+b-c.d:x",
    "https://[v1.fe80::a+b]/",
    "https://[::ffff:192.0.2.1]/",
    "https://wallet.example.com#",
  ])("accepts %s", (uri) => {
    expect(isUri(uri)).toBe(true);
  });

  it.each([
    ["no scheme", "wallet.example.com"],
    ["empty scheme", ":x"],
    ["scheme starts with a digit", "1a:x"],
    ["scheme with underscore", "a_b:x"],
    ["bad percent-encoding %zz", "https://wallet.example.com/%zz"],
    ["truncated percent-encoding %2", "https://wallet.example.com/%2"],
    ["truncated percent-encoding at end %", "https://wallet.example.com/%"],
    ["space", "https://wallet.example.com/a b"],
    ["two #", "https://wallet.example.com/#a#b"],
    ["bad character in query", "https://wallet.example.com/?a=<b>"],
    ["port with a letter", "https://wallet.example.com:80a/"],
    ["unclosed [", "https://[2001:db8::7/"],
    ["invalid IPv6", "https://[2001:db8:::7]/"],
    ["character after ]", "https://[::1]x/"],
    ["bad userinfo", "https://us er@wallet.example.com/"],
    ["bracket in path", "a:/[x]"],
  ])("rejects %s", (_label, uri) => {
    expect(isUri(uri)).toBe(false);
  });
});

describe("isAuthority", () => {
  it.each([
    ["reg-name", "wallet.example.com"],
    ["IPv4address", "192.0.2.16"],
    ["IPv6 literal", "[2001:db8::7]"],
    ["IPvFuture literal", "[v7.a:b]"],
    ["uppercase V in IPvFuture", "[V7.x]"],
    ["userinfo and port", "user:pw@wallet.example.com:8080"],
    ["empty port", "wallet.example.com:"],
    ["percent-encoded host", "wallet%2Eexample.com"],
    ["IPv6 literal with port", "[::1]:443"],
  ])("accepts %s with a host", (_label, authority) => {
    expect(isAuthority(authority, true)).toBe(true);
  });

  it("allows an empty host only when a host is not required", () => {
    expect(isAuthority("", false)).toBe(true);
    expect(isAuthority("", true)).toBe(false);
    expect(isAuthority("user@:80", false)).toBe(true);
    expect(isAuthority("user@:80", true)).toBe(false);
  });

  it.each([
    ["space in host", "wallet example.com"],
    ["two @", "a@b@wallet.example.com"],
    ["port with a letter", "wallet.example.com:8a"],
    ["two colons", "wallet.example.com:80:80"],
    ["IPvFuture without hex", "[v.x]"],
    ["IPvFuture without dot", "[v7]"],
    ["IPvFuture with empty tail", "[v7.]"],
    ["IPvFuture with bad tail", "[v7.a/b]"],
    ["IPvFuture with bad version", "[vg.x]"],
  ])("rejects %s", (_label, authority) => {
    expect(isAuthority(authority, true)).toBe(false);
  });

  it.each([
    "::",
    "::1",
    "1::",
    "1:2:3:4:5:6:7:8",
    "1:2:3:4:5:6:7::",
    "::2:3:4:5:6:7:8",
    "1:2:3:4:5:6:192.0.2.1",
    "::ffff:192.0.2.1",
    "fe80::1:abcd",
    "ABCD::ef01",
  ])("accepts the IPv6 address %s", (ip) => {
    expect(isAuthority(`[${ip}]`, true)).toBe(true);
  });

  it.each([
    ["empty", ""],
    ["seven groups without ::", "1:2:3:4:5:6:7"],
    ["nine groups", "1:2:3:4:5:6:7:8:9"],
    ["eight groups and ::", "1:2:3:4:5:6:7:8::"],
    ["two ::", "1::2::3"],
    [":::", ":::"],
    ["leading single colon", ":1:2:3:4:5:6:7"],
    ["trailing single colon", "1::2:"],
    ["five hex digits", "12345::"],
    ["non-hex", "g::"],
    ["IPv4 not last", "192.0.2.1::"],
    ["IPv4 with leading zero", "::ffff:192.0.2.01"],
    ["IPv4 octet over 255", "::ffff:192.0.2.256"],
    ["IPv4 with three octets", "::ffff:192.0.2"],
    ["IPv4 with empty octet", "::ffff:192..2.1"],
    ["IPv4 with a letter", "::ffff:192.0.2.a"],
    ["IPv4 octet of four digits", "::ffff:1922.0.2.1"],
    ["IPv4 and too many groups", "1:2:3:4:5:6:7:192.0.2.1"],
  ])("rejects the IPv6 address %s", (_label, ip) => {
    expect(isAuthority(`[${ip}]`, true)).toBe(false);
  });
});

describe("isPchars", () => {
  it("accepts *pchar, including the empty string", () => {
    expect(isPchars("")).toBe(true);
    expect(isPchars("abc-._~!$&'()*+,;=:@%20")).toBe(true);
  });

  it.each(["a b", "a/b", "a?b", "a#b", "%2", "%gg"])("rejects %s", (value) => {
    expect(isPchars(value)).toBe(false);
  });
});

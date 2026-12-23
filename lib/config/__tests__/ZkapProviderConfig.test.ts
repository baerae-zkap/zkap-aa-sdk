import { ZkapProviderConfig } from "../ZkapProviderConfig";
import type { ZkapProviderConfigOptions } from "../ZkapProviderConfig";

describe("ZkapProviderConfig", () => {
  const options: ZkapProviderConfigOptions = {
    providers: {
      GOOGLE: { clientId: "my-google-id" },
      KAKAO: { clientId: "my-kakao-id" },
      APPLE: { clientId: "my-apple-id" },
    },
  };
  const config = ZkapProviderConfig.custom(options);

  it("getClientId returns the client ID the app passed for each provider", () => {
    expect(config.getClientId("GOOGLE")).toBe("my-google-id");
    expect(config.getClientId("KAKAO")).toBe("my-kakao-id");
    expect(config.getClientId("APPLE")).toBe("my-apple-id");
  });

  it("getProviderEntry returns the full entry", () => {
    expect(config.getProviderEntry("GOOGLE")).toEqual({ clientId: "my-google-id" });
  });

  it("getProviderEntry throws on an unknown provider", () => {
    expect(() => config.getProviderEntry("FACEBOOK" as any)).toThrow("Unknown provider: FACEBOOK");
  });

  it("a provider with an empty client ID keeps its entry, and getClientId throws for it", () => {
    const withoutApple = ZkapProviderConfig.custom({
      providers: { ...options.providers, APPLE: { clientId: "" } },
    });
    expect(withoutApple.getProviderEntry("APPLE").clientId).toBe("");
    expect(() => withoutApple.getClientId("APPLE")).toThrow("Provider APPLE has no clientId configured");
  });

  it("custom(toJSON()) produces the same config", () => {
    expect(config.toJSON()).toEqual(options);
    expect(ZkapProviderConfig.custom(config.toJSON()).toJSON()).toEqual(options);
  });

  it("mutating the toJSON output does not affect the config", () => {
    config.toJSON().providers.GOOGLE.clientId = "mutated";
    expect(config.getClientId("GOOGLE")).toBe("my-google-id");
  });
});

/**
 * Built-in provider config presets for ZKAP product lineups.
 *
 * Each preset contains OAuth client IDs (public values). Their Poseidon hashes
 * (hAud, hAudList) depend on the circuit's field and are computed by the app.
 *
 * Third-party apps should use ZkapProviderConfig.custom() instead.
 */

import type { ZkapProviderConfigOptions } from "./ZkapProviderConfig";

/**
 * Identifies one of the built-in ZKAP provider configuration presets.
 *
 * - `"embedded-zkap"` — preset for apps integrating the embedded ZKAP wallet.
 * - `"zkap-web3"` — preset for the zkap-web3 product integration.
 *
 * Pass one of these values to `ZkapProviderConfig.fromPreset()` to obtain
 * the corresponding {@link ZkapProviderConfigOptions} without manual
 * configuration.
 *
 * @example
 * const config = ZkapProviderConfig.fromPreset("embedded-zkap");
 */
export type ProviderPreset = "embedded-zkap" | "zkap-web3";

/**
 * Registry of built-in {@link ZkapProviderConfigOptions} keyed by
 * {@link ProviderPreset}.
 *
 * Each entry supplies the OAuth `clientId` values.
 *
 * @internal
 * This object is consumed by `ZkapProviderConfig.fromPreset()`. External
 * developers should not import it directly; use `ZkapProviderConfig` instead.
 */
export const PRESETS: Record<ProviderPreset, ZkapProviderConfigOptions> = {
  "embedded-zkap": {
    providers: {
      GOOGLE: {
        clientId:
          "193471906673-7qsgcjjm7ms65gku0es13akd15fc15r7.apps.googleusercontent.com",
      },
      KAKAO: {
        clientId: "d94809e9a1ea2e0a8d51647b585bf68d",
      },
      APPLE: {
        clientId: "",
      },
    },
  },
  "zkap-web3": {
    providers: {
      GOOGLE: {
        clientId:
          "339888083889-t0ql63jn1tgr5055hbeip18l3h7reo1l.apps.googleusercontent.com",
      },
      KAKAO: {
        clientId: "f6bb9f1684b080e8c6e0263a9c59e665",
      },
      APPLE: {
        clientId: "",
      },
    },
  },
};

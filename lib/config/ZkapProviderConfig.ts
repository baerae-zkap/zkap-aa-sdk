/**
 * ZkapProviderConfig — OAuth provider configuration for ZKAP wallet address derivation.
 *
 * Provides the OAuth client IDs (audiences) used for deterministic wallet address
 * computation. Their Poseidon hashes depend on the circuit's field, so this config does
 * not carry them: compute them with the ZKAP zk prover SDK.
 *
 * Usage:
 *   const config = ZkapProviderConfig.custom({
 *     providers: {
 *       GOOGLE: { clientId: '...' },
 *       KAKAO: { clientId: '...' },
 *       APPLE: { clientId: '...' },
 *     },
 *   });
 *
 *   config.getClientId('GOOGLE');  // → OAuth client ID
 */

import { AaOperationError, AaOperationErrorCode } from "../errors";

export type SocialProvider = "GOOGLE" | "KAKAO" | "APPLE";

export interface ProviderEntry {
  /** OAuth Client ID (public value, appears in authorization URLs) */
  clientId: string;
}

export interface ZkapProviderConfigOptions {
  providers: Record<SocialProvider, ProviderEntry>;
}

export class ZkapProviderConfig {
  private readonly config: ZkapProviderConfigOptions;

  private constructor(config: ZkapProviderConfigOptions) {
    this.config = config;
  }

  /** Create from the app's own OAuth client IDs. The package ships none. */
  static custom(options: ZkapProviderConfigOptions): ZkapProviderConfig {
    return new ZkapProviderConfig(options);
  }

  /** Get the OAuth client ID for a provider. Throws if not configured. */
  getClientId(provider: SocialProvider): string {
    const entry = this.getProviderEntry(provider);
    if (!entry.clientId) {
      throw new AaOperationError({
        code: AaOperationErrorCode.CONFIG_REQUIRED_FIELD_MISSING,
        operation: "get_client_id",
        message: `Provider ${provider} has no clientId configured`,
      });
    }
    return entry.clientId;
  }

  /** Get the full provider entry. */
  getProviderEntry(provider: SocialProvider): ProviderEntry {
    const entry = this.config.providers[provider];
    if (!entry) {
      throw new AaOperationError({
        code: AaOperationErrorCode.CONFIG_UNSUPPORTED,
        operation: "get_provider_entry",
        message: `Unknown provider: ${provider}. Available: ${Object.keys(this.config.providers).join(", ")}`,
      });
    }
    return entry;
  }

  /** Serialize the config (deep copy). */
  toJSON(): ZkapProviderConfigOptions {
    return JSON.parse(JSON.stringify(this.config));
  }
}

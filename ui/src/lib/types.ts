// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { AssertionAudience, RegistrationMode, TokenAuthMethod } from "../bindings";

/** The persistable client config fields, with param maps already parsed. */
export interface ClientConfigFields {
  name: string;
  issuerUrl: string;
  authorizationUrl: string;
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
  scopes: string;
  grantType: string;
  extraParams: Record<string, string>;
  disabledParams: Record<string, boolean>;
  disabledTokenParams: Record<string, boolean>;
  scopesSupported: string;
  disabledRefreshParams: Record<string, boolean>;
  /** Empty means the config has no protected resource. */
  resourceUrl: string;
  /** Empty means the config has no MCP endpoint. */
  mcpUrl: string;
  /** With both URLs set, whether tokens are requested for the MCP URL. */
  tokenForMcp: boolean;
  registrationMode: RegistrationMode;
  /** The method a DCR client registered with, or the client assertion a config signs. */
  tokenAuthMethod: TokenAuthMethod;
  /** In `cimd` mode, whether the callback listener serves the config's metadata document. */
  serveClientMetadata: boolean;
  /** The `id_token_signed_response_alg` the client registers with; empty leaves it to the server. */
  signingAlg: string;
  /** Space-separated algorithms the server's metadata listed for ID tokens. */
  signingAlgsSupported: string;
  /** Where "Introspect" sends the access token; empty means the config cannot introspect. */
  introspectionUrl: string;
  /** What client assertions name as their `aud`. */
  assertionAudience: AssertionAudience;
}

export interface ParsedClientConfig extends ClientConfigFields {
  id: number;
  refreshToken: string;
  /** The algorithm of the config's `private_key_jwt` key; empty when it has none. Set on its card, not in the form. */
  assertionKeyAlg: string;
  /** The key's public JWK Set, compact JSON; empty when there is no key. */
  assertionJwks: string;
  /** Where this app serves that JWK Set while its callback listener is up; empty when there is no key. */
  assertionJwksUrl: string;
}

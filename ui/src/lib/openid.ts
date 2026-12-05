// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { PublishedKey_Deserialize, ServerConfig } from "../bindings";

export interface OpenIdUrls {
  discovery: string;
  jwks: string;
  userinfo: string;
}

export function openIdUrls(issuerUrl: string): OpenIdUrls {
  return {
    discovery: `${issuerUrl}/.well-known/openid-configuration`,
    jwks: `${issuerUrl}/jwks`,
    userinfo: `${issuerUrl}/userinfo`,
  };
}

/** The algorithms the saved settings sign with, in the order the JWKS lists them; empty without OpenID Connect. */
export function signingAlgorithms(server: Pick<ServerConfig, "oidcEnabled" | "rsaSigning" | "mlDsaSigning">): string[] {
  if (!server.oidcEnabled) {
    return [];
  }
  return [server.rsaSigning ? "RS256" : null, server.mlDsaSigning ? "ML-DSA-65" : null].filter((alg) => alg !== null);
}

/** The server's algorithms plus a saved choice it has no key for, so the select can show it. */
export function clientSigningAlgOptions(algorithms: readonly string[], saved: string): string[] {
  return saved === "" || algorithms.includes(saved) ? [...algorithms] : [...algorithms, saved];
}

/** A key signs new tokens until rotated; then it stays published until the tokens it signed expire. */
export function keyStatus(key: PublishedKey_Deserialize, format: (date: Date) => string = (date) => date.toLocaleTimeString()): string {
  return key.retiredUntil === undefined || key.retiredUntil === null ? "signing" : `retired, published until ${format(new Date(key.retiredUntil * 1000))}`;
}

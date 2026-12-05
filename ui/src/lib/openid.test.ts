// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, test } from "vitest";
import { clientSigningAlgOptions, keyStatus, openIdUrls, signingAlgorithms } from "./openid";

describe("openIdUrls", () => {
  test("puts discovery and the JWKS under the issuer", () => {
    expect(openIdUrls("https://tunnel.example")).toEqual({
      discovery: "https://tunnel.example/.well-known/openid-configuration",
      jwks: "https://tunnel.example/jwks",
      userinfo: "https://tunnel.example/userinfo",
    });
  });
});

describe("signingAlgorithms", () => {
  test("lists the keys that are on, RS256 first", () => {
    expect(signingAlgorithms({ oidcEnabled: true, rsaSigning: true, mlDsaSigning: true })).toEqual(["RS256", "ML-DSA-65"]);
    expect(signingAlgorithms({ oidcEnabled: true, rsaSigning: false, mlDsaSigning: true })).toEqual(["ML-DSA-65"]);
  });

  test("is empty without OpenID Connect, whatever keys are saved", () => {
    expect(signingAlgorithms({ oidcEnabled: false, rsaSigning: true, mlDsaSigning: true })).toEqual([]);
  });
});

describe("clientSigningAlgOptions", () => {
  test("keeps a saved algorithm the server has no key for", () => {
    expect(clientSigningAlgOptions(["RS256"], "")).toEqual(["RS256"]);
    expect(clientSigningAlgOptions(["RS256"], "RS256")).toEqual(["RS256"]);
    expect(clientSigningAlgOptions(["RS256"], "ML-DSA-65")).toEqual(["RS256", "ML-DSA-65"]);
  });
});

describe("keyStatus", () => {
  test("names the signing key and when a retired one leaves the JWKS", () => {
    expect(keyStatus({ kid: "a", alg: "RS256", retiredUntil: null })).toBe("signing");
    expect(keyStatus({ kid: "a", alg: "RS256" })).toBe("signing");
    expect(keyStatus({ kid: "a", alg: "RS256", retiredUntil: 60 }, (date) => date.toISOString())).toBe(
      "retired, published until 1970-01-01T00:01:00.000Z",
    );
  });
});

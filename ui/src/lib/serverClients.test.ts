// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, test } from "vitest";
import {
  clientIdHost,
  clientSearchTerms,
  hasSecret,
  keysChanged,
  keysDraft,
  keysInput,
  keysSummary,
  registrationLabel,
  type ClientKeysDraft,
} from "./serverClients";

describe("registrationLabel", () => {
  test("names each registration kind", () => {
    expect([registrationLabel("manual"), registrationLabel("dynamic")]).toEqual(["manual", "dynamic"]);
  });
});

describe("hasSecret", () => {
  test("is false for the empty secret of a public client", () => {
    expect(hasSecret({ clientSecret: "" })).toBe(false);
    expect(hasSecret({ clientSecret: "abc" })).toBe(true);
  });
});

describe("clientSearchTerms", () => {
  test("includes the registered name only when there is one", () => {
    expect(clientSearchTerms({ clientId: "id", clientName: "" })).toEqual(["id"]);
    expect(clientSearchTerms({ clientId: "id", clientName: "App" })).toEqual(["id", "App"]);
  });
});

describe("clientIdHost", () => {
  test("extracts host and port from a URL client ID", () => {
    expect(clientIdHost("https://app.example.com/oauth/client.json")).toBe("app.example.com");
    expect(clientIdHost("http://localhost:4000/c.json")).toBe("localhost:4000");
  });

  test("returns non-URLs unchanged", () => {
    expect(clientIdHost("abc123")).toBe("abc123");
  });
});

describe("client assertion keys", () => {
  const jwks = '{"keys":[{"kty":"RSA","alg":"RS256"},{"kty":"AKP","alg":"ML-DSA-65"}]}';

  test("a draft starts from the saved source", () => {
    expect(keysDraft({ jwks: "", jwksUri: "" }).source).toBe("none");
    expect(keysDraft({ jwks, jwksUri: "" })).toMatchObject({ source: "jwks", jwks: JSON.stringify(JSON.parse(jwks), null, 2) });
    expect(keysDraft({ jwks: "", jwksUri: "https://c.example/jwks" }).source).toBe("url");
  });

  test("only the chosen source is sent", () => {
    const draft: ClientKeysDraft = { source: "url", jwks: jwks, jwksUri: " https://c.example/jwks " };
    expect(keysInput(draft)).toEqual({ jwks: "", jwksUri: "https://c.example/jwks" });
    expect(keysInput({ ...draft, source: "jwks" })).toEqual({ jwks, jwksUri: "" });
    expect(keysInput({ ...draft, source: "none" })).toEqual({ jwks: "", jwksUri: "" });
  });

  test("reformatted JSON is not a change, other edits are", () => {
    const saved = { jwks, jwksUri: "" };
    expect(keysChanged(keysDraft(saved), saved)).toBe(false);
    expect(keysChanged({ ...keysDraft(saved), jwks: '{"keys":[]}' }, saved)).toBe(true);
    expect(keysChanged({ ...keysDraft(saved), jwks: "{" }, saved)).toBe(true);
    expect(keysChanged({ ...keysDraft(saved), source: "none" }, saved)).toBe(true);
  });

  test("the summary names the keys or the URL", () => {
    expect(keysSummary({ jwks: "", jwksUri: "" })).toBe("None");
    expect(keysSummary({ jwks, jwksUri: "" })).toBe("2 keys: RS256, ML-DSA-65");
    expect(keysSummary({ jwks: '{"keys":[{"kty":"EC"}]}', jwksUri: "" })).toBe("1 key: EC");
    expect(keysSummary({ jwks: "", jwksUri: "https://c.example/jwks" })).toBe("Fetched from https://c.example/jwks");
  });
});

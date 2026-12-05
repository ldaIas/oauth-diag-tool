// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { OAuthClient, Registration } from "../bindings";

export function registrationLabel(registration: Registration): string {
  switch (registration) {
    case "manual":
      return "manual";
    case "dynamic":
      return "dynamic";
  }
}

/** Public clients registered with auth method "none" have no secret to show. */
export function hasSecret(client: Pick<OAuthClient, "clientSecret">): boolean {
  return client.clientSecret !== "";
}

/** Searchable text of a client: its ID, plus the name a dynamic client registered. */
export function clientSearchTerms(client: Pick<OAuthClient, "clientId" | "clientName">): string[] {
  return client.clientName === "" ? [client.clientId] : [client.clientId, client.clientName];
}

/** The host of a client ID URL, or the whole value when it is not a URL. */
export function clientIdHost(clientId: string): string {
  try {
    return new URL(clientId).host;
  } catch {
    return clientId;
  }
}

/** Where a client's public keys for client assertions come from. */
export type KeySource = "none" | "jwks" | "url";

export type ClientKeysDraft = { source: KeySource; jwks: string; jwksUri: string };

type ClientKeys = Pick<OAuthClient, "jwks" | "jwksUri">;

function prettyJson(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

export function keysDraft(client: ClientKeys): ClientKeysDraft {
  const source: KeySource = client.jwksUri !== "" ? "url" : client.jwks !== "" ? "jwks" : "none";
  return { source, jwks: client.jwks === "" ? "" : prettyJson(client.jwks), jwksUri: client.jwksUri };
}

/** What `set_server_client_keys` receives: only the chosen source is sent. */
export function keysInput(draft: ClientKeysDraft): { jwks: string; jwksUri: string } {
  switch (draft.source) {
    case "none":
      return { jwks: "", jwksUri: "" };
    case "jwks":
      return { jwks: draft.jwks, jwksUri: "" };
    case "url":
      return { jwks: "", jwksUri: draft.jwksUri.trim() };
  }
}

function compactJson(text: string): string | null {
  if (text.trim() === "") {
    return "";
  }
  try {
    return JSON.stringify(JSON.parse(text));
  } catch {
    return null;
  }
}

/** Whether saving the draft would change the client. JSON is compared by value, as the server stores it compact. */
export function keysChanged(draft: ClientKeysDraft, client: ClientKeys): boolean {
  const input = keysInput(draft);
  return compactJson(input.jwks) !== client.jwks || input.jwksUri !== client.jwksUri;
}

/** One line about the keys a client signs its assertions with. */
export function keysSummary(client: ClientKeys): string {
  if (client.jwksUri !== "") {
    return `Fetched from ${client.jwksUri}`;
  }
  if (client.jwks === "") {
    return "None";
  }
  try {
    const keys: unknown = (JSON.parse(client.jwks) as { keys?: unknown }).keys;
    if (!Array.isArray(keys)) {
      return "JWKS";
    }
    const names = keys.map((key: unknown) => {
      const { alg, kty } = (key ?? {}) as { alg?: unknown; kty?: unknown };
      return typeof alg === "string" ? alg : typeof kty === "string" ? kty : "?";
    });
    return `${keys.length} ${keys.length === 1 ? "key" : "keys"}: ${names.join(", ")}`;
  } catch {
    return "JWKS";
  }
}

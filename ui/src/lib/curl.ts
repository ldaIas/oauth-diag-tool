// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { LogEntry, LogEntryDetails } from "./requestLog";
import { isUnsafe } from "./visibleText";

/** Headers curl sets itself, or that describe the connection rather than the request. */
const SKIPPED_HEADERS = ["host", "content-length", "connection", "transfer-encoding", "accept-encoding", "expect", "upgrade", "te", "trailer"];
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;

function escapeUnit(unit: string): string {
  if (unit === "'" || unit === "\\") return `\\${unit}`;
  if (unit === "\n") return "\\n";
  // Old versions of bash see history expansion after an escaped quote.
  if (unit === "!") return "\\x21";
  if (!isUnsafe(unit)) return unit;
  // Bytes, because old versions of bash do not know \\u.
  return [...new TextEncoder().encode(unit)].map((byte) => `\\x${byte.toString(16).padStart(2, "0")}`).join("");
}

/** One shell word that bash and zsh read as exactly this text. */
export function shellQuote(text: string): string {
  // A shell word cannot hold NUL, and half of a surrogate pair is not a character.
  const clean = text.replaceAll("\0", "").replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "\ufffd");
  const chars = [...clean];
  if (chars.some((char) => char.length === 1 && isUnsafe(char))) {
    return `$'${chars.map((char) => (char.length === 1 ? escapeUnit(char) : char)).join("")}'`;
  }
  return `'${clean.replaceAll("'", "'\\''")}'`;
}

/** The request as a curl command, or null when there is none that curl could send. */
export function curlCommand(entry: LogEntry, details: LogEntryDetails): string | null {
  if (!/^https?:\/\//i.test(entry.url) || entry.method === "") {
    return null;
  }
  const body = details.requestBody.text;
  const headers = details.requestHeaders.filter(({ name }) => HEADER_NAME.test(name) && !SKIPPED_HEADERS.includes(name.toLowerCase()));
  // Without --globoff curl reads brackets and braces in the URL as patterns.
  const parts = ["curl --globoff"];
  if (entry.method === "HEAD") {
    parts.push("--head");
  } else {
    parts.push(`-X ${shellQuote(entry.method)}`);
  }
  parts.push(`--url ${shellQuote(entry.url)}`);
  parts.push(...headers.map(({ name, value }) => `-H ${shellQuote(value === "" ? `${name};` : `${name}: ${value}`)}`));
  // curl refuses a body together with --head.
  if (body !== "" && entry.method !== "HEAD") {
    if (!headers.some(({ name }) => name.toLowerCase() === "content-type")) {
      // Keeps curl from adding a content type of its own.
      parts.push("-H 'Content-Type:'");
    }
    parts.push(`--data-raw ${shellQuote(body)}`);
  }
  return parts.join(" \\\n  ");
}

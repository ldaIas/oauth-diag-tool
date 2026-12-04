// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

/** Characters a terminal could act on, or that hide or reorder what is shown. */
const CLASS = "\\u0000-\\u001f\\u007f-\\u009f\\u00ad\\u061c\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u206f\\ufeff\\ud800-\\udfff";
const UNSAFE = new RegExp(`[${CLASS}]`, "u");
const UNSAFE_EXCEPT_LAYOUT = new RegExp(`(?![\\t\\n])[${CLASS}]`, "gu");

/** Takes one character. */
export function isUnsafe(char: string): boolean {
  return UNSAFE.test(char);
}

/** The text with such characters as readable codes. Tabs and line feeds stay, and CRLF becomes a line feed. */
export function visible(text: string): string {
  return text
    .replaceAll("\r\n", "\n")
    .replace(UNSAFE_EXCEPT_LAYOUT, (char) => `<U+${(char.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}>`);
}

/** The text on one line. */
export function visibleLine(text: string): string {
  return visible(text.replace(/[\r\n\u2028\u2029]+/g, " ")).replace(/\s+/g, " ").trim();
}

/** The same JSON, with such characters in strings as JSON escapes. */
export function escapeJson(json: string): string {
  return json.replace(UNSAFE_EXCEPT_LAYOUT, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

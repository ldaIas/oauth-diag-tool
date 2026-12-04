// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { expect, it } from "vitest";
import { escapeJson, visible, visibleLine } from "./visibleText";

it("shows control, hidden and reordering characters as codes", () => {
  expect(visible("a\u0000b\u001b[2J\u202ec\u200b\ufeff\ud800")).toBe("a<U+0000>b<U+001B>[2J<U+202E>c<U+200B><U+FEFF><U+D800>");
  expect(visible("a\tb\r\nc\rd \u{1f600} é")).toBe("a\tb\nc<U+000D>d \u{1f600} é");
});

it("keeps the meaning of JSON", () => {
  const value = { a: "x\u202ey\u2028\u200b\u{1f600}", b: "line\nbreak" };
  const json = escapeJson(JSON.stringify(value, null, 2));
  expect(json).toContain("x\\u202ey\\u2028\\u200b");
  expect(JSON.parse(json)).toEqual(value);
});

it("puts text on one line", () => {
  expect(visibleLine(" a\r\nb\u2028c\t\td\u202e ")).toBe("a b c d<U+202E>");
});

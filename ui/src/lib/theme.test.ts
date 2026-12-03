// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { parseTheme, toggledTheme } from "./theme";

describe("parseTheme", () => {
  it("keeps known themes", () => {
    expect(parseTheme("light")).toBe("light");
    expect(parseTheme("dark")).toBe("dark");
  });

  it("falls back to dark for missing or unknown values", () => {
    expect(parseTheme(null)).toBe("dark");
    expect(parseTheme("")).toBe("dark");
    expect(parseTheme("solarized")).toBe("dark");
  });
});

describe("toggledTheme", () => {
  it("switches between the two themes", () => {
    expect(toggledTheme("dark")).toBe("light");
    expect(toggledTheme("light")).toBe("dark");
  });
});

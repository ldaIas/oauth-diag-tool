// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

export type Theme = "dark" | "light";

export const DEFAULT_THEME: Theme = "dark";

/** Reads a stored theme, falling back to the default for a missing or unknown value. */
export function parseTheme(stored: string | null): Theme {
  return stored === "light" || stored === "dark" ? stored : DEFAULT_THEME;
}

export function toggledTheme(theme: Theme): Theme {
  return theme === "dark" ? "light" : "dark";
}

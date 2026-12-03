// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { parseTheme, toggledTheme, type Theme } from "../lib/theme";

const STORAGE_KEY = "theme";

function loadTheme(): Theme {
  try {
    return parseTheme(localStorage.getItem(STORAGE_KEY));
  } catch {
    return parseTheme(null);
  }
}

function saveTheme(theme: Theme) {
  try {
    localStorage.setItem(STORAGE_KEY, theme);
  } catch (e) {
    console.warn("Could not save the theme:", e);
  }
}

function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme;
}

/** Called before the first render so the app does not paint in the wrong theme. */
export function applySavedTheme() {
  applyTheme(loadTheme());
}

export function useTheme() {
  const [theme, setTheme] = useState<Theme>(loadTheme);

  function toggleTheme() {
    const next = toggledTheme(theme);
    setTheme(next);
    applyTheme(next);
    saveTheme(next);
  }

  return { theme, toggleTheme };
}

// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useId, useRef, useState } from "react";
import { useTheme } from "../hooks/useTheme";

/** The hamburger button in the header and the app settings panel it opens. */
export function SettingsMenu() {
  const { theme, toggleTheme } = useTheme();
  const [open, setOpen] = useState(false);
  const container = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const panelId = useId();

  useEffect(() => {
    if (!open) {
      return;
    }
    function closeOnOutsidePress(e: PointerEvent) {
      if (e.target instanceof Node && !container.current?.contains(e.target)) {
        setOpen(false);
      }
    }
    function closeOnEscape(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setOpen(false);
        button.current?.focus();
      }
    }
    document.addEventListener("pointerdown", closeOnOutsidePress);
    document.addEventListener("keydown", closeOnEscape);
    return () => {
      document.removeEventListener("pointerdown", closeOnOutsidePress);
      document.removeEventListener("keydown", closeOnEscape);
    };
  }, [open]);

  return (
    <div className="settings-menu" ref={container}>
      <button
        ref={button}
        type="button"
        className="settings-menu-button"
        aria-label="Settings"
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        title="Settings"
        onClick={() => setOpen(!open)}
      >
        <svg width="16" height="16" viewBox="0 0 16 16" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
          <path d="M2 4h12M2 8h12M2 12h12" />
        </svg>
      </button>
      {open && (
        <div id={panelId} className="settings-menu-panel" role="group" aria-label="Settings">
          <button
            type="button"
            role="switch"
            aria-checked={theme === "light"}
            className="settings-menu-item"
            onClick={toggleTheme}
          >
            Light mode
            <span className="switch-track" aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  );
}

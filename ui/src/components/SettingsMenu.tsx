// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { getVersion } from "@tauri-apps/api/app";
import { useEffect, useId, useRef, useState } from "react";
import { useControlMcp } from "../hooks/useControlMcp";
import { useControlMcpActivity } from "../hooks/useControlMcpActivity";
import { useTheme } from "../hooks/useTheme";
import { ControlMcpSettings } from "./ControlMcpSettings";

/** The hamburger button in the header and the app settings panel it opens. */
export function SettingsMenu() {
  const { theme, toggleTheme } = useTheme();
  const controlMcp = useControlMcp();
  const activity = useControlMcpActivity();
  const [open, setOpen] = useState(false);
  const [keyWarning, setKeyWarning] = useState(false);
  const [version, setVersion] = useState<string | null>(null);
  const container = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const panelId = useId();

  function openMenu() {
    setOpen(true);
    controlMcp.open();
    void activity.load();
  }

  /** Stays open while a new key has not been copied, because closing forgets it. */
  function close(): boolean {
    if (controlMcp.newKey !== null && !controlMcp.newKey.copied) {
      setKeyWarning(true);
      return false;
    }
    controlMcp.forgetKey();
    setKeyWarning(false);
    setOpen(false);
    return true;
  }

  useEffect(() => {
    getVersion().then(setVersion, (e: unknown) => console.error("Could not read the app version:", e));
  }, []);

  // The listeners outlive renders, so they call the newest `close`.
  const latestClose = useRef(close);
  useEffect(() => {
    latestClose.current = close;
  });

  useEffect(() => {
    if (!open) {
      return;
    }
    function closeOnOutsidePress(e: PointerEvent) {
      if (e.target instanceof Node && !container.current?.contains(e.target)) {
        latestClose.current();
      }
    }
    function closeOnEscape(e: KeyboardEvent) {
      if (e.key === "Escape" && latestClose.current()) {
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

  const label = activity.recent ? "Settings (an AI tool was active in the last minute)" : "Settings";

  return (
    <div className="settings-menu" ref={container}>
      <button
        ref={button}
        type="button"
        className="settings-menu-button"
        aria-label={label}
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        title={label}
        onClick={() => (open ? close() : openMenu())}
      >
        <svg width="16" height="16" viewBox="0 0 16 16" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
          <path d="M2 4h12M2 8h12M2 12h12" />
        </svg>
        {activity.recent && <span className="settings-menu-activity" aria-hidden="true" />}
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
          <ControlMcpSettings
            ui={controlMcp}
            activity={activity}
            keyWarning={keyWarning && controlMcp.newKey !== null && !controlMcp.newKey.copied}
          />
          {version !== null && <p className="settings-menu-version">Version {version}</p>}
        </div>
      )}
    </div>
  );
}

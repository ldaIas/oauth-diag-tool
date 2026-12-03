// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useRef, useState } from "react";
import { events } from "../bindings";
import { recentForMs, type ActivityEntry } from "../lib/controlMcpActivity";
import { listenTo, useAppState } from "../state";

/** What AI tools called recently. Lives in the settings menu's button, so it outlives the open menu. */
export function useControlMcpActivity() {
  const { api, approvals, showError } = useAppState();
  const [entries, setEntries] = useState<readonly ActivityEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [recent, setRecent] = useState(false);
  const newestLoad = useRef(0);

  const load = useCallback(async () => {
    const thisLoad = ++newestLoad.current;
    const result = await api.getControlMcpActivity();
    if (thisLoad !== newestLoad.current) {
      return;
    }
    if (result.status === "ok") {
      setEntries(result.data);
      setError(null);
    } else {
      setError(result.error);
    }
  }, [api]);

  // Decisions and expiries change the outcome of a call.
  useEffect(() => void load(), [load, approvals]);

  useEffect(
    () =>
      listenTo(
        "control-mcp-notice",
        events.controlMcpNotice,
        (notice) => {
          if (notice.kind === "activity") {
            void load();
          }
        },
        showError,
      ),
    [load, showError],
  );

  useEffect(() => {
    const remaining = recentForMs(entries, Date.now());
    setRecent(remaining > 0);
    if (remaining === 0) {
      return;
    }
    const timer = window.setTimeout(() => setRecent(false), remaining);
    return () => window.clearTimeout(timer);
  }, [entries]);

  return {
    entries,
    error,
    recent,
    load,
    async clear() {
      const result = await api.clearControlMcpActivity();
      if (result.status === "ok") {
        await load();
      } else {
        setError(result.error);
      }
    },
  };
}

export type ControlMcpActivityUi = ReturnType<typeof useControlMcpActivity>;

// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import type { AccessMode, ControlMcpStatus } from "../bindings";
import { confirmFullControl, confirmReplaceKey } from "../confirmDelete";
import type { CommandResult } from "../lib/authResult";
import { FULL_CONTROL_MESSAGE, parsePort, REPLACE_KEY_MESSAGE, setupCommand } from "../lib/controlMcp";
import { useAppState } from "../state";

/** A key that was just made. It lives only here, and cannot be read back from the backend. */
interface NewKey {
  key: string;
  copied: boolean;
}

/** State of the MCP server section. The port draft outlives the menu; the key does not. */
export function useControlMcp() {
  const { api } = useAppState();
  const [status, setStatus] = useState<ControlMcpStatus | null>(null);
  const [newKey, setNewKey] = useState<NewKey | null>(null);
  const [portDraft, setPortDraft] = useState<string | null>(null);
  const [portError, setPortError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function load() {
    const result = await api.getControlMcpStatus();
    if (result.status === "ok") {
      setStatus(result.data);
    } else {
      setError(result.error);
    }
  }

  /** Runs one change at a time, so that answers cannot arrive out of order. */
  async function change<T>(call: () => Promise<CommandResult<T>>, onDone: (data: T) => void, onFailed: (error: string) => void = setError) {
    setBusy(true);
    setError(null);
    setPortError(null);
    const result = await call();
    if (result.status === "ok") {
      onDone(result.data);
    } else {
      onFailed(result.error);
      await load();
    }
    setBusy(false);
  }

  function applyChange(data: { status: ControlMcpStatus; newKey: string | null }) {
    setStatus(data.status);
    if (data.newKey !== null) {
      setNewKey({ key: data.newKey, copied: false });
    }
  }

  return {
    status,
    newKey,
    error,
    busy,
    portError,
    portText: portDraft ?? (status === null ? "" : String(status.port)),
    open() {
      setError(null);
      void load();
    },
    setEnabled: (enabled: boolean) => change(() => api.setControlMcpEnabled(enabled), applyChange),
    /** Read-only needs no confirmation, because it only takes rights away. */
    async setAccessMode(mode: AccessMode) {
      if (mode === "readOnly" || (await confirmFullControl(FULL_CONTROL_MESSAGE))) {
        await change(() => api.setControlMcpAccessMode(mode), setStatus);
      }
    },
    async replaceKey() {
      if (await confirmReplaceKey(REPLACE_KEY_MESSAGE)) {
        await change(() => api.replaceControlMcpKey(), applyChange);
      }
    },
    editPort(text: string) {
      setPortDraft(text);
      setPortError(null);
    },
    resetPort() {
      setPortDraft(null);
      setPortError(null);
    },
    async savePort() {
      const input = parsePort(portDraft ?? "");
      if (input.kind === "invalid") {
        setPortError(input.error);
        return;
      }
      await change(
        () => api.setControlMcpPort(input.port),
        (next) => {
          setStatus(next);
          setPortDraft(null);
          // A command copied earlier names the old port.
          setNewKey((current) => current && { ...current, copied: false });
        },
        setPortError,
      );
    },
    /** Resolves to whether the clipboard accepted it. */
    async copyCommand(): Promise<boolean> {
      if (status === null) {
        return false;
      }
      try {
        await navigator.clipboard.writeText(setupCommand(status.port, newKey?.key ?? null));
      } catch {
        setError("Could not copy. Select the command and copy it yourself.");
        return false;
      }
      setNewKey((current) => current && { ...current, copied: true });
      return true;
    },
    forgetKey: () => setNewKey(null),
  };
}

export type ControlMcpUi = ReturnType<typeof useControlMcp>;

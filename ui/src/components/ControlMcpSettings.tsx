// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useId, useState } from "react";
import type { AccessMode } from "../bindings";
import type { ControlMcpUi } from "../hooks/useControlMcp";
import type { ControlMcpActivityUi } from "../hooks/useControlMcpActivity";
import { portChanged, setupCommand, stateLabel } from "../lib/controlMcp";
import { helpText } from "../lib/help";
import { ControlMcpActivity } from "./ControlMcpActivity";
import { HelpTip } from "./HelpTip";

const ACCESS_MODES: readonly { mode: AccessMode; label: string }[] = [
  { mode: "readOnly", label: "Only look (read-only)" },
  { mode: "fullControl", label: "Also change things (full control)" },
];

/** The MCP server part of the settings menu. */
export function ControlMcpSettings({
  ui,
  activity,
  keyWarning,
}: {
  ui: ControlMcpUi;
  activity: ControlMcpActivityUi;
  keyWarning: boolean;
}) {
  const { status } = ui;
  const portId = useId();
  if (status === null) {
    return <div className="control-mcp">{ui.error !== null && <span className="form-error">{ui.error}</span>}</div>;
  }
  const label = stateLabel(status);
  const portEdited = portChanged(ui.portText, status.port);
  return (
    <div className="control-mcp">
      <div className="control-mcp-row">
        <button
          type="button"
          role="switch"
          aria-checked={status.enabled}
          className="settings-menu-item"
          disabled={ui.busy}
          onClick={() => void ui.setEnabled(!status.enabled)}
        >
          MCP server for AI tools
          <span className="switch-track" aria-hidden="true" />
        </button>
        <HelpTip text={helpText("controlMcp.enabled")} />
      </div>
      <div className="control-mcp-body">
        <div className="control-mcp-state" role="status">
          <span className={label.tone === "running" ? "status-dot running" : "status-dot"} aria-hidden="true" />
          <span className={label.tone === "failed" ? "control-mcp-failed" : undefined}>{label.text}</span>
          {status.enabled && label.tone !== "running" && (
            <button type="button" className="btn-import" disabled={ui.busy} onClick={() => void ui.setEnabled(true)}>
              Try again
            </button>
          )}
        </div>
        <fieldset className="control-mcp-mode" disabled={ui.busy}>
          <legend>
            <span className="detail-label">AI tools may</span>
            <HelpTip text={helpText("controlMcp.accessMode")} />
          </legend>
          {ACCESS_MODES.map(({ mode, label }) => (
            <label key={mode}>
              <input
                type="radio"
                name={`${portId}-mode`}
                checked={status.accessMode === mode}
                onChange={() => void ui.setAccessMode(mode)}
              />
              {label}
            </label>
          ))}
        </fieldset>
        <form
          className="control-mcp-port"
          onSubmit={(e) => {
            e.preventDefault();
            void ui.savePort();
          }}
        >
          <label className="detail-label" htmlFor={portId}>
            Port
          </label>
          <HelpTip text={helpText("controlMcp.port")} />
          <input
            id={portId}
            className="form-input"
            type="text"
            inputMode="numeric"
            value={ui.portText}
            aria-invalid={ui.portError !== null}
            aria-describedby={ui.portError === null ? undefined : `${portId}-error`}
            onChange={(e) => ui.editPort(e.target.value)}
          />
          {portEdited && (
            <>
              <button type="submit" className="btn-import" disabled={ui.busy}>
                Save
              </button>
              <button type="button" className="btn-import" onClick={ui.resetPort}>
                Undo
              </button>
            </>
          )}
        </form>
        {ui.portError !== null && (
          <span id={`${portId}-error`} className="form-error" role="alert">
            {ui.portError}
          </span>
        )}
        {status.hasKey && <SetupCommand ui={ui} port={status.port} keyWarning={keyWarning} />}
        {ui.error !== null && (
          <span className="form-error" role="alert">
            {ui.error}
          </span>
        )}
        {(status.enabled || activity.entries.length > 0) && <ControlMcpActivity ui={activity} />}
      </div>
    </div>
  );
}

function SetupCommand({ ui, port, keyWarning }: { ui: ControlMcpUi; port: number; keyWarning: boolean }) {
  const [justCopied, setJustCopied] = useState(false);
  const { newKey } = ui;

  async function copy() {
    if (await ui.copyCommand()) {
      setJustCopied(true);
      window.setTimeout(() => setJustCopied(false), 1200);
    }
  }

  return (
    <>
      <span className="detail-label label-with-help">
        Claude Code
        <HelpTip text={helpText("controlMcp.setupCommand")} />
      </span>
      <code className="control-mcp-command">{setupCommand(port, newKey?.key ?? null)}</code>
      <div className="control-mcp-hint">
        {newKey === null
          ? "The access key is not stored, so it cannot be shown again. If you lost it, replace it."
          : "Copy this now. The access key is shown only once and is forgotten when this menu closes."}
      </div>
      {keyWarning && (
        <div className="settings-warning" role="alert" ref={(element) => element?.scrollIntoView({ block: "nearest" })}>
          Copy the command first, or choose "Done" to close without it.
        </div>
      )}
      <div className="control-mcp-actions">
        <button type="button" className="btn-import" onClick={() => void copy()}>
          {justCopied ? "Copied" : "Copy setup command"}
        </button>
        {newKey === null ? (
          <button type="button" className="btn-import" disabled={ui.busy} onClick={() => void ui.replaceKey()}>
            Replace key
          </button>
        ) : (
          <button type="button" className="btn-import" onClick={ui.forgetKey}>
            Done
          </button>
        )}
      </div>
    </>
  );
}

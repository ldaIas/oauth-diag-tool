// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useId, useRef } from "react";
import type { ControlMcpActivityUi } from "../hooks/useControlMcpActivity";
import { outcomeLabel, subjectText, timeText } from "../lib/controlMcpActivity";
import { helpText } from "../lib/help";
import { HelpTip } from "./HelpTip";

/** The calls AI tools made, in the settings menu. */
export function ControlMcpActivity({ ui }: { ui: ControlMcpActivityUi }) {
  const headingId = useId();
  const region = useRef<HTMLDivElement>(null);
  const { entries } = ui;
  const now = Date.now();

  async function clear() {
    // The button goes away with the entries.
    region.current?.focus();
    await ui.clear();
  }

  return (
    <section className="control-mcp-activity" aria-labelledby={headingId}>
      <div className="control-mcp-activity-head">
        <span className="detail-label label-with-help">
          <span id={headingId}>Recent AI activity</span>
          <HelpTip text={helpText("controlMcp.activity")} />
        </span>
        {entries.length > 0 && (
          <button type="button" className="btn-import" aria-label="Clear recent AI activity" onClick={() => void clear()}>
            Clear
          </button>
        )}
      </div>
      {ui.error !== null && (
        <span className="form-error" role="alert">
          {ui.error}
        </span>
      )}
      <div ref={region} className="control-mcp-activity-list" role="group" aria-labelledby={headingId} tabIndex={0}>
        {entries.length === 0 ? (
          <span className="control-mcp-hint">No AI tool has called anything yet.</span>
        ) : (
          <ol>
            {entries.map((entry) => {
              const label = outcomeLabel(entry);
              const subject = subjectText(entry);
              return (
                <li key={entry.id}>
                  <time dateTime={new Date(entry.at).toISOString()}>{timeText(entry.at, now)}</time>
                  <code>
                    {entry.tool}
                    {entry.count > 1 && (
                      <span className="control-mcp-activity-count" aria-label={`, ${entry.count} times`}>
                        {` ×${entry.count}`}
                      </span>
                    )}
                  </code>
                  <span className={`control-mcp-activity-outcome ${label.tone}`}>{label.text}</span>
                  {subject !== null && <bdi className="control-mcp-activity-subject">{subject}</bdi>}
                </li>
              );
            })}
          </ol>
        )}
      </div>
    </section>
  );
}

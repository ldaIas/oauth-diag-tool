// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

/** Shown in an open form whose saved values an AI tool changed meanwhile. */
export function ToolChangeWarning({ subject, onReload }: { subject: "configuration" | "server"; onReload: () => void }) {
  return (
    <div className="tool-change-warning" role="alert">
      <span>An AI tool changed this {subject} while you had it open. Saving replaces its changes with what you see here.</span>
      <button type="button" className="btn-import" onClick={onReload}>
        Load its changes
      </button>
    </div>
  );
}

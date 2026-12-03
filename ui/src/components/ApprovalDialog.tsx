// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useRef, useState } from "react";
import type { PromptChange_Serialize } from "../bindings";
import { currentApproval, DECISION_DELAY_MS, mayDecide, moreWaitingText, type WaitingApproval } from "../lib/approvals";
import { useAppState } from "../state";

/** Asks about the oldest change, login or test that an AI tool wants and that needs the user's OK. */
export function ApprovalDialog() {
  const { approvals } = useAppState();
  const approval = currentApproval(approvals);
  // A new change gets a new dialog, so that the delay starts again.
  return approval !== null && <Dialog key={approval.id} approval={approval} more={moreWaitingText(approvals.length)} />;
}

function Dialog({ approval, more }: { approval: WaitingApproval; more: string | null }) {
  const { api, reloadApprovals, showError } = useAppState();
  const [error, setError] = useState<string | null>(null);
  const { prompt } = approval;
  const dialog = useRef<HTMLDialogElement>(null);
  const denyButton = useRef<HTMLButtonElement>(null);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const readyAtStart = useRef<boolean | null>(null);

  useEffect(() => {
    if (dialog.current?.open === false) {
      dialog.current.showModal();
    }
    denyButton.current?.focus();
  }, []);

  useEffect(() => {
    let timer: number;
    // Coming back to the window can click straight into the dialog.
    function startDelay() {
      setReady(false);
      window.clearTimeout(timer);
      timer = window.setTimeout(() => setReady(true), DECISION_DELAY_MS);
    }
    startDelay();
    window.addEventListener("focus", startDelay);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", startDelay);
    };
  }, []);

  async function decide(run: () => Promise<{ status: "ok" } | { status: "error"; error: string }>) {
    const press = { ready, readyAtStart: readyAtStart.current };
    readyAtStart.current = null;
    if (busy || !mayDecide(press)) {
      return;
    }
    setBusy(true);
    const result = await run();
    if (result.status === "error") {
      // The banner stays after this dialog is gone; behind the open dialog it is hard to see.
      showError(result.error);
      setError(result.error);
    }
    await reloadApprovals();
    setBusy(false);
  }

  const waiting = busy || !ready;
  return (
    <dialog
      ref={dialog}
      className="approval-dialog"
      role="alertdialog"
      aria-labelledby="approval-title"
      aria-describedby="approval-reasons"
      // Escape must not close the dialog without a decision.
      onCancel={(e) => e.preventDefault()}
      onPointerDown={() => {
        readyAtStart.current = ready;
      }}
      onKeyDown={(e) => {
        readyAtStart.current = ready;
        // WebKit closes a modal dialog on a second Escape even if the first was refused.
        if (e.repeat || e.key === "Escape") {
          e.preventDefault();
        }
      }}
    >
      <div className="approval-source">An AI tool asks for your approval</div>
      <h2 id="approval-title" className="approval-title">
        {prompt.title}
      </h2>
      <ul id="approval-reasons" className="approval-reasons">
        {prompt.reasons.map((reason) => (
          <li key={reason}>{reason}</li>
        ))}
      </ul>
      <div className="approval-changes">
        {prompt.changes.map((change, index) => (
          <ChangeRow key={index} change={change} />
        ))}
      </div>
      {prompt.notes.map((note) => (
        <div key={note} className="approval-note">
          {note}
        </div>
      ))}
      {more !== null && <div className="approval-note">{more}</div>}
      {error !== null && (
        <div className="approval-error" role="alert">
          {error}
        </div>
      )}
      <div className="approval-actions">
        <button ref={denyButton} type="button" className="btn-cancel" aria-disabled={waiting} onClick={() => void decide(() => api.denyChange(approval.id))}>
          Deny
        </button>
        <button
          type="button"
          className="btn-cancel"
          aria-disabled={waiting}
          onClick={() => void decide(() => api.setControlMcpAccessMode("readOnly"))}
        >
          Deny and switch to read-only
        </button>
        <button type="button" className="btn-cancel approval-approve" aria-disabled={waiting} onClick={() => void decide(() => api.approveChange(approval.id))}>
          Approve
        </button>
      </div>
    </dialog>
  );
}

function afterText({ after, isChange }: PromptChange_Serialize): string {
  if (!isChange) {
    return after;
  }
  return after === "" ? "After: (empty)" : `After: ${after}`;
}

function ChangeRow({ change }: { change: PromptChange_Serialize }) {
  return (
    <div className="approval-change">
      <div className="approval-change-label">{change.label}</div>
      {change.destination !== null && <div className="approval-destination">{change.destination}</div>}
      {change.isChange && change.before !== "" && <div className="approval-before">Before: {change.before}</div>}
      <div className="approval-after">{afterText(change)}</div>
    </div>
  );
}

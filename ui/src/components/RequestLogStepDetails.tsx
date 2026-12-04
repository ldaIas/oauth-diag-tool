// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { copyText } from "../lib/copyText";
import { curlCommand } from "../lib/curl";
import { bodyNote, hasRequest, queryParams, type LogEntry, type LogEntryDetails, type Step } from "../lib/requestLog";
import { visible } from "../lib/visibleText";

export function CopyButton({ label, start }: { label: string; start: () => { read: () => Promise<string>; allowed?: () => boolean } }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");

  async function copy() {
    let copied = false;
    try {
      const { read, allowed } = start();
      await copyText(read, allowed);
      copied = true;
    } catch (err) {
      console.error("copy failed:", err);
    }
    setState(copied ? "copied" : "failed");
    window.setTimeout(() => setState("idle"), 1200);
  }

  return (
    <button type="button" className="btn-import" onClick={() => void copy()}>
      {state === "idle" ? label : state === "copied" ? "Copied" : "Not copied"}
    </button>
  );
}

/** What an open step shows, in both views. */
export function StepDetails({ step, details }: { step: Step; details: ReadonlyMap<number, LogEntryDetails> }) {
  return (
    <>
      {step.isWait ? <WaitView entry={step.entry} /> : <EntryView entry={step.entry} details={details.get(step.entry.id)} />}
      {step.otherSide !== null && (
        <>
          <span className="detail-label">The same exchange as the other side saw it</span>
          <EntryView entry={step.otherSide} details={details.get(step.otherSide.id)} />
        </>
      )}
    </>
  );
}

function WaitView({ entry }: { entry: LogEntry }) {
  return (
    <>
      <span className="request-log-hint">Opened {new Date(entry.startedAt).toLocaleString()}</span>
      {entry.error !== null && <span className="form-error">{visible(entry.error)}</span>}
    </>
  );
}

function EntryView({ entry, details }: { entry: LogEntry; details: LogEntryDetails | undefined }) {
  const params = queryParams(entry.url);
  const curl = details !== undefined && hasRequest(entry) ? curlCommand(entry, details) : null;
  return (
    <>
      <span className="request-log-hint">{new Date(entry.startedAt).toLocaleString()}</span>
      {entry.error !== null && entry.kind !== "browser" && <span className="form-error">{visible(entry.error)}</span>}
      {entry.url !== "" && <pre className="auth-body-content">{visible(`${entry.method} ${entry.url}`.trim())}</pre>}
      {entry.finalUrl !== null && (
        <>
          <span className="detail-label">Redirects were followed to</span>
          <pre className="auth-body-content">{visible(entry.finalUrl)}</pre>
        </>
      )}
      {params.length > 0 && (
        <table>
          <tbody>
            {params.map(({ name, value }, index) => (
              <tr key={index}>
                <th scope="row">{visible(name)}</th>
                <td>{visible(value)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {curl !== null && (
        <span>
          <CopyButton label="Copy as cURL" start={() => ({ read: () => Promise.resolve(curl) })} />
          {details !== undefined && <span className="request-log-hint"> {bodyNote(details.requestBody)}</span>}
        </span>
      )}
      {details !== undefined && (
        <>
          <MessageView title="Request" headers={details.requestHeaders} body={details.requestBody} />
          <MessageView title={entry.status === null ? "Response" : `Response ${entry.status}`} headers={details.responseHeaders} body={details.responseBody} />
        </>
      )}
    </>
  );
}

function MessageView({ title, headers, body }: { title: string; headers: LogEntryDetails["requestHeaders"]; body: LogEntryDetails["requestBody"] }) {
  const note = bodyNote(body);
  if (headers.length === 0 && body.text === "" && note === null) {
    return null;
  }
  const lines = headers.map(({ name, value }) => `${name}: ${value}`);
  return (
    <div>
      <span className="detail-label">{title}</span>
      <pre className="auth-body-content">{visible([...lines, ...(body.text === "" ? [] : ["", body.text])].join("\n").trim())}</pre>
      {note !== null && <span className="request-log-hint">{note}</span>}
    </div>
  );
}

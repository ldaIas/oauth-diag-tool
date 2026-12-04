// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useRef, useState } from "react";
import { useRequestLog } from "../hooks/useRequestLog";
import { useScrollAnchor } from "../hooks/useScrollAnchor";
import { copyText } from "../lib/copyText";
import { curlCommand } from "../lib/curl";
import { helpText } from "../lib/help";
import {
  bodyNote,
  configs,
  durationText,
  flowTitle,
  hasRequest,
  participantName,
  queryParams,
  serverIds,
  type FlowSteps,
  type LogEntry,
  type LogEntryDetails,
  type Step,
} from "../lib/requestLog";
import { visible } from "../lib/visibleText";
import { HelpTip } from "./HelpTip";
import { chevron } from "./shared";

type Ui = ReturnType<typeof useRequestLog>;

export function RequestLogPanel({ onClose }: { onClose: () => void }) {
  const ui = useRequestLog();
  const { log, flows, filter } = ui;
  const { ref: list, onScroll } = useScrollAnchor(log !== null, ui.detailsComplete);
  const closeButton = useRef<HTMLButtonElement>(null);

  // Without focus in the log, Escape would not reach it.
  useEffect(() => closeButton.current?.focus(), []);

  return (
    <section
      className="request-log"
      aria-label="Request log"
      // Takes the focus when plain text is clicked, so that Escape still arrives here.
      tabIndex={-1}
      onKeyDown={(e) => {
        // An open select or help tip closes itself on Escape.
        const inControl = e.target instanceof HTMLSelectElement || (e.target instanceof Element && e.target.closest(".help-tip") !== null);
        if (e.key === "Escape" && !e.defaultPrevented && !inControl) {
          onClose();
        }
      }}
    >
      <div className="request-log-bar">
        <span className="label-with-help">
          <span className="header-title">Request log</span>
          <HelpTip text={helpText("requestLog.log")} />
        </span>
        <FilterSelect
          label="Server"
          all="All servers"
          value={filter.serverId}
          options={log === null ? [] : serverIds(log).map((id) => ({ id, name: visible(ui.serverName(id)) }))}
          onChange={(serverId) => ui.setFilter({ ...filter, serverId })}
        />
        <FilterSelect
          label="Client configuration"
          all="All client configurations"
          value={filter.configId}
          options={log === null ? [] : configs(log).map(({ id, name }) => ({ id, name: visible(name) }))}
          onChange={(configId) => ui.setFilter({ ...filter, configId })}
        />
        <FilterSelect
          label="Flow"
          all="All flows"
          value={filter.flowId}
          options={
            log === null
              ? []
              : [...log.flows].reverse().map((flow) => ({
                  id: flow.id,
                  name: `${new Date(flow.startedAt).toLocaleTimeString()} ${flowTitle(flow, ui.serverName)}`,
                }))
          }
          onChange={(flowId) => ui.setFilter({ ...filter, flowId })}
        />
        <span className="request-log-spacer" />
        <label className="request-log-toggle">
          <input type="checkbox" checked={ui.reveal} onChange={(e) => ui.setReveal(e.target.checked)} />
          Show secrets
          <HelpTip text={helpText("requestLog.showSecrets")} />
        </label>
        <ExportButtons ui={ui} flows={flows} what={ui.isFiltered ? "filtered " : ""} />
        <button type="button" className="btn-import" onClick={() => void ui.clear()}>
          Clear
        </button>
        <button type="button" className="btn-import" ref={closeButton} onClick={onClose}>
          Close
        </button>
      </div>
      {ui.reveal && (
        <div className="request-log-warning" role="alert">
          Secrets are visible. Anything you copy now contains real tokens, secrets and passwords.
        </div>
      )}
      {ui.error !== null && (
        <span className="form-error" role="alert">
          {visible(ui.error)}
        </span>
      )}
      {log !== null && log.skipped > 0 && (
        <span className="request-log-hint label-with-help">
          {log.skipped} requests were not recorded
          <HelpTip text={helpText("requestLog.skipped")} />
        </span>
      )}
      <div className="request-log-flows" ref={list} onScroll={onScroll}>
        {log !== null && flows.length === 0 && (
          <span className="request-log-hint">{log.flows.length === 0 ? "Nothing recorded yet." : "No flows match the filters."}</span>
        )}
        {flows.map((group) => (
          <FlowView key={group.flow.id} ui={ui} group={group} />
        ))}
      </div>
    </section>
  );
}

function FilterSelect({
  label,
  all,
  value,
  options,
  onChange,
}: {
  label: string;
  all: string;
  value: number | null;
  options: readonly { id: number; name: string }[];
  onChange: (value: number | null) => void;
}) {
  return (
    <select
      className="form-input form-select"
      aria-label={label}
      value={value ?? ""}
      onChange={(e) => onChange(e.target.value === "" ? null : Number(e.target.value))}
    >
      <option value="">{all}</option>
      {options.map(({ id, name }) => (
        <option key={id} value={id}>
          {name}
        </option>
      ))}
    </select>
  );
}

function ExportButtons({ ui, flows, what = "" }: { ui: Ui; flows: readonly FlowSteps[]; what?: string }) {
  return (
    <>
      <CopyButton label={`Copy ${what}JSON`} start={() => ui.exportOf("json", flows)} />
      <CopyButton label={`Copy ${what}Markdown`} start={() => ui.exportOf("markdown", flows)} />
    </>
  );
}

function CopyButton({ label, start }: { label: string; start: () => { read: () => Promise<string>; allowed?: () => boolean } }) {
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

function FlowView({ ui, group }: { ui: Ui; group: FlowSteps }) {
  const { flow, steps } = group;
  return (
    <article className="request-log-flow">
      <div className="request-log-flow-head" data-anchor={`flow-${flow.id}`}>
        <span className="request-log-flow-title">
          {flowTitle(flow, ui.serverName)}
          {flow.startedBy === "tool" && " · started by an AI tool"}
        </span>
        <time className="request-log-hint" dateTime={new Date(flow.startedAt).toISOString()}>
          {new Date(flow.startedAt).toLocaleTimeString()}
        </time>
        <ExportButtons ui={ui} flows={[group]} />
      </div>
      <ol className="request-log-steps">
        {steps.map((step) => (
          <StepView key={step.id} ui={ui} group={group} step={step} />
        ))}
      </ol>
    </article>
  );
}

function StepView({ ui, group, step }: { ui: Ui; group: FlowSteps; step: Step }) {
  const open = ui.isOpen(step);
  const from = participantName(step.from, step, group.flow, ui.serverName);
  const to = participantName(step.to, step, group.flow, ui.serverName);
  const result = [step.outcome.text, durationText(step.durationMs)].filter((text) => text !== "").join(" · ");
  return (
    <li className={`request-log-step request-log-step-${step.outcome.kind}`} data-anchor={`step-${step.id}`} data-open={open}>
      <button type="button" className="request-log-step-toggle" aria-expanded={open} onClick={() => ui.toggle(step)}>
        <span>{chevron(open)}</span>
        <span className="request-log-who">{from === to ? from : `${from} → ${to}`}</span>
        <span className="request-log-label">{step.label}</span>
        <span className="request-log-result">{result}</span>
      </button>
      {open && (
        <div className="request-log-details">
          {step.isWait ? <WaitView entry={step.entry} /> : <EntryView entry={step.entry} details={ui.details.get(step.entry.id)} />}
          {step.otherSide !== null && (
            <>
              <span className="detail-label">The same exchange as the other side saw it</span>
              <EntryView entry={step.otherSide} details={ui.details.get(step.otherSide.id)} />
            </>
          )}
        </div>
      )}
    </li>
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

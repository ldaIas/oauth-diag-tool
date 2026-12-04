// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { useRequestLog } from "../hooks/useRequestLog";
import { curlCommand } from "../lib/curl";
import { helpText } from "../lib/help";
import {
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
import { HelpTip } from "./HelpTip";
import { chevron } from "./shared";

type Ui = ReturnType<typeof useRequestLog>;

export function RequestLogPanel({ onClose }: { onClose: () => void }) {
  const ui = useRequestLog();
  const { log, flows, filter } = ui;

  return (
    <section className="request-log" aria-label="Request log">
      <div className="request-log-bar">
        <span className="label-with-help">
          <span className="header-title">Request log</span>
          <HelpTip text={helpText("requestLog.log")} />
        </span>
        <FilterSelect
          label="Server"
          all="All servers"
          value={filter.serverId}
          options={log === null ? [] : serverIds(log).map((id) => ({ id, name: ui.serverName(id) }))}
          onChange={(serverId) => ui.setFilter({ ...filter, serverId })}
        />
        <FilterSelect
          label="Client configuration"
          all="All client configurations"
          value={filter.configId}
          options={log === null ? [] : configs(log)}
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
        <ExportButtons ui={ui} flows={flows} />
        <button type="button" className="btn-import" onClick={() => void ui.clear()}>
          Clear
        </button>
        <button type="button" className="btn-import" onClick={onClose}>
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
          {ui.error}
        </span>
      )}
      {log !== null && log.skipped > 0 && (
        <span className="request-log-hint label-with-help">
          {log.skipped} requests were not recorded
          <HelpTip text={helpText("requestLog.skipped")} />
        </span>
      )}
      <div className="request-log-flows">
        {log !== null && flows.length === 0 && <span className="request-log-hint">Nothing recorded yet.</span>}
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

function ExportButtons({ ui, flows }: { ui: Ui; flows: readonly FlowSteps[] }) {
  return (
    <>
      <CopyButton label="Copy JSON" text={() => ui.exported("json", flows)} />
      <CopyButton label="Copy Markdown" text={() => ui.exported("markdown", flows)} />
    </>
  );
}

function CopyButton({ label, text }: { label: string; text: () => Promise<string | null> }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");

  async function copy() {
    let copied = false;
    try {
      const value = await text();
      if (value !== null) {
        await navigator.clipboard.writeText(value);
        copied = true;
      }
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
      <div className="request-log-flow-head">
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
    <li className={`request-log-step request-log-step-${step.outcome.kind}`}>
      <button type="button" className="request-log-step-toggle" aria-expanded={open} onClick={() => ui.toggle(step)}>
        <span>{chevron(open)}</span>
        <span className="request-log-who">{from === to ? from : `${from} → ${to}`}</span>
        <span className="request-log-label">{step.label}</span>
        <span className="request-log-result">{result}</span>
      </button>
      {open && (
        <div className="request-log-details">
          <EntryView entry={step.entry} details={ui.details.get(step.entry.id)} />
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

function EntryView({ entry, details }: { entry: LogEntry; details: LogEntryDetails | undefined }) {
  const params = queryParams(entry.url);
  const curl = details !== undefined && hasRequest(entry) ? curlCommand(entry, details) : null;
  return (
    <>
      <span className="request-log-hint">{new Date(entry.startedAt).toLocaleString()}</span>
      {entry.error !== null && <span className="form-error">{entry.error}</span>}
      {entry.url !== "" && <pre className="auth-body-content">{`${entry.method} ${entry.url}`.trim()}</pre>}
      {params.length > 0 && (
        <table>
          <tbody>
            {params.map(({ name, value }, index) => (
              <tr key={index}>
                <th scope="row">{name}</th>
                <td>{value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {curl !== null && (
        <span>
          <CopyButton label="Copy as cURL" text={() => Promise.resolve(curl)} />
          {details?.requestBody.truncated === true && <span className="request-log-hint"> The body was cut off.</span>}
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
  if (headers.length === 0 && body.text === "") {
    return null;
  }
  const lines = headers.map(({ name, value }) => `${name}: ${value}`);
  return (
    <div>
      <span className="detail-label">{title}</span>
      <pre className="auth-body-content">{[...lines, ...(body.text === "" ? [] : ["", body.text])].join("\n").trim()}</pre>
      {body.truncated && <span className="request-log-hint">The body was cut off.</span>}
    </div>
  );
}

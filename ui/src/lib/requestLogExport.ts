// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { curlCommand } from "./curl";
import {
  durationText,
  flowTitle,
  hasRequest,
  participantName,
  queryParams,
  type FlowSteps,
  type LogEntry,
  type LogEntryDetails,
  type ServerNames,
  type Step,
} from "./requestLog";

export interface ExportInput {
  flows: readonly FlowSteps[];
  details: ReadonlyMap<number, LogEntryDetails>;
  /** Whether the values are the real ones. */
  revealed: boolean;
  serverName: ServerNames;
}

export function exportJson({ flows, details, revealed, serverName }: ExportInput): string {
  const exchange = (entry: LogEntry) => ({ ...entry, ...details.get(entry.id) });
  const exported = flows.map(({ flow, steps }) => ({
    title: flowTitle(flow, serverName),
    flow,
    steps: steps.map((step) => ({
      from: step.from,
      to: step.to,
      label: step.label,
      outcome: step.outcome,
      entry: exchange(step.entry),
      otherSide: step.otherSide === null ? null : exchange(step.otherSide),
    })),
  }));
  return JSON.stringify({ secretsIncluded: revealed, flows: exported }, null, 2);
}

function longestBacktickRun(text: string): number {
  return Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));
}

/** A fenced block that its content cannot close. */
export function fenced(text: string, language = ""): string {
  const fence = "`".repeat(Math.max(3, longestBacktickRun(text) + 1));
  return `${fence}${language}\n${text}\n${fence}`;
}

/** Code within a line, on one line whatever the text holds. */
export function inlineCode(text: string): string {
  const line = text.replace(/[\r\n\u2028\u2029]+/g, " ");
  if (line.trim() === "") return "(empty)";
  const ticks = "`".repeat(longestBacktickRun(line) + 1);
  return `${ticks} ${line} ${ticks}`;
}

export function exportMarkdown({ flows, details, revealed, serverName }: ExportInput): string {
  const blocks = ["# OAuth request log", revealed ? "**Contains real secrets.**" : "Secrets are hidden."];
  for (const { flow, steps } of flows) {
    blocks.push(`## ${inlineCode(flowTitle(flow, serverName))}`);
    blocks.push(`Started ${new Date(flow.startedAt).toISOString()}${flow.startedBy === "tool" ? " by an AI tool" : ""}`);
    steps.forEach((step, index) => blocks.push(...stepBlocks(step, index + 1, details, (participant) => participantName(participant, step, flow, serverName))));
  }
  return `${blocks.join("\n\n")}\n`;
}

function stepBlocks(
  step: Step,
  position: number,
  details: ReadonlyMap<number, LogEntryDetails>,
  name: (participant: Step["from"]) => string,
): string[] {
  const facts = [step.outcome.text, durationText(step.durationMs)].filter((fact) => fact !== "");
  const blocks = [
    `### ${position}. ${inlineCode(step.label)}`,
    [`From ${inlineCode(name(step.from))} to ${inlineCode(name(step.to))}`, ...facts.map((fact) => inlineCode(fact))].join(" · "),
    ...entryBlocks(step.entry, details.get(step.entry.id)),
  ];
  if (step.otherSide !== null) {
    blocks.push("**The same exchange as the other side saw it**", ...entryBlocks(step.otherSide, details.get(step.otherSide.id)));
  }
  return blocks;
}

function entryBlocks(entry: LogEntry, details: LogEntryDetails | undefined): string[] {
  const blocks: string[] = [];
  if (entry.error !== null) {
    blocks.push("**Error**", fenced(entry.error));
  }
  if (entry.url !== "") {
    blocks.push(`**URL**`, fenced(entry.url));
  }
  const params = entry.kind === "browser" ? queryParams(entry.url) : [];
  if (params.length > 0) {
    blocks.push(params.map(({ name, value }) => `- ${inlineCode(name)}: ${inlineCode(value)}`).join("\n"));
  }
  if (details === undefined) {
    return blocks;
  }
  const curl = hasRequest(entry) ? curlCommand(entry, details) : null;
  if (curl !== null) {
    blocks.push(`**Request as cURL**${details.requestBody.truncated ? " (the body was cut off)" : ""}`, fenced(curl, "sh"));
  }
  const response = [
    ...details.responseHeaders.map(({ name, value }) => `${name}: ${value}`),
    ...(details.responseBody.text === "" ? [] : ["", details.responseBody.text]),
  ];
  if (response.length > 0) {
    const status = entry.status === null ? "" : ` ${entry.status}`;
    blocks.push(`**Response${status}**${details.responseBody.truncated ? " (the body was cut off)" : ""}`, fenced(response.join("\n")));
  }
  return blocks;
}

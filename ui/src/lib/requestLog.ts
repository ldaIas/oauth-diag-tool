// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { EntryKind, LogEntry_Serialize, LogEntryDetails, LogFlow_Serialize, RequestLogView_Serialize } from "../bindings";
import { visible } from "./visibleText";

export type LogEntry = LogEntry_Serialize;
export type LogFlow = LogFlow_Serialize;
export type RequestLog = RequestLogView_Serialize;
export type { LogEntryDetails };

export type Participant = "client" | "browser" | "authServer" | "resourceServer" | "documentHost";

export type StepOutcome = { kind: "ok" | "info" | "pending" | "error"; text: string };

/** One exchange or event of a flow. */
export interface Step {
  /** The id of `entry`, negative for the wait that follows its request. */
  id: number;
  /** The wait for the user, which is a step of its own. */
  isWait: boolean;
  from: Participant;
  to: Participant;
  label: string;
  outcome: StepOutcome;
  startedAt: number;
  durationMs: number | null;
  entry: LogEntry;
  /** The same exchange as the other side saw it. */
  otherSide: LogEntry | null;
}

export interface FlowSteps {
  flow: LogFlow;
  steps: Step[];
}

export interface LogFilter {
  serverId: number | null;
  configId: number | null;
  flowId: number | null;
}

export const NO_FILTER: LogFilter = { serverId: null, configId: null, flowId: null };

export type ServerNames = (serverId: number) => string;

export function pathOf(url: string): string {
  try {
    return new URL(url).pathname;
  } catch {
    return url.split(/[?#]/)[0] ?? url;
  }
}

/** The metadata path can follow the path of the issuer. */
const WELL_KNOWN = "/.well-known/";

/** Where a request for this path arrives, by the paths OAuth servers use. */
function serverRole(path: string): Participant {
  return path === "/resource" || path === "/mcp" || path.includes(`${WELL_KNOWN}oauth-protected-resource`) ? "resourceServer" : "authServer";
}

function clientTarget(flow: LogFlow, entry: LogEntry): Participant {
  const path = pathOf(entry.url);
  switch (entry.purpose) {
    case null:
      break;
    case "serverMetadata":
    case "jwks":
      return "authServer";
    case "challenge":
    case "resourceMetadata":
    case "mcpInitialize":
    case "mcpInitialized":
    case "mcpToolsList":
      return "resourceServer";
    default: {
      const exhaustive: never = entry.purpose;
      return exhaustive;
    }
  }
  switch (flow.kind) {
    case "resource":
    case "mcpProbe":
      return "resourceServer";
    case "verifyDocument":
      return "documentHost";
    case "verifyToken":
    case "introspect":
      return "authServer";
    case "discovery":
      return path.includes(WELL_KNOWN) ? serverRole(path) : "resourceServer";
    case "authorize":
    case "refresh":
    case "registration":
    case "inbound":
      return "authServer";
    default: {
      const exhaustive: never = flow.kind;
      return exhaustive;
    }
  }
}

function ends(flow: LogFlow, entry: LogEntry): { from: Participant; to: Participant } {
  const path = pathOf(entry.url);
  switch (entry.kind) {
    case "clientRequest":
      return { from: "client", to: clientTarget(flow, entry) };
    case "browser":
      return { from: "browser", to: "authServer" };
    case "callback":
      return { from: "browser", to: "client" };
    case "clientMetadata":
    case "documentFetch":
      return { from: "authServer", to: "documentHost" };
    case "documentCacheHit":
      return { from: "authServer", to: "authServer" };
    case "serverRequest":
      return { from: path === "/authorize" ? "browser" : "client", to: serverRole(path) };
    case "failure":
      return { from: "client", to: "client" };
    default: {
      const exhaustive: never = entry.kind;
      return exhaustive;
    }
  }
}

function requestPurpose(flow: LogFlow, entry: LogEntry): string | null {
  switch (entry.purpose) {
    case null:
      break;
    case "challenge":
      return "Ask for a challenge";
    case "resourceMetadata":
      return "Get protected resource metadata";
    case "serverMetadata":
      return "Get authorization server metadata";
    case "jwks":
      return "Get the server's JWKS";
    case "mcpInitialize":
      return "MCP initialize";
    case "mcpInitialized":
      return "MCP notifications/initialized";
    case "mcpToolsList":
      return "MCP tools/list";
    default: {
      const exhaustive: never = entry.purpose;
      return exhaustive;
    }
  }
  const path = pathOf(entry.url);
  if (path.includes(`${WELL_KNOWN}oauth-protected-resource`)) return "Get protected resource metadata";
  if (path.includes(WELL_KNOWN)) return "Get authorization server metadata";
  switch (flow.kind) {
    case "authorize":
      return flow.grantType === "authorization_code" ? "Exchange code for token" : "Request token";
    case "refresh":
      return "Refresh token";
    case "resource":
      return "Call resource";
    case "mcpProbe":
      return "Call MCP endpoint";
    case "verifyDocument":
      return "Get client metadata document";
    case "verifyToken":
      return "Get the server's JWKS";
    case "introspect":
      return "Introspect token";
    case "discovery":
      return "Ask for a challenge";
    case "registration":
      return "Register client";
    case "inbound":
      return null;
    default: {
      const exhaustive: never = flow.kind;
      return exhaustive;
    }
  }
}

function label(flow: LogFlow, entry: LogEntry): string {
  const request = visible(`${entry.method} ${pathOf(entry.url)}`.trim());
  switch (entry.kind) {
    case "clientRequest": {
      const purpose = requestPurpose(flow, entry);
      return purpose === null ? request : `${purpose}: ${request}`;
    }
    case "browser":
      return `Initiate authorization: ${request}`;
    case "callback":
      return "Receive the answer on the callback URL";
    case "clientMetadata":
      return `Serve client metadata document: ${request}`;
    case "documentFetch":
      return `Fetch client metadata document: ${request}`;
    case "documentCacheHit":
      return "Use cached client metadata document";
    case "serverRequest":
      return request;
    case "failure":
      return "Operation failed";
    default: {
      const exhaustive: never = entry.kind;
      return exhaustive;
    }
  }
}

function endingText(entry: LogEntry): string | null {
  switch (entry.ending) {
    case null:
      return null;
    case "callback":
      return "callback received";
    case "stateMismatch":
      return "state mismatch";
    case "browserClosed":
      return "browser closed";
    case "timedOut":
      return "timed out";
    case "cancelled":
      return "cancelled";
    case "failed":
      return "failed";
    default: {
      const exhaustive: never = entry.ending;
      return exhaustive;
    }
  }
}

/** `purpose` is the step's: only the side that sent the request knows it. */
export function outcomeOf(entry: LogEntry, purpose = entry.purpose): StepOutcome {
  const status = entry.status === null ? null : String(entry.status);
  const ending = endingText(entry);
  if (entry.error !== null) {
    return { kind: "error", text: [status, ending].find((text) => text !== null) ?? "failed" };
  }
  if (entry.pending) {
    return { kind: "pending", text: entry.kind === "browser" ? "waiting for the user" : "waiting" };
  }
  // Discovery sends this request without a token to get a 401 with the metadata URL.
  const challenged = purpose === "challenge" && entry.status === 401;
  if (entry.status !== null && entry.status >= 400 && !challenged) {
    return { kind: "error", text: String(entry.status) };
  }
  return status === null ? { kind: "info", text: ending ?? "" } : { kind: "ok", text: status };
}

/** Kinds whose paired entry is shown inside their step. */
const MAIN_KINDS: readonly EntryKind[] = ["clientRequest", "documentFetch"];

export function stepsOf(flow: LogFlow, entries: readonly LogEntry[]): Step[] {
  const own = entries.filter((entry) => entry.flowId === flow.id).sort((a, b) => a.startedAt - b.startedAt || a.id - b.id);
  const byId = new Map(own.map((entry) => [entry.id, entry]));
  const steps: Step[] = [];
  for (const entry of own) {
    const partner = entry.pairId === null ? undefined : byId.get(entry.pairId);
    if (partner !== undefined && MAIN_KINDS.includes(partner.kind)) {
      continue;
    }
    if (entry.kind === "browser") {
      steps.push(...browserSteps(flow, entry));
      continue;
    }
    const otherSide = partner ?? null;
    const outcomes = [outcomeOf(entry), ...(otherSide === null ? [] : [outcomeOf(otherSide, entry.purpose)])];
    steps.push({
      id: entry.id,
      isWait: false,
      ...ends(flow, entry),
      label: label(flow, entry),
      outcome: outcomes.find((outcome) => outcome.kind === "error") ?? outcomeOf(entry),
      startedAt: entry.startedAt,
      durationMs: entry.durationMs,
      entry,
      otherSide,
    });
  }
  return steps;
}

function browserSteps(flow: LogFlow, entry: LogEntry): Step[] {
  const shared = { startedAt: entry.startedAt, entry, otherSide: null };
  return [
    { ...shared, id: entry.id, isWait: false, ...ends(flow, entry), label: label(flow, entry), outcome: { kind: "info", text: "" }, durationMs: null },
    {
      ...shared,
      id: -entry.id,
      isWait: true,
      from: "browser",
      to: "browser",
      label: "Browser: waiting for the user",
      outcome: outcomeOf(entry),
      durationMs: entry.durationMs,
    },
  ];
}

/** The flows that pass the filter, newest first, each with its steps in order. */
export function groupFlows(log: RequestLog, filter: LogFilter): FlowSteps[] {
  return log.flows
    .filter((flow) => matches(log, flow, filter))
    .sort((a, b) => b.startedAt - a.startedAt || b.id - a.id)
    .map((flow) => ({ flow, steps: stepsOf(flow, log.entries) }));
}

function matches(log: RequestLog, flow: LogFlow, filter: LogFilter): boolean {
  if (filter.flowId !== null && flow.id !== filter.flowId) return false;
  if (filter.configId !== null && flow.configId !== filter.configId) return false;
  return (
    filter.serverId === null ||
    flow.serverId === filter.serverId ||
    log.entries.some((entry) => entry.flowId === flow.id && entry.serverId === filter.serverId)
  );
}

/** Without choices that are gone, so that a filter never hides everything for no visible reason. */
export function validFilter(log: RequestLog, filter: LogFilter): LogFilter {
  return {
    serverId: serverIds(log).includes(filter.serverId ?? NaN) ? filter.serverId : null,
    configId: configs(log).some((config) => config.id === filter.configId) ? filter.configId : null,
    flowId: log.flows.some((flow) => flow.id === filter.flowId) ? filter.flowId : null,
  };
}

export function serverIds(log: RequestLog): number[] {
  const ids = [...log.flows.map((flow) => flow.serverId), ...log.entries.map((entry) => entry.serverId)];
  return [...new Set(ids.filter((id) => id !== null))].sort((a, b) => a - b);
}

export function configs(log: RequestLog): { id: number; name: string }[] {
  const names = new Map<number, string>();
  for (const flow of log.flows) {
    if (flow.configId !== null) {
      names.set(flow.configId, flow.configName);
    }
  }
  return [...names].map(([id, name]) => ({ id, name }));
}

function flowAction(flow: LogFlow): string {
  switch (flow.kind) {
    case "authorize":
      return flow.grantType === "" ? "authorize" : flow.grantType.replaceAll("_", " ");
    case "refresh":
      return "refresh token";
    case "resource":
      return "resource call";
    case "mcpProbe":
      return "MCP probe";
    case "verifyDocument":
      return "verify client metadata document";
    case "verifyToken":
      return "verify token";
    case "introspect":
      return "introspect token";
    case "discovery":
      return "Discovery";
    case "registration":
      return "Client registration";
    case "inbound":
      return "requests";
    default: {
      const exhaustive: never = flow.kind;
      return exhaustive;
    }
  }
}

export function flowTitle(flow: LogFlow, serverName: ServerNames): string {
  return visible(rawFlowTitle(flow, serverName));
}

function rawFlowTitle(flow: LogFlow, serverName: ServerNames): string {
  const client = flow.clientId === "" ? "" : ` (client ID ${flow.clientId})`;
  if (flow.kind === "inbound") {
    const caller = flow.clientId === "" ? "unidentified caller" : `client ID ${flow.clientId}`;
    return `${flow.serverId === null ? "Server" : serverName(flow.serverId)}: requests from ${caller}`;
  }
  const action = flowAction(flow);
  return flow.configId === null ? action : `OAuth Client ${flow.configName}${client}: ${action}`;
}

/** The app's server that took part, as far as known. */
export function stepServerId(step: Step): number | null {
  return step.entry.serverId ?? step.otherSide?.serverId ?? null;
}

export function participantName(participant: Participant, step: Step, flow: LogFlow, serverName: ServerNames): string {
  return nameInFlow(participant, stepServerId(step), flow, serverName);
}

export function nameInFlow(participant: Participant, serverId: number | null, flow: LogFlow, serverName: ServerNames): string {
  const named = (role: string) => (serverId === null ? role : visible(`${role}: ${serverName(serverId)}`));
  switch (participant) {
    case "client":
      return flow.configName === "" ? "OAuth Client" : visible(`OAuth Client: ${flow.configName}`);
    case "browser":
      return "Browser";
    case "authServer":
      return named("Authorization Server");
    case "resourceServer":
      return named("Resource Server");
    case "documentHost":
      return "Metadata Document Host";
    default: {
      const exhaustive: never = participant;
      return exhaustive;
    }
  }
}

export function isFiltered(filter: LogFilter): boolean {
  return filter.serverId !== null || filter.configId !== null || filter.flowId !== null;
}

/** Null when the body is all there is. */
export function bodyNote(body: LogEntryDetails["requestBody"]): string | null {
  if (body.notRead) return "The body was not read.";
  return body.truncated ? "The body was cut off." : null;
}

export function durationText(ms: number | null): string {
  if (ms === null) return "";
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}

export function hasRequest(entry: LogEntry): boolean {
  return entry.method !== "" && entry.kind !== "documentCacheHit";
}

/** The query of a URL, decoded. Values that are not valid stay readable. */
export function queryParams(url: string): { name: string; value: string }[] {
  const start = url.indexOf("?");
  if (start < 0) return [];
  const query = url.slice(start + 1).split("#")[0] ?? "";
  return [...new URLSearchParams(query)].map(([name, value]) => ({ name, value }));
}

/** Failed steps are open unless the user closed them. */
export function isExpanded(step: Step, choices: ReadonlyMap<number, boolean>): boolean {
  return choices.get(step.id) ?? step.outcome.kind === "error";
}

export function entryIds(steps: readonly Step[]): number[] {
  return [...new Set(steps.flatMap((step) => (step.otherSide === null ? [step.entry.id] : [step.entry.id, step.otherSide.id])))];
}

/** The backend answers at most this many entries at once. */
export const DETAILS_PER_REQUEST = 100;

export function inBatches(ids: readonly number[]): number[][] {
  const batches: number[][] = [];
  for (let start = 0; start < ids.length; start += DETAILS_PER_REQUEST) {
    batches.push(ids.slice(start, start + DETAILS_PER_REQUEST));
  }
  return batches;
}

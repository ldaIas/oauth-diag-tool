// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { LogEntry, LogEntryDetails, LogFlow } from "./requestLog";

export function flow(values: Partial<LogFlow> = {}): LogFlow {
  return {
    id: 1, kind: "authorize", startedBy: "user", configId: 7, configName: "mine", grantType: "authorization_code",
    serverId: null, clientId: "abc", startedAt: 1000, endedAt: null, ...values,
  };
}

export function entry(values: Partial<LogEntry> = {}): LogEntry {
  return {
    id: 1, flowId: 1, kind: "clientRequest", serverId: null, pairId: null, startedAt: 1000, durationMs: 84, pending: false,
    method: "POST", url: "http://localhost:9500/token", status: 200, ending: null, error: null, purpose: null, finalUrl: null, ...values,
  };
}

export function details(values: Partial<LogEntryDetails> = {}): LogEntryDetails {
  const empty = { text: "", truncated: false, notRead: false };
  return { id: 1, requestHeaders: [], requestBody: empty, responseHeaders: [], responseBody: empty, ...values };
}

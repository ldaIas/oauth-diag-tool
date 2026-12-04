// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { ControlMcpStatus } from "../bindings";

const SERVER_NAME = "oauth-diag-tool";
const KEY_PLACEHOLDER = "<access key>";
const MIN_PORT = 1024;
const MAX_PORT = 65535;

export const REPLACE_KEY_MESSAGE =
  "Replace the access key? AI tools using the current key lose access until you give them the new one.";

export const FULL_CONTROL_MESSAGE =
  "Let AI tools change and run things? They will be able to create and change client configurations, create, change, start and stop local servers, and run logins and tests. They cannot delete anything or read secrets. Every browser login, and sending anything to a new place outside this app, needs your approval.";

export type PortInput = { kind: "valid"; port: number } | { kind: "invalid"; error: string };

/** The backend also refuses ports that other parts of the app use. */
export function parsePort(text: string): PortInput {
  const trimmed = text.trim();
  const port = /^\d{1,5}$/.test(trimmed) ? Number(trimmed) : 0;
  return port >= MIN_PORT && port <= MAX_PORT
    ? { kind: "valid", port }
    : { kind: "invalid", error: `Enter a port from ${MIN_PORT} to ${MAX_PORT}.` };
}

/** Whether the text typed into the port field differs from the saved port. */
export function portChanged(draft: string, saved: number): boolean {
  return draft.trim() !== String(saved);
}

/** The command that registers the server with Claude Code. Without a key it holds a placeholder. */
export function setupCommand(port: number, key: string | null): string {
  return `claude mcp add --transport http ${SERVER_NAME} http://127.0.0.1:${port}/mcp --header "Authorization: Bearer ${key ?? KEY_PLACEHOLDER}"`;
}

export interface StateLabel {
  text: string;
  tone: "running" | "stopped" | "failed";
}

export function stateLabel({ enabled, port, run }: ControlMcpStatus): StateLabel {
  switch (run.state) {
    case "running":
      return { text: `Running on port ${port}`, tone: "running" };
    case "failed":
      return { text: `Not running: ${run.error}`, tone: "failed" };
    case "stopped":
      return { text: enabled ? "Not running" : "Off", tone: "stopped" };
    default: {
      const exhaustive: never = run;
      return exhaustive;
    }
  }
}

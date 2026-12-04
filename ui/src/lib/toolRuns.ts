// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { ControlMcpNotice, RunKind } from "../bindings";

/** The newest login or test of a configuration that an AI tool ran. */
export interface ToolRun {
  runId: number;
  kind: RunKind;
  state: "running" | "finished" | "failed" | "cancelled";
}

export type ToolRuns = Readonly<Record<number, ToolRun>>;

export function recordToolRun(runs: ToolRuns, notice: ControlMcpNotice): ToolRuns {
  switch (notice.kind) {
    case "runStarted":
      return { ...runs, [notice.configId]: { runId: notice.runId, kind: notice.runKind, state: "running" } };
    case "runFinished": {
      // A newer run of the same configuration may have started meanwhile.
      if (runs[notice.configId]?.runId !== notice.runId) {
        return runs;
      }
      const { kind } = notice.outcome;
      const state = kind === "failed" ? "failed" : kind === "cancelled" ? "cancelled" : "finished";
      return { ...runs, [notice.configId]: { runId: notice.runId, kind: notice.runKind, state } };
    }
    default:
      return runs;
  }
}

const NAMES: Record<RunKind, string> = {
  login: "a login",
  refresh: "a token refresh",
  callResource: "a resource call",
  probeMcp: "an MCP probe",
  verifyDocument: "a document check",
  verifyToken: "a token check",
  introspect: "a token introspection",
  discover: "discovery",
};

export function toolRunText(run: ToolRun): string {
  const name = NAMES[run.kind];
  switch (run.state) {
    case "running":
      return `An AI tool is running ${name}.`;
    case "finished":
      return `An AI tool ran ${name}.`;
    case "failed":
      return `An AI tool ran ${name}, which failed.`;
    case "cancelled":
      return `An AI tool ran ${name}, which was cancelled.`;
    default: {
      const exhaustive: never = run.state;
      return exhaustive;
    }
  }
}

/** What the results show while an AI tool's login or refresh runs. */
export function toolLoadingLabel(kind: RunKind, opensBrowser: boolean): string {
  return opensBrowser
    ? "An AI tool started this login. Sign in in the browser if you want it to finish, or Cancel here."
    : `An AI tool is running ${NAMES[kind]}...`;
}

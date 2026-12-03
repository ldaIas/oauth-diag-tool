// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { expect, test } from "vitest";
import type { ControlMcpNotice } from "../bindings";
import { recordToolRun, toolLoadingLabel, toolRunText } from "./toolRuns";

const started = (runId: number): ControlMcpNotice => ({ kind: "runStarted", runId, configId: 1, runKind: "login", opensBrowser: true });
const finished = (runId: number, kind: "failed" | "cancelled" | "checks"): ControlMcpNotice => ({
  kind: "runFinished",
  runId,
  configId: 1,
  runKind: "login",
  outcome: kind === "failed" ? { kind, error: "x" } : kind === "checks" ? { kind, checks: [] } : { kind },
});

test("a run is followed from its start to its end", () => {
  const running = recordToolRun({}, started(5));
  expect(running).toEqual({ 1: { runId: 5, kind: "login", state: "running" } });
  expect(recordToolRun(running, finished(5, "checks"))[1]?.state).toBe("finished");
  expect(recordToolRun(running, finished(5, "failed"))[1]?.state).toBe("failed");
  expect(recordToolRun(running, finished(5, "cancelled"))[1]?.state).toBe("cancelled");
});

test("the end of an older run does not end the newer one", () => {
  const running = recordToolRun(recordToolRun({}, started(5)), started(6));
  expect(recordToolRun(running, finished(5, "failed"))).toBe(running);
});

test("other notices change nothing", () => {
  const runs = {};
  expect(recordToolRun(runs, { kind: "approvals" })).toBe(runs);
});

test("the texts say what an AI tool did", () => {
  expect(toolRunText({ runId: 1, kind: "refresh", state: "running" })).toBe("An AI tool is running a token refresh.");
  expect(toolRunText({ runId: 1, kind: "login", state: "cancelled" })).toBe("An AI tool ran a login, which was cancelled.");
  expect(toolLoadingLabel("login", true)).toContain("Cancel");
  expect(toolLoadingLabel("refresh", false)).toBe("An AI tool is running a token refresh...");
});

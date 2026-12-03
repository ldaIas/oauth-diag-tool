// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { expect, test } from "vitest";
import type { ActivityOutcome } from "../bindings";
import { outcomeLabel, recentForMs, subjectText, timeText, type ActivityEntry } from "./controlMcpActivity";

const entry: ActivityEntry = { id: 1, at: 0, tool: "list_servers", outcome: "ok", approved: false, subject: null, count: 1 };

test.each<[ActivityOutcome, boolean, string, string]>([
  ["ok", false, "Done", "ok"],
  ["ok", true, "Approved, done", "ok"],
  ["failed", false, "Failed", "failed"],
  ["failed", true, "Approved, failed", "failed"],
  ["running", false, "Running", "waiting"],
  ["running", true, "Approved, running", "waiting"],
  ["waitingForApproval", false, "Waiting for approval", "waiting"],
  ["denied", false, "Denied", "neutral"],
  ["expired", false, "Not done in time", "neutral"],
  ["cancelled", false, "Cancelled", "neutral"],
])("outcome %s, approved %s", (outcome, approved, text, tone) => {
  expect(outcomeLabel({ outcome, approved })).toEqual({ text, tone });
});

test("names what a call was about", () => {
  expect(subjectText(entry)).toBeNull();
  expect(subjectText({ subject: { kind: "server", name: "a" } })).toBe("Server a");
  expect(subjectText({ subject: { kind: "clientConfig", name: "b" } })).toBe("Config b");
});

test("shows the date only for another day", () => {
  const at = new Date(2026, 4, 3, 14, 5, 6).getTime();
  expect(timeText(at, new Date(2026, 4, 3, 23).getTime(), "en-GB")).toBe("14:05:06");
  expect(timeText(at, new Date(2026, 4, 4, 1).getTime(), "en-GB")).toBe("3 May, 14:05:06");
});

test("a call is recent for a minute", () => {
  expect(recentForMs([], 0)).toBe(0);
  const at = 1_000_000;
  expect(recentForMs([{ ...entry, at }], at + 10_000)).toBe(50_000);
  expect(recentForMs([{ ...entry, at }], at + 60_000)).toBe(0);
  expect(recentForMs([{ ...entry, at }], at - 5_000_000), "after the clock was set back").toBe(60_000);
});

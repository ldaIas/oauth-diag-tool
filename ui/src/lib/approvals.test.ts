// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, test } from "vitest";
import { currentApproval, mayDecide, moreWaitingText, reloadDelayMs, type WaitingApproval } from "./approvals";

function approval(id: number, expiresInSeconds: number): WaitingApproval {
  return { id, expiresInSeconds, prompt: { title: "t", reasons: [], changes: [], notes: [] } };
}

describe("waiting approvals", () => {
  test("are decided oldest first", () => {
    expect(currentApproval([approval(4, 100), approval(5, 10)])?.id).toBe(4);
    expect(currentApproval([])).toBeNull();
  });

  test("are loaded again just after the first one expires", () => {
    expect(reloadDelayMs([approval(4, 100), approval(5, 10)])).toBe(11_000);
    expect(reloadDelayMs([approval(4, 0)])).toBe(1000);
    expect(reloadDelayMs([])).toBeNull();
  });

  test("say how many more there are", () => {
    expect([0, 1, 2, 3].map(moreWaitingText)).toEqual([null, null, "1 more request is waiting.", "2 more requests are waiting."]);
  });
});

describe("mayDecide", () => {
  test("ignores presses until the dialog has been in view", () => {
    expect(mayDecide({ ready: false, readyAtStart: null })).toBe(false);
    expect(mayDecide({ ready: false, readyAtStart: false })).toBe(false);
  });

  test("ignores a press that began too early", () => {
    expect(mayDecide({ ready: true, readyAtStart: false })).toBe(false);
  });

  test("accepts a later press", () => {
    expect(mayDecide({ ready: true, readyAtStart: true })).toBe(true);
    expect(mayDecide({ ready: true, readyAtStart: null })).toBe(true);
  });
});

// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { expect, it } from "vitest";
import { coalesced } from "./coalesce";

it("lets a run finish and then runs once more for all calls during it", async () => {
  const finish: (() => void)[] = [];
  const run = coalesced(() => new Promise<void>((resolve) => finish.push(resolve)));
  const first = run();
  void run();
  void run();
  expect(finish).toHaveLength(1);
  finish[0]?.();
  await Promise.resolve();
  await Promise.resolve();
  expect(finish).toHaveLength(2);
  finish[1]?.();
  await first;
  expect(finish).toHaveLength(2);
  void run();
  expect(finish).toHaveLength(3);
});

it("runs again after a failure", async () => {
  let runs = 0;
  const run = coalesced(() => (++runs === 1 ? Promise.reject(new Error("no")) : Promise.resolve()));
  await expect(run()).rejects.toThrow("no");
  await run();
  expect(runs).toBe(2);
});

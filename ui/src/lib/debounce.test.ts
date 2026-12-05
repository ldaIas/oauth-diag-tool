// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { expect, it } from "vitest";
import { debounced, type Timers } from "./debounce";

/** A clock the test moves by hand. */
function fakeTimers() {
  let now = 0;
  let next = 1;
  const pending = new Map<number, { at: number; callback: () => void }>();
  const timers: Timers = {
    now: () => now,
    setTimeout(callback, delayMs) {
      const id = next++;
      pending.set(id, { at: now + delayMs, callback });
      return id;
    },
    clearTimeout(handle) {
      pending.delete(handle as number);
    },
  };
  const advance = (ms: number) => {
    const target = now + ms;
    for (;;) {
      const due = [...pending.entries()].filter(([, t]) => t.at <= target).sort((a, b) => a[1].at - b[1].at)[0];
      if (due === undefined) {
        break;
      }
      pending.delete(due[0]);
      now = due[1].at;
      due[1].callback();
    }
    now = target;
  };
  return { timers, advance };
}

it("runs once after a burst of calls settles", () => {
  const { timers, advance } = fakeTimers();
  let runs = 0;
  const reload = debounced(() => runs++, 250, 2000, timers);
  for (let i = 0; i < 100; i++) {
    reload.call();
    advance(10);
  }
  expect(runs).toBe(0);
  // The loop already waited 10 ms after the last call.
  advance(239);
  expect(runs).toBe(0);
  advance(1);
  expect(runs).toBe(1);
  advance(5000);
  expect(runs).toBe(1);
});

it("runs again for calls after a run", () => {
  const { timers, advance } = fakeTimers();
  let runs = 0;
  const reload = debounced(() => runs++, 250, 2000, timers);
  reload.call();
  advance(250);
  reload.call();
  advance(250);
  expect(runs).toBe(2);
});

it("still runs during a steady stream of calls, at the longest wait", () => {
  const { timers, advance } = fakeTimers();
  let runs = 0;
  const reload = debounced(() => runs++, 250, 2000, timers);
  for (let elapsed = 0; elapsed < 6000; elapsed += 100) {
    reload.call();
    advance(100);
  }
  expect(runs).toBe(3);
});

it("drops a waiting run when cancelled", () => {
  const { timers, advance } = fakeTimers();
  let runs = 0;
  const reload = debounced(() => runs++, 250, 2000, timers);
  reload.call();
  reload.cancel();
  advance(1000);
  expect(runs).toBe(0);
  reload.call();
  advance(250);
  expect(runs).toBe(1);
});

// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

export interface Timers {
  setTimeout(callback: () => void, delayMs: number): unknown;
  clearTimeout(handle: unknown): void;
  now(): number;
}

export interface Debounced {
  /** Asks for a run; the run happens `delayMs` after the last call. */
  call(): void;
  /** Drops a waiting run. */
  cancel(): void;
}

/**
 * Runs `run` once after calls stop for `delayMs`, and at the latest `maxWaitMs` after the first
 * call of a burst, so a steady stream of calls still produces runs.
 */
export function debounced(
  run: () => void,
  delayMs: number,
  maxWaitMs: number,
  timers: Timers = { setTimeout: (f, ms) => setTimeout(f, ms), clearTimeout: (h) => clearTimeout(h as number), now: Date.now },
): Debounced {
  let handle: unknown = null;
  let burstStart = 0;

  const fire = () => {
    handle = null;
    run();
  };

  return {
    call() {
      const now = timers.now();
      if (handle === null) {
        burstStart = now;
      } else {
        timers.clearTimeout(handle);
      }
      const untilMaxWait = Math.max(0, burstStart + maxWaitMs - now);
      handle = timers.setTimeout(fire, Math.min(delayMs, untilMaxWait));
    },
    cancel() {
      if (handle !== null) {
        timers.clearTimeout(handle);
        handle = null;
      }
    },
  };
}

/** How long a burst of registration events settles before the server list reloads. */
export const RELOAD_DELAY_MS = 250;
/** The longest a steady stream of registration events delays a reload. */
export const RELOAD_MAX_WAIT_MS = 2000;

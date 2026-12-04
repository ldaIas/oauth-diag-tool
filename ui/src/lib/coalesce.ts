// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

/**
 * Runs one at a time. Calls during a run lead to one more run after it, so that many calls
 * neither pile up nor keep a run from finishing.
 */
export function coalesced(run: () => Promise<void>): () => Promise<void> {
  let running: Promise<void> | null = null;
  let again = false;
  return () => {
    if (running !== null) {
      again = true;
      return running;
    }
    const all = async () => {
      do {
        again = false;
        await run();
      } while (again);
    };
    running = all().finally(() => {
      running = null;
    });
    return running;
  };
}

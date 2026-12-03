// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { WaitingApproval_Serialize } from "../bindings";

export type WaitingApproval = WaitingApproval_Serialize;

/** Long enough that a click or key press meant for what was there before has passed. */
export const DECISION_DELAY_MS = 1500;

/** The oldest waiting change; the others are shown after it. */
export function currentApproval(waiting: readonly WaitingApproval[]): WaitingApproval | null {
  return waiting[0] ?? null;
}

/** When the list must be loaded again because an entry expires; null when nothing waits. */
export function reloadDelayMs(waiting: readonly WaitingApproval[]): number | null {
  if (waiting.length === 0) {
    return null;
  }
  return (Math.min(...waiting.map((approval) => approval.expiresInSeconds)) + 1) * 1000;
}

export interface Press {
  /** The dialog has been in view long enough. */
  ready: boolean;
  /** It already was when the pointer or key went down; null if neither did, as with a screen reader. */
  readyAtStart: boolean | null;
}

/** Whether a press on a button of the dialog counts. */
export function mayDecide({ ready, readyAtStart }: Press): boolean {
  return ready && readyAtStart !== false;
}

export function moreWaitingText(count: number): string | null {
  const others = count - 1;
  if (others <= 0) {
    return null;
  }
  return others === 1 ? "1 more request is waiting." : `${others} more requests are waiting.`;
}

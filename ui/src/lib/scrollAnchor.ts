// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

/** Something in a scrolled list, with its edges on the screen. */
export interface Placed {
  key: string;
  top: number;
  bottom: number;
}

export interface Anchor {
  key: string;
  top: number;
}

/** What the reader is looking at: the first thing that is not scrolled away. */
export function anchorOf(items: readonly Placed[], listTop: number): Anchor | null {
  const first = items.find((item) => item.bottom > listTop);
  return first === undefined ? null : { key: first.key, top: first.top };
}

/** How far to scroll so that the anchor is where it was. */
export function shiftFor(anchor: Anchor, items: readonly Placed[]): number {
  const now = items.find((item) => item.key === anchor.key);
  return now === undefined ? 0 : now.top - anchor.top;
}

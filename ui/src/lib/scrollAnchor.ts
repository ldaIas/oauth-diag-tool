// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

/** A row of a scrolled list, with its edges on the screen. Rows are in order. */
export interface Row {
  key: string;
  open: boolean;
  /** The height at the top of the list that stays covered while this row scrolls below it. */
  covered: number;
  edges(): { top: number; bottom: number };
}

export interface Anchor {
  key: string;
  top: number;
}

/** The edges from where the row begins to be readable. */
function readable(row: Row): { top: number; bottom: number } {
  const { top, bottom } = row.edges();
  return { top: top - row.covered, bottom: bottom - row.covered };
}

/** The first row that is not scrolled away. Measures few rows, because measuring is slow. */
export function firstVisible(rows: readonly Row[], listTop: number): number {
  let low = 0;
  let high = rows.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    const row = rows[middle];
    if (row === undefined || readable(row).bottom > listTop) {
      high = middle;
    } else {
      low = middle + 1;
    }
  }
  return low;
}

/**
 * What to keep in place. At the very top new rows should come into view, unless the reader has
 * a row on the screen open.
 */
export function anchorOf(rows: readonly Row[], list: { top: number; bottom: number }, scrolled: boolean): Anchor | null {
  const first = firstVisible(rows, list.top);
  if (!scrolled) {
    let openInView = false;
    for (let at = first; at < rows.length && !openInView; at++) {
      const row = rows[at];
      if (row === undefined || row.edges().top >= list.bottom) break;
      openInView = row.open;
    }
    if (!openInView) return null;
  }
  const row = rows[first];
  return row === undefined ? null : { key: row.key, top: readable(row).top };
}

/** How far to scroll so that the anchor is where it was, or in full view if it became too short to be seen there. */
export function shiftFor(anchor: Anchor, rows: readonly Row[]): number {
  const row = rows.find(({ key }) => key === anchor.key);
  if (row === undefined) return 0;
  const { top, bottom } = readable(row);
  const shift = top - anchor.top;
  return bottom - shift > 0 ? shift : top;
}

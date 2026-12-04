// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useLayoutEffect, useRef } from "react";
import { anchorOf, shiftFor, type Anchor, type Row } from "../lib/scrollAnchor";

/** Placed relative to the list, which itself moves when a message appears above it. */
function rowsOf(list: HTMLElement): Row[] {
  const listTop = list.getBoundingClientRect().top;
  const heights = new Map<Element, number>();
  const covered = (element: HTMLElement) => {
    const body = element.closest(".sequence-body");
    if (body === null) return 0;
    // Measured once for each diagram, which can have hundreds of rows.
    const height = heights.get(body) ?? body.previousElementSibling?.getBoundingClientRect().height ?? 0;
    heights.set(body, height);
    return height;
  };
  return [...list.querySelectorAll<HTMLElement>("[data-anchor]")].map((element) => ({
    key: element.dataset.anchor ?? "",
    open: element.dataset.open === "true",
    covered: covered(element),
    edges: () => {
      const { top, bottom } = element.getBoundingClientRect();
      return { top: top - listTop, bottom: bottom - listTop };
    },
  }));
}

/**
 * Keeps what the reader looks at in place when the list grows above it. WebKit does not do this
 * itself. While the list is not `ready`, it keeps the place for when the list is back, and until
 * it is `complete`, the place it was asked to keep.
 */
export function useScrollAnchor(ready: boolean, complete: boolean) {
  const list = useRef<HTMLDivElement>(null);
  const anchor = useRef<Anchor | null>(null);
  // Where this hook scrolled to. The scroll event for it is not the reader's.
  const ownScroll = useRef<number | null>(null);

  function remember(element: HTMLElement) {
    anchor.current = anchorOf(rowsOf(element), { top: 0, bottom: element.clientHeight }, element.scrollTop > 0);
  }

  useLayoutEffect(() => {
    const element = list.current;
    if (element === null || !ready) {
      return;
    }
    if (anchor.current !== null) {
      const rows = rowsOf(element);
      const shift = shiftFor(anchor.current, rows);
      if (Math.abs(shift) >= 1) {
        element.scrollTop += shift;
        ownScroll.current = element.scrollTop;
      }
    }
    if (complete || anchor.current === null) {
      remember(element);
    }
  });

  function onScroll() {
    const element = list.current;
    if (element === null || !ready) {
      return;
    }
    if (ownScroll.current !== null && Math.abs(element.scrollTop - ownScroll.current) < 1) {
      return;
    }
    ownScroll.current = null;
    remember(element);
  }

  return { ref: list, onScroll };
}

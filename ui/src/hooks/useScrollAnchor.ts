// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useLayoutEffect, useRef } from "react";
import { anchorOf, shiftFor, type Anchor, type Placed } from "../lib/scrollAnchor";

function placed(list: HTMLElement): Placed[] {
  return [...list.querySelectorAll<HTMLElement>("[data-anchor]")].map((element) => {
    const { top, bottom } = element.getBoundingClientRect();
    return { key: element.dataset.anchor ?? "", top, bottom };
  });
}

/** Keeps what the reader looks at in place when the list grows above it. WebKit does not do this itself. */
export function useScrollAnchor() {
  const list = useRef<HTMLDivElement>(null);
  const anchor = useRef<Anchor | null>(null);

  function remember() {
    const element = list.current;
    // At the top, new entries should come into view.
    anchor.current = element === null || element.scrollTop === 0 ? null : anchorOf(placed(element), element.getBoundingClientRect().top);
  }

  useLayoutEffect(() => {
    const element = list.current;
    if (element !== null && anchor.current !== null) {
      element.scrollTop += shiftFor(anchor.current, placed(element));
    }
    remember();
  });

  return { ref: list, onScroll: remember };
}

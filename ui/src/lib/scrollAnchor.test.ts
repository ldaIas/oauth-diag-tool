// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { expect, it } from "vitest";
import { anchorOf, shiftFor } from "./scrollAnchor";

const items = [{ key: "a", top: -80, bottom: -10 }, { key: "b", top: -10, bottom: 40 }, { key: "c", top: 40, bottom: 90 }];

it("keeps the first thing in view in place", () => {
  const anchor = anchorOf(items, 0);
  expect(anchor).toEqual({ key: "b", top: -10 });
  const grown = [{ key: "new", top: -80, bottom: 20 }, ...items.map((item) => ({ ...item, top: item.top + 100, bottom: item.bottom + 100 }))];
  expect(anchor && shiftFor(anchor, grown)).toBe(100);
  expect(anchor && shiftFor(anchor, [])).toBe(0);
  expect(anchorOf([], 0)).toBeNull();
});

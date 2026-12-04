// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { expect, it } from "vitest";
import { anchorOf, firstVisible, shiftFor, type Row } from "./scrollAnchor";

const list = { top: 0, bottom: 100 };
let measured = 0;
const row = (key: string, top: number, open = false, covered = 0): Row => ({
  key,
  open,
  covered,
  edges: () => {
    measured += 1;
    return { top, bottom: top + 50 };
  },
});

it("keeps the first thing in view in place", () => {
  const rows = [row("a", -60), row("b", -10), row("c", 40)];
  const anchor = anchorOf(rows, list, true);
  expect(anchor).toEqual({ key: "b", top: -10 });
  expect(anchor && shiftFor(anchor, [row("new", -60), row("a", 40), row("b", 90)])).toBe(100);
  expect(anchor && shiftFor(anchor, [])).toBe(0);
  expect(anchorOf([], list, true)).toBeNull();
});

it("holds the top only while a row on the screen is open", () => {
  expect(anchorOf([row("a", 0), row("b", 50)], list, false)).toBeNull();
  expect(anchorOf([row("a", 0), row("b", 50, true)], list, false)).toEqual({ key: "a", top: 0 });
  expect(anchorOf([row("a", 0), row("b", 50), row("c", 100, true)], list, false)).toBeNull();
});

it("measures few rows", () => {
  const rows = Array.from({ length: 1000 }, (_, n) => row(String(n), (n - 700) * 50));
  measured = 0;
  expect(firstVisible(rows, 0)).toBe(700);
  expect(measured).toBeLessThan(15);
});

it("takes the place below what stays at the top as the beginning", () => {
  const below = [row("a", -30, false, 40), row("b", 20, false, 40)];
  const anchor = anchorOf(below, list, true);
  expect(anchor).toEqual({ key: "b", top: -20 });
  const timeline = [row("a", 0), row("b", 60)];
  expect(anchor && shiftFor(anchor, timeline)).toBe(80);
  expect(shiftFor({ key: "b", top: 0 }, below)).toBe(-20);
  // The row is on the screen although it begins below the covered part of the list.
  expect(anchorOf([row("a", 40, false, 40), row("b", 90, true, 40)], list, false)).toEqual({ key: "a", top: 0 });
  expect(anchorOf([row("a", 40, false, 40), row("b", 110, true, 40)], list, false)).toBeNull();
});

it("shows a row in full that became too short to be seen where it was", () => {
  expect(shiftFor({ key: "a", top: -80 }, [row("a", 200)])).toBe(200);
  expect(shiftFor({ key: "a", top: -49 }, [row("a", 200)])).toBe(249);
  expect(shiftFor({ key: "a", top: -50 }, [row("a", 200, false, 40)])).toBe(160);
});

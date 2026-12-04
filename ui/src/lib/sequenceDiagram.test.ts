// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { stepsOf } from "./requestLog";
import { entry, flow } from "./requestLog.testdata";
import { diagramOf, LINE_HEIGHT, textWidth, wrapText, type Diagram, type TextBlock } from "./sequenceDiagram";

const names = (id: number) => `srv${id}`;
const diagram = (entries: ReturnType<typeof entry>[], values: Parameters<typeof flow>[0] = {}) =>
  diagramOf({ flow: flow(values), steps: stepsOf(flow(values), entries) }, names);

function edges(block: TextBlock) {
  const width = Math.max(0, ...block.lines.map(textWidth));
  const left = block.anchor === "middle" ? block.x - width / 2 : block.anchor === "end" ? block.x - width : block.x;
  return { left, right: left + width, bottom: block.y + (block.lines.length - 1) * LINE_HEIGHT };
}

/** Everything is within the drawing and rows do not run into each other. */
function expectInside({ width, headHeight, columns, rows }: Diagram) {
  for (const { text } of columns) {
    const { left, right, bottom } = edges(text);
    expect(left).toBeGreaterThanOrEqual(0);
    expect(right).toBeLessThanOrEqual(width);
    expect(bottom).toBeLessThan(headHeight);
  }
  for (const row of rows) {
    for (const block of [row.label, row.result]) {
      const { left, right, bottom } = edges(block);
      expect(left).toBeGreaterThanOrEqual(0);
      expect(right).toBeLessThanOrEqual(width);
      expect(bottom).toBeLessThan(row.height);
    }
    expect(edges(row.label).bottom).toBeLessThan(row.result.y);
    if (row.loop === null) {
      expect(edges(row.label).bottom).toBeLessThan(row.y);
      expect(row.y).toBeLessThan(row.result.y - 8);
    } else {
      expect(row.loop.endY).toBeLessThan(row.height);
      expect(row.loop.x).toBeGreaterThan(0);
      expect(row.loop.x).toBeLessThan(width);
    }
  }
}

describe("wrapping", () => {
  const ten = 10 * 6.6 + 0.1;

  it("breaks at spaces and before slashes", () => {
    expect(wrapText("one two three four", ten, 3)).toEqual(["one two", "three four"]);
    expect(wrapText("/aaaaaa/bbbbbb", ten, 3)).toEqual(["/aaaaaa", "/bbbbbb"]);
    expect(wrapText("", ten, 3)).toEqual([]);
    expect(wrapText("0123456789", ten, 1)).toEqual(["0123456789"]);
    expect(wrapText("0123456789 a", ten, 2)).toEqual(["0123456789", "a"]);
  });

  it("cuts what has no place and says so", () => {
    expect(wrapText("x".repeat(100_000), ten, 2)).toEqual(["xxxxxxxxxx", "xxxxxxxxx…"]);
    expect(wrapText("x".repeat(100_000), 0, 1)).toEqual(["x…"]);
  });

  it("gives other scripts more room and never halves a character", () => {
    expect(wrapText("\u{1f600}".repeat(50), ten, 2)).toEqual(["\u{1f600}".repeat(5), "\u{1f600}".repeat(4) + "…"]);
    expect(["→", "…", "·", "é"].map(textWidth)).toEqual(Array(4).fill(textWidth("a")));
    expect(textWidth("漢")).toBe(2 * textWidth("a"));
  });

  it("shows hidden characters and keeps to one line of text", () => {
    expect(wrapText("a\nb\u202ec", 1000, 1)).toEqual(["a b<U+202E>c"]);
  });
});

describe("the diagram", () => {
  const login = [
    entry({ id: 1, kind: "browser", method: "GET", url: "http://a.test/authorize?x=1", status: null, ending: "callback" }),
    entry({ id: 2, kind: "serverRequest", method: "GET", url: "http://a.test/authorize", serverId: 3 }),
    entry({ id: 3, kind: "documentFetch", method: "GET", url: "http://d.test/doc", serverId: 3 }),
    entry({ id: 4, kind: "documentCacheHit", method: "GET", url: "http://d.test/doc", status: null, durationMs: null, serverId: 3 }),
    entry({ id: 5, kind: "callback", method: "GET", url: "http://localhost:5757/callback" }),
    entry({ id: 6, pairId: 7, url: "http://a.test/token" }),
    entry({ id: 7, kind: "serverRequest", pairId: 6, serverId: 3, url: "http://a.test/token", status: 400 }),
    entry({ id: 8, kind: "clientRequest", purpose: "challenge", url: "http://a.test/mcp" }),
    entry({ id: 9, kind: "failure", status: null, error: "x" }),
  ];

  it("places the steps of a login between the columns they connect", () => {
    const { columns, rows } = diagram(login);
    expectInside(diagram(login));
    const at = new Map(columns.map(({ participant, x }) => [participant, x]));
    expect([...at.values()]).toEqual([...at.values()].sort((a, b) => a - b));
    for (const row of rows) {
      expect([row.fromX, row.toX]).toEqual([at.get(row.step.from), at.get(row.step.to)]);
      expect(row.loop === null).toBe(row.step.from !== row.step.to);
    }
    const back = rows.find(({ step }) => step.entry.kind === "callback");
    expect(back?.toX).toBeLessThan(back?.fromX ?? 0);
  });

  it("draws one arrow for both sides of an exchange, with the error of either", () => {
    const rows = diagram(login).rows.filter(({ step }) => step.entry.id === 6 || step.entry.id === 7);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.step.otherSide?.id).toBe(7);
    expect(rows[0]?.result.lines).toEqual(["Error 400 · 84 ms"]);
    expect(rows[0]?.description).toBe("OAuth Client: mine to Authorization Server: srv3, Exchange code for token: POST /token, Error 400 · 84 ms");
  });

  it("draws a loop at the last column to the left and any other to the right", () => {
    const wait = diagram(login.slice(0, 1)).rows[1];
    expect(wait?.loop?.x).toBeGreaterThan(wait?.fromX ?? Infinity);
    const own = [entry({ kind: "callback" }), entry({ id: 2, kind: "browser", status: null, pending: true, url: "" })];
    expectInside(diagram(own));
    const last = diagram([entry({ kind: "serverRequest", url: "http://a.test/token" }), entry({ id: 2, kind: "documentCacheHit" })]);
    expect(last.rows[1]?.loop?.x).toBeLessThan(last.rows[1]?.fromX ?? 0);
    expect(last.rows[1]?.label.anchor).toBe("end");
    expectInside(last);
    const alone = diagram([entry({ kind: "failure", status: null, error: "x" })]);
    expect(alone.rows[0]?.label.anchor).toBe("start");
    expectInside(alone);
  });

  it("stays in bounds whatever the text is", () => {
    for (const bad of ["x".repeat(60_000), "漢".repeat(900), "\u{1f468}\u200d".repeat(300), "a ".repeat(900), "\u202e\n<b>&amp;"]) {
      const hostile = login.map((each) => ({ ...each, method: bad, url: `http://a.test/${bad}` }));
      expectInside(diagram(hostile, { configName: bad }));
      expectInside(diagramOf({ flow: flow(), steps: stepsOf(flow(), login) }, () => bad));
    }
    expect(diagram([])).toMatchObject({ width: 0, columns: [], rows: [] });
  });

  it("has room for a loop without text", () => {
    const steps = stepsOf(flow(), [entry({ kind: "documentCacheHit", status: null, durationMs: null })]).map((step) => ({ ...step, label: "" }));
    const row = diagramOf({ flow: flow(), steps }, names).rows[0];
    expect(row?.label.lines).toEqual([]);
    expect(row?.loop?.endY).toBeLessThan((row?.height ?? 0) - 6);
  });

  it("keeps the text of a loop clear of the next column", () => {
    const steps = stepsOf(flow(), login).map((step) => ({ ...step, label: "long ".repeat(50) }));
    const { columns, rows } = diagramOf({ flow: flow(), steps }, names);
    const loops = rows.filter((row) => row.loop !== null);
    expect(loops).toHaveLength(3);
    for (const row of loops) {
      const { left, right } = edges(row.label);
      for (const { x } of columns) expect(x > left && x < right).toBe(false);
    }
  });

  it("keeps the order of hundreds of steps", () => {
    const many = Array.from({ length: 800 }, (_, index) => entry({ id: index + 1, startedAt: index }));
    expect(diagram(many).rows.map(({ step }) => step.id)).toEqual(many.map(({ id }) => id));
  });
});

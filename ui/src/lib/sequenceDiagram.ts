// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { participantName, type FlowSteps, type Participant, type ServerNames, type Step } from "./requestLog";
import { columnName, participantsOf, resultText } from "./sequenceColumns";
import { visibleLine } from "./visibleText";

/** The advance of the bundled font is 0.6 em, at the 11 px the diagram uses. */
const CELL_WIDTH = 6.6;
export const LINE_HEIGHT = 15;
const PADDING = 8;
const ASCENT = 11;
const LOOP_WIDTH = 26;
const LOOP_HEIGHT = 18;
const LABEL_LINES = 3;
const RESULT_LINES = 2;

export interface TextBlock {
  x: number;
  anchor: "start" | "middle" | "end";
  /** The baseline of the first line. */
  y: number;
  lines: string[];
}

export interface DiagramColumn {
  participant: Participant;
  x: number;
  name: string;
  text: TextBlock;
}

export interface DiagramRow {
  step: Step;
  height: number;
  fromX: number;
  toX: number;
  /** Where the line is, or where a loop begins. */
  y: number;
  /** Where the far side of a loop is and where it comes back, or null for an arrow. */
  loop: { x: number; endY: number } | null;
  label: TextBlock;
  result: TextBlock;
  /** The whole step in words. */
  description: string;
}

export interface Diagram {
  width: number;
  headHeight: number;
  columns: DiagramColumn[];
  rows: DiagramRow[];
}

/** Fewer columns leave each more room for its labels. */
function columnWidth(count: number): number {
  return count <= 2 ? 360 : count === 3 ? 280 : count === 4 ? 230 : 200;
}

/** The bundled font covers Latin. Other text comes from a font that can be wider. */
function cells(char: string): number {
  const code = char.codePointAt(0) ?? 0;
  return code <= 0x24f || (code >= 0x2010 && code <= 0x2027) || code === 0x2192 ? 1 : 2;
}

export function textWidth(text: string): number {
  return [...text].reduce((sum, char) => sum + cells(char), 0) * CELL_WIDTH;
}

/** At most `maxLines` lines of at most `width`, the last one ending in an ellipsis when text is left out. */
export function wrapText(text: string, width: number, maxLines: number): string[] {
  const room = Math.max(2, Math.floor(width / CELL_WIDTH));
  const full = visibleLine(text);
  // No more than this can be shown, and the text can be very long.
  let rest = [...full.slice(0, (room * maxLines + 1) * 2)];
  const lines: string[] = [];
  while (rest.length > 0) {
    let used = 0;
    let end = 0;
    let softEnd = 0;
    for (const char of rest) {
      used += cells(char);
      if (used > room) break;
      end++;
      if (char === " " || rest[end] === " " || rest[end] === "/") softEnd = end;
    }
    if (end === rest.length) {
      lines.push(rest.join(""));
      break;
    }
    if (lines.length === maxLines - 1) {
      let kept = rest.slice(0, end);
      while (kept.reduce((sum, char) => sum + cells(char), 0) > room - 1) kept = kept.slice(0, -1);
      lines.push(`${kept.join("").trimEnd()}…`);
      break;
    }
    // A break in the first half would leave most of the line empty.
    const cut = softEnd > end / 2 ? softEnd : end;
    lines.push(rest.slice(0, cut).join("").trimEnd());
    rest = [...rest.slice(cut).join("").trimStart()];
  }
  return lines;
}

/** Positions of everything in a flow's diagram. Rows are placed from their own top. */
export function diagramOf(group: FlowSteps, serverName: ServerNames): Diagram {
  const participants = participantsOf(group.steps);
  const gap = columnWidth(participants.length);
  const columns = participants.map((participant, index): DiagramColumn => {
    const x = gap * (index + 0.5);
    const name = visibleLine(columnName(participant, group, serverName));
    return { participant, x, name, text: { x, anchor: "middle", y: PADDING + ASCENT, lines: wrapText(name, gap - 3 * PADDING, LABEL_LINES) } };
  });
  const xOf = new Map(columns.map(({ participant, x }) => [participant, x]));
  const lastX = columns.length > 1 ? columns.at(-1)?.x : undefined;
  const headLines = Math.max(1, ...columns.map(({ text }) => text.lines.length));
  return {
    width: gap * columns.length,
    headHeight: 2 * PADDING + headLines * LINE_HEIGHT,
    columns,
    rows: group.steps.map((step) => {
      const ends = { fromX: xOf.get(step.from) ?? 0, toX: xOf.get(step.to) ?? 0 };
      const place = ends.fromX === ends.toX ? loopRow(step, ends.fromX, gap, ends.fromX === lastX) : arrowRow(step, ends);
      return { step, ...ends, ...place, description: describe(step, group, serverName) };
    }),
  };
}

type Place = Omit<DiagramRow, "step" | "fromX" | "toX" | "description">;

function arrowRow(step: Step, { fromX, toX }: { fromX: number; toX: number }): Place {
  const x = (fromX + toX) / 2;
  const width = Math.abs(toX - fromX) - 2 * PADDING;
  const label: TextBlock = { x, anchor: "middle", y: PADDING + ASCENT, lines: wrapText(step.label, width, LABEL_LINES) };
  const y = PADDING + label.lines.length * LINE_HEIGHT + 5;
  const result: TextBlock = { x, anchor: "middle", y: y + LINE_HEIGHT, lines: wrapText(resultText(step), width, RESULT_LINES) };
  return { y, loop: null, label, result, height: y + result.lines.length * LINE_HEIGHT + PADDING };
}

/** Text goes to the right of the loop, or to the left where the diagram ends. */
function loopRow(step: Step, x: number, gap: number, onLeft: boolean): Place {
  const side = onLeft ? -1 : 1;
  const textX = x + side * (LOOP_WIDTH + PADDING);
  const width = gap - LOOP_WIDTH - 2 * PADDING - (onLeft || x > gap / 2 ? PADDING : 0);
  const anchor = onLeft ? "end" : "start";
  const label: TextBlock = { x: textX, anchor, y: PADDING + ASCENT, lines: wrapText(step.label, width, LABEL_LINES) };
  const result: TextBlock = { x: textX, anchor, y: label.y + label.lines.length * LINE_HEIGHT, lines: wrapText(resultText(step), width, RESULT_LINES) };
  const textHeight = (label.lines.length + result.lines.length) * LINE_HEIGHT;
  const y = PADDING + 4;
  return { y, loop: { x: x + side * LOOP_WIDTH, endY: y + LOOP_HEIGHT }, label, result, height: Math.max(textHeight, LOOP_HEIGHT + 8) + 2 * PADDING };
}

function describe(step: Step, { flow }: FlowSteps, serverName: ServerNames): string {
  const from = participantName(step.from, step, flow, serverName);
  const to = participantName(step.to, step, flow, serverName);
  const who = step.from === step.to ? from : `${from} to ${to}`;
  return [who, step.label, resultText(step)].map(visibleLine).filter((part) => part !== "").join(", ");
}

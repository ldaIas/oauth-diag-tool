// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { FlowSteps, ServerNames, Step } from "./requestLog";
import { columnName, participantsOf, resultText } from "./sequenceColumns";
import { visibleLine } from "./visibleText";

const MAX_NAME = 60;
const MAX_LABEL = 120;
/** Mermaid refuses sources above 50,000 characters by default. */
const MAX_SOURCE = 45_000;

/**
 * Text that Mermaid can only read as text. Everything but plain characters becomes a character
 * code, so no syntax is left, whatever Mermaid gives a meaning to.
 */
export function mermaidText(text: string, maxLength: number): string {
  const line = visibleLine(text);
  // Cut before the codes are made, so that none of them is cut in half.
  const chars = [...line.slice(0, 2 * (maxLength + 1))];
  const kept = chars.length > maxLength ? [...chars.slice(0, maxLength - 1), "…"] : chars;
  const escaped = kept.join("").replace(/[^A-Za-z0-9 /._,()=?·→…-]/gu, (char) => `#${char.codePointAt(0) ?? 0};`);
  // `end` closes a block.
  return escaped.replace(/\bend\b/gi, (word) => `#${word.charCodeAt(0)};${word.slice(1)}`);
}

function messageLine(step: Step): string {
  const result = resultText(step);
  const text = mermaidText(step.label, MAX_LABEL) + (result === "" ? "" : ` → ${mermaidText(result, MAX_LABEL)}`);
  if (step.from === step.to) {
    return `Note over ${step.from}: ${text}`;
  }
  const arrow = step.outcome.kind === "error" ? "-x" : step.outcome.kind === "pending" ? "-->>" : "->>";
  return `${step.from}${arrow}${step.to}: ${text}`;
}

/** The steps of a flow as Mermaid source, without headers and bodies. */
export function flowMermaid(group: FlowSteps, serverName: ServerNames): string {
  const participants = participantsOf(group.steps);
  const lines = [
    "sequenceDiagram",
    ...participants.map((participant) => `  participant ${participant} as ${mermaidText(columnName(participant, group, serverName), MAX_NAME)}`),
  ];
  let size = lines.join("\n").length;
  for (const [index, step] of group.steps.entries()) {
    const line = `  ${messageLine(step)}`;
    if (size + line.length + 1 > MAX_SOURCE) {
      lines.push(`  Note over ${step.from}: ${group.steps.length - index} more steps are left out`);
      break;
    }
    size += line.length + 1;
    lines.push(line);
  }
  return lines.join("\n");
}

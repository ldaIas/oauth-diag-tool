// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { durationText, nameInFlow, stepServerId, type FlowSteps, type Participant, type ServerNames, type Step } from "./requestLog";

/** The order of the columns. */
const POSITIONS: Record<Participant, number> = { client: 0, browser: 1, authServer: 2, resourceServer: 3, documentHost: 4 };

/** The participants a flow uses, in column order. */
export function participantsOf(steps: readonly Step[]): Participant[] {
  return [...new Set(steps.flatMap((step) => [step.from, step.to]))].sort((a, b) => POSITIONS[a] - POSITIONS[b]);
}

function originOf(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return url;
  }
}

/**
 * The name at the top of a column. A column can stand for several servers, so it names one only
 * when every step of the column goes there.
 */
export function columnName(participant: Participant, { flow, steps }: FlowSteps, serverName: ServerNames): string {
  const own = steps.filter((step) => step.from === participant || step.to === participant);
  const serverIds = new Set(own.map(stepServerId).filter((id) => id !== null));
  const origins = new Set(own.filter((step) => stepServerId(step) !== null).map((step) => originOf(step.entry.url)));
  // The app's record of a request it sends does not say which server it reaches.
  const allThere = own.every((step) => stepServerId(step) !== null || origins.has(originOf(step.entry.url)));
  const [only] = serverIds;
  return nameInFlow(participant, serverIds.size === 1 && allThere ? (only ?? null) : null, flow, serverName);
}

/** The result with its time. Says in words that a step failed. */
export function resultText({ outcome, durationMs }: Step): string {
  const isStatus = /^\d+$/.test(outcome.text);
  const text = outcome.kind === "error" ? `Error${isStatus ? " " : ": "}${outcome.text}` : outcome.text;
  return [text, durationText(durationMs)].filter((part) => part !== "").join(" · ");
}

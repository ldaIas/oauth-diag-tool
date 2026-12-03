// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { ActivityEntry_Serialize } from "../bindings";

export type ActivityEntry = ActivityEntry_Serialize;

const RECENT_MS = 60_000;

export interface OutcomeLabel {
  text: string;
  tone: "ok" | "failed" | "waiting" | "neutral";
}

export function outcomeLabel({ outcome, approved }: Pick<ActivityEntry, "outcome" | "approved">): OutcomeLabel {
  const label = (text: string, tone: OutcomeLabel["tone"]): OutcomeLabel => ({
    text: approved ? `Approved, ${text.toLowerCase()}` : text,
    tone,
  });
  switch (outcome) {
    case "ok":
      return label("Done", "ok");
    case "failed":
      return label("Failed", "failed");
    case "running":
      return label("Running", "waiting");
    case "cancelled":
      return label("Cancelled", "neutral");
    case "waitingForApproval":
      return label("Waiting for approval", "waiting");
    case "denied":
      return { text: "Denied", tone: "neutral" };
    case "expired":
      return label("Not done in time", "neutral");
    default: {
      const exhaustive: never = outcome;
      return exhaustive;
    }
  }
}

export function subjectText({ subject }: Pick<ActivityEntry, "subject">): string | null {
  if (subject === null) {
    return null;
  }
  switch (subject.kind) {
    case "server":
      return `Server ${subject.name}`;
    case "clientConfig":
      return `Config ${subject.name}`;
    default: {
      const exhaustive: never = subject.kind;
      return exhaustive;
    }
  }
}

/** The time of day, with the date unless it is today's. */
export function timeText(at: number, now: number, locale?: string): string {
  const date = new Date(at);
  const time = date.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  return date.toDateString() === new Date(now).toDateString()
    ? time
    : `${date.toLocaleDateString(locale, { month: "short", day: "numeric" })}, ${time}`;
}

/** How much longer the newest call counts as recent; 0 when it does not, or there is none. */
export function recentForMs(entries: readonly ActivityEntry[], now: number): number {
  const newest = entries[0];
  return newest === undefined ? 0 : Math.min(RECENT_MS, Math.max(0, newest.at + RECENT_MS - now));
}

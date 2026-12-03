// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { ControlMcpNotice } from "../bindings";

/** How often AI tools changed each server and configuration since the app started, by id. */
export interface ToolChanges {
  servers: Readonly<Record<number, number>>;
  configs: Readonly<Record<number, number>>;
  /** How often they cleared a configuration's tokens. */
  clearedTokens: Readonly<Record<number, number>>;
}

export const NO_TOOL_CHANGES: ToolChanges = { servers: {}, configs: {}, clearedTokens: {} };

export function countOf(counts: Readonly<Record<number, number>>, id: number | null): number {
  return id === null ? 0 : (counts[id] ?? 0);
}

function plusOne(counts: Readonly<Record<number, number>>, id: number): Readonly<Record<number, number>> {
  return { ...counts, [id]: countOf(counts, id) + 1 };
}

export function recordToolChange(changes: ToolChanges, notice: ControlMcpNotice): ToolChanges {
  switch (notice.kind) {
    case "server":
      return { ...changes, servers: plusOne(changes.servers, notice.serverId) };
    case "clientConfig":
      return {
        ...changes,
        configs: plusOne(changes.configs, notice.configId),
        clearedTokens: notice.tokensCleared ? plusOne(changes.clearedTokens, notice.configId) : changes.clearedTokens,
      };
    case "approvals":
    case "runStarted":
    case "runFinished":
    case "activity":
      return changes;
    default: {
      const exhaustive: never = notice;
      return exhaustive;
    }
  }
}

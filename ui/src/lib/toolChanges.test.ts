// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { expect, test } from "vitest";
import { countOf, NO_TOOL_CHANGES, recordToolChange } from "./toolChanges";

test("changes are counted per server and configuration", () => {
  let changes = recordToolChange(NO_TOOL_CHANGES, { kind: "server", serverId: 1 });
  changes = recordToolChange(changes, { kind: "clientConfig", configId: 1, tokensCleared: false });
  changes = recordToolChange(changes, { kind: "clientConfig", configId: 1, tokensCleared: true });
  expect(changes).toEqual({ servers: { 1: 1 }, configs: { 1: 2 }, clearedTokens: { 1: 1 } });
  expect(recordToolChange(changes, { kind: "approvals" })).toBe(changes);
});

test("an unknown or new item has no changes", () => {
  expect(countOf({ 1: 3 }, 1)).toBe(3);
  expect(countOf({ 1: 3 }, 2)).toBe(0);
  expect(countOf({ 1: 3 }, null)).toBe(0);
});

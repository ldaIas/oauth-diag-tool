// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, test } from "vitest";
import type { ControlMcpStatus } from "../bindings";
import { parsePort, portChanged, setupCommand, stateLabel } from "./controlMcp";

describe("parsePort", () => {
  test.each(["1024", " 5767 ", "65535"])("accepts %j", (text) => {
    expect(parsePort(text)).toEqual({ kind: "valid", port: Number(text) });
  });

  test.each(["", "1023", "65536", "0", "-5767", "57.67", "5e3", "0x1687", "abc", "123456"])("rejects %j", (text) => {
    expect(parsePort(text)).toEqual({ kind: "invalid", error: "Enter a port from 1024 to 65535." });
  });
});

describe("portChanged", () => {
  test("ignores surrounding spaces", () => {
    expect(portChanged(" 5767", 5767)).toBe(false);
    expect(portChanged("5768", 5767)).toBe(true);
    expect(portChanged("", 5767)).toBe(true);
  });
});

describe("setupCommand", () => {
  test("includes the key while it is known", () => {
    expect(setupCommand(5767, "odt_abc")).toBe(
      'claude mcp add --transport http oauth-diag-tool http://127.0.0.1:5767/mcp --header "Authorization: Bearer odt_abc"',
    );
  });

  test("shows a placeholder otherwise", () => {
    expect(setupCommand(6000, null)).toContain('http://127.0.0.1:6000/mcp --header "Authorization: Bearer <access key>"');
  });
});

describe("stateLabel", () => {
  const status = (patch: Partial<ControlMcpStatus>): ControlMcpStatus => ({
    enabled: true,
    port: 5767,
    hasKey: true,
    accessMode: "readOnly",
    run: { state: "running" },
    ...patch,
  });

  test("covers every state", () => {
    expect(stateLabel(status({}))).toEqual({ text: "Running on port 5767", tone: "running" });
    expect(stateLabel(status({ run: { state: "failed", error: "Port 5767 is already in use" } }))).toEqual({
      text: "Not running: Port 5767 is already in use",
      tone: "failed",
    });
    expect(stateLabel(status({ enabled: false, run: { state: "stopped" } }))).toEqual({ text: "Off", tone: "stopped" });
    expect(stateLabel(status({ run: { state: "stopped" } }))).toEqual({ text: "Not running", tone: "stopped" });
  });
});

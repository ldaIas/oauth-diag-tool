// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { bodyNote, durationText, entryIds, flowTitle, groupFlows, inBatches, isExpanded, isFiltered, NO_FILTER, outcomeOf, participantName, queryParams, stepsOf, validFilter } from "./requestLog";
import { entry, flow } from "./requestLog.testdata";

const names = (id: number) => `srv${id}`;
const log = (flows: ReturnType<typeof flow>[], entries: ReturnType<typeof entry>[]) => ({ flows, entries, skipped: 0, revealed: false });

describe("steps", () => {
  it("shows the two sides of one exchange as one step", () => {
    const steps = stepsOf(flow(), [entry({ id: 2, kind: "serverRequest", pairId: 1, serverId: 3 }), entry({ id: 1, pairId: 2 })]);
    expect(steps.map((step) => [step.id, step.otherSide?.id])).toEqual([[1, 2]]);
  });

  it("keeps an entry whose partner is gone", () => {
    expect(stepsOf(flow(), [entry({ id: 2, kind: "serverRequest", pairId: 1 })])).toHaveLength(1);
  });

  it("names the participants of a login", () => {
    const steps = stepsOf(flow(), [
      entry({ id: 1, kind: "browser", method: "GET", url: "http://a.test/authorize?x=1", status: null, ending: "callback" }),
      entry({ id: 2, kind: "serverRequest", url: "http://a.test/authorize" }),
      entry({ id: 3, kind: "callback", url: "http://localhost:5757/callback" }),
      entry({ id: 4, kind: "documentFetch" }),
      entry({ id: 5 }),
    ]);
    expect(steps.map((step) => `${step.from}>${step.to}`)).toEqual([
      "browser>authServer", "browser>browser", "browser>authServer", "browser>client", "authServer>documentHost", "client>authServer",
    ]);
    expect(steps[1]?.outcome).toEqual({ kind: "info", text: "callback received" });
    expect(steps[5]?.label).toBe("Exchange code for token: POST /token");
  });

  it("shows the wait for the user as a step of its own", () => {
    const opened = entry({ id: 4, kind: "browser", method: "GET", url: "http://a.test/authorize", status: null, startedAt: 5000, durationMs: 300, error: "gone", ending: "browserClosed" });
    const [request, wait] = stepsOf(flow(), [opened]);
    expect(request).toMatchObject({ label: "Initiate authorization: GET /authorize", isWait: false, durationMs: null, outcome: { kind: "info" } });
    expect(wait).toMatchObject({ label: "Browser: waiting for the user", isWait: true, startedAt: 5000, durationMs: 300, outcome: { kind: "error", text: "browser closed" } });
    expect(request?.id).not.toBe(wait?.id);
    expect(stepsOf(flow(), [{ ...opened, pending: true, ending: null, error: null }])[1]?.outcome.text).toBe("waiting for the user");
  });

  it("finds the roles in discovery and at any metadata path", () => {
    const to = (values: Parameters<typeof entry>[0], kind: "discovery" | "inbound" = "discovery") => {
      const [step] = stepsOf(flow({ kind }), [entry({ method: "GET", ...values })]);
      return `${step?.to} ${step?.label.split(":")[0]}`;
    };
    expect(to({ url: "http://k.test/realms/x/.well-known/openid-configuration" })).toBe("authServer Get authorization server metadata");
    expect(to({ url: "http://k.test/x/.well-known/oauth-protected-resource" })).toBe("resourceServer Get protected resource metadata");
    expect(to({ url: "http://k.test/custom", purpose: "resourceMetadata" })).toBe("resourceServer Get protected resource metadata");
    expect(to({ url: "http://k.test/custom", purpose: "serverMetadata" })).toBe("authServer Get authorization server metadata");
    expect(to({ url: "http://k.test/api", purpose: "challenge" })).toBe("resourceServer Ask for a challenge");
    expect(to({ url: "http://k.test/api" })).toBe("resourceServer Ask for a challenge");
    for (const path of ["/resource", "/mcp"]) {
      expect(to({ kind: "serverRequest", url: `http://a.test${path}` }, "inbound")).toBe(`resourceServer GET ${path}`);
    }
    expect(to({ kind: "serverRequest", url: "http://a.test/token" }, "inbound")).toBe("authServer GET /token");
  });

  it("names a failure without a request", () => {
    const [step] = stepsOf(flow(), [entry({ kind: "failure", method: "", url: "", status: null, error: "no" })]);
    expect(step).toMatchObject({ label: "Operation failed", from: "client", to: "client", outcome: { kind: "error", text: "failed" } });
  });

  it("names MCP steps by their method", () => {
    const labels = (["mcpInitialize", "mcpInitialized", "mcpToolsList"] as const).map(
      (purpose) => stepsOf(flow({ kind: "mcpProbe" }), [entry({ purpose, url: "http://a.test/mcp" })])[0]?.label,
    );
    expect(labels).toEqual(["MCP initialize: POST /mcp", "MCP notifications/initialized: POST /mcp", "MCP tools/list: POST /mcp"]);
  });

  it("are in order of time, then of arrival", () => {
    const steps = stepsOf(flow(), [entry({ id: 3, startedAt: 2000 }), entry({ id: 2, startedAt: 3000 }), entry({ id: 5, startedAt: 1000 }), entry({ id: 4, startedAt: 1000 })]);
    expect(steps.map((step) => step.id)).toEqual([4, 5, 3, 2]);
  });

  it("joins a document fetch with the listener's side, and asks for the details of both", () => {
    const steps = stepsOf(flow(), [entry({ id: 1, kind: "clientMetadata", pairId: 2 }), entry({ id: 2, kind: "documentFetch", pairId: 1 })]);
    expect(steps.map((step) => [step.id, step.otherSide?.id])).toEqual([[2, 1]]);
    expect(entryIds(steps)).toEqual([2, 1]);
    const browser = stepsOf(flow(), [entry({ kind: "browser" })]);
    expect(entryIds(browser)).toEqual([1]);
  });

  it("marks errors, also the other side's, and opens them", () => {
    expect(outcomeOf(entry({ status: 401 }))).toEqual({ kind: "error", text: "401" });
    expect(outcomeOf(entry({ status: 401, purpose: "challenge" }))).toEqual({ kind: "ok", text: "401" });
    expect(outcomeOf(entry({ status: 403, purpose: "challenge" })).kind).toBe("error");
    const [asked] = stepsOf(flow(), [
      entry({ pairId: 2, status: 401, purpose: "challenge" }),
      entry({ id: 2, kind: "serverRequest", status: 401, pairId: 1 }),
    ]);
    expect(asked?.outcome).toEqual({ kind: "ok", text: "401" });
    expect(outcomeOf(entry({ status: null, error: "refused" }))).toEqual({ kind: "error", text: "failed" });
    expect(outcomeOf(entry({ status: null, pending: true })).kind).toBe("pending");
    const [step] = stepsOf(flow(), [entry({ pairId: 2 }), entry({ id: 2, kind: "serverRequest", status: 500, pairId: 1 })]);
    expect(step?.outcome.kind).toBe("error");
    expect(step && isExpanded(step, new Map())).toBe(true);
    expect(step && isExpanded(step, new Map([[1, false]]))).toBe(false);
  });
});

describe("flows", () => {
  const flows = [flow(), flow({ id: 2, kind: "inbound", configId: null, configName: "", serverId: 3, startedAt: 2000, clientId: "" })];
  const both = log(flows, [entry({ serverId: 9 }), entry({ id: 2, flowId: 2 })]);

  it("are newest first and can be filtered", () => {
    const ids = (filter: Partial<typeof NO_FILTER>) => groupFlows(both, { ...NO_FILTER, ...filter }).map((group) => group.flow.id);
    expect(ids({})).toEqual([2, 1]);
    expect(ids({ serverId: 3 })).toEqual([2]);
    expect(ids({ serverId: 9 })).toEqual([1]);
    expect(ids({ configId: 7 })).toEqual([1]);
    expect(ids({ flowId: 2 })).toEqual([2]);
    expect(groupFlows(both, NO_FILTER)[0]?.steps.map((step) => step.id)).toEqual([2]);
  });

  it("drop a filter whose choice is gone", () => {
    expect(validFilter(both, { serverId: 99, configId: 99, flowId: 99 })).toEqual(NO_FILTER);
    expect(validFilter(both, { serverId: 3, configId: 7, flowId: 2 })).toEqual({ serverId: 3, configId: 7, flowId: 2 });
  });

  it("show hidden characters in names", () => {
    expect(flowTitle(flow({ configName: "a\u202eb" }), names)).toContain("a<U+202E>b");
    const [step] = stepsOf(flow(), [entry({ url: "x\u200b/y" })]);
    expect(step?.label).toContain("<U+200B>");
    expect(step && participantName("client", step, flow({ configName: "\u0007" }), names)).toBe("OAuth Client: <U+0007>");
  });

  it("have titles", () => {
    expect(flowTitle(flow(), names)).toBe("OAuth Client mine (client ID abc): authorization code");
    expect(flowTitle(flows[1]!, names)).toBe("srv3: requests from unidentified caller");
  });
});

describe("helpers", () => {
  it("decode query parameters", () => {
    expect(queryParams("http://a.test/?a=b%20c&a=%zz#x=1")).toEqual([{ name: "a", value: "b c" }, { name: "a", value: "%zz" }]);
    expect(queryParams("http://a.test/")).toEqual([]);
  });

  it("tell whether a view is filtered and what is missing of a body", () => {
    expect([isFiltered(NO_FILTER), isFiltered({ ...NO_FILTER, flowId: 1 })]).toEqual([false, true]);
    const body = { text: "", truncated: false, notRead: false };
    expect([bodyNote(body), bodyNote({ ...body, truncated: true }), bodyNote({ ...body, notRead: true })]).toEqual([null, "The body was cut off.", "The body was not read."]);
  });

  it("format durations and split requests", () => {
    expect([durationText(null), durationText(84), durationText(14200)]).toEqual(["", "84 ms", "14.2 s"]);
    expect(inBatches(Array.from({ length: 201 }, (_, n) => n)).map((batch) => batch.length)).toEqual([100, 100, 1]);
  });
});

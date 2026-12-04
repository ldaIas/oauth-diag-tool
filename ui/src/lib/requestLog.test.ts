// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { durationText, flowTitle, groupFlows, inBatches, isExpanded, NO_FILTER, outcomeOf, queryParams, stepsOf, validFilter } from "./requestLog";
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
      "browser>authServer", "browser>authServer", "browser>client", "authServer>documentHost", "client>authServer",
    ]);
    expect(steps[0]?.outcome).toEqual({ kind: "info", text: "callback received" });
    expect(steps[4]?.label).toBe("Exchange code for token: POST /token");
  });

  it("marks errors, also the other side's, and opens them", () => {
    expect(outcomeOf(entry({ status: 401 }))).toEqual({ kind: "error", text: "401" });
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

  it("format durations and split requests", () => {
    expect([durationText(null), durationText(84), durationText(14200)]).toEqual(["", "84 ms", "14.2 s"]);
    expect(inBatches(Array.from({ length: 201 }, (_, n) => n)).map((batch) => batch.length)).toEqual([100, 100, 1]);
  });
});

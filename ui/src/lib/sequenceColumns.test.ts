// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { stepsOf } from "./requestLog";
import { entry, flow } from "./requestLog.testdata";
import { columnName, participantsOf, resultText } from "./sequenceColumns";

const names = (id: number) => `srv${id}`;
const group = (...entries: ReturnType<typeof entry>[]) => ({ flow: flow(), steps: stepsOf(flow(), entries) });

describe("columns", () => {
  it("has the participants a flow uses, always in the same order", () => {
    const all = group(
      entry({ id: 1, kind: "documentFetch" }),
      entry({ id: 2, kind: "serverRequest", url: "http://a.test/mcp" }),
      entry({ id: 3, kind: "browser", url: "http://a.test/authorize" }),
      entry({ id: 4, kind: "failure" }),
    );
    expect(participantsOf(all.steps)).toEqual(["client", "browser", "authServer", "resourceServer", "documentHost"]);
    expect(participantsOf(group(entry({ kind: "failure" })).steps)).toEqual(["client"]);
    expect(participantsOf([])).toEqual([]);
  });

  it("names a server when every step of the column goes there", () => {
    const own = entry({ id: 1, kind: "serverRequest", serverId: 3, url: "http://a.test/authorize" });
    const sameOrigin = entry({ id: 2, kind: "browser", url: "http://a.test/authorize?x=1" });
    expect(columnName("authServer", group(own, sameOrigin), names)).toBe("Authorization Server: srv3");
    expect(columnName("authServer", group(own, entry({ id: 2, url: "http://other.test/token" })), names)).toBe("Authorization Server");
    expect(columnName("authServer", group(own, { ...own, id: 2, serverId: 4 }), names)).toBe("Authorization Server");
    expect(columnName("authServer", group(sameOrigin), names)).toBe("Authorization Server");
    expect(columnName("client", group(own), names)).toBe("OAuth Client: mine");
  });

  it("also looks at the steps that begin at a column", () => {
    const fetched = entry({ id: 1, kind: "documentFetch", serverId: 3, url: "http://d.test/doc" });
    expect(columnName("authServer", group(fetched), names)).toBe("Authorization Server: srv3");
    const other = entry({ id: 2, kind: "serverRequest", serverId: 4, url: "http://a.test/token" });
    expect(columnName("authServer", group(fetched, other), names)).toBe("Authorization Server");
  });

  it("takes the server from the other side of a pair", () => {
    const pair = group(entry({ pairId: 2 }), entry({ id: 2, kind: "serverRequest", serverId: 3, pairId: 1 }));
    expect(columnName("authServer", pair, names)).toBe("Authorization Server: srv3");
  });
});

it("says in words that a step failed", () => {
  const result = (values: Parameters<typeof entry>[0]) => group(entry(values)).steps.map(resultText).at(-1);
  expect(result({})).toBe("200 · 84 ms");
  expect(result({ status: 400 })).toBe("Error 400 · 84 ms");
  expect(result({ status: null, error: "refused", durationMs: null })).toBe("Error: failed");
  expect(result({ status: null, pending: true, durationMs: null })).toBe("waiting");
  expect(result({ kind: "documentCacheHit", status: null, durationMs: null })).toBe("");
});

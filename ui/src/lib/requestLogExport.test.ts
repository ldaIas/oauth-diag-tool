// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { stepsOf } from "./requestLog";
import { entry, details, flow } from "./requestLog.testdata";
import { exportJson, exportMarkdown, fenced, inlineCode } from "./requestLogExport";

const names = (id: number) => `srv${id}`;

function input(body: string, revealed = false) {
  const entries = [entry({ kind: "browser", method: "GET", url: "http://a.test/authorize?client_id=x%60y", error: "bad ``` error" })];
  const found = new Map([[1, details({ responseBody: { text: body, truncated: true } })]]);
  return { flows: [{ flow: flow({ configName: "a\n# b" }), steps: stepsOf(flow(), entries) }], details: found, revealed, serverName: names };
}

describe("Markdown", () => {
  it("cannot be closed by what was captured", () => {
    expect(fenced("a\n```\nb")).toBe("````\na\n```\nb\n````");
    expect(fenced("`````")).toBe("``````\n`````\n``````");
    expect(inlineCode("a`b\n# c")).toBe("`` a`b # c ``");
    const text = exportMarkdown(input("```\n# injected\n~~~"));
    expect(text).toContain("````\n\n```\n# injected\n~~~\n````");
    expect(text).not.toMatch(/^# b/m);
    expect(text).toContain("- ` client_id `: `` x`y ``");
    expect(text).toContain("(the body was cut off)");
  });

  it("says whether secrets are included", () => {
    expect(exportMarkdown(input("x"))).toContain("Secrets are hidden.");
    expect(exportMarkdown(input("x", true))).toContain("Contains real secrets.");
  });
});

describe("JSON", () => {
  it("holds flows with their steps and details", () => {
    const parsed = JSON.parse(exportJson(input("body")));
    expect(parsed.secretsIncluded).toBe(false);
    expect(parsed.flows[0].steps[0]).toMatchObject({ from: "browser", to: "authServer", entry: { id: 1, responseBody: { text: "body" } } });
  });
});

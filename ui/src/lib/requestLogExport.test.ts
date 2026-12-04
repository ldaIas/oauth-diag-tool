// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { stepsOf } from "./requestLog";
import { entry, details, flow } from "./requestLog.testdata";
import { exportJson, exportMarkdown, fenced, inlineCode } from "./requestLogExport";

const names = (id: number) => `srv${id}`;

function input(body: string, revealed = false) {
  const entries = [entry({ kind: "browser", method: "GET", url: "http://a.test/authorize?client_id=x%60y", error: "bad ``` error" })];
  const found = new Map([[1, details({ responseBody: { text: body, truncated: true, notRead: false } })]]);
  return { flows: [{ flow: flow({ configName: "a\n# b" }), steps: stepsOf(flow(), entries) }], details: found, skipped: 0, revealed, serverName: names };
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
    expect(text).toContain("(The body was cut off.)");
  });

  it("has the diagram of each flow that has steps, with only the summaries", () => {
    const text = exportMarkdown(input("PLANTEDbody"));
    const block = /```mermaid\n([\s\S]*?)\n```/.exec(text)?.[1] ?? "";
    expect(block.split("\n")[0]).toBe("sequenceDiagram");
    expect(block).toContain("browser->>authServer: Initiate authorization#58; GET /authorize");
    expect(block).not.toMatch(/`|PLANTED|client_id|bad/);
    expect(exportMarkdown({ ...input(""), flows: [{ flow: flow(), steps: [] }] })).not.toContain("mermaid");
  });

  it("says whether secrets are included", () => {
    expect(exportMarkdown(input("x"))).toContain("Secrets are hidden.");
    expect(exportMarkdown(input("x", true))).toContain("Contains real secrets.");
  });
});

/** A token exchange with both sides, as the backend sends it with secrets hidden. */
function exchange() {
  const entries = [
    entry({ pairId: 2, error: "client \u202e error", finalUrl: "http://a.test/moved" }),
    entry({ id: 2, kind: "serverRequest", serverId: 3, pairId: 1, error: "server error" }),
  ];
  const body = { text: "code=[REDACTED]", truncated: false, notRead: false };
  const found = new Map([1, 2].map((id) => [id, details({
    id,
    requestHeaders: [{ name: "authorization", value: "Bearer [REDACTED]" }],
    requestBody: body,
    responseBody: { text: `answer ${id} \u202e`, truncated: false, notRead: false },
  })]));
  return { flows: [{ flow: flow(), steps: stepsOf(flow(), entries) }], details: found, skipped: 4, revealed: false, serverName: names };
}

describe("an export", () => {
  it("has both sides, the cURL command, errors and what was not recorded", () => {
    const text = exportMarkdown(exchange());
    expect(text).toContain("**The same exchange as the other side saw it**");
    expect(text).toContain("answer 1 <U+202E>");
    expect(text).toContain("answer 2 <U+202E>");
    expect(text).toContain("**Request as cURL**");
    expect(text).toContain("--data-raw 'code=[REDACTED]'");
    expect(text).toContain("**Error**\n\n```\nclient <U+202E> error\n```");
    expect(text).toContain("server error");
    expect(text).toContain("http://a.test/moved");
    expect(text).toContain("4 requests were not recorded.");
    const json = exportJson(exchange());
    expect(json).not.toContain("\u202e");
    expect(JSON.parse(json)).toMatchObject({
      requestsNotRecorded: 4,
      flows: [{ steps: [{ entry: { error: "client \u202e error" }, otherSide: { id: 2, responseBody: { text: "answer 2 \u202e" } } }] }],
    });
  });

  it("holds nothing but what the backend sent for the chosen setting", () => {
    const hidden = exportJson(exchange()) + exportMarkdown(exchange());
    expect(hidden).not.toContain("PLANTED");
    const secret = new Map([[1, details({ requestBody: { text: "PLANTEDsecret", truncated: false, notRead: false } })]]);
    const all = { ...exchange(), details: secret, revealed: true };
    expect(exportMarkdown(all)).toContain("PLANTEDsecret");
    expect(exportMarkdown(all)).toContain("Contains real secrets.");
    // Details of entries that are not in the export stay out of it.
    const stray = { ...exchange(), details: new Map([[99, details({ id: 99, responseBody: { text: "PLANTEDstray", truncated: false, notRead: false } })]]) };
    expect(exportJson(stray) + exportMarkdown(stray)).not.toContain("PLANTEDstray");
  });

  it("shows the wait for the user with the time it began and its error", () => {
    const entries = [entry({ kind: "browser", method: "GET", url: "http://a.test/authorize", startedAt: 0, error: "Browser closed", ending: "browserClosed", status: null })];
    const text = exportMarkdown({ ...exchange(), flows: [{ flow: flow(), steps: stepsOf(flow(), entries) }], details: new Map() });
    expect(text).toContain("Opened 1970-01-01T00:00:00.000Z\n\n**Error**\n\n```\nBrowser closed\n```");
    expect(text.match(/Browser closed/g)).toHaveLength(1);
  });
});

describe("JSON", () => {
  it("holds flows with their steps and details", () => {
    const parsed = JSON.parse(exportJson(input("body")));
    expect(parsed.secretsIncluded).toBe(false);
    expect(parsed.flows[0].steps[0]).toMatchObject({ from: "browser", to: "authServer", entry: { id: 1, responseBody: { text: "body" } } });
  });
});

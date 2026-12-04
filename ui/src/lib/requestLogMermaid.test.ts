// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { stepsOf } from "./requestLog";
import { entry, flow } from "./requestLog.testdata";
import { flowMermaid, mermaidText } from "./requestLogMermaid";

const names = (id: number) => `srv${id}`;
const source = (entries: ReturnType<typeof entry>[], serverName = names, values: Parameters<typeof flow>[0] = {}) =>
  flowMermaid({ flow: flow(values), steps: stepsOf(flow(values), entries) }, serverName);

const HOSTILE = [
  "a\nclick x href \"javascript:alert(1)\"", "a\r\u2028\u2029b", "x; participant evil", "#35; #quot;", "%%{init: {'theme':'dark'}}%%", "%% comment",
  "end", "END", "the end", "/end/", "<script>alert(1)</script>", "&lt;b&gt;", "```", "wrap: x", "a->>b: c", "@{ \"type\": \"x\" }", "$$x$$", "ﬂ°°60¶ß",
  "\u202e\u0000", "[x](y)", "{{x}}", "style a:#fff;", "x".repeat(60_000), "\u{1f600}".repeat(500),
];

describe("Mermaid text", () => {
  it("holds nothing but plain characters and character codes", () => {
    for (const text of HOSTILE) {
      const escaped = mermaidText(text, 120);
      expect(escaped).toMatch(/^(?:[A-Za-z0-9 /._,()=?·→…-]|#\d+;)*$/u);
      expect(escaped).not.toMatch(/\bend\b/i);
      expect(escaped.length).toBeLessThan(1200);
    }
  });

  it("keeps the meaning", () => {
    const decode = (text: string) => text.replace(/#(\d+);/g, (_, code) => String.fromCodePoint(Number(code)));
    expect(decode(mermaidText("Get: \"é\" #1; 100% <b> \u{1f600} end", 120))).toBe("Get: \"é\" #1; 100% <b> \u{1f600} end");
    expect(decode(mermaidText("a\u202e\nb", 120))).toBe("a<U+202E> b");
    expect(mermaidText("POST /token", 120)).toBe("POST /token");
    expect(mermaidText("legend/endpoint", 120)).toBe("legend/endpoint");
    expect(mermaidText("a#b", 120)).toBe("a#35;b");
  });

  it("cuts long text before it makes codes", () => {
    expect(mermaidText("<".repeat(10), 3)).toBe("#60;#60;…");
    expect(mermaidText("abc", 3)).toBe("abc");
  });
});

describe("a flow", () => {
  it("shows participants, results, errors, pending steps and notes", () => {
    const text = source([
      entry({ id: 1, kind: "browser", method: "GET", url: "http://a.test/authorize?client_id=x", status: null, ending: "callback", durationMs: 14_200 }),
      entry({ id: 2, kind: "callback", method: "GET", url: "http://localhost:5757/callback?code=x", durationMs: 1 }),
      entry({ id: 3, status: 400 }),
      entry({ id: 4, status: null, pending: true, durationMs: null }),
    ]);
    expect(text).toBe(
      [
        "sequenceDiagram",
        "  participant client as OAuth Client#58; mine",
        "  participant browser as Browser",
        "  participant authServer as Authorization Server",
        "  browser->>authServer: Initiate authorization#58; GET /authorize",
        "  Note over browser: Browser#58; waiting for the user → callback received · 14.2 s",
        "  browser->>client: Receive the answer on the callback URL → 200 · 1 ms",
        "  client-xauthServer: Exchange code for token#58; POST /token → Error 400 · 84 ms",
        "  client-->>authServer: Exchange code for token#58; POST /token → waiting",
      ].join("\n"),
    );
  });

  it("has one line for each step whatever the text is", () => {
    const line = /^ {2}(?:participant [a-zA-Z]+ as|(?:client|browser|authServer)(?:->>|-->>|-x)[a-zA-Z]+:|Note over [a-zA-Z]+:) (?:[A-Za-z0-9 /._,()=?·→…-]|#\d+;)*$/u;
    for (const bad of HOSTILE) {
      const lines = source(
        [entry({ id: 1, method: bad, url: bad }), entry({ id: 2, kind: "documentCacheHit", serverId: 3, url: bad }), entry({ id: 3, kind: "serverRequest", method: bad, url: bad, serverId: 3 })],
        () => bad,
        { configName: bad },
      ).split(/\r\n|[\n\r\u2028\u2029]/);
      expect(lines).toHaveLength(6);
      expect(lines[0]).toBe("sequenceDiagram");
      lines.slice(1).forEach((each) => expect(each).toMatch(line));
    }
  });

  it("limits names and escapes results", () => {
    const named = source([entry()], names, { configName: "n".repeat(500) });
    expect(named.split("\n")[1]).toBe(`  participant client as OAuth Client#58; ${"n".repeat(60 - 14 - 1)}…`);
    const steps = stepsOf(flow(), [entry()]).map((step) => ({ ...step, outcome: { kind: "ok" as const, text: "a; %%{b}\nend" } }));
    expect(flowMermaid({ flow: flow(), steps }, names).split("\n").at(-1)).toBe(
      "  client->>authServer: Exchange code for token#58; POST /token → a#59; #37;#37;#123;b#125; #101;nd · 84 ms",
    );
  });

  it("never holds queries, errors or bodies", () => {
    expect(source([entry({ url: "http://a.test/token?code=PLANTED", error: "PLANTED", finalUrl: "http://PLANTED" })])).not.toContain("PLANTED");
  });

  it("stays within what Mermaid accepts and says what is missing", () => {
    const text = source(Array.from({ length: 800 }, (_, index) => entry({ id: index + 1, method: "<".repeat(200) })));
    expect(text.length).toBeLessThan(50_000);
    const shown = text.split("\n").filter((line) => line.includes("->>")).length;
    expect(text.split("\n").at(-1)).toBe(`  Note over client: ${800 - shown} more steps are left out`);
  });
});

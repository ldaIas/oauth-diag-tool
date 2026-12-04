// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { curlCommand, shellQuote } from "./curl";
import { details, entry } from "./requestLog.testdata";

describe("shellQuote", () => {
  it("keeps shell syntax literal", () => {
    expect(shellQuote("$(rm -rf ~) `id` \\ \"x\" !!")).toBe("'$(rm -rf ~) `id` \\ \"x\" !!'");
    expect(shellQuote("it's; id")).toBe("'it'\\''s; id'");
  });

  it("gives old versions of bash no history expansion to find", () => {
    expect(shellQuote("a'b!echo c\n")).toBe("$'a\\'b\\x21echo c\\n'");
  });

  it("escapes control and invisible characters", () => {
    expect(shellQuote("a'\n\\\u001b[201~\u202e")).toBe("$'a\\'\\n\\\\\\x1b[201~\\xe2\\x80\\xae'");
    expect(shellQuote("a\0b")).toBe("'ab'");
    expect(shellQuote("😀\ud800")).toBe("'😀\ufffd'");
  });
});

describe("curlCommand", () => {
  it("repeats the request", () => {
    const command = curlCommand(entry(), details({
      requestHeaders: [{ name: "host", value: "x" }, { name: "accept", value: "a/b" }, { name: "x-empty", value: "" }, { name: "@file", value: "x" }],
      requestBody: { text: "@/etc/passwd&a='b'", truncated: false, notRead: false },
    }));
    expect(command).toBe(
      "curl --globoff \\\n  -X 'POST' \\\n  --url 'http://localhost:9500/token' \\\n  -H 'accept: a/b' \\\n  -H 'x-empty;' \\\n  -H 'Content-Type:' \\\n  --data-raw '@/etc/passwd&a='\\''b'\\'''",
    );
  });

  it("leaves out headers that curl sets, and the body of a HEAD request", () => {
    const sent = details({
      requestHeaders: ["Content-Length", "Host", "Transfer-Encoding"].map((name) => ({ name, value: "5" })),
      requestBody: { text: "a body", truncated: false, notRead: false },
    });
    expect(curlCommand(entry(), sent)).not.toMatch(/-H '(content-length|host|transfer-encoding)/i);
    expect(curlCommand(entry({ method: "HEAD" }), sent)).not.toContain("a body");
  });

  it("keeps the exact bytes of hidden characters", () => {
    const command = curlCommand(entry(), details({ requestBody: { text: "a\u202eb", truncated: false, notRead: false } }));
    expect(command).toContain("$'a\\xe2\\x80\\xaeb'");
  });

  it("quotes the method and refuses what is not http", () => {
    expect(curlCommand(entry({ method: "GET;id" }), details())).toContain("-X 'GET;id'");
    expect(curlCommand(entry({ method: "HEAD" }), details())).toContain("--head");
    expect(curlCommand(entry({ url: "file:///etc/passwd" }), details())).toBeNull();
    expect(curlCommand(entry({ method: "" }), details())).toBeNull();
  });
});

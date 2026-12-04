// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { expect, it, vi } from "vitest";
import { copyText } from "./copyText";

function target(write?: (items: ClipboardItem[]) => Promise<void>) {
  const copied: string[] = [];
  const writeText = (text: string) => {
    copied.push(text);
    return Promise.resolve();
  };
  return { copied, clipboard: write === undefined ? { writeText } : { writeText, write } };
}

const item = (text: Promise<Blob>) => text as unknown as ClipboardItem;

it("starts the write before the text is there", async () => {
  let resolve: (text: string) => void = () => {};
  let written = "";
  const write = vi.fn(async (items: ClipboardItem[]) => {
    written = await ((await (items[0] as unknown as Promise<Blob>)).text());
  });
  const { copied, clipboard } = target(write);
  const done = copyText(() => new Promise((r) => (resolve = r)), undefined, clipboard, item);
  expect(write).toHaveBeenCalledOnce();
  resolve("late");
  await done;
  expect([written, copied]).toEqual(["late", []]);
});

it("falls back to writeText", async () => {
  vi.spyOn(console, "warn").mockImplementation(() => {});
  const refusing = target(() => Promise.reject(new Error("not supported")));
  await copyText(() => Promise.resolve("a"), undefined, refusing.clipboard, item);
  const without = target();
  await copyText(() => Promise.resolve("b"), undefined, without.clipboard, undefined);
  expect([refusing.copied, without.copied]).toEqual([["a"], ["b"]]);
});

it("copies nothing that is no longer wanted", async () => {
  vi.spyOn(console, "warn").mockImplementation(() => {});
  for (const write of [undefined, async (items: ClipboardItem[]) => void (await (items[0] as unknown as Promise<Blob>))]) {
    const { copied, clipboard } = target(write);
    await expect(copyText(() => Promise.resolve("secret"), () => false, clipboard, item)).rejects.toThrow("no longer wanted");
    expect(copied).toEqual([]);
  }
});

it("reports a failed read once", async () => {
  vi.spyOn(console, "warn").mockImplementation(() => {});
  const { clipboard } = target(async (items) => void (await (items[0] as unknown as Promise<Blob>)));
  await expect(copyText(() => Promise.reject(new Error("unread")), undefined, clipboard, item)).rejects.toThrow("unread");
});

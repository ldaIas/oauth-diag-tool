// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

export interface CopyTarget {
  writeText(text: string): Promise<void>;
  write?(items: ClipboardItem[]): Promise<void>;
}

type MakeItem = (text: Promise<Blob>) => ClipboardItem;

const makeItem: MakeItem | undefined =
  typeof ClipboardItem === "undefined" ? undefined : (text) => new ClipboardItem({ "text/plain": text });

/**
 * Copies a text that is still being read. The write starts at once, because WebKit only allows
 * it directly after the click. `allowed` is asked again before anything is copied.
 */
export async function copyText(
  read: () => Promise<string>,
  allowed: () => boolean = () => true,
  target: CopyTarget = navigator.clipboard,
  item: MakeItem | undefined = makeItem,
): Promise<void> {
  const text = read().then((value) => {
    if (!allowed()) {
      throw new Error("The text is no longer wanted");
    }
    return value;
  });
  if (target.write !== undefined && item !== undefined) {
    try {
      await target.write([item(text.then((value) => new Blob([value], { type: "text/plain" })))]);
      return;
    } catch (err) {
      // Also here when the read failed, which the next line then reports.
      console.warn("copying an unfinished text failed:", err);
    }
  }
  const value = await text;
  if (!allowed()) {
    throw new Error("The text is no longer wanted");
  }
  await target.writeText(value);
}

// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { confirm } from "@tauri-apps/plugin-dialog";

/** A dialog that cannot be shown counts as a refusal, so nothing happens unconfirmed. */
async function ask(message: string, title: string, okLabel: string): Promise<boolean> {
  try {
    return await confirm(message, { title, kind: "warning", okLabel, cancelLabel: "Cancel" });
  } catch (err) {
    console.error("confirmation failed:", err);
    return false;
  }
}

export function confirmDelete(message: string): Promise<boolean> {
  return ask(message, "Confirm delete", "Delete");
}

export function confirmFullControl(message: string): Promise<boolean> {
  return ask(message, "Allow full control", "Allow");
}

export function confirmReplaceKey(message: string): Promise<boolean> {
  return ask(message, "Replace access key", "Replace");
}

export function confirmReplaceClientKey(message: string): Promise<boolean> {
  return ask(message, "Replace private key", "Replace");
}

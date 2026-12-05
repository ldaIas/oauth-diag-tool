// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { confirmDelete, confirmReplaceClientKey } from "../confirmDelete";
import { removeClientKeyMessage, replaceClientKeyMessage } from "../lib/deleteMessages";
import type { ParsedClientConfig } from "../lib/types";
import { useAppState } from "../state";
import { CopyButton } from "./RequestLogStepDetails";
import { Detail, FieldLabel } from "./shared";

const ALGORITHMS = ["RS256", "ML-DSA-65"] as const;

/** The key a config signs private_key_jwt assertions with: its public half, and ways to replace or remove it. */
export function ClientKeySection({ config }: { config: ParsedClientConfig }) {
  const { api } = useAppState();
  const [busy, setBusy] = useState(false);
  const [pem, setPem] = useState<string | null>(null);
  const hasKey = config.assertionKeyAlg !== "";

  async function replacing(): Promise<boolean> {
    return !hasKey || (await confirmReplaceClientKey(replaceClientKeyMessage(config)));
  }

  async function generate(algorithm: string) {
    if (!(await replacing())) {
      return;
    }
    setBusy(true);
    await api.generateClientKey(config.id, algorithm);
    setBusy(false);
  }

  async function importPem(text: string) {
    if (!(await replacing())) {
      return;
    }
    if (await api.importClientKey(config.id, text)) {
      setPem(null);
    }
  }

  async function remove() {
    if (await confirmDelete(removeClientKeyMessage(config))) {
      await api.removeClientKey(config.id);
    }
  }

  return (
    <div className="client-key-section">
      <Detail label="Private Key" value={hasKey ? config.assertionKeyAlg : "None"} help="clientConfig.clientKey" />
      {config.assertionJwksUrl !== "" && <Detail label="JWKS URL" value={config.assertionJwksUrl} help="clientConfig.clientKey" />}
      <div className="client-key-actions">
        {ALGORITHMS.map((algorithm) => (
          <button key={algorithm} type="button" className="btn-import" disabled={busy} onClick={() => void generate(algorithm)}>
            {busy ? "Generating..." : `Generate ${algorithm}`}
          </button>
        ))}
        {pem === null && (
          <button type="button" className="btn-import" disabled={busy} onClick={() => setPem("")}>
            Import PEM
          </button>
        )}
        {config.assertionJwks !== "" && (
          <CopyButton label="Copy JWKS" start={() => ({ read: () => Promise.resolve(JSON.stringify(JSON.parse(config.assertionJwks), null, 2)) })} />
        )}
        {hasKey && (
          <button type="button" className="btn-delete" disabled={busy} onClick={() => void remove()}>
            Remove
          </button>
        )}
      </div>
      {pem !== null && (
        <div className="user-form">
          <div className="settings-field">
            <FieldLabel className="detail-label" label="Private key (PEM)" help="clientConfig.clientKeyImport" />
            <textarea
              className="form-input settings-input jwks-input"
              placeholder="-----BEGIN PRIVATE KEY-----"
              spellCheck={false}
              value={pem}
              onChange={(e) => setPem(e.target.value)}
            />
          </div>
          <div className="settings-actions user-form-actions">
            <button type="button" className="btn-import" onClick={() => setPem(null)}>
              Cancel
            </button>
            <button type="button" className="btn-save-settings" disabled={pem.trim() === ""} onClick={() => void importPem(pem)}>
              Import
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

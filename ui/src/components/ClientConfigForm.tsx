// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import type { DiscoveryStep, ResourceKind } from "../bindings";
import {
  activeDiscoverFrom,
  canFetchMetadata,
  metadataSource,
  removeAt,
  toggleDiscoverFrom,
  toggleServerMetadata,
  updateAt,
  validateClientConfigForm,
  type ClientConfigFormErrors,
  type ClientConfigFormModel,
  type ExtraParamRow,
} from "../lib/clientConfigForm";
import { helpText, type HelpKey } from "../lib/help";
import { useAppState } from "../state";
import { DiscoveryTraceView } from "./AuthResults";
import { HelpTip } from "./HelpTip";
import { RegistrationFields } from "./RegistrationFields";
import { ToolChangeWarning } from "./ToolChangeWarning";
import { FieldLabel, FormInput } from "./shared";

interface ClientConfigFormProps {
  model: ClientConfigFormModel;
  metadataError: string | null;
  discoveryTrace: readonly DiscoveryStep[];
  pullingMetadata: boolean;
  /** An AI tool changed the config after the form was opened. */
  changedByTool: boolean;
  onReload: () => void;
  onPullMetadata: () => void;
  onChange: (model: ClientConfigFormModel) => void;
  onSubmit: (model: ClientConfigFormModel) => void;
  onCancel: () => void;
}

export function ClientConfigForm({ model, metadataError, discoveryTrace, pullingMetadata, changedByTool, onReload, onPullMetadata, onChange, onSubmit, onCancel }: ClientConfigFormProps) {
  const { callbackUrl } = useAppState();
  const editing = model.editingId !== null;
  const discoverFrom = activeDiscoverFrom(model);
  const hasBothTargets = model.resourceUrl.trim() !== "" && model.mcpUrl.trim() !== "";
  const [attempted, setAttempted] = useState(false);
  const allErrors = validateClientConfigForm(model);
  const hasErrors = Object.keys(allErrors).length > 0;
  const errors: ClientConfigFormErrors = attempted ? allErrors : {};

  function submit() {
    if (hasErrors) {
      setAttempted(true);
    } else {
      onSubmit(model);
    }
  }

  function discoverCheckbox(kind: ResourceKind, url: string) {
    return (
      url.trim() !== "" && (
        <div className="form-field form-field-checkbox">
          <label className="param-toggle">
            <input type="checkbox" checked={discoverFrom === kind} onChange={() => onChange(toggleDiscoverFrom(model, kind))} />
            <span className="param-toggle-name">Discover OAuth from this URL</span>
            <HelpTip text={helpText(kind === "mcp" ? "clientConfig.discoverFromMcp" : "clientConfig.discoverFromResource")} />
          </label>
        </div>
      )
    );
  }

  function set<K extends keyof ClientConfigFormModel>(key: K) {
    return (value: ClientConfigFormModel[K]) => onChange({ ...model, [key]: value });
  }

  return (
    <div className="form-overlay">
      <div className="form-panel">
        <div className="form-title">{editing ? "Edit Client Configuration" : "New Client Configuration"}</div>
        {changedByTool && <ToolChangeWarning subject="configuration" onReload={onReload} />}
        {metadataError !== null && model.useServerMetadata && (
          <div className="error-banner" role="alert">
            <span className="error-banner-text">{metadataError}</span>
          </div>
        )}
        {model.useServerMetadata && <DiscoveryTraceView trace={discoveryTrace} />}
        <FormInput label="Name" value={model.name} placeholder="My Client Config" help="clientConfig.name" error={errors.name} onChange={set("name")} />
        <FormInput
          label="Resource URL (optional)"
          value={model.resourceUrl}
          placeholder="https://api.example.com/data"
          help="clientConfig.resourceUrl"
          error={errors.resourceUrl}
          onChange={set("resourceUrl")}
        />
        {discoverCheckbox("resource", model.resourceUrl)}
        <FormInput
          label="MCP URL (optional)"
          value={model.mcpUrl}
          placeholder="https://mcp.example.com/mcp"
          help="clientConfig.mcpUrl"
          error={errors.mcpUrl}
          onChange={set("mcpUrl")}
        />
        {discoverCheckbox("mcp", model.mcpUrl)}
        {hasBothTargets && (
          <div className="form-field">
            <FieldLabel className="form-label" label="Request Tokens For" help="clientConfig.tokenForMcp" />
            <select
              className="form-input form-select"
              value={model.tokenForMcp ? "mcp" : "resource"}
              onChange={(e) => onChange({ ...model, tokenForMcp: e.target.value === "mcp" })}
            >
              <option value="resource">Resource URL</option>
              <option value="mcp">MCP URL</option>
            </select>
          </div>
        )}
        {discoverFrom !== null ? (
          <DisabledInput label="Issuer URL" value={model.issuerUrl} help="clientConfig.issuerUrl" />
        ) : (
          <FormInput
            label="Issuer URL"
            value={model.issuerUrl}
            placeholder="https://auth.example.com"
            help="clientConfig.issuerUrl"
            error={errors.issuerUrl}
            onChange={set("issuerUrl")}
          />
        )}
        <div className="form-field form-field-checkbox">
          <label className="param-toggle">
            <input
              type="checkbox"
              checked={model.useServerMetadata}
              onChange={() => onChange(toggleServerMetadata(model))}
            />
            <span className="param-toggle-name">Use Authorization Server Metadata</span>
            <HelpTip text={helpText("clientConfig.useServerMetadata")} />
          </label>
          {model.useServerMetadata && (
            <button
              type="button"
              className="btn-import"
              disabled={pullingMetadata || !canFetchMetadata(metadataSource(model))}
              onClick={onPullMetadata}
            >
              {pullingMetadata ? "Pulling..." : "\u2913 Pull Now"}
            </button>
          )}
        </div>
        {model.useServerMetadata ? (
          <DisabledInput label="Authorization URL" value={model.authorizationUrl} help="clientConfig.authorizationUrl" />
        ) : (
          <FormInput
            label="Authorization URL"
            value={model.authorizationUrl}
            placeholder="https://auth.example.com/authorize"
            help="clientConfig.authorizationUrl"
            error={errors.authorizationUrl}
            onChange={set("authorizationUrl")}
          />
        )}
        {model.useServerMetadata ? (
          <DisabledInput label="Token URL" value={model.tokenUrl} help="clientConfig.tokenUrl" />
        ) : (
          <FormInput
            label="Token URL"
            value={model.tokenUrl}
            placeholder="https://auth.example.com/token"
            help="clientConfig.tokenUrl"
            error={errors.tokenUrl}
            onChange={set("tokenUrl")}
          />
        )}
        <FormInput
          label="Introspection URL"
          value={model.introspectionUrl}
          placeholder="https://auth.example.com/introspect"
          help="clientConfig.introspectionUrl"
          error={errors.introspectionUrl}
          onChange={set("introspectionUrl")}
        />
        <RegistrationFields model={model} clientIdError={errors.clientId} onChange={onChange} />
        <FormInput label="Scopes" value={model.scopes} placeholder="openid profile email" help="clientConfig.scopes" onChange={set("scopes")} />
        <div className="form-field">
          <FieldLabel className="form-label" label="Grant Type" help="clientConfig.grantType" />
          <select
            className="form-input form-select"
            value={model.grantType}
            onChange={(e) => onChange({ ...model, grantType: e.target.value })}
          >
            <option value="authorization_code">Authorization Code</option>
            <option value="client_credentials">Client Credentials</option>
          </select>
        </div>
        {model.grantType === "authorization_code" && callbackUrl !== "" && (
          <div className="form-field">
            <FieldLabel className="form-label" label="Callback URL" help="clientConfig.callbackUrl" />
            <input className="form-input form-input-readonly" type="text" value={callbackUrl} readOnly />
          </div>
        )}
        <ExtraParams rows={model.extraParams} onChange={set("extraParams")} />
        {attempted && hasErrors && <div className="form-error">Fix the marked fields to continue.</div>}
        <div className="form-actions">
          <button className="btn-cancel" onClick={onCancel}>
            Cancel
          </button>
          <button className="btn-submit" onClick={submit}>
            {editing ? "Save Config" : "Create Config"}
          </button>
        </div>
      </div>
    </div>
  );
}

function DisabledInput({ label, value, help }: { label: string; value: string; help: HelpKey }) {
  return (
    <div className="form-field">
      <FieldLabel className="form-label" label={label} help={help} />
      <input
        className="form-input form-input-readonly"
        type="text"
        value={value}
        placeholder="Resolved from metadata"
        disabled
      />
    </div>
  );
}

function ExtraParams({ rows, onChange }: { rows: ExtraParamRow[]; onChange: (rows: ExtraParamRow[]) => void }) {
  return (
    <div className="form-field">
      <div className="extra-params-header">
        <FieldLabel className="form-label" label="Extra Query Parameters" help="clientConfig.extraParams" />
        <button className="btn-add-client" onClick={() => onChange([...rows, { key: "", value: "" }])}>
          + Add
        </button>
      </div>
      <div className="extra-params-list">
        {rows.map((row, index) => (
          // Rows have no identity beyond their position; keys and values are freely editable.
          <div className="extra-param-row" key={index}>
            <input
              className="form-input extra-param-key"
              type="text"
              value={row.key}
              placeholder="key"
              onChange={(e) => onChange(updateAt(index, (r) => ({ ...r, key: e.target.value }), rows))}
            />
            <input
              className="form-input extra-param-value"
              type="text"
              value={row.value}
              placeholder="value"
              onChange={(e) => onChange(updateAt(index, (r) => ({ ...r, value: e.target.value }), rows))}
            />
            <button className="btn-delete" onClick={() => onChange(removeAt(index, rows))}>
              {"\u{1F5D1}"}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}

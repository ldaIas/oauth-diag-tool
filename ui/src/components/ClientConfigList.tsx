// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import type { ClientConfigListUi, DisabledParamsField, ExpandableSection } from "../hooks/useClientConfigListUi";
import { confirmDelete } from "../confirmDelete";
import { deleteClientConfigMessage } from "../lib/deleteMessages";
import { helpText } from "../lib/help";
import { metadataSourceFor, tokenResourceUrl } from "../lib/clientConfigForm";
import { sectionParams, sortedEntries } from "../lib/params";
import { credentialStyle, refreshParamNames, sendParamNames, sendsClientSecret, tokenParamNames, usesAssertion } from "../lib/registration";
import { ClientKeySection } from "./ClientKeySection";
import { matchesSearch } from "../lib/search";
import { toolRunText } from "../lib/toolRuns";
import type { ParsedClientConfig } from "../lib/types";
import { useAppState } from "../state";
import { AuthorizeButtons, AuthResponseView, MetadataStateView, ProbeStateView, TokenVerifyStateView, VerifyStateView } from "./AuthResults";
import { ClientMetadataDocumentView } from "./ClientMetadataDocumentView";
import { HelpTip } from "./HelpTip";
import { CardToggle, chevron, Detail, SearchBox } from "./shared";
import { ToggleSection } from "./ToggleSection";

const AUTHORIZE_PARAMS = ["response_type", "client_id", "redirect_uri", "state", "scope", "code_challenge", "code_challenge_method"];

interface ClientConfigListProps {
  ui: ClientConfigListUi;
  onOpenCreateForm: () => void;
  onEditConfig: (config: ParsedClientConfig) => void;
}

export function ClientConfigList({ ui, onOpenCreateForm, onEditConfig }: ClientConfigListProps) {
  const { clientConfigs } = useAppState();
  const visible = clientConfigs.filter((config) =>
    matchesSearch(ui.search, [config.name, config.grantType, config.clientId, config.issuerUrl, config.resourceUrl, config.mcpUrl]),
  );
  return (
    <div className="page-content">
      {clientConfigs.length === 0 ? (
        <div className="empty-state">
          <span className="empty-label">No client configurations</span>
        </div>
      ) : (
        <>
          <SearchBox value={ui.search} placeholder="Search client configurations" onChange={ui.setSearch} />
          {visible.length === 0 ? (
            <div className="empty-state">
              <span className="empty-label">No matching configurations</span>
            </div>
          ) : (
            <div className="server-list">
              {visible.map((config) => (
                <ConfigCard key={config.id} config={config} ui={ui} onEdit={() => onEditConfig(config)} />
              ))}
            </div>
          )}
        </>
      )}
      <div className="footer">
        <button className="btn-create" onClick={onOpenCreateForm}>
          + Add Client Configuration
        </button>
      </div>
    </div>
  );
}

function extraParamsSummary(params: Readonly<Record<string, string>>): string {
  return sortedEntries(params)
    .map(([key, value]) => `${key}=${value}`)
    .join(", ");
}

interface ConfigCardProps {
  config: ParsedClientConfig;
  ui: ClientConfigListUi;
  onEdit: () => void;
}

function ConfigCard({ config, ui, onEdit }: ConfigCardProps) {
  const { api, callbackUrl } = useAppState();
  const state = ui.authState(config.id);
  const resultsExpanded = ui.isExpanded("results", config.id);
  const metadataExpanded = ui.isExpanded("metadata", config.id);
  const isAuthCode = config.grantType === "authorization_code";
  const extraKeys = sortedEntries(config.extraParams).map(([key]) => key);
  const resourceState = ui.resourceState(config.id);
  const resourceExpanded = ui.isExpanded("resource", config.id);
  const introspectState = ui.introspectState(config.id);
  const introspectExpanded = ui.isExpanded("introspect", config.id);
  const probeState = ui.probeState(config.id);
  const probeExpanded = ui.isExpanded("probe", config.id);
  const hasResource = config.resourceUrl !== "";
  const hasMcp = config.mcpUrl !== "";
  const tokenResource = tokenResourceUrl(config);
  const style = credentialStyle(config.registrationMode, config.tokenAuthMethod);
  const isCimd = config.registrationMode === "cimd";
  const verifyState = ui.verifyState(config.id);
  const verifyExpanded = ui.isExpanded("verify", config.id);
  const documentExpanded = ui.isExpanded("document", config.id);
  const accessToken = ui.accessToken(config.id);
  const tokenVerifyState = ui.tokenVerifyState(config.id);
  const tokenVerifyExpanded = ui.isExpanded("verifyToken", config.id);
  const toolRun = ui.toolRun(config.id);
  const previousTokenResponse = ui.previousTokenResponse(config.id);
  const previousTokenExpanded = ui.isExpanded("lastToken", config.id);

  async function deleteConfig() {
    if (await confirmDelete(deleteClientConfigMessage(config))) {
      await api.deleteClientConfig(config.id);
    }
  }

  function paramNames(standard: readonly string[]) {
    return sectionParams(standard, tokenResource, extraKeys);
  }

  function section(
    title: string,
    help: string,
    expandable: ExpandableSection,
    field: DisabledParamsField,
    params: readonly string[],
  ) {
    return (
      <ToggleSection
        title={title}
        help={help}
        expanded={ui.isExpanded(expandable, config.id)}
        params={params}
        disabledParams={config[field]}
        onToggleSection={() => ui.toggleSection(expandable, config.id)}
        onToggleParam={(paramName) => ui.toggleParam(field, config.id, paramName)}
      />
    );
  }

  if (!ui.isCardExpanded(config.id)) {
    return (
      <div className="server-card collapsed">
        <div className="server-card-header">
          <CardToggle
            expanded={false}
            name={config.name}
            meta=""
            running={state.kind === "loading"}
            onToggle={() => ui.toggleCard(config.id)}
          />
        </div>
      </div>
    );
  }

  return (
    <div className="server-card">
      <div className="server-card-header">
        <CardToggle expanded name={config.name} meta={config.grantType} onToggle={() => ui.toggleCard(config.id)} />
        <div className="server-card-right">
          <AuthorizeButtons
            state={state}
            hasRefreshToken={config.refreshToken !== ""}
            onAuthorize={() => void ui.authorize(config.id)}
            onRefreshToken={() => void ui.refreshToken(config.id)}
            onCancel={() => ui.cancelAuthorize(config.id)}
          />
          {hasResource && accessToken !== null && (
            <span>
              <button
                className="btn-server-control btn-authorize"
                disabled={resourceState.kind === "loading"}
                onClick={() => void ui.callResource(config.id, accessToken)}
              >
                {resourceState.kind === "loading" ? "Calling..." : "Call Resource"}
              </button>
              <HelpTip text={helpText("clientConfig.callResource")} />
            </span>
          )}
          {config.introspectionUrl !== "" && accessToken !== null && (
            <span>
              <button
                className="btn-server-control btn-authorize"
                disabled={introspectState.kind === "loading"}
                onClick={() => void ui.introspect(config.id, accessToken)}
              >
                {introspectState.kind === "loading" ? "Introspecting..." : "Introspect"}
              </button>
              <HelpTip text={helpText("clientConfig.introspect")} />
            </span>
          )}
          {hasMcp && accessToken !== null && (
            <span>
              <button
                className="btn-server-control btn-authorize"
                disabled={probeState.kind === "loading"}
                onClick={() => void ui.probeMcp(config.id, accessToken)}
              >
                {probeState.kind === "loading" ? "Probing..." : "MCP Probe"}
              </button>
              <HelpTip text={helpText("clientConfig.probeMcp")} />
            </span>
          )}
          {accessToken !== null && (
            <span>
              <button
                className="btn-server-control btn-authorize"
                disabled={tokenVerifyState.kind === "loading"}
                onClick={() => void ui.verifyToken(config.id)}
              >
                {tokenVerifyState.kind === "loading" ? "Verifying..." : "Verify Token"}
              </button>
              <HelpTip text={helpText("clientConfig.verifyToken")} />
            </span>
          )}
          <button className="btn-import" onClick={onEdit}>
            Edit
          </button>
          <button className="btn-delete" onClick={() => void deleteConfig()}>
            {"\u{1F5D1}"}
          </button>
        </div>
      </div>
      {toolRun !== null && (
        <div className="tool-run-note" role="status">
          {toolRunText(toolRun)}
        </div>
      )}
      <div className="server-card-details">
        {hasResource && <Detail label="Resource" value={config.resourceUrl} help="clientConfig.resourceUrl" />}
        {hasMcp && <Detail label="MCP" value={config.mcpUrl} help="clientConfig.mcpUrl" />}
        {hasResource && hasMcp && <Detail label="Tokens For" value={tokenResource} help="clientConfig.tokenForMcp" />}
        <Detail label="Issuer" value={config.issuerUrl} help="clientConfig.issuerUrl" />
        <Detail label="Authorization" value={config.authorizationUrl} help="clientConfig.authorizationUrl" />
        <Detail label="Token" value={config.tokenUrl} help="clientConfig.tokenUrl" />
        <Detail label="Client ID" value={config.clientId} help="clientConfig.clientId" />
        <Detail label="Registration" value={config.registrationMode} help="clientConfig.registrationMode" />
        {sendsClientSecret(style) && <Detail label="Secret" value={config.clientSecret} help="clientConfig.clientSecret" />}
        {(config.registrationMode === "dcr" || config.tokenAuthMethod !== "none") && (
          <Detail label="Auth Method" value={config.tokenAuthMethod} help="clientConfig.tokenAuthMethod" />
        )}
        {usesAssertion(style) && (
          <Detail label="Assertion aud" value={config.assertionAudience === "issuer" ? "issuer URL" : "endpoint URL"} help="clientConfig.assertionAudience" />
        )}
        {config.signingAlg !== "" && <Detail label="Signing Alg" value={config.signingAlg} help="clientConfig.signingAlg" />}
        {isAuthCode && callbackUrl !== "" && (
          <Detail label="Callback URL" value={callbackUrl} help="clientConfig.callbackUrl" />
        )}
        {config.scopes !== "" && <Detail label="Scopes" value={config.scopes} help="clientConfig.scopes" />}
        {extraKeys.length > 0 && (
          <Detail label="Extra Params" value={extraParamsSummary(config.extraParams)} help="clientConfig.extraParams" />
        )}
        {config.scopesSupported !== "" && (
          <Detail label="Scopes Supported" value={config.scopesSupported} help="clientConfig.scopesSupported" />
        )}
      </div>
      {(style === "keyJwt" || config.assertionKeyAlg !== "") && <ClientKeySection config={config} />}
      {isAuthCode ? (
        <div>
          {section("Authorize Parameters", helpText("paramSection.authorize"), "params", "disabledParams", paramNames(AUTHORIZE_PARAMS))}
          {section("Token Parameters", helpText("paramSection.token"), "tokenParams", "disabledTokenParams", paramNames(tokenParamNames(style)))}
        </div>
      ) : (
        section("Send Parameters", helpText("paramSection.send"), "params", "disabledParams", paramNames(sendParamNames(style)))
      )}
      {config.refreshToken !== "" &&
        section("Refresh Token Parameters", helpText("paramSection.refresh"), "refreshParams", "disabledRefreshParams", sectionParams(refreshParamNames(style), tokenResource, []))}
      {isCimd && (
        <>
          <div className="param-toggles">
            <span className="label-with-help">
              <span className="expandable-toggle" onClick={() => ui.toggleSection("document", config.id)}>
                {`${chevron(documentExpanded)} Client Metadata Document`}
              </span>
              <HelpTip text={helpText("clientConfig.clientMetadataDocument")} />
            </span>
            {documentExpanded && callbackUrl !== "" && (
              <div className="metadata-section-content">
                <ClientMetadataDocumentView
                  subject={{
                    clientId: config.clientId,
                    name: config.name,
                    redirectUri: callbackUrl,
                    scopes: config.scopes,
                    signingAlg: config.signingAlg,
                    jwks: style === "keyJwt" ? config.assertionJwks : "",
                  }}
                />
              </div>
            )}
          </div>
          <div className="param-toggles">
            <span className="label-with-help">
              <span className="expandable-toggle" onClick={() => ui.toggleSection("verify", config.id)}>
                {`${chevron(verifyExpanded)} Verify Document`}
              </span>
              <HelpTip text={helpText("clientConfig.verifyDocument")} />
            </span>
            {verifyExpanded && (
              <div className="metadata-section-content">
                <button
                  className="btn-server-control btn-authorize"
                  disabled={verifyState.kind === "loading"}
                  onClick={() => void ui.verifyDocument(config.id)}
                >
                  Verify Document
                </button>
                <VerifyStateView state={verifyState} />
              </div>
            )}
          </div>
        </>
      )}
      <div className="param-toggles">
        <span className="label-with-help">
          <span className="expandable-toggle" onClick={() => ui.toggleSection("metadata", config.id)}>
            {`${chevron(metadataExpanded)} Authorization Server Metadata`}
          </span>
          <HelpTip text={helpText("clientConfig.metadata")} />
        </span>
        {metadataExpanded && (
          <div className="metadata-section-content">
            <button
              className="btn-server-control btn-authorize"
              onClick={() => void ui.fetchMetadata(config.id, metadataSourceFor(config, null))}
            >
              Refresh Metadata
            </button>
            <MetadataStateView state={ui.metadataState(config.id)} />
          </div>
        )}
      </div>
      {state.kind !== "idle" && (
        <div className="results-section">
          <span className="expandable-toggle" onClick={() => ui.toggleSection("results", config.id)}>
            {`${chevron(resultsExpanded)} Results`}
          </span>
          {resultsExpanded && <AuthResponseView state={state} />}
        </div>
      )}
      {previousTokenResponse !== null && (
        <div className="results-section">
          <span className="expandable-toggle" onClick={() => ui.toggleSection("lastToken", config.id)}>
            {`${chevron(previousTokenExpanded)} Last Token Response`}
          </span>
          {previousTokenExpanded && <AuthResponseView state={{ kind: "done", response: previousTokenResponse }} />}
        </div>
      )}
      {resourceState.kind !== "idle" && (
        <div className="results-section">
          <span className="label-with-help">
            <span className="expandable-toggle" onClick={() => ui.toggleSection("resource", config.id)}>
              {`${chevron(resourceExpanded)} Resource Response`}
            </span>
            <HelpTip text={helpText("clientConfig.resourceResponse")} />
          </span>
          {resourceExpanded && <AuthResponseView state={resourceState} loadingLabel="Calling resource..." />}
        </div>
      )}
      {introspectState.kind !== "idle" && (
        <div className="results-section">
          <span className="label-with-help">
            <span className="expandable-toggle" onClick={() => ui.toggleSection("introspect", config.id)}>
              {`${chevron(introspectExpanded)} Introspection Response`}
            </span>
            <HelpTip text={helpText("clientConfig.introspectionResponse")} />
          </span>
          {introspectExpanded && <AuthResponseView state={introspectState} loadingLabel="Introspecting token..." />}
        </div>
      )}
      {probeState.kind !== "idle" && (
        <div className="results-section">
          <span className="label-with-help">
            <span className="expandable-toggle" onClick={() => ui.toggleSection("probe", config.id)}>
              {`${chevron(probeExpanded)} MCP Probe`}
            </span>
            <HelpTip text={helpText("clientConfig.probeResult")} />
          </span>
          {probeExpanded && <ProbeStateView state={probeState} />}
        </div>
      )}
      {tokenVerifyState.kind !== "idle" && (
        <div className="results-section">
          <span className="label-with-help">
            <span className="expandable-toggle" onClick={() => ui.toggleSection("verifyToken", config.id)}>
              {`${chevron(tokenVerifyExpanded)} Token Verification`}
            </span>
            <HelpTip text={helpText("clientConfig.verifyToken")} />
          </span>
          {tokenVerifyExpanded && <TokenVerifyStateView state={tokenVerifyState} />}
        </div>
      )}
    </div>
  );
}

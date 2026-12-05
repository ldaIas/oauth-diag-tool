// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useRef, useState } from "react";
import type { AssertionAudience, RegistrationMode } from "../bindings";
import type { AuthState } from "../hooks/useClientConfigListUi";
import {
  applyRegistration,
  canRegister,
  cimdClientId,
  formCredentialStyle,
  signingAlgOptions,
  toggleServeLocally,
  withRegistrationMode,
  type ClientConfigFormModel,
} from "../lib/clientConfigForm";
import { clientIdUrlWarnings, localClientMetadataUrl } from "../lib/clientMetadataDocument";
import {
  advertisedMethods,
  interpretRegistration,
  methodLabel,
  methodOptions,
  registrationWarnings,
  sendsClientSecret,
  usesAssertion,
} from "../lib/registration";
import { helpText } from "../lib/help";
import { useAppState } from "../state";
import { AuthResponseView } from "./AuthResults";
import { ClientMetadataDocumentView } from "./ClientMetadataDocumentView";
import { HelpTip } from "./HelpTip";
import { FieldLabel, FormInput } from "./shared";

const MODE_LABELS: Readonly<Record<RegistrationMode, string>> = {
  preregistered: "Pre-registered",
  cimd: "Client ID Metadata Document",
  dcr: "Dynamic Client Registration",
};

const AUDIENCE_LABELS: Readonly<Record<AssertionAudience, string>> = {
  endpoint: "The endpoint URL (token or introspection)",
  issuer: "The issuer URL",
};

const MODES = Object.keys(MODE_LABELS) as RegistrationMode[];
const AUDIENCES = Object.keys(AUDIENCE_LABELS) as AssertionAudience[];

interface RegistrationFieldsProps {
  model: ClientConfigFormModel;
  clientIdError: string | undefined;
  onChange: (model: ClientConfigFormModel) => void;
}

/** Registration mode, client ID, and client secret, with the controls each mode needs. */
export function RegistrationFields({ model, clientIdError, onChange }: RegistrationFieldsProps) {
  const { api, callbackUrl } = useAppState();
  const [registerState, setRegisterState] = useState<AuthState>({ kind: "idle" });
  // A registration finishes after the user may have kept typing; it must merge into the latest form.
  const latest = useRef(model);
  latest.current = model;

  const style = formCredentialStyle(model);
  const support = model.registration;
  const advertised = support === null ? [] : advertisedMethods(support);
  const warnings = registrationWarnings(model.registrationMode, model.tokenAuthMethod, support);
  const localUrl = model.editingId === null ? null : localClientMetadataUrl(callbackUrl, model.editingId);
  const documentClientId = cimdClientId(model, localUrl);
  const clientIdWarnings = clientIdUrlWarnings(documentClientId);
  const algOptions = signingAlgOptions(model);

  async function register() {
    if (support === null) {
      return;
    }
    setRegisterState({ kind: "loading" });
    const outcome = await api.registerClient(
      support.registrationEndpoint,
      model.name,
      model.scopes,
      model.tokenAuthMethod,
      model.signingAlg,
      model.assertionJwks,
    );
    if (outcome.kind === "failure") {
      setRegisterState({ kind: "error", error: outcome.error });
      return;
    }
    setRegisterState({ kind: "done", response: outcome.response });
    const result = interpretRegistration(outcome.response);
    if (result.kind === "registered") {
      onChange(applyRegistration(latest.current, result));
    }
  }

  return (
    <>
      <div className="form-field">
        <FieldLabel className="form-label" label="Registration" help="clientConfig.registrationMode" />
        <select
          className="form-input form-select"
          value={model.registrationMode}
          onChange={(e) => onChange(withRegistrationMode(model, MODES.find((mode) => mode === e.target.value) ?? "preregistered", localUrl))}
        >
          {MODES.map((mode) => (
            <option key={mode} value={mode}>
              {MODE_LABELS[mode]}
            </option>
          ))}
        </select>
        {model.registrationMode !== "preregistered" &&
          (support === null ? (
            <span className="registration-note">Pull metadata to see which registration methods the server advertises.</span>
          ) : (
            <span className="registration-note label-with-help">
              {`Server advertises: ${advertised.length === 0 ? "no registration methods" : advertised.join(", ")}`}
              <HelpTip text={helpText("clientConfig.registrationSupport")} />
            </span>
          ))}
        {warnings.map((warning) => (
          <span className="registration-warning" key={warning}>
            {warning}
          </span>
        ))}
      </div>
      <div className="form-field">
        <FieldLabel className="form-label" label="Token Endpoint Auth Method" help="clientConfig.tokenAuthMethod" />
        <select
          className="form-input form-select"
          value={model.tokenAuthMethod}
          onChange={(e) =>
            onChange({ ...model, tokenAuthMethod: methodOptions(model.registrationMode).find((method) => method === e.target.value) ?? "none" })
          }
        >
          {methodOptions(model.registrationMode).map((method) => (
            <option key={method} value={method}>
              {methodLabel(model.registrationMode, method)}
            </option>
          ))}
        </select>
        {style === "keyJwt" && model.assertionJwks === "" && (
          <span className="registration-note">
            {model.editingId === null
              ? "Save the configuration, then generate or import its private key on its card."
              : "This configuration has no private key yet: generate or import one on its card."}
          </span>
        )}
      </div>
      {usesAssertion(style) && (
        <div className="form-field">
          <FieldLabel className="form-label" label="Assertion Audience (aud)" help="clientConfig.assertionAudience" />
          <select
            className="form-input form-select"
            value={model.assertionAudience}
            onChange={(e) => onChange({ ...model, assertionAudience: AUDIENCES.find((aud) => aud === e.target.value) ?? "endpoint" })}
          >
            {AUDIENCES.map((aud) => (
              <option key={aud} value={aud}>
                {AUDIENCE_LABELS[aud]}
              </option>
            ))}
          </select>
        </div>
      )}
      {model.registrationMode !== "preregistered" && (
        <div className="form-field">
          <FieldLabel className="form-label" label="ID Token Signing Alg" help="clientConfig.signingAlg" />
          <select
            className="form-input form-select"
            value={model.signingAlg}
            onChange={(e) => onChange({ ...model, signingAlg: e.target.value })}
          >
            <option value="">Server default</option>
            {algOptions.map((alg) => (
              <option key={alg} value={alg}>
                {alg}
              </option>
            ))}
          </select>
          {model.signingAlgsSupported === "" && (
            <span className="registration-note">Pull metadata from an OpenID Provider to choose from the algorithms it signs with.</span>
          )}
        </div>
      )}
      {model.registrationMode === "cimd" && (
        <>
          <div className="form-field form-field-checkbox">
            <label className="param-toggle">
              <input type="checkbox" checked={model.serveClientMetadata} onChange={() => onChange(toggleServeLocally(model, localUrl))} />
              <span className="param-toggle-name">Serve document locally</span>
              <HelpTip text={helpText("clientConfig.serveClientMetadata")} />
            </label>
          </div>
          {model.serveClientMetadata ? (
            <div className="form-field">
              <FieldLabel className="form-label" label="Client ID (metadata document URL)" help="clientConfig.clientIdUrl" />
              <input
                className="form-input form-input-readonly"
                type="text"
                value={localUrl ?? ""}
                placeholder="Filled in when you save"
                disabled
              />
            </div>
          ) : (
            <FormInput
              label="Client ID (metadata document URL)"
              value={model.clientId}
              placeholder="https://client.example.com/oauth/metadata.json"
              help="clientConfig.clientIdUrl"
              error={clientIdError}
              onChange={(clientId) => onChange({ ...model, clientId })}
            />
          )}
          {clientIdWarnings.length > 0 && (
            <div className="form-field">
              {clientIdWarnings.map((warning) => (
                <span className="registration-warning" key={warning}>
                  {warning}
                </span>
              ))}
            </div>
          )}
          {documentClientId.trim() !== "" && callbackUrl !== "" && (
            <ClientMetadataDocumentView
              subject={{
                clientId: documentClientId,
                name: model.name,
                redirectUri: callbackUrl,
                scopes: model.scopes,
                signingAlg: model.signingAlg,
                jwks: style === "keyJwt" ? model.assertionJwks : "",
              }}
            />
          )}
        </>
      )}
      {model.registrationMode === "dcr" && (
        <>
          <div className="form-field form-field-checkbox">
            <button
              type="button"
              className="btn-import"
              disabled={registerState.kind === "loading" || !canRegister(model)}
              title={canRegister(model) ? undefined : "Needs a name and a registration endpoint from pulled metadata"}
              onClick={() => void register()}
            >
              {registerState.kind === "loading" ? "Registering..." : "Register"}
            </button>
            <HelpTip text={helpText("clientConfig.registerClient")} />
          </div>
          {registerState.kind === "done" && <RegistrationSummary state={registerState} />}
          {registerState.kind !== "idle" && (
            <div className="form-field">
              <FieldLabel className="form-label" label="Registration Response" help="clientConfig.registrationResponse" />
              <AuthResponseView state={registerState} loadingLabel="Registering..." />
            </div>
          )}
        </>
      )}
      {model.registrationMode !== "cimd" && (
        <FormInput
          label="Client ID"
          value={model.clientId}
          placeholder="client-id"
          help="clientConfig.clientId"
          error={clientIdError}
          onChange={(clientId) => onChange({ ...model, clientId })}
        />
      )}
      {sendsClientSecret(style) ? (
        <FormInput
          label="Client Secret"
          value={model.clientSecret}
          placeholder="client-secret"
          help="clientConfig.clientSecret"
          onChange={(clientSecret) => onChange({ ...model, clientSecret })}
        />
      ) : (
        <div className="form-field">
          <FieldLabel className="form-label" label="Client Secret" help="clientConfig.clientSecret" />
          <input
            className="form-input form-input-readonly"
            type="text"
            value=""
            placeholder={style === "keyJwt" ? "Signs with its private key: no secret is sent" : "Public client: no secret is sent"}
            disabled
          />
        </div>
      )}
    </>
  );
}

function RegistrationSummary({ state }: { state: Extract<AuthState, { kind: "done" }> }) {
  const result = interpretRegistration(state.response);
  switch (result.kind) {
    case "registered":
      return (
        <span className="registration-note">
          {result.clientSecret === ""
            ? "Registered. The client ID was filled in above; save the configuration to keep it."
            : "Registered. The client ID and secret were filled in above; save the configuration to keep them."}
        </span>
      );
    case "rejected":
      return <span className="registration-warning">{`Registration was not accepted: ${result.message}`}</span>;
    default: {
      const exhaustive: never = result;
      return exhaustive;
    }
  }
}

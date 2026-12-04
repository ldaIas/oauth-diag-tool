// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useRef, useState } from "react";
import {
  events,
  type AuthResponse,
  type CheckResult,
  type ControlMcpNotice,
  type DiscoveryStep,
  type ProbeReport,
  type RunKind,
  type ServerMetadataResponse,
  type ToolRunOutcome,
} from "../bindings";
import { findAccessToken, findIdToken } from "../lib/accessToken";
import { extractRefreshToken, toAuthOutcome, type AuthOutcome } from "../lib/authResult";
import { mergeMetadata, type MetadataSource } from "../lib/clientConfigForm";
import { toggleDisabled, toggleMember, withMember } from "../lib/collections";
import type { ParsedClientConfig } from "../lib/types";
import { countOf } from "../lib/toolChanges";
import { recordToolRun, toolLoadingLabel, type ToolRun, type ToolRuns } from "../lib/toolRuns";
import { listenTo, useAppState } from "../state";

export type AuthState =
  | { kind: "idle" }
  /** `label` replaces the view's default loading text. */
  | { kind: "loading"; label?: string }
  | { kind: "done"; response: AuthResponse }
  | { kind: "error"; error: string };

/** A resource call has the same lifecycle and response shape as a token request. */
export type ResourceState = AuthState;

export type ProbeState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "done"; report: ProbeReport }
  | { kind: "error"; error: string };

export type MetadataState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "done"; metadata: ServerMetadataResponse }
  | { kind: "error"; error: string; trace: DiscoveryStep[] };

/** Verifying a client metadata document ends in a list of check results rather than a response. */
export type VerifyState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "done"; checks: CheckResult[] }
  | { kind: "error"; error: string };

/** The checks of each token in the newest token response. */
export type TokenVerifyState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "done"; tokens: { label: string; checks: CheckResult[] }[] }
  | { kind: "error"; error: string };

export type ExpandableSection =
  | "results"
  | "resource"
  | "introspect"
  | "probe"
  | "params"
  | "tokenParams"
  | "refreshParams"
  | "metadata"
  | "verify"
  | "verifyToken"
  | "document"
  | "lastToken";

export type DisabledParamsField = "disabledParams" | "disabledTokenParams" | "disabledRefreshParams";

const IDLE = { kind: "idle" } as const;
const WAITING_FOR_BROWSER = "Waiting for the browser. If it shows an error instead of a sign-in or consent page, read it there, then Cancel here.";

function outcomeToState(outcome: AuthOutcome): AuthState {
  return outcome.kind === "failure" ? { kind: "error", error: outcome.error } : { kind: "done", response: outcome.response };
}

/** For a run that ended without an answer. */
function endedState(outcome: ToolRunOutcome): { kind: "idle" } | { kind: "error"; error: string } {
  return outcome.kind === "failed" ? { kind: "error", error: outcome.error } : IDLE;
}

interface IssuedToken {
  response: AuthResponse;
  /** How often AI tools had cleared the config's tokens when it arrived. */
  clearings: number;
}

export interface ClientConfigListUi {
  search: string;
  setSearch(search: string): void;
  /** Cards show only their name until expanded. */
  isCardExpanded(configId: number): boolean;
  toggleCard(configId: number): void;
  authState(configId: number): AuthState;
  /** The newest access token issued to this config; a later failed request does not remove it. */
  accessToken(configId: number): string | null;
  /** The response that issued that token, when the current result is something else. */
  previousTokenResponse(configId: number): AuthResponse | null;
  metadataState(configId: number): MetadataState;
  resourceState(configId: number): ResourceState;
  introspectState(configId: number): ResourceState;
  probeState(configId: number): ProbeState;
  verifyState(configId: number): VerifyState;
  tokenVerifyState(configId: number): TokenVerifyState;
  /** The newest login or test an AI tool ran with this config. */
  toolRun(configId: number): ToolRun | null;
  isExpanded(section: ExpandableSection, configId: number): boolean;
  toggleSection(section: ExpandableSection, configId: number): void;
  /** Persists the config immediately, like every other per-config toggle. */
  toggleParam(field: DisabledParamsField, configId: number, paramName: string): void;
  authorize(configId: number): Promise<void>;
  refreshToken(configId: number): Promise<void>;
  cancelAuthorize(configId: number): void;
  fetchMetadata(configId: number, source: MetadataSource): Promise<void>;
  callResource(configId: number, accessToken: string): Promise<void>;
  /** Asks the config's introspection endpoint about the access token. */
  introspect(configId: number, accessToken: string): Promise<void>;
  probeMcp(configId: number, accessToken: string): Promise<void>;
  verifyDocument(configId: number): Promise<void>;
  /** Verifies the access token and, when the response has one, the ID token against the issuer's JWKS. */
  verifyToken(configId: number): Promise<void>;
}

const NO_EXPANDED: Record<ExpandableSection, ReadonlySet<number>> = {
  results: new Set(),
  resource: new Set(),
  introspect: new Set(),
  probe: new Set(),
  params: new Set(),
  tokenParams: new Set(),
  refreshParams: new Set(),
  metadata: new Set(),
  verify: new Set(),
  verifyToken: new Set(),
  document: new Set(),
  lastToken: new Set(),
};

/**
 * Client-config-list UI state. Called from App rather than ClientConfigList so
 * in-flight auth and metadata results still land while the form replaces the list.
 */
export function useClientConfigListUi(): ClientConfigListUi {
  const { api, clientConfigs, toolChanges, patchClientConfig, showError } = useAppState();
  // Async results need the newest counts.
  const latestToolChanges = useRef(toolChanges);
  useEffect(() => {
    latestToolChanges.current = toolChanges;
  });
  const [authStates, setAuthStates] = useState<Readonly<Record<number, AuthState>>>({});
  const [tokenResponses, setTokenResponses] = useState<Readonly<Record<number, IssuedToken>>>({});
  const [metadataStates, setMetadataStates] = useState<Readonly<Record<number, MetadataState>>>({});
  const [resourceStates, setResourceStates] = useState<Readonly<Record<number, ResourceState>>>({});
  const [introspectStates, setIntrospectStates] = useState<Readonly<Record<number, ResourceState>>>({});
  const [probeStates, setProbeStates] = useState<Readonly<Record<number, ProbeState>>>({});
  const [verifyStates, setVerifyStates] = useState<Readonly<Record<number, VerifyState>>>({});
  const [tokenVerifyStates, setTokenVerifyStates] = useState<Readonly<Record<number, TokenVerifyState>>>({});
  const [expanded, setExpanded] = useState(NO_EXPANDED);
  const [toolRuns, setToolRuns] = useState<ToolRuns>({});
  const [search, setSearch] = useState("");
  const [expandedCards, setExpandedCards] = useState<ReadonlySet<number>>(new Set());

  /** The response with the newest token, unless an AI tool cleared the config's tokens since. */
  function currentToken(configId: number): AuthResponse | undefined {
    const issued = tokenResponses[configId];
    return issued?.clearings === countOf(toolChanges.clearedTokens, configId) ? issued.response : undefined;
  }

  function setAuthState(configId: number, state: AuthState) {
    setAuthStates((prev) => ({ ...prev, [configId]: state }));
  }

  function setMetadataState(configId: number, state: MetadataState) {
    setMetadataStates((prev) => ({ ...prev, [configId]: state }));
  }

  function setResourceState(configId: number, state: ResourceState) {
    setResourceStates((prev) => ({ ...prev, [configId]: state }));
  }

  function setIntrospectState(configId: number, state: ResourceState) {
    setIntrospectStates((prev) => ({ ...prev, [configId]: state }));
  }

  function setProbeState(configId: number, state: ProbeState) {
    setProbeStates((prev) => ({ ...prev, [configId]: state }));
  }

  function setVerifyState(configId: number, state: VerifyState) {
    setVerifyStates((prev) => ({ ...prev, [configId]: state }));
  }

  function setTokenVerifyState(configId: number, state: TokenVerifyState) {
    setTokenVerifyStates((prev) => ({ ...prev, [configId]: state }));
  }

  function expand(section: ExpandableSection, configId: number) {
    setExpanded((prev) => ({ ...prev, [section]: withMember(prev[section], configId) }));
  }

  function updateConfigAndSave(configId: number, update: (config: ParsedClientConfig) => ParsedClientConfig) {
    const updated = patchClientConfig(configId, update);
    if (updated !== undefined) {
      void api.saveClientConfig(configId, updated);
    }
  }

  function applyAuthOutcome(configId: number, outcome: AuthOutcome) {
    expand("results", configId);
    setAuthState(configId, outcomeToState(outcome));
    if (outcome.kind === "failure") {
      return;
    }
    if (findAccessToken(outcome.response.body) !== null) {
      const clearings = countOf(latestToolChanges.current.clearedTokens, configId);
      setTokenResponses((prev) => ({ ...prev, [configId]: { response: outcome.response, clearings } }));
      // These results describe the previous token.
      setResourceState(configId, IDLE);
      setIntrospectState(configId, IDLE);
      setProbeState(configId, IDLE);
      setTokenVerifyState(configId, IDLE);
    }
    // The backend persists the token itself; this only keeps the Refresh Token button in sync without a reload.
    const refreshToken = extractRefreshToken(outcome.response.body);
    if (refreshToken !== null) {
      patchClientConfig(configId, (config) => ({ ...config, refreshToken }));
    }
  }

  async function runAuth(configId: number, call: (id: number) => Promise<AuthOutcome>, loading: AuthState = { kind: "loading" }) {
    setAuthState(configId, loading);
    expand("results", configId);
    applyAuthOutcome(configId, await call(configId));
  }

  function showToolRunStart(configId: number, kind: RunKind, opensBrowser: boolean) {
    switch (kind) {
      case "login":
      case "refresh":
        setAuthState(configId, { kind: "loading", label: toolLoadingLabel(kind, opensBrowser) });
        expand("results", configId);
        break;
      case "callResource":
        setResourceState(configId, { kind: "loading" });
        expand("resource", configId);
        break;
      case "introspect":
        setIntrospectState(configId, { kind: "loading" });
        expand("introspect", configId);
        break;
      case "probeMcp":
        setProbeState(configId, { kind: "loading" });
        expand("probe", configId);
        break;
      case "verifyDocument":
        setVerifyState(configId, { kind: "loading" });
        expand("verify", configId);
        break;
      case "verifyToken":
        setTokenVerifyState(configId, { kind: "loading" });
        expand("verifyToken", configId);
        break;
      case "discover":
        break;
      default: {
        const exhaustive: never = kind;
        return exhaustive;
      }
    }
    if (opensBrowser) {
      // The Cancel button is on the open card.
      setExpandedCards((prev) => withMember(prev, configId));
    }
  }

  function showToolRunEnd(configId: number, kind: RunKind, outcome: ToolRunOutcome) {
    switch (kind) {
      case "login":
      case "refresh":
        if (outcome.kind === "response") {
          applyAuthOutcome(configId, toAuthOutcome({ status: "ok", data: outcome.response }));
        } else {
          applyAuthOutcome(configId, { kind: "failure", error: outcome.kind === "failed" ? outcome.error : "Authorization cancelled" });
        }
        break;
      case "callResource":
        setResourceState(configId, outcome.kind === "response" ? outcomeToState(toAuthOutcome({ status: "ok", data: outcome.response })) : endedState(outcome));
        break;
      case "introspect":
        setIntrospectState(configId, outcome.kind === "response" ? outcomeToState(toAuthOutcome({ status: "ok", data: outcome.response })) : endedState(outcome));
        break;
      case "probeMcp":
        setProbeState(configId, outcome.kind === "probe" ? { kind: "done", report: outcome.report } : endedState(outcome));
        break;
      case "verifyDocument":
        setVerifyState(configId, outcome.kind === "checks" ? { kind: "done", checks: outcome.checks } : endedState(outcome));
        break;
      case "verifyToken":
        // AI tools check only the access token.
        setTokenVerifyState(
          configId,
          outcome.kind === "checks" ? { kind: "done", tokens: [{ label: "Access token", checks: outcome.checks }] } : endedState(outcome),
        );
        break;
      case "discover":
        break;
      default: {
        const exhaustive: never = kind;
        return exhaustive;
      }
    }
    void api.loadClientConfigs();
  }

  function showToolRun(notice: ControlMcpNotice) {
    setToolRuns((prev) => recordToolRun(prev, notice));
    if (notice.kind === "runStarted") {
      showToolRunStart(notice.configId, notice.runKind, notice.opensBrowser);
    } else if (notice.kind === "runFinished") {
      showToolRunEnd(notice.configId, notice.runKind, notice.outcome);
    }
  }

  const latestShowToolRun = useRef(showToolRun);
  useEffect(() => {
    latestShowToolRun.current = showToolRun;
  });
  useEffect(() => listenTo("control-mcp-notice", events.controlMcpNotice, (notice) => latestShowToolRun.current(notice), showError), [showError]);

  return {
    search,
    setSearch,
    isCardExpanded: (configId) => expandedCards.has(configId),
    toggleCard(configId) {
      setExpandedCards((prev) => toggleMember(prev, configId));
    },
    authState: (configId) => authStates[configId] ?? IDLE,
    accessToken(configId) {
      const response = currentToken(configId);
      return response === undefined ? null : findAccessToken(response.body);
    },
    previousTokenResponse(configId) {
      const response = currentToken(configId);
      const state = authStates[configId] ?? IDLE;
      const isCurrent = state.kind === "loading" || (state.kind === "done" && state.response === response);
      return response === undefined || isCurrent ? null : response;
    },
    metadataState: (configId) => metadataStates[configId] ?? IDLE,
    resourceState: (configId) => resourceStates[configId] ?? IDLE,
    introspectState: (configId) => introspectStates[configId] ?? IDLE,
    probeState: (configId) => probeStates[configId] ?? IDLE,
    verifyState: (configId) => verifyStates[configId] ?? IDLE,
    tokenVerifyState: (configId) => tokenVerifyStates[configId] ?? IDLE,
    toolRun: (configId) => toolRuns[configId] ?? null,
    isExpanded: (section, configId) => expanded[section].has(configId),
    toggleSection(section, configId) {
      setExpanded((prev) => ({ ...prev, [section]: toggleMember(prev[section], configId) }));
    },
    toggleParam(field, configId, paramName) {
      updateConfigAndSave(configId, (config) => ({ ...config, [field]: toggleDisabled(config[field], paramName) }));
    },
    authorize(configId) {
      const opensBrowser = clientConfigs.find((config) => config.id === configId)?.grantType === "authorization_code";
      return runAuth(configId, api.authorizeClient, opensBrowser ? { kind: "loading", label: WAITING_FOR_BROWSER } : { kind: "loading" });
    },
    refreshToken: (configId) => runAuth(configId, api.refreshToken),
    cancelAuthorize(configId) {
      // The pending authorize call then fails with a cancellation error, which replaces this idle state.
      setAuthState(configId, IDLE);
      void api.cancelAuthorization(configId);
    },
    async fetchMetadata(configId, source) {
      setMetadataState(configId, { kind: "loading" });
      expand("metadata", configId);
      const outcome = await api.fetchServerMetadata(source);
      if (outcome.kind === "failure") {
        setMetadataState(configId, { kind: "error", error: outcome.error, trace: outcome.trace });
        return;
      }
      const { metadata } = outcome;
      setMetadataState(configId, { kind: "done", metadata });
      updateConfigAndSave(configId, (config) => mergeMetadata(config, metadata));
    },
    async callResource(configId, accessToken) {
      setResourceState(configId, { kind: "loading" });
      expand("resource", configId);
      setResourceState(configId, outcomeToState(await api.callResource(configId, accessToken)));
    },
    async introspect(configId, accessToken) {
      setIntrospectState(configId, { kind: "loading" });
      expand("introspect", configId);
      setIntrospectState(configId, outcomeToState(await api.introspectToken(configId, accessToken)));
    },
    async probeMcp(configId, accessToken) {
      setProbeState(configId, { kind: "loading" });
      expand("probe", configId);
      const outcome = await api.probeMcp(configId, accessToken);
      setProbeState(configId, outcome.kind === "failure" ? { kind: "error", error: outcome.error } : { kind: "done", report: outcome.report });
    },
    async verifyDocument(configId) {
      setVerifyState(configId, { kind: "loading" });
      expand("verify", configId);
      const outcome = await api.verifyClientDocument(configId);
      setVerifyState(configId, outcome.kind === "failure" ? { kind: "error", error: outcome.error } : { kind: "done", checks: outcome.checks });
    },
    async verifyToken(configId) {
      const response = currentToken(configId);
      const accessToken = response === undefined ? null : findAccessToken(response.body);
      if (response === undefined || accessToken === null) {
        return;
      }
      const idToken = findIdToken(response.body);
      const tokens = [
        { label: "Access token", token: accessToken },
        ...(idToken === null ? [] : [{ label: "ID token", token: idToken }]),
      ];
      setTokenVerifyState(configId, { kind: "loading" });
      expand("verifyToken", configId);
      const results = [];
      for (const { label, token } of tokens) {
        const outcome = await api.verifyToken(configId, token);
        if (outcome.kind === "failure") {
          setTokenVerifyState(configId, { kind: "error", error: outcome.error });
          return;
        }
        results.push({ label, checks: outcome.checks });
      }
      setTokenVerifyState(configId, { kind: "done", tokens: results });
    },
  };
}

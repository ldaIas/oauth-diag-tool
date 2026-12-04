// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useRef, useState } from "react";
import { ApprovalDialog } from "./components/ApprovalDialog";
import { ClientConfigForm } from "./components/ClientConfigForm";
import { ClientConfigList } from "./components/ClientConfigList";
import { RequestLogPanel } from "./components/RequestLogPanel";
import { ServerForm } from "./components/ServerForm";
import { ServerList } from "./components/ServerList";
import { SettingsMenu } from "./components/SettingsMenu";
import { useClientConfigListUi } from "./hooks/useClientConfigListUi";
import { useServerListUi } from "./hooks/useServerListUi";
import type { DiscoveryStep } from "./bindings";
import type { MetadataOutcome } from "./lib/authResult";
import {
  initClientConfigForm,
  initFromEdit,
  applyMetadata,
  initFromImport,
  metadataSource,
  needsMetadataFetch,
  sameMetadataSource,
  toConfigInput,
  type MetadataSource,
  type ClientConfigFormModel,
} from "./lib/clientConfigForm";
import { initServerForm, type ServerFormModel } from "./lib/serverForm";
import { countOf } from "./lib/toolChanges";
import { AppStateProvider, useAppState } from "./state";

type LeftPage = { kind: "serverList" } | { kind: "serverCreateForm"; form: ServerFormModel };

type RightPage =
  | { kind: "clientConfigList" }
  | {
      kind: "clientConfigForm";
      form: ClientConfigFormModel;
      metadataError: string | null;
      /** Requests the last metadata fetch made, shown with its error or result. */
      discoveryTrace: readonly DiscoveryStep[];
      /** How often AI tools had changed the edited config when the form took its values. */
      toolChangesSeen: number;
    };

const SERVER_LIST: LeftPage = { kind: "serverList" };
const CLIENT_CONFIG_LIST: RightPage = { kind: "clientConfigList" };

function formPage(
  form: ClientConfigFormModel,
  toolChangesSeen: number,
  metadataError: string | null = null,
  discoveryTrace: readonly DiscoveryStep[] = [],
): RightPage {
  return { kind: "clientConfigForm", form, metadataError, discoveryTrace, toolChangesSeen };
}

interface PendingSubmit {
  form: ClientConfigFormModel;
  toolChangesSeen: number;
}

export function App() {
  return (
    <AppStateProvider>
      <Shell />
    </AppStateProvider>
  );
}

function Shell() {
  const { api, clientConfigs, toolChanges, lastError, dismissError } = useAppState();
  const serverListUi = useServerListUi();
  const clientConfigListUi = useClientConfigListUi();
  const [leftPage, setLeftPage] = useState<LeftPage>(SERVER_LIST);
  const [rightPage, setRightPage] = useState<RightPage>(CLIENT_CONFIG_LIST);
  const [leftCollapsed, setLeftCollapsed] = useState(false);
  const [rightCollapsed, setRightCollapsed] = useState(false);
  const [logOpen, setLogOpen] = useState(false);
  const logButton = useRef<HTMLButtonElement>(null);
  const [pullingMetadata, setPullingMetadata] = useState(false);
  // A form submitted with "Use Authorization Server Metadata" waits here until its metadata fetch resolves.
  const pendingFormSubmit = useRef<PendingSubmit | null>(null);
  // Async results compare against the newest counts.
  const latestToolChanges = useRef(toolChanges);
  useEffect(() => {
    latestToolChanges.current = toolChanges;
  });

  function submitServerForm(form: ServerFormModel) {
    setLeftPage(SERVER_LIST);
    void api.createServerConfig(form.name, form.authorizationUrl, form.tokenEndpoint);
  }

  function submitClientConfigForm(form: ClientConfigFormModel, toolChangesSeen: number) {
    setRightPage(CLIENT_CONFIG_LIST);
    if (needsMetadataFetch(form)) {
      pendingFormSubmit.current = { form, toolChangesSeen };
      void api.fetchServerMetadata(metadataSource(form)).then(completeFormSubmit);
    } else {
      void api.saveClientConfig(form.editingId, toConfigInput(form));
    }
  }

  function reloadForm(configId: number | null) {
    const config = clientConfigs.find((candidate) => candidate.id === configId);
    setRightPage(config === undefined ? CLIENT_CONFIG_LIST : formPage(initFromEdit(config), countOf(toolChanges.configs, config.id)));
  }

  function pullMetadata(source: MetadataSource) {
    setPullingMetadata(true);
    void api.fetchServerMetadata(source).then((outcome) => {
      setPullingMetadata(false);
      // Ignore the result if the form was closed or its metadata source changed while the fetch was in flight.
      setRightPage((page) => {
        if (page.kind !== "clientConfigForm" || !sameMetadataSource(metadataSource(page.form), source)) {
          return page;
        }
        return outcome.kind === "failure"
          ? formPage(page.form, page.toolChangesSeen, `Could not fetch authorization server metadata: ${outcome.error}`, outcome.trace)
          : formPage(applyMetadata(page.form, outcome.metadata), page.toolChangesSeen, null, outcome.metadata.trace);
      });
    });
  }

  function completeFormSubmit(outcome: MetadataOutcome) {
    const pending = pendingFormSubmit.current;
    if (pending === null) {
      return;
    }
    pendingFormSubmit.current = null;
    if (outcome.kind === "failure") {
      // Re-show the form so nothing typed is lost.
      const error = `Could not fetch authorization server metadata: ${outcome.error}`;
      setRightPage(formPage(pending.form, pending.toolChangesSeen, error, outcome.trace));
      return;
    }
    const form = applyMetadata(pending.form, outcome.metadata);
    // An AI tool changed the config during the fetch, so the form asks before replacing that.
    if (countOf(latestToolChanges.current.configs, form.editingId) !== pending.toolChangesSeen) {
      setRightPage(formPage(form, pending.toolChangesSeen, null, outcome.metadata.trace));
      return;
    }
    setRightPage(CLIENT_CONFIG_LIST);
    void api.saveClientConfig(form.editingId, toConfigInput(form));
  }

  function renderLeftPage() {
    switch (leftPage.kind) {
      case "serverList":
        return (
          <ServerList
            ui={serverListUi}
            onOpenCreateForm={(port) => setLeftPage({ kind: "serverCreateForm", form: initServerForm(port) })}
            onImportClient={(fields) => setRightPage(formPage(initFromImport(fields), 0))}
          />
        );
      case "serverCreateForm":
        return (
          <ServerForm
            model={leftPage.form}
            onChange={(form) => setLeftPage({ kind: "serverCreateForm", form })}
            onSubmit={submitServerForm}
            onCancel={() => setLeftPage(SERVER_LIST)}
          />
        );
      default: {
        const exhaustive: never = leftPage;
        return exhaustive;
      }
    }
  }

  function renderRightPage() {
    switch (rightPage.kind) {
      case "clientConfigList":
        return (
          <ClientConfigList
            ui={clientConfigListUi}
            onOpenCreateForm={() => setRightPage(formPage(initClientConfigForm(), 0))}
            onEditConfig={(config) => setRightPage(formPage(initFromEdit(config), countOf(toolChanges.configs, config.id)))}
          />
        );
      case "clientConfigForm":
        return (
          <ClientConfigForm
            model={rightPage.form}
            metadataError={rightPage.metadataError}
            discoveryTrace={rightPage.discoveryTrace}
            pullingMetadata={pullingMetadata}
            onPullMetadata={() => pullMetadata(metadataSource(rightPage.form))}
            changedByTool={countOf(toolChanges.configs, rightPage.form.editingId) !== rightPage.toolChangesSeen}
            onReload={() => reloadForm(rightPage.form.editingId)}
            onChange={(form) => setRightPage(formPage(form, rightPage.toolChangesSeen, rightPage.metadataError, rightPage.discoveryTrace))}
            onSubmit={(form) => submitClientConfigForm(form, rightPage.toolChangesSeen)}
            onCancel={() => setRightPage(CLIENT_CONFIG_LIST)}
          />
        );
      default: {
        const exhaustive: never = rightPage;
        return exhaustive;
      }
    }
  }

  return (
    <div className="shell">
      <ApprovalDialog />
      <div className="header">
        <span className="header-title">OAuth Diagnostic</span>
        <span className="header-subtitle">authorization server and client manager</span>
        <button type="button" className="header-button" ref={logButton} aria-expanded={logOpen} onClick={() => setLogOpen(!logOpen)}>
          Request log
        </button>
        <SettingsMenu />
      </div>
      {lastError !== null && (
        <div className="error-banner">
          <span className="error-banner-text">{lastError}</span>
          <span className="error-banner-dismiss" onClick={dismissError} title="Dismiss">
            ✕
          </span>
        </div>
      )}
      {logOpen && (
        <RequestLogPanel
          onClose={() => {
            setLogOpen(false);
            logButton.current?.focus();
          }}
        />
      )}
      {/* Stays mounted behind the log, so that forms and results survive. */}
      <div className="split-layout" hidden={logOpen}>
        {leftCollapsed ? (
          <div
            className="panel-collapsed panel-collapsed-left"
            onClick={() => setLeftCollapsed(false)}
            title="Expand OAuth Servers"
          >
            <span className="panel-collapsed-label">OAuth Server Configurations</span>
            <span className="panel-collapsed-arrow">›</span>
          </div>
        ) : (
          <div className={rightCollapsed ? "panel panel-expanded" : "panel"}>
            <div className="panel-title">
              OAuth Server Configurations
              <span className="panel-collapse-btn" onClick={() => setLeftCollapsed(true)} title="Collapse">
                ‹
              </span>
            </div>
            {renderLeftPage()}
          </div>
        )}
        {rightCollapsed ? (
          <div
            className="panel-collapsed panel-collapsed-right"
            onClick={() => setRightCollapsed(false)}
            title="Expand Client Configurations"
          >
            <span className="panel-collapsed-arrow">‹</span>
            <span className="panel-collapsed-label">OAuth Client Configurations</span>
          </div>
        ) : (
          <div className={leftCollapsed ? "panel panel-expanded" : "panel"}>
            <div className="panel-title">
              OAuth Client Configurations
              <span className="panel-collapse-btn" onClick={() => setRightCollapsed(true)} title="Collapse">
                ›
              </span>
            </div>
            {renderRightPage()}
          </div>
        )}
      </div>
    </div>
  );
}

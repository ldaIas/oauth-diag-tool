// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { commands, type AccessMode, type ControlMcpChange_Serialize, type ControlMcpStatus, type ServerConfig, type TokenAuthMethod } from "./bindings";
import {
  toAuthOutcome,
  toMetadataOutcome,
  toVerifyOutcome,
  type AuthOutcome,
  type CommandResult,
  type MetadataOutcome,
  type VerifyOutcome,
} from "./lib/authResult";
import type { WaitingApproval } from "./lib/approvals";
import type { ActivityEntry } from "./lib/controlMcpActivity";
import type { MetadataSource } from "./lib/clientConfigForm";
import { toProbeOutcome, type ProbeOutcome } from "./lib/mcpProbe";
import { parseClientConfig, toClientConfigInput } from "./lib/convert";
import type { LogEntryDetails, RequestLog } from "./lib/requestLog";
import type { ServerSettings } from "./lib/serverSettings";
import type { NewUser, UserEdit } from "./lib/serverUsers";
import type { ClientConfigFields, ParsedClientConfig } from "./lib/types";

export interface ApiCallbacks {
  onServers(servers: ServerConfig[]): void;
  onClientConfigs(configs: ParsedClientConfig[]): void;
  onError(message: string): void;
}

/**
 * Command wrappers. Mutations reload the list they affect on success and resolve
 * to whether they succeeded; failures go to `onError` as "<command>: <error>".
 * Auth and metadata calls never report to `onError`: their failures are
 * returned as outcomes and shown next to the config that requested them.
 */
export interface Api {
  loadServerConfigs(): Promise<void>;
  loadClientConfigs(): Promise<void>;
  /** Resolves to "" when the URL cannot be fetched. */
  loadCallbackUrl(): Promise<string>;
  createServerConfig(configName: string, authServerUrl: string, tokenUrl: string): Promise<boolean>;
  deleteServerConfig(id: number): Promise<boolean>;
  addClientToServer(authServerId: number): Promise<boolean>;
  deleteClient(id: number): Promise<boolean>;
  /** Empty `alg` leaves the choice to the server. */
  setServerClientSigningAlg(id: number, alg: string): Promise<boolean>;
  /** At most one of `jwks` and `jwksUri`; both empty removes the client's keys. */
  setServerClientKeys(id: number, jwks: string, jwksUri: string): Promise<boolean>;
  /** Replaces a running OpenID Provider's keys; the old ones stay published until their tokens expire. */
  rotateServerKeys(id: number): Promise<boolean>;
  startServer(id: number): Promise<boolean>;
  stopServer(id: number): Promise<boolean>;
  restartServer(id: number): Promise<boolean>;
  updateServerSettings(id: number, settings: ServerSettings): Promise<boolean>;
  addUserToServer(serverId: number, user: NewUser): Promise<boolean>;
  updateUser(id: number, edit: UserEdit): Promise<boolean>;
  deleteUser(id: number): Promise<boolean>;
  /** Creates when `editingId` is null, otherwise updates that config. */
  saveClientConfig(editingId: number | null, fields: ClientConfigFields): Promise<boolean>;
  deleteClientConfig(id: number): Promise<boolean>;
  cancelAuthorization(id: number): Promise<boolean>;
  authorizeClient(id: number): Promise<AuthOutcome>;
  refreshToken(id: number): Promise<AuthOutcome>;
  fetchServerMetadata(source: MetadataSource): Promise<MetadataOutcome>;
  /** GETs the config's resource URL with the access token. */
  callResource(id: number, accessToken: string): Promise<AuthOutcome>;
  /** POSTs the access token to the config's introspection URL; error bodies are responses, not failures. */
  introspectToken(id: number, accessToken: string): Promise<AuthOutcome>;
  /** Runs the MCP initialize / initialized / tools/list sequence against the config's resource URL. */
  probeMcp(id: number, accessToken: string): Promise<ProbeOutcome>;
  /** POSTs an RFC 7591 registration request for this app to the endpoint; error bodies are responses, not failures. */
  registerClient(
    registrationEndpoint: string,
    clientName: string,
    scopes: string,
    method: TokenAuthMethod,
    signingAlg: string,
    /** The config's public JWK Set, sent when `method` is private_key_jwt. */
    jwks: string,
  ): Promise<AuthOutcome>;
  /** Replaces the config's key for private_key_jwt with a new RS256 or ML-DSA-65 key. */
  generateClientKey(id: number, algorithm: string): Promise<boolean>;
  importClientKey(id: number, pem: string): Promise<boolean>;
  removeClientKey(id: number): Promise<boolean>;
  /** Fetches or generates the config's client metadata document and checks it. */
  verifyClientDocument(id: number): Promise<VerifyOutcome>;
  /** Checks a token's signature against the JWKS the config's issuer publishes, and its issuer and expiry. */
  verifyToken(id: number, token: string): Promise<VerifyOutcome>;
  /** The control MCP server's calls return their errors, which the settings menu shows. */
  getControlMcpStatus(): Promise<CommandResult<ControlMcpStatus>>;
  setControlMcpEnabled(enabled: boolean): Promise<CommandResult<ControlMcpChange_Serialize>>;
  setControlMcpPort(port: number): Promise<CommandResult<ControlMcpStatus>>;
  replaceControlMcpKey(): Promise<CommandResult<ControlMcpChange_Serialize>>;
  setControlMcpAccessMode(mode: AccessMode): Promise<CommandResult<ControlMcpStatus>>;
  /** Changes from AI tools that wait for the user, oldest first. */
  getControlMcpActivity(): Promise<CommandResult<ActivityEntry[]>>;
  clearControlMcpActivity(): Promise<CommandResult<null>>;
  /** The request log's calls return their errors, which the log panel shows. Secrets are hidden unless `reveal`. */
  getRequestLog(reveal: boolean): Promise<CommandResult<RequestLog>>;
  getRequestLogDetails(ids: number[], reveal: boolean): Promise<CommandResult<LogEntryDetails[]>>;
  clearRequestLog(): Promise<CommandResult<null>>;
  getWaitingApprovals(): Promise<CommandResult<WaitingApproval[]>>;
  approveChange(id: number): Promise<CommandResult<null>>;
  denyChange(id: number): Promise<CommandResult<null>>;
}

/** `typedError` rethrows JS `Error`s (IPC or serialization failures), so fold those into the error arm too. */
async function settle<T>(call: () => Promise<CommandResult<T>>): Promise<CommandResult<T>> {
  try {
    return await call();
  } catch (err) {
    return { status: "error", error: String(err) };
  }
}

export function createApi(callbacks: ApiCallbacks): Api {
  async function reported<T>(name: string, call: () => Promise<CommandResult<T>>): Promise<CommandResult<T>> {
    const result = await settle(call);
    if (result.status === "error") {
      console.error(`${name} failed:`, result.error);
      callbacks.onError(`${name}: ${result.error}`);
    }
    return result;
  }

  async function mutate(name: string, call: () => Promise<CommandResult<null>>, reload: () => Promise<void>): Promise<boolean> {
    const result = await reported(name, call);
    if (result.status === "error") {
      return false;
    }
    void reload();
    return true;
  }

  async function unreported<T>(name: string, call: () => Promise<CommandResult<T>>): Promise<CommandResult<T>> {
    const result = await settle(call);
    if (result.status === "error") {
      console.error(`${name} failed:`, result.error);
    }
    return result;
  }

  async function loadServerConfigs(): Promise<void> {
    const result = await reported("get_server_configs", () => commands.getServerConfigs());
    if (result.status === "ok") {
      callbacks.onServers(result.data);
    }
  }

  async function loadClientConfigs(): Promise<void> {
    const result = await reported("get_client_configs", () => commands.getClientConfigs());
    if (result.status === "ok") {
      callbacks.onClientConfigs(result.data.map(parseClientConfig));
    }
  }

  return {
    loadServerConfigs,
    loadClientConfigs,
    async loadCallbackUrl() {
      const result = await reported("get_callback_url", async () => ({
        status: "ok" as const,
        data: await commands.getCallbackUrl(),
      }));
      return result.status === "ok" ? result.data : "";
    },
    createServerConfig: (configName, authServerUrl, tokenUrl) =>
      mutate("create_server_config", () => commands.createServerConfig(configName, authServerUrl, tokenUrl), loadServerConfigs),
    deleteServerConfig: (id) => mutate("delete_server_config", () => commands.deleteServerConfig(id), loadServerConfigs),
    addClientToServer: (authServerId) =>
      mutate("add_client_to_server", () => commands.addClientToServer(authServerId), loadServerConfigs),
    deleteClient: (id) => mutate("delete_client", () => commands.deleteClient(id), loadServerConfigs),
    setServerClientSigningAlg: (id, alg) =>
      mutate("set_server_client_signing_alg", () => commands.setServerClientSigningAlg(id, alg), loadServerConfigs),
    setServerClientKeys: (id, jwks, jwksUri) =>
      mutate("set_server_client_keys", () => commands.setServerClientKeys(id, jwks, jwksUri), loadServerConfigs),
    rotateServerKeys: (id) => mutate("rotate_server_keys", () => commands.rotateServerKeys(id), loadServerConfigs),
    startServer: (id) => mutate("start_server", () => commands.startServer(id), loadServerConfigs),
    stopServer: (id) => mutate("stop_server", () => commands.stopServer(id), loadServerConfigs),
    restartServer: (id) => mutate("restart_server", () => commands.restartServer(id), loadServerConfigs),
    updateServerSettings: (id, settings) =>
      mutate(
        "update_server_settings",
        () => commands.updateServerSettings(id, settings),
        loadServerConfigs,
      ),
    addUserToServer: (serverId, user) =>
      mutate(
        "add_user_to_server",
        () => commands.addUserToServer(serverId, user.username, user.password, user.userData),
        loadServerConfigs,
      ),
    updateUser: (id, edit) =>
      mutate("update_user", () => commands.updateUser(id, edit.password, edit.userData), loadServerConfigs),
    deleteUser: (id) => mutate("delete_user", () => commands.deleteUser(id), loadServerConfigs),
    saveClientConfig(editingId, fields) {
      const input = toClientConfigInput(fields);
      return editingId === null
        ? mutate("create_client_config", () => commands.createClientConfig(input), loadClientConfigs)
        : mutate("update_client_config", () => commands.updateClientConfig(editingId, input), loadClientConfigs);
    },
    deleteClientConfig: (id) => mutate("delete_client_config", () => commands.deleteClientConfig(id), loadClientConfigs),
    async cancelAuthorization(id) {
      const result = await reported("cancel_authorization", () => commands.cancelAuthorization(id));
      return result.status === "ok";
    },
    async authorizeClient(id) {
      return toAuthOutcome(await unreported("authorize_client", () => commands.authorizeClient(id)));
    },
    async refreshToken(id) {
      return toAuthOutcome(await unreported("refresh_token", () => commands.refreshToken(id)));
    },
    async fetchServerMetadata({ issuerUrl, resourceUrl, resourceKind }) {
      try {
        return toMetadataOutcome(await commands.fetchServerMetadata(issuerUrl, resourceUrl, resourceKind));
      } catch (err) {
        // IPC or serialization failures never reach the backend, so there is no trace to show.
        console.error("fetch_server_metadata failed:", err);
        return { kind: "failure", error: String(err), trace: [] };
      }
    },
    async callResource(id, accessToken) {
      return toAuthOutcome(await unreported("call_resource", () => commands.callResource(id, accessToken)));
    },
    async introspectToken(id, accessToken) {
      return toAuthOutcome(await unreported("introspect_token", () => commands.introspectToken(id, accessToken)));
    },
    async probeMcp(id, accessToken) {
      return toProbeOutcome(await unreported("probe_mcp", () => commands.probeMcp(id, accessToken)));
    },
    async registerClient(registrationEndpoint, clientName, scopes, method, signingAlg, jwks) {
      return toAuthOutcome(
        await unreported("register_client", () =>
          commands.registerClient(registrationEndpoint, clientName, scopes, method, signingAlg, jwks),
        ),
      );
    },
    generateClientKey: (id, algorithm) =>
      mutate("generate_client_key", () => commands.generateClientKey(id, algorithm), loadClientConfigs),
    importClientKey: (id, pem) => mutate("import_client_key", () => commands.importClientKey(id, pem), loadClientConfigs),
    removeClientKey: (id) => mutate("remove_client_key", () => commands.removeClientKey(id), loadClientConfigs),
    async verifyClientDocument(id) {
      return toVerifyOutcome(await unreported("verify_client_document", () => commands.verifyClientDocument(id)));
    },
    async verifyToken(id, token) {
      return toVerifyOutcome(await unreported("verify_token", () => commands.verifyToken(id, token)));
    },
    getControlMcpStatus: () => unreported("get_control_mcp_status", () => commands.getControlMcpStatus()),
    setControlMcpEnabled: (enabled) => unreported("set_control_mcp_enabled", () => commands.setControlMcpEnabled(enabled)),
    setControlMcpPort: (port) => unreported("set_control_mcp_port", () => commands.setControlMcpPort(port)),
    setControlMcpAccessMode: (mode) => unreported("set_control_mcp_access_mode", () => commands.setControlMcpAccessMode(mode)),
    getControlMcpActivity: () => unreported("get_control_mcp_activity", () => commands.getControlMcpActivity()),
    clearControlMcpActivity: () => unreported("clear_control_mcp_activity", () => commands.clearControlMcpActivity()),
    getRequestLog: (reveal) => unreported("get_request_log", () => commands.getRequestLog(reveal)),
    getRequestLogDetails: (ids, reveal) => unreported("get_request_log_details", () => commands.getRequestLogDetails(ids, reveal)),
    clearRequestLog: () => unreported("clear_request_log", () => commands.clearRequestLog()),
    getWaitingApprovals: () => reported("get_waiting_approvals", () => commands.getWaitingApprovals()),
    approveChange: (id) => unreported("approve_change", () => commands.approveChange(id)),
    denyChange: (id) => unreported("deny_change", () => commands.denyChange(id)),
    replaceControlMcpKey: () => unreported("replace_control_mcp_key", () => commands.replaceControlMcpKey()),
  };
}

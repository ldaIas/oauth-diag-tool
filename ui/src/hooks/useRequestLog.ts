// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { events } from "../bindings";
import {
  entryIds,
  groupFlows,
  inBatches,
  isExpanded,
  NO_FILTER,
  validFilter,
  type FlowSteps,
  type LogEntryDetails,
  type LogFilter,
  type RequestLog,
  type Step,
} from "../lib/requestLog";
import { exportJson, exportMarkdown } from "../lib/requestLogExport";
import { listenTo, useAppState } from "../state";

const NO_DETAILS: ReadonlyMap<number, LogEntryDetails> = new Map();

/** State of the open log. It is unmounted on closing, so the secrets toggle starts off again. */
export function useRequestLog() {
  const { api, servers, showError } = useAppState();
  const [log, setLog] = useState<RequestLog | null>(null);
  const [details, setDetails] = useState(NO_DETAILS);
  const [reveal, setReveal] = useState(false);
  const [filter, setFilter] = useState<LogFilter>(NO_FILTER);
  const [choices, setChoices] = useState<ReadonlyMap<number, boolean>>(new Map());
  const [error, setError] = useState<string | null>(null);
  // Answers to a request made before the toggle changed must not be shown after it.
  const latestReveal = useRef(reveal);
  const newestLoad = useRef(0);
  const newestDetails = useRef(0);

  const load = useCallback(async () => {
    const thisLoad = ++newestLoad.current;
    const wanted = latestReveal.current;
    const result = await api.getRequestLog(wanted);
    if (thisLoad !== newestLoad.current || wanted !== latestReveal.current) {
      return;
    }
    if (result.status === "ok") {
      setLog(result.data);
      setError(null);
    } else {
      setError(result.error);
    }
  }, [api]);

  useEffect(() => void load(), [load, reveal]);
  useEffect(() => listenTo("request-logged", events.requestLogged, () => void load(), showError), [load, showError]);

  const shownFilter = useMemo(() => (log === null ? NO_FILTER : validFilter(log, filter)), [log, filter]);
  const flows = useMemo(() => (log === null ? [] : groupFlows(log, shownFilter)), [log, shownFilter]);

  const fetchDetails = useCallback(
    async (ids: readonly number[], wanted: boolean): Promise<ReadonlyMap<number, LogEntryDetails>> => {
      const found = new Map<number, LogEntryDetails>();
      for (const batch of inBatches(ids)) {
        const result = await api.getRequestLogDetails(batch, wanted);
        if (result.status === "error") {
          throw new Error(result.error);
        }
        result.data.forEach((entry) => found.set(entry.id, entry));
      }
      return found;
    },
    [api],
  );

  // Read again with every change, because a secret learned later is then hidden here too.
  useEffect(() => {
    const ids = flows.flatMap(({ steps }) => entryIds(steps.filter((step) => isExpanded(step, choices))));
    const thisLoad = ++newestDetails.current;
    const isCurrent = () => thisLoad === newestDetails.current && reveal === latestReveal.current;
    fetchDetails(ids, reveal)
      .then((found) => {
        if (isCurrent()) {
          setDetails(found);
        }
      })
      .catch((err: unknown) => {
        if (isCurrent()) {
          setError(String(err));
        }
      });
  }, [flows, choices, reveal, fetchDetails]);

  const serverName = useCallback(
    (id: number) => servers.find((server) => server.id === id)?.configName ?? `Server #${id}`,
    [servers],
  );

  /** Resolves to null when the toggle changed meanwhile. */
  async function exported(format: "json" | "markdown", chosen: readonly FlowSteps[]): Promise<string | null> {
    const wanted = latestReveal.current;
    if (log === null || log.revealed !== wanted) {
      return null;
    }
    const found = await fetchDetails(chosen.flatMap(({ steps }) => entryIds(steps)), wanted);
    if (wanted !== latestReveal.current) {
      return null;
    }
    const input = { flows: chosen, details: found, revealed: wanted, serverName };
    return format === "json" ? exportJson(input) : exportMarkdown(input);
  }

  return {
    log,
    flows,
    details,
    reveal,
    filter: shownFilter,
    error,
    serverName,
    isOpen: (step: Step) => isExpanded(step, choices),
    setFilter,
    setReveal(next: boolean) {
      latestReveal.current = next;
      setReveal(next);
      // Nothing that was read with the other setting stays on screen.
      setLog(null);
      setDetails(NO_DETAILS);
    },
    toggle(step: Step) {
      setChoices((prev) => new Map(prev).set(step.id, !isExpanded(step, prev)));
    },
    async clear() {
      const result = await api.clearRequestLog();
      if (result.status === "error") {
        setError(result.error);
        return;
      }
      setChoices(new Map());
      await load();
    },
    exported,
  };
}

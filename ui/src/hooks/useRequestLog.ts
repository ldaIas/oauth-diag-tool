// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { events } from "../bindings";
import { coalesced } from "../lib/coalesce";
import {
  entryIds,
  groupFlows,
  inBatches,
  isExpanded,
  isFiltered,
  NO_FILTER,
  validFilter,
  type FlowSteps,
  type LogEntryDetails,
  type LogFilter,
  type RequestLog,
  type Step,
} from "../lib/requestLog";
import { exportJson, exportMarkdown } from "../lib/requestLogExport";
import { flowMermaid } from "../lib/requestLogMermaid";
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
  const [loadError, setLoadError] = useState<string | null>(null);
  const [detailsError, setDetailsError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  // Answers to a request made before the toggle changed must not be shown after it.
  const latestReveal = useRef(reveal);
  // Nothing is copied any more once the log is closed.
  const isOpenLog = useRef(false);
  useEffect(() => {
    isOpenLog.current = true;
    return () => {
      isOpenLog.current = false;
    };
  }, []);

  // Answers to a read that started before the log was cleared hold what is gone.
  const clears = useRef(0);

  const load = useMemo(
    () =>
      coalesced(async () => {
        const wanted = latestReveal.current;
        const clearsBefore = clears.current;
        const result = await api.getRequestLog(wanted);
        if (wanted !== latestReveal.current || clearsBefore !== clears.current) {
          return;
        }
        if (result.status === "ok") {
          setLog(result.data);
          setLoadError(null);
          setActionError(null);
        } else {
          setLoadError(result.error);
        }
      }),
    [api],
  );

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

  const openIds = useMemo(
    () => flows.flatMap(({ steps }) => entryIds(steps.filter((step) => isExpanded(step, choices)))),
    [flows, choices],
  );
  const wantedIds = useRef<readonly number[]>([]);
  const loadDetails = useMemo(
    () =>
      coalesced(async () => {
        const wanted = latestReveal.current;
        const clearsBefore = clears.current;
        const isCurrent = () => wanted === latestReveal.current && clearsBefore === clears.current;
        try {
          const found = await fetchDetails(wantedIds.current, wanted);
          if (isCurrent()) {
            setDetails(found);
            setDetailsError(null);
          }
        } catch (err) {
          if (isCurrent()) {
            setDetailsError(String(err));
          }
        }
      }),
    [fetchDetails],
  );

  // Read again with every change, because a secret learned later is then hidden here too.
  useEffect(() => {
    wantedIds.current = openIds;
    void loadDetails();
  }, [openIds, reveal, loadDetails]);

  const serverName = useCallback(
    (id: number) => servers.find((server) => server.id === id)?.configName ?? `Server #${id}`,
    [servers],
  );

  /** Fails when the secrets toggle changes, or the log is closed, before the text is ready. */
  function copyOf(build: (log: RequestLog) => Promise<string>) {
    const wanted = latestReveal.current;
    const allowed = () => isOpenLog.current && wanted === latestReveal.current;
    const read = async () => {
      if (log === null || log.revealed !== wanted) {
        throw new Error("The log is being read again");
      }
      try {
        const text = await build(log);
        setActionError(null);
        return text;
      } catch (err) {
        setActionError(String(err));
        throw err;
      }
    };
    return { read, allowed };
  }

  function exportOf(format: "json" | "markdown", chosen: readonly FlowSteps[]) {
    return copyOf(async ({ skipped, revealed }) => {
      const found = await fetchDetails(entryIds(chosen.flatMap(({ steps }) => steps)), revealed);
      const input = { flows: chosen, details: found, skipped, revealed, serverName };
      return format === "json" ? exportJson(input) : exportMarkdown(input);
    });
  }

  function mermaidOf(group: FlowSteps) {
    return copyOf(() => Promise.resolve(flowMermaid(group, serverName)));
  }

  return {
    log,
    flows,
    details,
    reveal,
    filter: shownFilter,
    detailsComplete: detailsError !== null || openIds.every((id) => details.has(id)),
    error: loadError ?? detailsError ?? actionError,
    isFiltered: isFiltered(shownFilter),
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
        setActionError(result.error);
        return;
      }
      clears.current += 1;
      setLog(null);
      setDetails(NO_DETAILS);
      setActionError(null);
      setFilter(NO_FILTER);
      setChoices(new Map());
      await load();
    },
    exportOf,
    mermaidOf,
  };
}

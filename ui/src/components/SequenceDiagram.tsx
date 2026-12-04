// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

import { useLayoutEffect, useMemo, useRef } from "react";
import type { useRequestLog } from "../hooks/useRequestLog";
import type { FlowSteps } from "../lib/requestLog";
import { diagramOf, LINE_HEIGHT, type Diagram, type DiagramRow, type TextBlock } from "../lib/sequenceDiagram";
import { StepDetails } from "./RequestLogStepDetails";

type Ui = ReturnType<typeof useRequestLog>;

/** How far each flow is scrolled sideways, kept while its diagram is not shown. */
export type Sideways = Map<number, number>;

/** Each step is a row with its own drawing, so that it is a button and its details fit below it. */
export function SequenceDiagram({ ui, group, sideways }: { ui: Ui; group: FlowSteps; sideways: Sideways }) {
  const diagram = useMemo(() => diagramOf(group, ui.serverName), [group, ui.serverName]);
  const head = useRef<HTMLDivElement>(null);
  const body = useRef<HTMLDivElement>(null);

  // The names are outside the part that scrolls sideways, because they stay at the top of the list.
  function alignHead() {
    if (head.current !== null && body.current !== null) {
      head.current.scrollLeft = body.current.scrollLeft;
    }
  }
  useLayoutEffect(alignHead);

  const flowId = group.flow.id;
  useLayoutEffect(() => {
    if (body.current !== null) {
      body.current.scrollLeft = sideways.get(flowId) ?? 0;
    }
    alignHead();
  }, [flowId, sideways]);

  function onScroll() {
    if (body.current !== null) {
      sideways.set(flowId, body.current.scrollLeft);
    }
    alignHead();
  }

  return (
    <>
      <div className="sequence-head" ref={head}>
        <svg width={diagram.width} height={diagram.headHeight} role="img" aria-label={`Participants: ${diagram.columns.map(({ name }) => name).join(", ")}`}>
          {diagram.columns.map(({ participant, name, text }) => (
            <g key={participant}>
              <title>{name}</title>
              <Text block={text} />
            </g>
          ))}
        </svg>
      </div>
      <div className="sequence-body" ref={body} onScroll={onScroll}>
        <ol className="sequence-rows" style={{ width: diagram.width }}>
          {diagram.rows.map((row) => (
            <Row key={row.step.id} ui={ui} diagram={diagram} row={row} />
          ))}
        </ol>
      </div>
    </>
  );
}

function Row({ ui, diagram, row }: { ui: Ui; diagram: Diagram; row: DiagramRow }) {
  const { step } = row;
  const open = ui.isOpen(step);
  return (
    <li data-anchor={`step-${step.id}`} data-open={open}>
      <button
        type="button"
        className={`sequence-step sequence-step-${step.outcome.kind}`}
        aria-expanded={open}
        aria-label={row.description}
        title={row.description}
        onClick={() => ui.toggle(step)}
      >
        <svg width={diagram.width} height={row.height} aria-hidden="true">
          {diagram.columns.map(({ participant, x }) => (
            <line key={participant} className="sequence-lifeline" x1={x} x2={x} y1={0} y2={row.height} />
          ))}
          <Arrow row={row} />
          <Text block={row.label} />
          <Text block={row.result} className="sequence-result" />
        </svg>
      </button>
      {open && (
        <div className={`request-log-details sequence-details sequence-details-${step.outcome.kind}`}>
          <StepDetails step={step} details={ui.details} />
        </div>
      )}
    </li>
  );
}

function Arrow({ row: { step, fromX, toX, y, loop } }: { row: DiagramRow }) {
  const direction = loop === null ? Math.sign(toX - fromX) : Math.sign(toX - loop.x);
  const endY = loop?.endY ?? y;
  const failed = step.outcome.kind === "error";
  const crossX = toX - direction * 8;
  return (
    <>
      <path className="sequence-line" d={loop === null ? `M${fromX} ${y}H${toX}` : `M${fromX} ${y}H${loop.x}V${endY}H${toX}`} />
      {failed ? (
        <path className="sequence-cross" d={`M${crossX - 5} ${endY - 5}l10 10M${crossX + 5} ${endY - 5}l-10 10`} />
      ) : (
        <path className="sequence-arrowhead" d={`M${toX} ${endY}l${-direction * 8} -4v8z`} />
      )}
    </>
  );
}

function Text({ block, className }: { block: TextBlock; className?: string }) {
  return (
    <text className={className} textAnchor={block.anchor}>
      {block.lines.map((line, index) => (
        <tspan key={index} x={block.x} y={block.y + index * LINE_HEIGHT}>
          {line}
        </tspan>
      ))}
    </text>
  );
}

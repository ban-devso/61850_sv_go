// Модель полного JSON отчёта для mock-сервера (как `svanalyzer analyze --json`).

import type {
  EventItem,
  FileInfo,
  ReportSummary,
  RunInfo,
  SevCounts,
  Stream,
} from "../src/lib/types.ts";

export interface FullReport {
  schema_version: string;
  tool: { name: string; version: string };
  run: RunInfo;
  files: FileInfo[];
  streams: Stream[];
  counts: Record<string, number>;
  counts_by_severity: SevCounts;
  overflow: boolean;
  /** События отчёта; index проставляет mock (в API — сквозной номер). */
  events: EventItem[];
}

/** Проставляет index событиям (в отчёте его нет, в API есть). */
export function withIndex(r: FullReport): FullReport {
  r.events.forEach((e, i) => (e.index = i));
  return r;
}

export function summaryOf(r: FullReport): ReportSummary {
  return {
    schema_version: r.schema_version,
    tool: r.tool,
    run: r.run,
    files: r.files,
    counts: r.counts,
    counts_by_severity: r.counts_by_severity,
    overflow: r.overflow,
    streams_total: r.streams.length,
    events_total: r.events.length,
  };
}

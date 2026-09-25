// Подписи quality потока по метрикам отчёта (stream.dataset.quality).

import { fmtD } from "./time";
import type { QualityCounts, QualityMetrics } from "./types";

// Порядок признаков как в [05, 2.1]: validity, затем флаги по битам
const ORDER = [
  "reserved",
  "invalid",
  "questionable",
  "overflow",
  "outOfRange",
  "badReference",
  "oscillatory",
  "failure",
  "oldData",
  "inconsistent",
  "inaccurate",
  "substituted",
  "test",
  "operatorBlocked",
  "derived",
];

/** Доля n из total в процентах: «100 %», «0,3 %», «< 0,1 %». */
export function pct(n: number, total: number): string {
  if (!total || !n) return "0 %";
  const v = (100 * n) / total;
  if (v < 0.1) return "< 0,1 %";
  return `${fmtD(v, v >= 10 || Number.isInteger(v) ? 0 : 1)} %`;
}

/** Признаки канала с долей ASDU: «reserved 100 %, derived 100 %». */
export function channelAttrs(c: QualityCounts, total: number): string {
  return ORDER.filter((k) => (c[k] ?? 0) > 0)
    .map((k) => `${k} ${pct(c[k], total)}`)
    .join(", ");
}

export interface QualitySummary {
  /** Все ASDU good без флагов (derived не в счёт). */
  good: boolean;
  /** Флаги кроме validity и derived: «test, substituted». */
  flags: string;
}

export function qualitySummary(q: QualityMetrics): QualitySummary {
  const a = q.attrs ?? {};
  const flags = ORDER.slice(3, -1).filter((k) => (a[k] ?? 0) > 0);
  return { good: !q.invalid && !q.questionable && flags.length === 0, flags: flags.join(", ") };
}

/** Краткая подпись для таблицы потоков: «invalid 100 %», «good», «—». */
export function qualityShort(q: QualityMetrics | undefined): {
  text: string;
  cls: "err" | "warn" | "info" | "ok" | "";
} {
  if (!q || !q.asdus) return { text: "—", cls: "" };
  if (q.invalid) return { text: `invalid ${pct(q.invalid, q.asdus)}`, cls: "err" };
  if (q.questionable) return { text: `questionable ${pct(q.questionable, q.asdus)}`, cls: "warn" };
  const s = qualitySummary(q);
  if (!s.good) return { text: s.flags, cls: "info" };
  return { text: "good", cls: "ok" };
}

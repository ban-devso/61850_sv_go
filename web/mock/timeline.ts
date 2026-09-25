// `GET …/timeline?from=&to=&px=&sev=&code=` [06, «Карта событий»] — так же,
// как internal/web/timeline.go: число событий, пересекающих корзину, по
// потокам (−1 — события файла) и серьёзности; длинные события считаются
// и в корзинах, и отдельным списком long.

import type {
  EventItem,
  Severity,
  TimelineLong,
  TimelineResponse,
  TimelineRow,
} from "../src/lib/types.ts";
import { MAX_PX, DEFAULT_PX } from "../src/lib/series.ts";

const SEV_RANK: Record<Severity, number> = { I: 0, W: 1, E: 2 };

export interface TimelineParams {
  from: number;
  to: number;
  px?: number;
  sev?: Set<string> | null;
  code?: Set<string> | null;
}

export function buildTimeline(events: EventItem[], p: TimelineParams): TimelineResponse {
  const px = Math.min(MAX_PX, Math.max(1, Math.round(p.px ?? DEFAULT_PX)));
  const { from, to } = p;
  const bucket = Math.max(1, Math.ceil((to - from + 1) / px));
  const rows = new Map<number, TimelineRow>();
  const long: EventItem[] = [];
  let total = 0;
  for (const e of events) {
    if (p.sev && !p.sev.has(e.severity)) continue;
    if (p.code && !p.code.has(e.code.toUpperCase())) continue;
    if (e.end_ts < from || e.start_ts > to) continue;
    total++;
    let r = rows.get(e.stream);
    if (!r) rows.set(e.stream, (r = { stream: e.stream }));
    const a = (r[e.severity] ??= new Array<number>(px).fill(0));
    const k0 = Math.floor((Math.max(e.start_ts, from) - from) / bucket);
    const k1 = Math.min(px - 1, Math.floor((Math.min(e.end_ts, to) - from) / bucket));
    for (let k = k0; k <= k1; k++) a[k]++;
    if (e.end_ts - e.start_ts > bucket) long.push(e);
  }
  return {
    from,
    to,
    bucket_ns: bucket,
    total,
    rows: [...rows.values()].sort((a, b) => a.stream - b.stream),
    long: mergeLong(long),
  };
}

/** Сливает перекрытые длинные события одного потока и кода. */
function mergeLong(list: EventItem[]): TimelineLong[] {
  list.sort(
    (a, b) => a.stream - b.stream || a.code.localeCompare(b.code) || a.start_ts - b.start_ts,
  );
  const out: TimelineLong[] = [];
  let cur: TimelineLong | null = null;
  for (const e of list) {
    if (cur && cur.stream === e.stream && cur.code === e.code && e.start_ts <= cur.end_ts) {
      cur.end_ts = Math.max(cur.end_ts, e.end_ts);
      cur.count++;
      if (SEV_RANK[e.severity] > SEV_RANK[cur.severity]) cur.severity = e.severity;
      continue;
    }
    cur = {
      stream: e.stream,
      index: e.index,
      code: e.code,
      severity: e.severity,
      start_ts: e.start_ts,
      end_ts: e.end_ts,
      count: 1,
    };
    out.push(cur);
  }
  return out.sort((a, b) => a.start_ts - b.start_ts);
}

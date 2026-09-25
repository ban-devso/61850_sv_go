// Предлагаемый `GET …/timeline?px=` (формат — TimelineResponse в
// src/lib/types.ts): счётчики событий по корзинам на поток и серьёзность,
// длинные события — отдельным списком.

import type { EventItem, TimelineResponse } from "../src/lib/types.ts";
import { clampPx } from "../src/lib/series.ts";

export function buildTimeline(
  events: EventItem[],
  from: number,
  to: number,
  pxQ: number,
): TimelineResponse {
  const px = clampPx(pxQ);
  const bucket = Math.max(1, Math.ceil((to - from) / px));
  const rows = new Map<number, { stream: number; E?: number[]; W?: number[]; I?: number[] }>();
  const long: TimelineResponse["long"] = [];
  for (const e of events) {
    if (e.stream < 0) continue;
    if (e.end_ts - e.start_ts > bucket) {
      long.push({
        stream: e.stream,
        sev: e.severity,
        code: e.code,
        start_ts: e.start_ts,
        end_ts: e.end_ts,
        count: 1,
        index: e.index,
      });
      continue;
    }
    const i = Math.min(px - 1, Math.max(0, Math.floor((e.start_ts - from) / bucket)));
    let r = rows.get(e.stream);
    if (!r) {
      r = { stream: e.stream };
      rows.set(e.stream, r);
    }
    const a = (r[e.severity] ??= new Array<number>(px).fill(0));
    a[i]++;
  }
  return {
    from,
    to,
    bucket_ns: bucket,
    total: events.length,
    rows: [...rows.values()],
    long: coalesce(long, bucket),
  };
}

/** Сливает перекрытые (с точностью до корзины) длинные события потока одной серьёзности. */
function coalesce(list: TimelineResponse["long"], bucket: number): TimelineResponse["long"] {
  list.sort((a, b) => a.stream - b.stream || a.sev.localeCompare(b.sev) || a.start_ts - b.start_ts);
  const out: TimelineResponse["long"] = [];
  for (const m of list) {
    const p = out[out.length - 1];
    if (p && p.stream === m.stream && p.sev === m.sev && m.start_ts <= p.end_ts + bucket) {
      p.end_ts = Math.max(p.end_ts, m.end_ts);
      p.count += m.count;
      if (p.code !== m.code) p.code = "";
      p.index = -1;
    } else out.push({ ...m });
  }
  return out;
}

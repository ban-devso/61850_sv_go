// Фильтр issues mock-сервера [06, «Фильтр issues»].

import type { EventItem, IssuesResponse, Severity } from "../src/lib/types.ts";

const SEV_RANK: Record<Severity, number> = { E: 0, W: 1, I: 2 };

function list(v: string | null): string[] | null {
  if (v === null || v === "") return null;
  return v
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function filterIssues(events: EventItem[], p: URLSearchParams): IssuesResponse {
  const streams = list(p.get("stream"))?.map(Number) ?? null;
  const codes = list(p.get("code"))?.map((c) => c.toUpperCase()) ?? null;
  const sevs = list(p.get("sev"));
  const from = p.get("from") !== null ? Number(p.get("from")) : null;
  const to = p.get("to") !== null ? Number(p.get("to")) : null;
  const q = (p.get("q") ?? "").trim().toLowerCase();
  const offset = Math.max(0, Number(p.get("offset") ?? 0) || 0);
  // limit=0 — только total [06, «Фильтр issues»]
  const limitRaw = Number(p.get("limit") ?? 200);
  const limit = Math.min(5000, Number.isFinite(limitRaw) && limitRaw >= 0 ? limitRaw : 200);
  const sort = p.get("sort") ?? "time";

  const sset = streams ? new Set(streams) : null;
  const cset = codes ? new Set(codes) : null;
  const vset = sevs ? new Set(sevs) : null;
  let out = events.filter((e) => {
    if (sset && !sset.has(e.stream)) return false;
    if (cset && !cset.has(e.code.toUpperCase())) return false;
    if (vset && !vset.has(e.severity)) return false;
    if (from !== null && e.end_ts < from) return false;
    if (to !== null && e.start_ts > to) return false;
    if (q) {
      const hay = `${e.message} ${e.svid ?? ""} ${e.src ?? ""} ${e.code}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  if (sort !== "time") {
    out = [...out];
    const t = (a: EventItem, b: EventItem) => a.start_ts - b.start_ts || a.index - b.index;
    if (sort === "-time") out.sort((a, b) => -t(a, b));
    else if (sort === "sev")
      out.sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || t(a, b));
    else if (sort === "code") out.sort((a, b) => a.code.localeCompare(b.code) || t(a, b));
    else if (sort === "stream") out.sort((a, b) => a.stream - b.stream || t(a, b));
  }
  return { total: out.length, offset, limit, items: out.slice(offset, offset + limit) };
}

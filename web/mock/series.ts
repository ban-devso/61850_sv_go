// Синтез рядов series по потоку и событиям отчёта [06, «Ряды series»].
// Настоящих кадров у mock нет: значения детерминированно строятся из
// метрик потока (номинал Δt, p50/p99, φ участков, smpSynch) и событий
// (паузы, джиттер, пропуски), так что графики совпадают с картой событий.
// quality ряда state — маска признаков из dataset.quality.attrs потока с
// первого события QUALITY (или с начала потока, если событий нет).

import type { EventItem, Metric, SeriesResponse, Stream } from "../src/lib/types.ts";
import {
  Q_DERIVED,
  Q_DETAIL,
  Q_FAILURE,
  Q_INVALID,
  Q_QUESTIONABLE,
  Q_RESERVED,
  Q_SUBSTITUTED,
  Q_TEST,
} from "../src/lib/qbits.ts";
import { clampPx, pickLevel } from "../src/lib/series.ts";
import type { FullReport } from "./report.ts";

const GAP_CODES = new Set([
  "PUBLISHER_PAUSE",
  "STREAM_LOST",
  "WHOLE_SECOND_SKIP",
  "CAPTURE_LOSS",
  "SMPCNT_GAP",
]);

/** Псевдослучайное [0, 1) по ключу. */
function noise(a: number, b: number): number {
  let h = (Math.imul(a | 0, 0x9e3779b1) ^ Math.imul(b | 0, 0x85ebca6b)) >>> 0;
  h ^= h >>> 15;
  h = Math.imul(h, 0x2c1b3c6d);
  h ^= h >>> 12;
  h = Math.imul(h, 0x297a2d39);
  h ^= h >>> 15;
  return (h >>> 0) / 4294967296;
}

// Признак quality метрик потока → бит маски ряда [06, «Ряды»]
const Q_BITS: Record<string, number> = {
  invalid: Q_INVALID,
  reserved: Q_RESERVED,
  questionable: Q_QUESTIONABLE,
  test: Q_TEST,
  substituted: Q_SUBSTITUTED,
  operatorBlocked: Q_SUBSTITUTED,
  failure: Q_FAILURE,
  oldData: Q_FAILURE,
  overflow: Q_DETAIL,
  outOfRange: Q_DETAIL,
  badReference: Q_DETAIL,
  oscillatory: Q_DETAIL,
  inconsistent: Q_DETAIL,
  inaccurate: Q_DETAIL,
  derived: Q_DERIVED,
};

/** Маска признаков quality потока и момент их появления. */
function qualityOf(s: Stream, evs: EventItem[]): { mask: number; from: number } {
  let mask = 0;
  for (const [k, n] of Object.entries(s.dataset?.quality?.attrs ?? {}))
    if (n > 0) mask |= Q_BITS[k] ?? 0;
  const q = evs.filter((e) => e.code === "QUALITY").map((e) => e.start_ts);
  return { mask, from: q.length ? Math.min(...q) : s.first_ts };
}

interface Ctx {
  s: Stream;
  q: { mask: number; from: number };
  nomUs: number;
  gaps: EventItem[];
  jitter: EventItem[];
  syncEv: EventItem[];
  lanMissing: EventItem[];
}

const ctxCache = new WeakMap<FullReport, Map<number, Ctx>>();

function ctxOf(r: FullReport, idx: number): Ctx | null {
  let m = ctxCache.get(r);
  if (!m) {
    m = new Map();
    ctxCache.set(r, m);
  }
  let c = m.get(idx);
  if (c) return c;
  const s = r.streams.find((x) => x.index === idx);
  if (!s) return null;
  const evs = r.events.filter((e) => e.stream === idx);
  c = {
    s,
    q: qualityOf(s, evs),
    nomUs: s.rate > 0 ? (1e6 * Math.max(1, s.noasdu)) / s.rate : 250,
    gaps: evs
      .filter((e) => GAP_CODES.has(e.code) && e.end_ts > e.start_ts)
      .sort((a, b) => a.start_ts - b.start_ts),
    jitter: evs.filter((e) => e.code === "TIME_JITTER"),
    syncEv: evs.filter((e) => e.code === "SYNC_CHANGE").sort((a, b) => a.start_ts - b.start_ts),
    lanMissing: evs.filter((e) => e.code === "PRP_LAN_MISSING"),
  };
  m.set(idx, c);
  return c;
}

/** Внутри разрыва потока (нет кадров) на [a, b)? */
function inGap(c: Ctx, a: number, b: number): boolean {
  for (const g of c.gaps) if (a >= g.start_ts && b <= g.end_ts) return true;
  return a > c.s.last_ts || b < c.s.first_ts;
}

/** Событие, у которого конец (первый кадр после разрыва) в [a, b). */
function endIn(list: EventItem[], a: number, b: number): EventItem | null {
  for (const g of list) if (g.end_ts >= a && g.end_ts < b) return g;
  return null;
}

function syncAt(c: Ctx, t: number): number {
  let v = c.s.sync.first;
  for (const e of c.syncEv) {
    if (e.start_ts > t) break;
    v = e.after;
  }
  return v;
}

function phaseAt(c: Ctx, t: number): number | null {
  for (const sg of c.s.phase.segments ?? []) {
    if (t >= sg.start_ts && t <= sg.end_ts) return sg.median_ns / 1000;
  }
  return null;
}

export function synthSeries(
  r: FullReport,
  stream: number,
  metric: Metric,
  fromQ: number | null,
  toQ: number | null,
  pxQ: number,
  detail: boolean,
): SeriesResponse | null {
  const c = ctxOf(r, stream);
  if (!c) return null;
  const s = c.s;
  const from = fromQ ?? s.first_ts;
  const to = Math.max(from + 1, toQ ?? s.last_ts);
  const px = clampPx(pxQ);
  const lv = pickLevel(to - from, px, detail);
  const out: SeriesResponse = { stream, metric, level_ns: lv.bucket_ns, from, to, x: [] };
  const p50 = s.timing.dt_p50_ns / 1000 || c.nomUs;
  const p99 = s.timing.dt_p99_ns / 1000 || c.nomUs * 1.1;
  const dmin = s.timing.dt_min_ns / 1000 || c.nomUs * 0.7;

  if (lv.level_ns === 0) return frames(r, c, out, from, to, p50, p99);

  const b = lv.bucket_ns;
  const perBucket = Math.max(1, b / 1000 / c.nomUs);
  // размах в корзине растёт с числом кадров
  const grow = Math.min(1, Math.log10(perBucket + 1) / 4);
  const x: number[] = [];
  const mn: (number | null)[] = [];
  const mx: (number | null)[] = [];
  const sync: (number | null)[] = [];
  const la: (number | null)[] = [];
  const lb: (number | null)[] = [];
  const qa: (number | null)[] = [];
  const start = Math.floor(from / b) * b;
  for (let t = start, k = 0; t < to && k < px + 2; t += b, k++) {
    const t1 = t + b;
    x.push(t);
    const empty = inGap(c, t, t1);
    const key = Math.floor(t / 1e6);
    const n1 = noise(stream * 7919 + 1, key);
    const n2 = noise(stream * 7919 + 2, key);
    if (metric === "dt") {
      if (empty) {
        mn.push(null);
        mx.push(null);
        continue;
      }
      let lo = p50 - (p50 - dmin) * (0.15 + 0.85 * grow) * (0.3 + 0.7 * n1);
      let hi = p50 + (p99 - p50) * (0.4 + 1.6 * grow) * (0.3 + 0.7 * n2);
      const g = endIn(c.gaps, t, t1);
      if (g) hi = Math.max(hi, g.dt_ns / 1000);
      for (const j of c.jitter) {
        if (j.start_ts < t1 && j.end_ts >= t && j.dt_ns) {
          hi = Math.max(hi, Math.abs(j.dt_ns) / 1000);
          lo = Math.min(lo, Math.max(dmin, 2 * c.nomUs - Math.abs(j.dt_ns) / 1000));
        }
      }
      mn.push(Math.max(0.5, +lo.toFixed(1)));
      mx.push(+hi.toFixed(1));
    } else if (metric === "dev") {
      if (empty) {
        mn.push(null);
        mx.push(null);
        continue;
      }
      const g = endIn(c.gaps, t, t1);
      const v = g ? g.lost_by_cnt : 0;
      mn.push(Math.min(0, v));
      mx.push(Math.max(0, v));
    } else if (metric === "phase") {
      const ph = empty ? null : phaseAt(c, t + b / 2);
      if (ph === null) {
        mn.push(null);
        mx.push(null);
        continue;
      }
      const d = 0.5 + 3 * grow;
      mn.push(+(ph - d * n1).toFixed(1));
      mx.push(+(ph + d * n2).toFixed(1));
    } else {
      if (empty) {
        sync.push(null);
        la.push(s.prp.rct ? 0 : null);
        lb.push(s.prp.rct ? 0 : null);
        qa.push(null);
        continue;
      }
      sync.push(syncAt(c, t1));
      qa.push(t1 > c.q.from ? c.q.mask : 0);
      if (!s.prp.rct) {
        la.push(null);
        lb.push(null);
      } else {
        const lan = s.source.lan;
        const miss = c.lanMissing.some((e) => e.start_ts < t1 && e.end_ts >= t);
        la.push(lan === "A" || lan === "A+B" ? (miss && lan === "A+B" ? 0 : 1) : 0);
        lb.push(lan === "B" || lan === "A+B" ? 1 : 0);
      }
    }
  }
  out.x = x;
  if (metric === "state") {
    out.sync = sync;
    out.lan_a = la;
    out.lan_b = lb;
    out.quality = qa;
  } else {
    out.min = mn;
    out.max = mx;
  }
  return out;
}

/** Детальный ряд: кадры поштучно (анализ с диска, малый интервал). */
function frames(
  r: FullReport,
  c: Ctx,
  out: SeriesResponse,
  from: number,
  to: number,
  p50: number,
  p99: number,
): SeriesResponse {
  const s = c.s;
  const nom = c.nomUs * 1000;
  const file = r.files.find((f) => f.index === (s.source.file < 0 ? 0 : s.source.file));
  const fspan = file ? Math.max(1, file.last_ts - file.first_ts) : 1;
  const x: number[] = [];
  const v: (number | null)[] = [];
  const dev: (number | null)[] = [];
  const sync: (number | null)[] = [];
  const la: (number | null)[] = [];
  const lb: (number | null)[] = [];
  const qa: (number | null)[] = [];
  const ph: (number | null)[] = [];
  const fr: number[] = [];
  let k = Math.max(0, Math.floor((from - s.first_ts) / nom));
  let prev = s.first_ts + k * nom;
  for (let i = 0; i < 20000; i++, k++) {
    const t = s.first_ts + k * nom + (noise(s.index, k) - 0.5) * (p99 - p50) * 600;
    if (t > to || t > s.last_ts) break;
    if (inGap(c, t, t + 1)) continue;
    const g = endIn(c.gaps, prev, t + 1);
    if (t < from) {
      prev = t;
      continue;
    }
    const dt = (t - prev) / 1000;
    x.push(Math.round(t));
    v.push(+(g ? g.dt_ns / 1000 : dt).toFixed(1));
    dev.push(g ? g.lost_by_cnt : 0);
    sync.push(syncAt(c, t));
    qa.push(t >= c.q.from ? c.q.mask : 0);
    la.push(s.prp.rct ? (s.source.lan === "B" ? 0 : 1) : null);
    lb.push(s.prp.rct ? (s.source.lan === "A" ? 0 : 1) : null);
    ph.push(phaseAt(c, t));
    fr.push(file ? Math.max(1, Math.round(((t - file.first_ts) / fspan) * file.frames)) : k + 1);
    prev = t;
  }
  out.x = x;
  out.frame = fr;
  out.level_ns = 0;
  switch (out.metric) {
    case "dt":
      out.min = v;
      out.max = v;
      break;
    case "dev":
      out.min = dev;
      out.max = dev;
      break;
    case "phase":
      out.min = ph;
      out.max = ph;
      break;
    case "state":
      out.sync = sync;
      out.lan_a = la;
      out.lan_b = lb;
      out.quality = qa;
      break;
  }
  return out;
}
